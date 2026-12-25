//! 换没换网（docs/design/network-change.md）：默认网卡换了，或者网卡没换、它的地址换了。
//!
//! 桌面上由 [`Network::watch`](super::Network::watch) 收到系统的通知后调用，托管模式下由宿主报告默认网卡
//! （[`Control::path_updated`](crate::Control::path_updated)）。判断（[`Exits::update`]）不碰系统，各个平台是同一份。

use std::io;
use std::net::IpAddr;

/// 一种 IP 的出口：默认网卡，和它上面这种 IP 的地址。
#[derive(Clone, Debug, PartialEq, Eq)]
struct Exit {
    index: u32,
    /// IPv4 是完整的地址；IPv6 是 /64 前缀：临时地址自己轮换，同一个前缀里换来换去不算换网。
    /// 不含链路本地地址。可以是空的（刚接上、还没拿到地址）。
    addresses: Vec<IpAddr>,
}

/// 某一刻 IPv4、IPv6 各自的出口。None 是没有默认路由。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot([Option<Exit>; 2]);

impl Snapshot {
    /// 读默认网卡（`default`：IPv4、IPv6 各自的序号）现在的地址。
    pub fn read(default: [Option<u32>; 2]) -> io::Result<Self> {
        if default == [None, None] {
            return Ok(Snapshot::default());
        }
        let interfaces = getifaddrs::getifaddrs()?
            .filter_map(|i| Some((i.index?, i.address.ip_addr()?)))
            .collect::<Vec<_>>();
        Ok(Self::pick(default, &interfaces))
    }

    /// 从 `interfaces`（网卡序号、它的一个地址）里挑出默认网卡的。
    fn pick(default: [Option<u32>; 2], interfaces: &[(u32, IpAddr)]) -> Self {
        let exit = |v6: bool| {
            let index = default[usize::from(v6)]?;
            let mut addresses: Vec<_> = interfaces
                .iter()
                .filter(|(i, ip)| *i == index && ip.is_ipv6() == v6)
                .filter_map(|(_, ip)| identity(*ip))
                .collect();
            addresses.sort();
            addresses.dedup();
            Some(Exit { index, addresses })
        };
        Snapshot([exit(false), exit(true)])
    }
}

/// 比较用的地址，见 [`Exit::addresses`]。链路本地地址是 None：没拿到 DHCP 地址时系统自己会配一个，出不了网。
fn identity(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V4(ip) => (!ip.is_link_local()).then_some(ip.into()),
        IpAddr::V6(ip) => (!ip.is_unicast_link_local())
            .then(|| std::net::Ipv6Addr::from(u128::from(ip) >> 64 << 64).into()),
    }
}

/// 一种 IP 和上次比怎么样了。
#[derive(PartialEq)]
enum Change {
    /// 现在没有默认路由，或者网卡上还没有地址。
    Absent,
    /// 没变，或者只是多了地址，或者第一次有。
    Same,
    /// 网卡没换，但有地址没了，手上是别的地址。
    Readdressed,
    /// 换了网卡。
    Moved,
}

/// 记着上次的出口，判断换没换网。
#[derive(Debug, Default)]
pub struct Exits {
    last: Snapshot,
}

impl Exits {
    /// 现在的出口是 `now`，返回是不是换了网（已有的连接要关掉）。
    ///
    /// - 没网、还没拿到地址不算换：记着原来的，回来的还是原来的网卡和地址时，旧连接能接着用。
    /// - 只是多了地址、多了一种 IP 不算换。
    /// - 有地址没了，而且手上已经有别的地址：算换。用旧地址的连接已经不通了，系统多半不会说。
    /// - IPv4 好好的，只有 IPv6 的前缀换了：不算。运营商可能每天换一次，不为它断开 IPv4 的连接。
    ///
    /// 第一次调用只是记下来。
    pub fn update(&mut self, now: Snapshot) -> bool {
        let v4 = self.compare(&now, 0);
        let v6 = self.compare(&now, 1);
        let changed = v4 == Change::Moved
            || v6 == Change::Moved
            || v4 == Change::Readdressed
            || (v6 == Change::Readdressed && v4 != Change::Same);
        if changed {
            self.last = now;
            return true;
        }
        for ((last, now), change) in self.last.0.iter_mut().zip(now.0).zip([v4, v6]) {
            // 第一次有这种 IP、还没有地址时也先记下网卡
            if change != Change::Absent || last.is_none() {
                *last = now;
            }
        }
        false
    }

    /// 同 [`update`](Self::update)，读地址失败时什么都不改，等下次通知再看。
    pub fn changed(&mut self, now: io::Result<Snapshot>) -> bool {
        match now {
            Ok(now) => {
                let changed = self.update(now);
                if changed {
                    tracing::info!("换了网，关掉已有的连接");
                }
                changed
            }
            Err(e) => {
                tracing::debug!("读网卡地址失败: {e}");
                false
            }
        }
    }

    /// 第 `family` 种 IP（0 是 IPv4，1 是 IPv6）怎么样了。
    fn compare(&self, now: &Snapshot, family: usize) -> Change {
        let Some(new) = &now.0[family] else {
            return Change::Absent;
        };
        let Some(old) = &self.last.0[family] else {
            // 第一次有这种 IP。原来只有另一种 IP，现在那种没了、这种在别的网卡上：是换了网卡
            let other = 1 - family;
            return match (&self.last.0[other], &now.0[other]) {
                (Some(old), None) if old.index != new.index => Change::Moved,
                _ if new.addresses.is_empty() => Change::Absent,
                _ => Change::Same,
            };
        };
        if old.index != new.index {
            Change::Moved
        } else if new.addresses.is_empty() {
            Change::Absent
        } else if old.addresses.iter().all(|a| new.addresses.contains(a)) {
            Change::Same
        } else {
            Change::Readdressed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 默认网卡 `v4`、`v6`，网卡上的地址写成"序号 地址"。
    fn snap(v4: u32, v6: u32, addresses: &[(u32, &str)]) -> Snapshot {
        let some = |i: u32| (i != 0).then_some(i);
        let addresses: Vec<_> = addresses
            .iter()
            .map(|(i, a)| (*i, a.parse().unwrap()))
            .collect();
        Snapshot::pick([some(v4), some(v6)], &addresses)
    }

    /// 依次交给 `update`，返回每一步的结果。
    fn run(steps: Vec<Snapshot>) -> Vec<bool> {
        let mut exits = Exits::default();
        steps.into_iter().map(|s| exits.update(s)).collect()
    }

    const A: (u32, &str) = (4, "192.168.1.5");
    const B: (u32, &str) = (4, "10.0.0.7");
    const A6: (u32, &str) = (4, "2001:db8:a::5");
    const B6: (u32, &str) = (4, "2001:db8:b::7");
    const LL4: (u32, &str) = (4, "169.254.3.3");
    const LL6: (u32, &str) = (4, "fe80::1");

    #[test]
    fn same_network_is_kept() {
        // 地址没变（mesh 漫游只会这样）、又来一遍通知、多了链路本地地址
        let again = vec![snap(4, 0, &[A]), snap(4, 0, &[A]), snap(4, 0, &[A, LL4])];
        assert_eq!(run(again), [false; 3]);
        // 多了一个地址、多了 IPv6
        let more = vec![
            snap(4, 0, &[A]),
            snap(4, 0, &[A, B]),
            snap(4, 4, &[A, B, A6]),
        ];
        assert_eq!(run(more), [false; 3]);
        // 默认网卡以外的网卡
        let other = vec![snap(4, 0, &[A, (9, "172.17.0.1")]), snap(4, 0, &[A])];
        assert_eq!(run(other), [false; 2]);
    }

    /// 断一下又回来：没有路由、有路由还没有地址、只有自己配的链路本地地址，都等着。
    #[test]
    fn blip_is_kept() {
        let steps = vec![
            snap(4, 4, &[A, A6, LL6]),
            snap(0, 0, &[]),
            snap(4, 0, &[]),
            snap(4, 0, &[LL4]),
            // IPv6 先回来
            snap(0, 4, &[A6, LL6]),
            snap(4, 4, &[A, A6, LL6]),
        ];
        assert_eq!(run(steps), [false; 6]);
    }

    #[test]
    fn readdressed() {
        // 直接换、中间断过、先加后删
        assert_eq!(run(vec![snap(4, 0, &[A]), snap(4, 0, &[B])]), [false, true]);
        let gap = vec![snap(4, 0, &[A]), snap(0, 0, &[]), snap(4, 0, &[B])];
        assert_eq!(run(gap), [false, false, true]);
        let overlap = vec![snap(4, 0, &[A]), snap(4, 0, &[A, B]), snap(4, 0, &[B])];
        assert_eq!(run(overlap), [false, false, true]);
        // 只算一次，之后以新的为准
        let once = vec![snap(4, 0, &[A]), snap(4, 0, &[B]), snap(4, 0, &[B])];
        assert_eq!(run(once), [false, true, false]);
    }

    #[test]
    fn ipv6_prefix() {
        // 同一个前缀里换临时地址
        let temporary = vec![
            snap(0, 4, &[(4, "2001:db8:a::5")]),
            snap(0, 4, &[(4, "2001:db8:a::9")]),
        ];
        assert_eq!(run(temporary), [false; 2]);
        // 前缀换了：IPv4 好好的就不管，之后也不会再翻旧账
        let rotated = vec![
            snap(4, 4, &[A, A6]),
            snap(4, 4, &[A, B6]),
            snap(0, 4, &[B6]),
            snap(4, 4, &[A, B6]),
        ];
        assert_eq!(run(rotated), [false; 4]);
        // 只有 IPv6，或者 IPv4 还没回来：算换
        assert_eq!(
            run(vec![snap(0, 4, &[A6]), snap(0, 4, &[B6])]),
            [false, true]
        );
        // 换到另一个双栈的网，IPv6 先好：只算一次
        let both = vec![
            snap(4, 4, &[A, A6]),
            snap(0, 4, &[B6]),
            snap(4, 4, &[B, B6]),
        ];
        assert_eq!(run(both), [false, true, false]);
    }

    #[test]
    fn moved() {
        let c = (7, "100.64.0.2");
        let c6 = (7, "2001:db8:c::2");
        assert_eq!(
            run(vec![snap(4, 0, &[A]), snap(7, 0, &[A, c])]),
            [false, true]
        );
        // 中间断过；新网卡还没有地址也算换
        let gap = vec![snap(4, 0, &[A]), snap(0, 0, &[]), snap(7, 0, &[])];
        assert_eq!(run(gap), [false, false, true]);
        // 只有 IPv4 的换到只有 IPv6 的
        assert_eq!(
            run(vec![snap(4, 0, &[A]), snap(0, 7, &[c6])]),
            [false, true]
        );
    }

    /// IPv4 有了默认路由、还没有地址时，IPv6 换了前缀：不能当成"IPv4 好好的"。
    #[test]
    fn ipv4_without_address() {
        let steps = vec![snap(0, 4, &[A6]), snap(4, 4, &[B6]), snap(4, 4, &[A, B6])];
        assert_eq!(run(steps), [false, true, false]);
        // 先记下网卡，之后换到别的网卡认得出来
        let steps = vec![snap(4, 0, &[]), snap(7, 0, &[])];
        assert_eq!(run(steps), [false, true]);
    }

    /// 托管模式：宿主只给一个默认网卡，两种 IP 都用它。
    #[test]
    fn single_interface() {
        let c6 = (7, "2001:db8:c::2");
        let steps = vec![
            snap(4, 4, &[A]),
            snap(4, 4, &[]),
            snap(4, 4, &[A]),
            snap(7, 7, &[c6]),
            snap(4, 4, &[A]),
            snap(4, 4, &[B]),
        ];
        assert_eq!(run(steps), [false, false, false, true, true, true]);
        // 只有 IPv6 的网：IPv4 一直没有地址，不能当成"IPv4 好好的"
        assert_eq!(
            run(vec![snap(4, 4, &[A6]), snap(4, 4, &[B6])]),
            [false, true]
        );
    }

    /// 读得到这台机器的网卡，没有默认网卡时是空的。
    #[test]
    fn reads_system() {
        assert_eq!(Snapshot::read([None, None]).unwrap(), Snapshot::default());
        Snapshot::read([Some(1), Some(1)]).unwrap();
    }
}
