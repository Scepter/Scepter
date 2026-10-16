//! 自动路由里不碰系统的部分：算要加哪些路由、出站绑哪块网卡。三个平台共用，能单独测试。

use std::io;
use std::net::IpAddr;

use ipnet::IpNet;

/// 某种 IP 的全部地址去掉 `exclude`，得到要进 TUN 的网段（尽量少的几段，从小到大排列）。
/// `exclude` 里另一种 IP 的网段不管。
pub fn complement(v6: bool, exclude: &[IpNet]) -> Vec<IpNet> {
    let all: IpNet = if v6 { "::/0" } else { "0.0.0.0/0" }
        .parse()
        .expect("合法的网段");
    let mut nets = vec![all];
    for e in exclude.iter().filter(|e| e.addr().is_ipv6() == v6) {
        let e = e.trunc();
        nets = nets.into_iter().flat_map(|n| subtract(n, e)).collect();
    }
    nets.sort();
    nets
}

/// `net` 去掉 `e`：`net` 比 `e` 大时一路对半拆到 `e`，每一层不含 `e` 的那一半整个留下。
fn subtract(net: IpNet, e: IpNet) -> Vec<IpNet> {
    if e.contains(&net) {
        return Vec::new();
    }
    if !net.contains(&e) {
        return vec![net];
    }
    let mut rest = Vec::new();
    let mut cur = net;
    while cur != e {
        let mut halves = cur.subnets(cur.prefix_len() + 1).expect("比 e 短");
        let (a, b) = (halves.next().expect("两半"), halves.next().expect("两半"));
        let (inner, outer) = if a.contains(&e) { (a, b) } else { (b, a) };
        rest.push(outer);
        cur = inner;
    }
    rest
}

/// 出站该绑哪块网卡（Windows、macOS 用；Linux 靠打标记，不用挑网卡）。
#[cfg_attr(target_os = "linux", allow(dead_code))]
#[derive(Debug, Default, PartialEq)]
pub struct Interfaces {
    /// IPv4、IPv6 各自的默认网卡（默认路由所在的网卡，不算我们的 TUN）。
    pub default: [Option<u32>; 2],
    /// 各网卡直连的网段（本机网段），不算我们的 TUN。
    pub nets: Vec<(IpNet, u32)>,
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
impl Interfaces {
    /// 连 `dst` 的 socket 绑哪块网卡，None 是不用绑（环回地址）。
    /// `dst` 在某块网卡的网段里就绑那块（最长前缀），否则绑默认网卡。
    pub fn choose(&self, dst: IpAddr) -> io::Result<Option<u32>> {
        if dst.is_loopback() {
            return Ok(None);
        }
        let local = self
            .nets
            .iter()
            .filter(|(net, _)| net.contains(&dst))
            .max_by_key(|(net, _)| net.prefix_len());
        match local {
            Some(&(_, index)) => Ok(Some(index)),
            None => self.default_for(dst.is_ipv6()).map(Some),
        }
    }

    /// 这种 IP 的默认网卡。没有时退到另一种 IP 的默认网卡：那里多半没有这种 IP 的路由，
    /// 连接会失败，但不会因为没绑网卡而走进 TUN 绕回来。两种都没有就是没联网。
    pub fn default_for(&self, v6: bool) -> io::Result<u32> {
        let [v4_default, v6_default] = self.default;
        let (first, second) = if v6 {
            (v6_default, v4_default)
        } else {
            (v4_default, v6_default)
        };
        first
            .or(second)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NetworkUnreachable, "没有可用的物理网卡"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    #[test]
    fn complement_ranges() {
        assert_eq!(complement(false, &[]), nets(&["0.0.0.0/0"]));
        assert_eq!(complement(true, &nets(&["10.0.0.0/8"])), nets(&["::/0"]));
        let rest = complement(false, &nets(&["10.0.0.0/8"]));
        assert_eq!(
            rest,
            nets(&[
                "0.0.0.0/5",
                "8.0.0.0/7",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/2",
                "128.0.0.0/1",
            ])
        );
        // 没对齐的写法按网段算；互相包含、重复的不影响结果
        let rest = complement(
            false,
            &nets(&[
                "10.1.2.3/8",
                "10.0.0.0/16",
                "192.168.0.0/16",
                "192.168.0.0/16",
            ]),
        );
        assert!(
            !rest
                .iter()
                .any(|n| n.contains(&"10.200.0.1".parse::<IpAddr>().unwrap()))
        );
        assert!(
            !rest
                .iter()
                .any(|n| n.contains(&"192.168.1.1".parse::<IpAddr>().unwrap()))
        );
        assert!(
            rest.iter()
                .any(|n| n.contains(&"192.169.0.1".parse::<IpAddr>().unwrap()))
        );
        // 加起来正好是剩下的地址数
        let size = |n: &IpNet| 1u64 << (32 - n.prefix_len());
        let total: u64 = rest.iter().map(size).sum();
        assert_eq!(total, (1u64 << 32) - (1 << 24) - (1 << 16));
        assert!(complement(false, &nets(&["0.0.0.0/0"])).is_empty());
    }

    #[test]
    fn choose_interface() {
        let interfaces = Interfaces {
            default: [Some(1), None],
            nets: vec![
                ("192.168.1.0/24".parse().unwrap(), 2),
                ("192.168.0.0/16".parse().unwrap(), 3),
            ],
        };
        let choose = |s: &str| interfaces.choose(s.parse().unwrap()).unwrap();
        assert_eq!(choose("127.0.0.1"), None);
        assert_eq!(choose("::1"), None);
        assert_eq!(choose("192.168.1.9"), Some(2), "最长前缀");
        assert_eq!(choose("192.168.2.9"), Some(3));
        assert_eq!(choose("1.1.1.1"), Some(1));
        assert_eq!(
            choose("2001:db8::1"),
            Some(1),
            "没有 IPv6 默认网卡时退到 IPv4 的"
        );
        assert!(
            Interfaces::default()
                .choose("1.1.1.1".parse().unwrap())
                .is_err()
        );
    }
}
