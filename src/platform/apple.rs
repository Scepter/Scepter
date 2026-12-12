//! Apple 系统（iOS、macOS）托管模式下找隧道的网卡：系统按宿主的设置（`setTunnelNetworkSettings`）建好的那块。
//!
//! 包由宿主经公开的 `NEPacketTunnelFlow` 收发（[`hosted`](super::hosted)），内核不碰网卡本身。只有交给系统协议栈的
//! TCP 要知道它：转发 TCP 用的监听要绑在这块网卡上（`IP_BOUND_IF`），否则改写后写回的 SYN 得不到回应。

use std::io;
use std::net::IpAddr;

/// 地址是 `addresses`（配置的网卡地址，IPv4、IPv6 各最多一个）的那块网卡，返回它的名字和序号（`if_nametoindex`）。
///
/// 按地址和地址族认，不看名字是不是 utun 开头：每个地址都要正好在一块网卡上，两个地址时还要是同一块。
/// 地址还没生效时返回 NotFound，调用方隔一会儿再试；同一个地址在几块网卡上、两个地址不在同一块上时报错——
/// 猜错了监听就绑到别的网卡上了，宁可明确失败。
pub fn tunnel_interface(addresses: &[IpAddr]) -> io::Result<(String, u32)> {
    let interfaces = getifaddrs::getifaddrs()?
        .filter_map(|i| Some((i.name, i.index?, i.address.ip_addr()?)))
        .collect::<Vec<_>>();
    pick(&interfaces, addresses)
}

/// 在 `interfaces`（名字、序号、一个地址）里找，规则见 [`tunnel_interface`]。
fn pick(interfaces: &[(String, u32, IpAddr)], addresses: &[IpAddr]) -> io::Result<(String, u32)> {
    let mut chosen: Option<(&str, u32)> = None;
    for &address in addresses {
        let mut found = interfaces
            .iter()
            .filter(|(_, _, ip)| *ip == address)
            .map(|(name, index, _)| (name.as_str(), *index));
        let first = found.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("还没有网卡的地址是 {address}"),
            )
        })?;
        if let Some(other) = found.find(|&(_, index)| index != first.1) {
            return Err(io::Error::other(format!(
                "地址 {address} 同时在 {} 和 {} 上，认不出哪块是隧道的网卡",
                first.0, other.0
            )));
        }
        match chosen {
            None => chosen = Some(first),
            Some((name, index)) if index != first.1 => {
                return Err(io::Error::other(format!(
                    "网卡地址不在同一块网卡上（{name}、{}）",
                    first.0
                )));
            }
            Some(_) => {}
        }
    }
    let (name, index) =
        chosen.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "没有网卡地址"))?;
    Ok((name.to_string(), index))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn picks_by_address() {
        let interfaces = [
            ("en0".to_string(), 4, ip("192.168.1.20")),
            ("utun3".to_string(), 9, ip("172.19.0.1")),
            ("utun3".to_string(), 9, ip("fdfe::1")),
            ("utun4".to_string(), 10, ip("10.0.0.1")),
            ("utun5".to_string(), 11, ip("fd00::1")),
            ("utun6".to_string(), 12, ip("10.0.0.1")),
        ];
        let v4 = [ip("172.19.0.1")];
        assert_eq!(pick(&interfaces, &v4).unwrap(), ("utun3".into(), 9));
        let both = [ip("172.19.0.1"), ip("fdfe::1")];
        assert_eq!(pick(&interfaces, &both).unwrap(), ("utun3".into(), 9));
        // 地址还没生效
        let missing = [ip("172.19.0.1"), ip("fdfe::5")];
        assert_eq!(
            pick(&interfaces, &missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        // 两块网卡上都有这个地址
        let error = pick(&interfaces, &[ip("10.0.0.1")]).unwrap_err();
        assert!(error.to_string().contains("utun4"), "{error}");
        // IPv4、IPv6 不在同一块上
        let split = [ip("172.19.0.1"), ip("fd00::1")];
        assert!(
            pick(&interfaces, &split)
                .unwrap_err()
                .to_string()
                .contains("同一块")
        );
        assert!(pick(&interfaces, &[]).is_err());
    }

    /// 真的网卡：环回地址在 lo0 上，IPv4、IPv6 是同一块；没人用的地址找不到。
    #[test]
    fn real_interfaces() {
        let (name, index) = tunnel_interface(&[ip("127.0.0.1"), ip("::1")]).unwrap();
        assert_eq!(name, "lo0");
        assert!(index > 0);
        assert_eq!(
            tunnel_interface(&[ip("192.0.2.123")]).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
