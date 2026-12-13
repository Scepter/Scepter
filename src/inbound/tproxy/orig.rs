//! 从 `recvmsg` 的控制消息里取 UDP 包原来的目标（`IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR`）。
//! 只按字节解析 Linux 的布局，不依赖平台的结构体定义，所以在任何平台上都能测。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

/// `SOL_IP`（= `IPPROTO_IP`）。
pub const SOL_IP: i32 = 0;
/// `SOL_IPV6`（= `IPPROTO_IPV6`）。
pub const SOL_IPV6: i32 = 41;
/// Linux 的 `IP_ORIGDSTADDR`（= `IP_RECVORIGDSTADDR`）。
pub const IP_ORIGDSTADDR: i32 = 20;
/// Linux 的 `IPV6_ORIGDSTADDR`（= `IPV6_RECVORIGDSTADDR`）。
pub const IPV6_ORIGDSTADDR: i32 = 74;
/// Linux 的 `AF_INET`、`AF_INET6`。
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
/// `sockaddr_in`、`sockaddr_in6` 的长度。
const SOCKADDR_IN: usize = 16;
const SOCKADDR_IN6: usize = 28;

/// 一条控制消息是原目标时，解析出地址（IPv4 映射的 IPv6 还原成 IPv4）。`data` 是控制消息的数据部分：
/// 完整的 `sockaddr_in` 或 `sockaddr_in6`，地址族要和消息类型对得上，端口和地址是网络字节序。
pub fn parse(level: i32, ty: i32, data: &[u8]) -> Option<SocketAddr> {
    let family = u16::from_ne_bytes([*data.first()?, *data.get(1)?]);
    let port = u16::from_be_bytes([*data.get(2)?, *data.get(3)?]);
    match (level, ty) {
        // sockaddr_in：family(2) port(2) addr(4) zero(8)
        (SOL_IP, IP_ORIGDSTADDR) if data.len() >= SOCKADDR_IN && family == AF_INET => {
            let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        // sockaddr_in6：family(2) port(2) flowinfo(4) addr(16) scope_id(4)
        (SOL_IPV6, IPV6_ORIGDSTADDR) if data.len() >= SOCKADDR_IN6 && family == AF_INET6 => {
            let octets: [u8; 16] = data[8..24].try_into().ok()?;
            let scope = u32::from_ne_bytes(data[24..28].try_into().ok()?);
            Some(canonical(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(octets),
                port,
                0,
                scope,
            ))))
        }
        _ => None,
    }
}

/// 双栈 socket 上 IPv4 对端的地址是 `::ffff:a.b.c.d`，还原成 IPv4。别的 IPv6 地址原样保留（包括 scope）。
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(port: u16, ip: [u8; 4]) -> [u8; 16] {
        let mut data = [0u8; 16];
        data[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
        data[2..4].copy_from_slice(&port.to_be_bytes());
        data[4..8].copy_from_slice(&ip);
        data
    }

    fn v6(port: u16, ip: &str, scope: u32) -> [u8; 28] {
        let mut data = [0u8; 28];
        data[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        data[2..4].copy_from_slice(&port.to_be_bytes());
        data[8..24].copy_from_slice(&ip.parse::<Ipv6Addr>().unwrap().octets());
        data[24..28].copy_from_slice(&scope.to_ne_bytes());
        data
    }

    #[test]
    fn parses_v4() {
        let data = v4(443, [1, 2, 3, 4]);
        assert_eq!(
            parse(SOL_IP, IP_ORIGDSTADDR, &data),
            Some("1.2.3.4:443".parse().unwrap())
        );
        assert_eq!(parse(SOL_IP, IP_ORIGDSTADDR, &data[..15]), None, "不完整");
        assert_eq!(parse(SOL_IP, 8, &data), None, "别的控制消息");
        assert_eq!(parse(SOL_IPV6, IPV6_ORIGDSTADDR, &data), None, "类型对不上");
        let mut wrong = data;
        wrong[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        assert_eq!(parse(SOL_IP, IP_ORIGDSTADDR, &wrong), None, "地址族对不上");
        assert_eq!(parse(SOL_IP, IP_ORIGDSTADDR, &[]), None);
    }

    #[test]
    fn parses_v6_and_unmaps() {
        let data = v6(53, "2001:db8::1", 0);
        assert_eq!(
            parse(SOL_IPV6, IPV6_ORIGDSTADDR, &data),
            Some("[2001:db8::1]:53".parse().unwrap())
        );
        let mapped = v6(53, "::ffff:8.8.8.8", 0);
        assert_eq!(
            parse(SOL_IPV6, IPV6_ORIGDSTADDR, &mapped),
            Some("8.8.8.8:53".parse().unwrap())
        );
        assert_eq!(
            parse(SOL_IPV6, IPV6_ORIGDSTADDR, &data[..27]),
            None,
            "不完整"
        );
        let scoped = v6(53, "fe80::1", 3);
        assert_eq!(
            parse(SOL_IPV6, IPV6_ORIGDSTADDR, &scoped),
            Some("[fe80::1%3]:53".parse().unwrap()),
            "保留 scope"
        );
    }

    #[test]
    fn canonical_unmaps() {
        let a: SocketAddr = "[::ffff:10.0.0.2]:5000".parse().unwrap();
        assert_eq!(canonical(a), "10.0.0.2:5000".parse().unwrap());
        let b: SocketAddr = "[2001:db8::2]:5000".parse().unwrap();
        assert_eq!(canonical(b), b);
        let c: SocketAddr = "[fe80::2%7]:5000".parse().unwrap();
        assert_eq!(canonical(c), c, "保留 scope");
    }
}
