//! 网卡上的 IP 包：解析出 TCP/UDP 的地址，原地改写 TCP 包的地址和端口，构造 UDP 回包。
//!
//! 只认不分片、没有 IPv6 扩展头的 TCP/UDP 包；其他的包（包括格式不对的、UDP 校验和不对的）解析不出来，
//! 由调用方丢掉。分片不重组：超过 MTU 的 UDP 包收不到。
//!
//! UDP 的内容直接交出去，所以校验和在这里验；TCP 包只改写地址，校验和增量更新，坏包照样是坏的，
//! 由系统协议栈丢掉。

use std::net::{IpAddr, SocketAddr};

use etherparse::PacketBuilder;

const TCP: u8 = 6;
const UDP: u8 = 17;
/// 构造回包用的 TTL。
const TTL: u8 = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Tcp,
    Udp,
}

/// 解析出来的一个 TCP/UDP 包。
#[derive(Debug)]
pub struct Packet {
    pub proto: Proto,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// 包的实际长度（IP 头里写的，去掉了尾部可能有的填充）。
    pub len: usize,
    /// TCP/UDP 头在包里的位置。
    l4: usize,
}

pub fn parse(buf: &[u8]) -> Option<Packet> {
    let (src, dst, proto, l4, len): (IpAddr, IpAddr, _, _, _) = match buf.first()? >> 4 {
        4 if buf.len() >= 20 => {
            let ihl = usize::from(buf[0] & 0x0f) * 4;
            let len = usize::from(u16_at(buf, 2));
            // MF 位或者片偏移不为 0 就是分片
            let fragment = u16_at(buf, 6) & 0x3fff != 0;
            if ihl < 20 || len < ihl || len > buf.len() || fragment {
                return None;
            }
            let src = <[u8; 4]>::try_from(&buf[12..16]).ok()?;
            let dst = <[u8; 4]>::try_from(&buf[16..20]).ok()?;
            (src.into(), dst.into(), buf[9], ihl, len)
        }
        // 扩展头（包括分片头）不处理：下一个头必须直接是 TCP/UDP
        6 if buf.len() >= 40 => {
            let len = 40 + usize::from(u16_at(buf, 4));
            if len > buf.len() {
                return None;
            }
            let src = <[u8; 16]>::try_from(&buf[8..24]).ok()?;
            let dst = <[u8; 16]>::try_from(&buf[24..40]).ok()?;
            (src.into(), dst.into(), buf[6], 40, len)
        }
        _ => return None,
    };
    let segment = &buf[l4..len];
    let proto = match proto {
        TCP if segment.len() >= 20 => {
            let offset = usize::from(segment[12] >> 4) * 4;
            if offset < 20 || offset > segment.len() {
                return None;
            }
            Proto::Tcp
        }
        UDP if segment.len() >= 8 => {
            let udp_len = usize::from(u16_at(segment, 4));
            if udp_len < 8 || udp_len > segment.len() {
                return None;
            }
            // 校验和是 0 表示发送方没算：IPv4 允许，IPv6 不允许（RFC 8200 8.1）
            let unchecked = u16_at(segment, 6) == 0;
            let ok = match (src, unchecked) {
                (IpAddr::V4(_), true) => true,
                (IpAddr::V6(_), true) => false,
                _ => l4_checksum_ok(buf, UDP, &segment[..udp_len]),
            };
            if !ok {
                return None;
            }
            Proto::Udp
        }
        _ => return None,
    };
    Some(Packet {
        proto,
        src: SocketAddr::new(src, u16_at(segment, 0)),
        dst: SocketAddr::new(dst, u16_at(segment, 2)),
        len,
        l4,
    })
}

impl Packet {
    /// TCP 连接的第一个包：有 SYN，没有 ACK。
    pub fn is_syn(&self, buf: &[u8]) -> bool {
        buf[self.l4 + 13] & 0x12 == 0x02
    }

    /// UDP 的内容。
    pub fn payload<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        let udp_len = usize::from(u16_at(buf, self.l4 + 4));
        &buf[self.l4 + 8..self.l4 + udp_len]
    }

    /// 把 TCP 包的源、目标换成 `src`、`dst`（和原来是同一种 IP），校验和增量更新。
    pub fn rewrite_tcp(&self, buf: &mut [u8], src: SocketAddr, dst: SocketAddr) {
        let mut tcp_sum = u16_at(buf, self.l4 + 16);
        let mut ip_sum = u16_at(buf, 10);
        // 换掉 `at` 处的字段；IP 地址同时算在 IPv4 头和 TCP 伪头的校验和里
        let mut replace = |buf: &mut [u8], at: usize, new: &[u8], ip_header: bool| {
            let old = &buf[at..at + new.len()];
            tcp_sum = adjust(tcp_sum, old, new);
            if ip_header {
                ip_sum = adjust(ip_sum, old, new);
            }
            buf[at..at + new.len()].copy_from_slice(new);
        };
        let v4 = match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                replace(buf, 12, &s.octets(), true);
                replace(buf, 16, &d.octets(), true);
                true
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                replace(buf, 8, &s.octets(), false);
                replace(buf, 24, &d.octets(), false);
                false
            }
            _ => unreachable!("改写前后是同一种 IP"),
        };
        replace(buf, self.l4, &src.port().to_be_bytes(), false);
        replace(buf, self.l4 + 2, &dst.port().to_be_bytes(), false);
        buf[self.l4 + 16..self.l4 + 18].copy_from_slice(&tcp_sum.to_be_bytes());
        if v4 {
            buf[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        }
    }
}

/// 构造一个 UDP 包（内容可以是空的）。`src`、`dst` 不是同一种 IP，或者内容太大放不进一个 IP 包时返回 None。
pub fn udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let builder = match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), TTL)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), TTL)
        }
        _ => return None,
    }
    .udp(src.port(), dst.port());
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, payload).ok()?;
    Some(packet)
}

fn u16_at(buf: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([buf[at], buf[at + 1]])
}

/// 按 RFC 1624 增量更新校验和：一段 16 位对齐的数据从 `old` 换成 `new`。
fn adjust(sum: u16, old: &[u8], new: &[u8]) -> u16 {
    let mut acc = u32::from(!sum);
    for (o, n) in old.as_chunks::<2>().0.iter().zip(new.as_chunks::<2>().0) {
        acc += u32::from(!u16::from_be_bytes(*o));
        acc += u32::from(u16::from_be_bytes(*n));
    }
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// TCP/UDP 的校验和对不对：从头算一遍，包括 IP 伪头（源、目标地址，协议号，长度）。
fn l4_checksum_ok(buf: &[u8], proto: u8, segment: &[u8]) -> bool {
    // 地址在 IPv4 头的 12..20，IPv6 头的 8..40
    let addrs = if buf[0] >> 4 == 4 {
        &buf[12..20]
    } else {
        &buf[8..40]
    };
    let pseudo = sum(addrs, u32::from(proto) + segment.len() as u32);
    fold(sum(segment, pseudo)) == 0xffff
}

/// 按 16 位累加，最后不满 16 位的补 0。
fn sum(data: &[u8], mut acc: u32) -> u32 {
    for c in data.chunks(2) {
        acc += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// 包里的 IPv4 头和 TCP/UDP 的校验和都对。测试用，从头算一遍，不依赖 [`adjust`]。
#[cfg(test)]
pub fn checksums_ok(buf: &[u8]) -> bool {
    let p = parse(buf).expect("能解析");
    let proto = match p.proto {
        Proto::Tcp => TCP,
        Proto::Udp => UDP,
    };
    let ip_ok = !p.src.is_ipv4() || fold(sum(&buf[..p.l4], 0)) == 0xffff;
    ip_ok && l4_checksum_ok(buf, proto, &buf[p.l4..p.len])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_packet(src: SocketAddr, dst: SocketAddr, syn: bool, ack: bool) -> Vec<u8> {
        let builder = match (src, dst) {
            (SocketAddr::V4(s), SocketAddr::V4(d)) => {
                PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64)
            }
            (SocketAddr::V6(s), SocketAddr::V6(d)) => {
                PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), 64)
            }
            _ => unreachable!(),
        };
        let mut builder = builder.tcp(src.port(), dst.port(), 1000, 65535);
        if syn {
            builder = builder.syn();
        }
        if ack {
            builder = builder.ack(1);
        }
        let mut packet = Vec::new();
        builder.write(&mut packet, b"data").unwrap();
        packet
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn rewrite_keeps_checksums_valid() {
        for (src, dst, new_src, new_dst) in [
            (
                "172.19.0.1:5000",
                "1.2.3.4:443",
                "172.19.0.2:10000",
                "172.19.0.1:6000",
            ),
            (
                "[fdfe::1]:5000",
                "[2001:db8::1]:443",
                "[fdfe::2]:10000",
                "[fdfe::1]:6000",
            ),
        ] {
            let mut packet = tcp_packet(addr(src), addr(dst), true, false);
            let p = parse(&packet).unwrap();
            assert_eq!((p.proto, p.src, p.dst), (Proto::Tcp, addr(src), addr(dst)));
            assert!(p.is_syn(&packet));
            p.rewrite_tcp(&mut packet, addr(new_src), addr(new_dst));
            assert!(checksums_ok(&packet));
            let p = parse(&packet).unwrap();
            assert_eq!((p.src, p.dst), (addr(new_src), addr(new_dst)));
        }
    }

    #[test]
    fn syn_ack_is_not_syn() {
        let packet = tcp_packet(addr("1.1.1.1:1"), addr("2.2.2.2:2"), true, true);
        assert!(!parse(&packet).unwrap().is_syn(&packet));
    }

    #[test]
    fn build_udp() {
        let (src, dst) = (addr("1.2.3.4:53"), addr("172.19.0.1:5000"));
        // 空内容也是合法的 UDP 包
        for payload in [&b""[..], b"hello"] {
            let packet = udp(src, dst, payload).unwrap();
            assert!(checksums_ok(&packet));
            let p = parse(&packet).unwrap();
            assert_eq!((p.proto, p.src, p.dst), (Proto::Udp, src, dst));
            assert_eq!(p.payload(&packet), payload);
        }
        assert!(udp(addr("[::1]:53"), dst, b"x").is_none());
    }

    #[test]
    fn reject_unsupported() {
        let mut packet = udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), b"hello").unwrap();
        // 分片
        packet[6] |= 0x20;
        assert!(parse(&packet).is_none());
        packet[6] &= !0x20;
        // UDP 长度是 0、比包还长
        for udp_len in [0u16, 100] {
            let mut bad = packet.clone();
            bad[24..26].copy_from_slice(&udp_len.to_be_bytes());
            assert!(parse(&bad).is_none());
        }
        // 截断
        assert!(parse(&packet[..packet.len() - 1]).is_none());
        // 尾部有填充：按 IP 头里的长度算
        let mut padded = packet.clone();
        padded.extend_from_slice(&[0; 4]);
        assert_eq!(parse(&padded).unwrap().len, packet.len());
    }

    #[test]
    fn udp_checksum() {
        let v4 = udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), b"hello").unwrap();
        let v6 = udp(addr("[::2]:53"), addr("[::3]:53"), b"hello").unwrap();
        // 内容被改坏
        for (packet, at) in [(&v4, 28), (&v6, 48)] {
            let mut bad = packet.clone();
            bad[at] ^= 1;
            assert!(parse(&bad).is_none());
        }
        // 校验和写 0：IPv4 表示没算，照收；IPv6 不允许
        let mut zero = v4.clone();
        zero[26..28].fill(0);
        assert!(parse(&zero).is_some());
        let mut zero = v6.clone();
        zero[46..48].fill(0);
        assert!(parse(&zero).is_none());
    }
}
