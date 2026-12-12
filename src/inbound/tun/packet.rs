//! 网卡上的 IP 包：解析出 TCP/UDP 的地址和 ping（ICMP Echo Request），原地改写 TCP 包的地址和端口，
//! 构造 UDP 回包、Echo Reply 和 ICMP 不可达。
//!
//! 只认不分片的 TCP/UDP 包，IPv6 的逐跳选项、路由、目的选项扩展头跳过；其他的包（包括格式不对的、
//! UDP 校验和不对的）解析不出来，由调用方丢掉。分片由 [`super::frag`] 先重组。
//!
//! UDP 的内容直接交出去，所以校验和在这里验；TCP 包只改写地址，校验和增量更新，坏包照样是坏的，
//! 由系统协议栈丢掉。

use std::net::{IpAddr, SocketAddr};

use etherparse::PacketBuilder;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;
/// 能跳过的 IPv6 扩展头。
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const DEST_OPTS: u8 = 60;
/// IPv6 分片头。
pub(super) const FRAGMENT: u8 = 44;
/// 最多跳过几个扩展头。正常的包只有一两个。
const MAX_EXTENSIONS: usize = 8;
/// 构造回包用的 TTL。
const TTL: u8 = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Tcp,
    Udp,
    /// ICMP Echo Request（IPv4 type 8、IPv6 type 128，code 0）。`src`、`dst` 的端口是 0。
    /// 别的 ICMP（Echo Reply、错误报文、ND）解析不出来（docs/design/icmp.md 第 2 节）。
    Echo {
        id: u16,
        seq: u16,
    },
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
        6 if buf.len() >= 40 => {
            let len = 40 + usize::from(u16_at(buf, 4));
            if len > buf.len() {
                return None;
            }
            // 跳过扩展头后下一个头必须是 TCP/UDP，分片头、AH、ESP 等都不认
            let (proto, l4, _) = ipv6_next(&buf[..len])?;
            let src = <[u8; 16]>::try_from(&buf[8..24]).ok()?;
            let dst = <[u8; 16]>::try_from(&buf[24..40]).ok()?;
            (src.into(), dst.into(), proto, l4, len)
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
        // ICMPv4 的校验和不含伪头，ICMPv6 的含
        ICMP if src.is_ipv4() && segment.len() >= 8 && segment[..2] == [8, 0] => {
            if fold(sum(segment, 0)) != 0xffff {
                return None;
            }
            Proto::Echo {
                id: u16_at(segment, 4),
                seq: u16_at(segment, 6),
            }
        }
        ICMPV6 if src.is_ipv6() && segment.len() >= 8 && segment[..2] == [128, 0] => {
            if !l4_checksum_ok(buf, ICMPV6, segment) {
                return None;
            }
            Proto::Echo {
                id: u16_at(segment, 4),
                seq: u16_at(segment, 6),
            }
        }
        _ => return None,
    };
    let (src_port, dst_port) = match proto {
        Proto::Echo { .. } => (0, 0),
        _ => (u16_at(segment, 0), u16_at(segment, 2)),
    };
    Some(Packet {
        proto,
        src: SocketAddr::new(src, src_port),
        dst: SocketAddr::new(dst, dst_port),
        len,
        l4,
    })
}

impl Packet {
    /// 纯 SYN：有 SYN，没有 ACK、RST（新连接的第一个包，TUN 在它上面路由，inbound/tun/judge.rs）。
    pub fn is_pure_syn(&self, buf: &[u8]) -> bool {
        buf[self.l4 + 13] & (TCP_SYN | TCP_ACK | TCP_RST) == TCP_SYN
    }

    /// TCP 包带 RST。
    pub fn is_rst(&self, buf: &[u8]) -> bool {
        buf[self.l4 + 13] & TCP_RST != 0
    }

    /// TCP 的确认号。
    pub fn tcp_ack(&self, buf: &[u8]) -> u32 {
        u32::from_be_bytes(buf[self.l4 + 8..self.l4 + 12].try_into().expect("4 字节"))
    }

    /// TCP 的序号。
    pub fn tcp_seq(&self, buf: &[u8]) -> u32 {
        u32::from_be_bytes(buf[self.l4 + 4..self.l4 + 8].try_into().expect("4 字节"))
    }

    /// 拒绝这个 SYN 时 RST 要确认到哪：序号 + 载荷长度（TFO 带的数据也算）+ SYN 占的 1 + 带 FIN 时再加 1
    /// （RFC 9293 的 SEG.LEN）。
    pub fn syn_ack_number(&self, buf: &[u8]) -> u32 {
        let offset = usize::from(buf[self.l4 + 12] >> 4) * 4;
        let payload = self.len - self.l4 - offset;
        let fin = u32::from(buf[self.l4 + 13] & TCP_FIN != 0);
        self.tcp_seq(buf)
            .wrapping_add(payload as u32)
            .wrapping_add(1 + fin)
    }

    /// TCP 的标志位（FIN 0x01、SYN 0x02、RST 0x04、ACK 0x10）。
    pub fn tcp_flags(&self, buf: &[u8]) -> u8 {
        buf[self.l4 + 13]
    }

    /// TCP 载荷有多长。
    pub fn tcp_payload_len(&self, buf: &[u8]) -> usize {
        let offset = usize::from(buf[self.l4 + 12] >> 4) * 4;
        self.len - self.l4 - offset
    }

    /// 这个 TCP 包之后对方该确认到哪：序号 + 载荷长度 + SYN、FIN 各占 1（RFC 9293 的 SEG.LEN）。
    pub fn tcp_next_seq(&self, buf: &[u8]) -> u32 {
        let flags = self.tcp_flags(buf);
        let control = u32::from(flags & TCP_SYN != 0) + u32::from(flags & TCP_FIN != 0);
        self.tcp_seq(buf)
            .wrapping_add(self.tcp_payload_len(buf) as u32)
            .wrapping_add(control)
    }

    /// 带 SYN 的包里 MSS 选项超过 `max` 就改成 `max`（校验和增量更新）。经过 MTU 更小的隧道（WireGuard）时，
    /// 双方按这个值切段，包不会超过隧道的 MTU。没有 MSS 选项的不加。
    pub fn clamp_mss(&self, buf: &mut [u8], max: u16) {
        if buf[self.l4 + 13] & TCP_SYN == 0 {
            return;
        }
        let offset = usize::from(buf[self.l4 + 12] >> 4) * 4;
        let mut at = self.l4 + 20;
        let end = self.l4 + offset;
        while at < end {
            match buf[at] {
                0 => return,
                1 => at += 1,
                kind => {
                    let Some(&len) = buf.get(at + 1) else { return };
                    let len = usize::from(len);
                    if len < 2 || at + len > end {
                        return;
                    }
                    if kind == 2 && len == 4 {
                        let mss = u16_at(buf, at + 2);
                        if mss > max {
                            // 校验和按 TCP 段里 16 位对齐的字算：MSS 前面有奇数个 NOP 时它跨两个字，
                            // 按覆盖它的整个对齐区域增量更新
                            let off = at + 2 - self.l4;
                            let start = self.l4 + (off & !1);
                            let end = start + if off.is_multiple_of(2) { 2 } else { 4 };
                            let old = buf[start..end].to_vec();
                            buf[at + 2..at + 4].copy_from_slice(&max.to_be_bytes());
                            let sum = adjust(u16_at(buf, self.l4 + 16), &old, &buf[start..end]);
                            buf[self.l4 + 16..self.l4 + 18].copy_from_slice(&sum.to_be_bytes());
                        }
                    }
                    at += len;
                }
            }
        }
    }

    /// TCP 校验和对不对。以前坏包由系统协议栈丢掉；现在 SYN 先要路由，坏的不能触发路由和 RST。
    pub fn tcp_checksum_ok(&self, buf: &[u8]) -> bool {
        l4_checksum_ok(buf, TCP, &buf[self.l4..self.len])
    }

    /// IP 头到 UDP 头末尾的原始字节：规则拒绝时 ICMP 引用它（docs/design/reject.md 第 5 节）。
    pub fn udp_header<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[..self.l4 + 8]
    }

    /// UDP 的内容，或者 Echo 的数据（ICMP 头之后）。
    pub fn payload<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        match self.proto {
            Proto::Echo { .. } => &buf[self.l4 + 8..self.len],
            _ => {
                let udp_len = usize::from(u16_at(buf, self.l4 + 4));
                &buf[self.l4 + 8..self.l4 + udp_len]
            }
        }
    }

    /// IP 头到 ICMP 头末尾（8 字节）的原始字节：拒绝 ping 时不可达报文引用它，后面再接上数据。
    pub fn echo_header<'a>(&self, buf: &'a [u8]) -> &'a [u8] {
        &buf[..self.l4 + 8]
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

/// 构造拒绝一个 SYN 的 RST|ACK：`from`（客户端要连的目标）发给 `to`（客户端），序号 0，确认 `ack`
/// （[`Packet::syn_ack_number`]），窗口 0，没有选项。两边不是同一种 IP 时返回 None。
pub fn tcp_rst(from: SocketAddr, to: SocketAddr, ack: u32) -> Option<Vec<u8>> {
    let builder = match (from, to) {
        (SocketAddr::V4(f), SocketAddr::V4(t)) => {
            PacketBuilder::ipv4(f.ip().octets(), t.ip().octets(), TTL)
        }
        (SocketAddr::V6(f), SocketAddr::V6(t)) => {
            PacketBuilder::ipv6(f.ip().octets(), t.ip().octets(), TTL)
        }
        _ => return None,
    }
    .tcp(from.port(), to.port(), 0, 0)
    .rst()
    .ack(ack);
    let mut packet = Vec::with_capacity(builder.size(0));
    builder.write(&mut packet, &[]).ok()?;
    Some(packet)
}

/// 构造一个只有 RST 的包（没有 ACK），序号 `seq`：中途断开一条连接时发给一边，`seq` 是它在等的下一个序号。
pub fn tcp_rst_seq(from: SocketAddr, to: SocketAddr, seq: u32) -> Option<Vec<u8>> {
    let builder = match (from, to) {
        (SocketAddr::V4(f), SocketAddr::V4(t)) => {
            PacketBuilder::ipv4(f.ip().octets(), t.ip().octets(), TTL)
        }
        (SocketAddr::V6(f), SocketAddr::V6(t)) => {
            PacketBuilder::ipv6(f.ip().octets(), t.ip().octets(), TTL)
        }
        _ => return None,
    }
    .tcp(from.port(), to.port(), seq, 0)
    .rst();
    let mut packet = Vec::with_capacity(builder.size(0));
    builder.write(&mut packet, &[]).ok()?;
    Some(packet)
}

/// 包超过路径 MTU（`mtu`）时回给发送方的 ICMP：IPv4 是 Fragmentation Needed（type 3 code 4，带下一跳 MTU），
/// IPv6 是 Packet Too Big（type 2）。引用原包的前面（576 / 1280 字节以内）。发送方地址不该回应时返回 None。
pub fn too_big(original: &[u8], mtu: usize) -> Option<Vec<u8>> {
    let p = parse(original)?;
    if !crate::tunnel::unreachable_allowed(p.dst.ip(), p.src.ip()) {
        return None;
    }
    too_big_quoting(
        p.dst.ip(),
        p.src.ip(),
        original,
        u32::try_from(mtu).unwrap_or(u32::MAX),
    )
}

/// 组一个 Fragmentation Needed / Packet Too Big：`from` 告诉 `to`，引用 `quote`（截到 576 / 1280 字节以内）。
/// IPv4 的 MTU 字段只有 16 位。两边不是同一种 IP 时返回 None。
pub fn too_big_quoting(from: IpAddr, to: IpAddr, quote: &[u8], mtu: u32) -> Option<Vec<u8>> {
    use etherparse::{Icmpv4Type, Icmpv6Type, icmpv4};
    let mut packet = Vec::new();
    match (from, to) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            let quoted = &quote[..quote.len().min(576 - 28)];
            let next_hop_mtu = u16::try_from(mtu).unwrap_or(u16::MAX);
            PacketBuilder::ipv4(from.octets(), to.octets(), TTL)
                .icmpv4(Icmpv4Type::DestinationUnreachable(
                    icmpv4::DestUnreachableHeader::FragmentationNeeded { next_hop_mtu },
                ))
                .write(&mut packet, quoted)
                .ok()?;
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            let quoted = &quote[..quote.len().min(1280 - 48)];
            PacketBuilder::ipv6(from.octets(), to.octets(), TTL)
                .icmpv6(Icmpv6Type::PacketTooBig { mtu })
                .write(&mut packet, quoted)
                .ok()?;
        }
        _ => return None,
    }
    Some(packet)
}

/// 路径 MTU 错误（IPv4 type 3 code 4、ICMPv6 type 2）：报告的 MTU，和引用的原包在 `buf` 里的范围。
/// ICMP 校验和不对、不是这两种的返回 None。
pub fn path_mtu_error(buf: &[u8]) -> Option<(u32, std::ops::Range<usize>)> {
    match buf.first()? >> 4 {
        4 if buf.len() >= 20 => {
            let ihl = usize::from(buf[0] & 0x0f) * 4;
            let len = usize::from(u16_at(buf, 2));
            if ihl < 20 || len < ihl + 8 || len > buf.len() || u16_at(buf, 6) & 0x3fff != 0 {
                return None;
            }
            let icmp = &buf[ihl..len];
            if buf[9] != ICMP || icmp[..2] != [3, 4] || fold(sum(icmp, 0)) != 0xffff {
                return None;
            }
            Some((u32::from(u16_at(icmp, 6)), ihl + 8..len))
        }
        6 if buf.len() >= 40 => {
            let len = 40 + usize::from(u16_at(buf, 4));
            if len > buf.len() {
                return None;
            }
            let (next, l4, _) = ipv6_next(&buf[..len])?;
            let icmp = buf.get(l4..len)?;
            if next != ICMPV6 || icmp.len() < 8 || icmp[..2] != [2, 0] {
                return None;
            }
            if !l4_checksum_ok(buf, ICMPV6, icmp) {
                return None;
            }
            let mtu = u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]);
            Some((mtu, l4 + 8..len))
        }
        _ => None,
    }
}

/// ICMP 错误里引用的一个 TCP 原包（可能只有 IP 头加 8 字节）。
#[derive(Debug)]
pub struct Quoted {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    /// 原包头里写的总长。
    pub len: usize,
    l4: usize,
}

/// 解析引用的 TCP 原包头：至少要有两个端口和 SEQ（传输层头前 8 字节）；分片、截在扩展头里的都放弃。
pub fn quoted_tcp(quote: &[u8]) -> Option<Quoted> {
    let (src, dst, proto, l4, len): (IpAddr, IpAddr, u8, usize, usize) = match quote.first()? >> 4 {
        4 if quote.len() >= 20 => {
            let ihl = usize::from(quote[0] & 0x0f) * 4;
            if ihl < 20 || u16_at(quote, 6) & 0x3fff != 0 {
                return None;
            }
            let src = <[u8; 4]>::try_from(&quote[12..16]).ok()?;
            let dst = <[u8; 4]>::try_from(&quote[16..20]).ok()?;
            (
                src.into(),
                dst.into(),
                quote[9],
                ihl,
                usize::from(u16_at(quote, 2)),
            )
        }
        6 if quote.len() >= 40 => {
            let (next, l4, _) = ipv6_next(quote)?;
            let src = <[u8; 16]>::try_from(&quote[8..24]).ok()?;
            let dst = <[u8; 16]>::try_from(&quote[24..40]).ok()?;
            (
                src.into(),
                dst.into(),
                next,
                l4,
                40 + usize::from(u16_at(quote, 4)),
            )
        }
        _ => return None,
    };
    if proto != TCP || quote.len() < l4 + 8 || len < l4 + 8 {
        return None;
    }
    Some(Quoted {
        src: SocketAddr::new(src, u16_at(quote, l4)),
        dst: SocketAddr::new(dst, u16_at(quote, l4 + 2)),
        len,
        l4,
    })
}

impl Quoted {
    /// 把引用的原包改成 `src → dst`（同一种 IP）：IPv4 头校验和照改；TCP 校验和在引用里（前 18 字节都在）时增量改。
    pub fn rewrite(&self, quote: &mut [u8], src: SocketAddr, dst: SocketAddr) {
        let has_tcp_sum = quote.len() >= self.l4 + 18;
        let mut tcp_sum = if has_tcp_sum {
            u16_at(quote, self.l4 + 16)
        } else {
            0
        };
        let v4 = src.is_ipv4();
        let mut ip_sum = if v4 { u16_at(quote, 10) } else { 0 };
        let mut replace = |quote: &mut [u8], at: usize, new: &[u8], ip_header: bool| {
            let old = &quote[at..at + new.len()];
            tcp_sum = adjust(tcp_sum, old, new);
            if ip_header {
                ip_sum = adjust(ip_sum, old, new);
            }
            quote[at..at + new.len()].copy_from_slice(new);
        };
        match (src.ip(), dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => {
                replace(quote, 12, &s.octets(), true);
                replace(quote, 16, &d.octets(), true);
            }
            (IpAddr::V6(s), IpAddr::V6(d)) => {
                replace(quote, 8, &s.octets(), false);
                replace(quote, 24, &d.octets(), false);
            }
            _ => return,
        }
        replace(quote, self.l4, &src.port().to_be_bytes(), false);
        replace(quote, self.l4 + 2, &dst.port().to_be_bytes(), false);
        if has_tcp_sum {
            quote[self.l4 + 16..self.l4 + 18].copy_from_slice(&tcp_sum.to_be_bytes());
        }
        if v4 {
            quote[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        }
    }
}

/// ICMP 不可达报文的种类。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unreachable {
    /// 端口不可达（IPv4 type 3 code 3，IPv6 type 1 code 4）：UDP 被拒绝。
    Port,
    /// 主机 / 地址不可达（IPv4 type 3 code 1，IPv6 type 1 code 3）：ping 被拒绝、出口不支持 ICMP、发不出去。
    Host,
}

/// 构造 Echo Reply（IPv4 type 0、IPv6 type 129），`from` 回复 `to`。两边不是同一种 IP 时返回 None。
pub fn echo_reply(from: IpAddr, to: IpAddr, id: u16, seq: u16, data: &[u8]) -> Option<Vec<u8>> {
    use etherparse::{IcmpEchoHeader, Icmpv4Type, Icmpv6Type};
    let echo = IcmpEchoHeader { id, seq };
    let mut packet = Vec::new();
    match (from, to) {
        (IpAddr::V4(f), IpAddr::V4(t)) => {
            let builder = PacketBuilder::ipv4(f.octets(), t.octets(), TTL)
                .icmpv4(Icmpv4Type::EchoReply(echo));
            packet.reserve(builder.size(data.len()));
            builder.write(&mut packet, data).ok()?;
        }
        (IpAddr::V6(f), IpAddr::V6(t)) => {
            let builder = PacketBuilder::ipv6(f.octets(), t.octets(), TTL)
                .icmpv6(Icmpv6Type::EchoReply(echo));
            packet.reserve(builder.size(data.len()));
            builder.write(&mut packet, data).ok()?;
        }
        _ => return None,
    }
    Some(packet)
}

/// 构造 ICMP 不可达（`kind`），告诉 `to` 它发往 `from` 的包被拒绝了。
/// 引用原包：`quote` 是它的 IP 头到 UDP 头末尾，`payload` 是它的载荷，截断到总长 576（IPv4）/ 1280（IPv6）字节
/// （RFC 1812 4.3.2.3、RFC 4443 2.4）。不该回应时返回 None：两边不是同一种 IP，`to` 不是单播地址，
/// 任一边是组播、广播、未指定、环回、IPv4 映射的地址（RFC 1122 3.2.2，见 `unreachable_allowed`）。
pub fn unreachable(
    kind: Unreachable,
    from: IpAddr,
    to: IpAddr,
    quote: &[u8],
    payload: &[u8],
) -> Option<Vec<u8>> {
    use etherparse::{Icmpv4Type, Icmpv6Type, icmpv4, icmpv6};
    if !crate::tunnel::unreachable_allowed(from, to) {
        return None;
    }
    // 引用的部分：包头在前，载荷截断到总长上限
    let quoted = |limit: usize| {
        let mut quoted = Vec::with_capacity(limit.min(quote.len() + payload.len()));
        quoted.extend_from_slice(&quote[..quote.len().min(limit)]);
        let room = limit - quoted.len();
        quoted.extend_from_slice(&payload[..payload.len().min(room)]);
        quoted
    };
    let mut packet = Vec::new();
    match (from, to) {
        (IpAddr::V4(f), IpAddr::V4(t)) => {
            let quoted = quoted(576 - 20 - 8);
            let builder = PacketBuilder::ipv4(f.octets(), t.octets(), TTL).icmpv4(
                Icmpv4Type::DestinationUnreachable(match kind {
                    Unreachable::Port => icmpv4::DestUnreachableHeader::Port,
                    Unreachable::Host => icmpv4::DestUnreachableHeader::Host,
                }),
            );
            packet.reserve(builder.size(quoted.len()));
            builder.write(&mut packet, &quoted).ok()?;
        }
        (IpAddr::V6(f), IpAddr::V6(t)) => {
            let quoted = quoted(1280 - 40 - 8);
            let builder = PacketBuilder::ipv6(f.octets(), t.octets(), TTL).icmpv6(
                Icmpv6Type::DestinationUnreachable(match kind {
                    Unreachable::Port => icmpv6::DestUnreachableCode::Port,
                    Unreachable::Host => icmpv6::DestUnreachableCode::Address,
                }),
            );
            packet.reserve(builder.size(quoted.len()));
            builder.write(&mut packet, &quoted).ok()?;
        }
        _ => return None,
    }
    Some(packet)
}

/// 跳过 IPv6 包里能跳过的扩展头，返回（下一个头的类型，它在包里的位置，写着这个类型的字段的位置）。
/// `buf` 是整个包，不含尾部填充。
pub(super) fn ipv6_next(buf: &[u8]) -> Option<(u8, usize, usize)> {
    let (mut next, mut at, mut field) = (buf[6], 40, 6);
    for _ in 0..=MAX_EXTENSIONS {
        if !matches!(next, HOP_BY_HOP | ROUTING | DEST_OPTS) {
            return Some((next, at, field));
        }
        let len = buf.get(at + 1).map(|&n| (usize::from(n) + 1) * 8)?;
        let header = buf.get(at..at + len)?;
        let ok = match next {
            // 路由头里还有没走到的中转地址：目标地址不是最终目标，校验和的伪头也不一样，不支持
            ROUTING => header[3] == 0,
            _ => options_ok(&header[2..]),
        };
        if !ok {
            return None;
        }
        field = at;
        next = header[0];
        at += len;
    }
    None
}

/// 逐跳选项、目的选项里的选项都能忽略：选项类型的最高两位是 00 表示"不认识就跳过"，
/// 别的值要求不认识的节点丢包或者回 ICMP 错误（RFC 8200 4.2）。填充选项（0、1）也是 00。
fn options_ok(mut options: &[u8]) -> bool {
    while let Some(&kind) = options.first() {
        if kind >> 6 != 0 {
            return false;
        }
        // Pad1 只有一个字节，其他选项是类型、长度、内容
        let len = match kind {
            0 => 1,
            _ => match options.get(1) {
                Some(&n) => 2 + usize::from(n),
                None => return false,
            },
        };
        let Some(rest) = options.get(len..) else {
            return false;
        };
        options = rest;
    }
    true
}

pub(super) fn u16_at(buf: &[u8], at: usize) -> u16 {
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
pub(super) fn sum(data: &[u8], mut acc: u32) -> u32 {
    for c in data.chunks(2) {
        acc += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    acc
}

pub(super) fn fold(mut acc: u32) -> u16 {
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
        // parse 已经验过 Echo 的校验和
        Proto::Echo { .. } => return true,
    };
    let ip_ok = !p.src.is_ipv4() || fold(sum(&buf[..p.l4], 0)) == 0xffff;
    ip_ok && l4_checksum_ok(buf, proto, &buf[p.l4..p.len])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一段数据的反码和（加上 `seed`）。校验和对的话，连同校验和字段一起算是 0xffff。
    fn ones_sum(data: &[u8], seed: u32) -> u16 {
        let mut sum = seed;
        for chunk in data.chunks(2) {
            sum += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
        }
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum as u16
    }

    /// 客户端发出的 UDP 包，解析好。
    fn sent(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> (Vec<u8>, Packet) {
        let packet = udp(src, dst, payload).unwrap();
        let parsed = parse(&packet).unwrap();
        (packet, parsed)
    }

    /// IPv4 端口不可达：type 3 code 3，两个校验和都对，引用原包的前面（IP 头 + UDP 头 + 载荷），总长不超过 576。
    #[test]
    fn unreachable_v4() {
        let client: SocketAddr = "172.19.0.1:5000".parse().unwrap();
        let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
        for size in [0, 10, 2000] {
            let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
            let (original, p) = sent(client, target, &payload);
            let icmp = unreachable(
                Unreachable::Port,
                target.ip(),
                client.ip(),
                p.udp_header(&original),
                p.payload(&original),
            )
            .unwrap();
            assert!(icmp.len() <= 576);
            assert_eq!(icmp[0] >> 4, 4);
            assert_eq!(icmp[9], 1, "协议是 ICMP");
            assert_eq!(&icmp[12..16], &[192, 0, 2, 1], "源地址是客户端原来的目标");
            assert_eq!(&icmp[16..20], &[172, 19, 0, 1]);
            assert_eq!(ones_sum(&icmp[..20], 0), 0xffff, "IP 头校验和");
            let message = &icmp[20..];
            assert_eq!((message[0], message[1]), (3, 3));
            assert_eq!(ones_sum(message, 0), 0xffff, "ICMP 校验和");
            let quoted = &message[8..];
            assert_eq!(quoted, &original[..quoted.len()], "照实引用原包");
            assert_eq!(quoted.len(), original.len().min(576 - 28));
        }
    }

    /// IPv6 端口不可达：type 1 code 4，校验和（含伪头）对，总长不超过 1280。
    #[test]
    fn unreachable_v6() {
        let client: SocketAddr = "[fdfe:dcba:9876::1]:5000".parse().unwrap();
        let target: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        for size in [0, 3000] {
            let payload = vec![7u8; size];
            let (original, p) = sent(client, target, &payload);
            let icmp = unreachable(
                Unreachable::Port,
                target.ip(),
                client.ip(),
                p.udp_header(&original),
                p.payload(&original),
            )
            .unwrap();
            assert!(icmp.len() <= 1280);
            assert_eq!(icmp[6], 58, "下一个头是 ICMPv6");
            let sliced = etherparse::SlicedPacket::from_ip(&icmp).unwrap();
            let Some(etherparse::TransportSlice::Icmpv6(message)) = sliced.transport else {
                panic!("不是 ICMPv6");
            };
            let ip = |a: SocketAddr| match a.ip() {
                IpAddr::V6(ip) => ip.octets(),
                IpAddr::V4(_) => unreachable!(),
            };
            assert!(message.is_checksum_valid(ip(target), ip(client)));
            assert_eq!((message.type_u8(), message.code_u8()), (1, 4));
            let quoted = message.payload();
            assert_eq!(quoted, &original[..quoted.len()]);
            assert_eq!(quoted.len(), original.len().min(1280 - 48));
        }
    }

    /// Echo Request 解析出 ID、序号、数据（校验和错的、不是 Request 的不认）；Echo Reply、主机不可达构包。
    #[test]
    fn echo_packets() {
        let build = |v6: bool, data: &[u8]| {
            let mut packet = Vec::new();
            if v6 {
                PacketBuilder::ipv6([0xfd; 16], [0x20; 16], 64)
                    .icmpv6_echo_request(7, 9)
                    .write(&mut packet, data)
                    .unwrap();
            } else {
                PacketBuilder::ipv4([172, 19, 0, 1], [192, 0, 2, 1], 64)
                    .icmpv4_echo_request(7, 9)
                    .write(&mut packet, data)
                    .unwrap();
            }
            packet
        };
        for v6 in [false, true] {
            let mut packet = build(v6, b"ping");
            let p = parse(&packet).unwrap();
            assert_eq!(p.proto, Proto::Echo { id: 7, seq: 9 });
            assert_eq!((p.src.port(), p.dst.port()), (0, 0));
            assert_eq!(p.payload(&packet), b"ping");
            assert_eq!(p.echo_header(&packet).len(), if v6 { 48 } else { 28 });
            // 校验和错了不认
            let last = packet.len() - 1;
            packet[last] ^= 1;
            assert!(parse(&packet).is_none());

            let reply = echo_reply(p.dst.ip(), p.src.ip(), 7, 9, b"ping").unwrap();
            let sliced = etherparse::SlicedPacket::from_ip(&reply).unwrap();
            let echo = etherparse::IcmpEchoHeader { id: 7, seq: 9 };
            match sliced.transport.unwrap() {
                etherparse::TransportSlice::Icmpv4(icmp) => {
                    assert_eq!(icmp.icmp_type(), etherparse::Icmpv4Type::EchoReply(echo));
                    assert_eq!(ones_sum(icmp.slice(), 0), 0xffff);
                }
                etherparse::TransportSlice::Icmpv6(icmp) => {
                    assert_eq!(icmp.icmp_type(), etherparse::Icmpv6Type::EchoReply(echo));
                    assert!(icmp.is_checksum_valid([0x20; 16], [0xfd; 16]));
                }
                _ => panic!("不是 ICMP"),
            }
        }
        // Echo Reply、错误报文不当成新请求
        let mut reply = Vec::new();
        PacketBuilder::ipv4([1, 1, 1, 1], [2, 2, 2, 2], 64)
            .icmpv4_echo_reply(1, 1)
            .write(&mut reply, &[])
            .unwrap();
        assert!(parse(&reply).is_none());
        // 主机不可达：IPv4 type 3 code 1，IPv6 type 1 code 3
        let quote = [0x45u8; 28];
        let v4 = unreachable(
            Unreachable::Host,
            "192.0.2.1".parse().unwrap(),
            "172.19.0.1".parse().unwrap(),
            &quote,
            &[],
        )
        .unwrap();
        assert_eq!((v4[20], v4[21]), (3, 1));
        let v6 = unreachable(
            Unreachable::Host,
            "2001:db8::1".parse().unwrap(),
            "fd00::1".parse().unwrap(),
            &[0x60; 48],
            &[],
        )
        .unwrap();
        assert_eq!((v6[40], v6[41]), (1, 3));
    }

    /// MSS 压小后校验和还对：MSS 选项在对齐、不对齐（前面有奇数个 NOP）的位置都行。
    /// 路径 MTU 错误：解析、引用改写后 IPv4 头和 TCP 校验和都对。
    #[test]
    fn path_mtu_quote_rewrite() {
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let (local, remote) = (sa("10.77.0.2:40000"), sa("1.2.3.4:443"));
        let mut original = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 2], [1, 2, 3, 4], 64)
            .tcp(40000, 443, 9, 1000)
            .ack(1)
            .write(&mut original, &[5u8; 100])
            .unwrap();
        let error =
            too_big_quoting("10.77.0.9".parse().unwrap(), local.ip(), &original, 100).unwrap();
        let (mtu, range) = path_mtu_error(&error).unwrap();
        assert_eq!(mtu, 100);
        let quoted = quoted_tcp(&error[range.clone()]).unwrap();
        assert_eq!(
            (quoted.src, quoted.dst, quoted.len),
            (local, remote, original.len())
        );
        let mut quote = error[range].to_vec();
        quoted.rewrite(&mut quote, sa("192.168.1.5:5555"), sa("198.18.0.7:443"));
        assert!(checksums_ok(&quote), "整个原包都在引用里：校验和要对");
        let p = parse(&quote).unwrap();
        assert_eq!(
            (p.src, p.dst),
            (sa("192.168.1.5:5555"), sa("198.18.0.7:443"))
        );
        // 截到只剩 IP 头 + 8 字节也能认
        assert!(quoted_tcp(&original[..28]).is_some());
        assert!(quoted_tcp(&original[..27]).is_none());
        // 校验和坏了的不认
        let mut bad = error.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(path_mtu_error(&bad).is_none());
    }

    #[test]
    fn clamp_mss_checksum() {
        use etherparse::TcpOptionElement::{MaximumSegmentSize, Noop};
        for options in [
            vec![MaximumSegmentSize(1460)],
            vec![Noop, MaximumSegmentSize(1460)],
        ] {
            let mut packet = Vec::new();
            PacketBuilder::ipv4([172, 19, 0, 1], [10, 0, 0, 1], 64)
                .tcp(5000, 80, 1, 65535)
                .syn()
                .options(&options)
                .unwrap()
                .write(&mut packet, &[])
                .unwrap();
            let p = parse(&packet).unwrap();
            p.clamp_mss(&mut packet, 1380);
            assert!(checksums_ok(&packet), "{options:?}");
            let headers = etherparse::PacketHeaders::from_ip_slice(&packet).unwrap();
            let Some(etherparse::TransportHeader::Tcp(tcp)) = headers.transport else {
                panic!()
            };
            assert!(
                tcp.options_iterator()
                    .any(|o| o == Ok(MaximumSegmentSize(1380)))
            );
        }
    }

    /// 超过路径 MTU：IPv4 回 Fragmentation Needed（带 MTU），IPv6 回 Packet Too Big。
    #[test]
    fn too_big_icmp() {
        let v4 = udp(
            "172.19.0.1:5000".parse().unwrap(),
            "10.0.0.1:53".parse().unwrap(),
            &[0; 1500],
        )
        .unwrap();
        let icmp = too_big(&v4, 1420).unwrap();
        assert_eq!((icmp[20], icmp[21]), (3, 4));
        assert_eq!(&icmp[26..28], &1420u16.to_be_bytes());
        assert!(icmp.len() <= 576);
        let v6 = udp(
            "[fd00::1]:5000".parse().unwrap(),
            "[2001:db8::1]:53".parse().unwrap(),
            &[0; 1500],
        )
        .unwrap();
        let icmp = too_big(&v6, 1420).unwrap();
        assert_eq!(icmp[40], 2, "Packet Too Big");
        assert!(icmp.len() <= 1280);
    }

    /// 不该回应的不回：组播、广播、未指定地址，两边不是同一种 IP。
    #[test]
    fn unreachable_only_unicast() {
        let quote = [0u8; 28];
        let client: IpAddr = "172.19.0.1".parse().unwrap();
        for target in ["224.0.0.251", "255.255.255.255", "0.0.0.0", "2001:db8::1"] {
            assert!(
                unreachable(
                    Unreachable::Port,
                    target.parse().unwrap(),
                    client,
                    &quote,
                    &[]
                )
                .is_none(),
                "{target}"
            );
        }
        assert!(
            unreachable(
                Unreachable::Port,
                "192.0.2.1".parse().unwrap(),
                "0.0.0.0".parse().unwrap(),
                &quote,
                &[]
            )
            .is_none()
        );
        let v6: IpAddr = "fdfe::1".parse().unwrap();
        assert!(
            unreachable(
                Unreachable::Port,
                "ff02::fb".parse().unwrap(),
                v6,
                &quote,
                &[]
            )
            .is_none()
        );
    }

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
            assert!(p.is_pure_syn(&packet));
            p.rewrite_tcp(&mut packet, addr(new_src), addr(new_dst));
            assert!(checksums_ok(&packet));
            let p = parse(&packet).unwrap();
            assert_eq!((p.src, p.dst), (addr(new_src), addr(new_dst)));
        }
    }

    /// 新连接的 SYN 只认纯 SYN：带 ACK 或 RST 的都不是（带 RST 的不能拿去分转换端口）。
    #[test]
    fn only_pure_syn() {
        let packet = tcp_packet(addr("1.1.1.1:1"), addr("2.2.2.2:2"), true, true);
        assert!(!parse(&packet).unwrap().is_pure_syn(&packet));
        let mut packet = tcp_packet(addr("1.1.1.1:1"), addr("2.2.2.2:2"), true, false);
        let p = parse(&packet).unwrap();
        packet[p.l4 + 13] |= TCP_RST;
        assert!(!p.is_pure_syn(&packet));
        assert!(p.is_rst(&packet));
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

    /// 在 IPv6 包的固定头后面插一个扩展头。
    fn with_extension(packet: &[u8], kind: u8, mut header: Vec<u8>) -> Vec<u8> {
        header[0] = packet[6];
        let mut out = packet[..40].to_vec();
        out[6] = kind;
        let len = u16_at(packet, 4) + header.len() as u16;
        out[4..6].copy_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&packet[40..]);
        out
    }

    #[test]
    fn ipv6_extension_headers() {
        let (src, dst) = (addr("[fdfe::1]:5000"), addr("[2001:db8::1]:53"));
        let packet = udp(src, dst, b"hello").unwrap();
        // 逐跳选项（一个 PadN 选项）后面再跟一个目的选项
        let pad = vec![0, 0, 1, 4, 0, 0, 0, 0];
        let inner = with_extension(&packet, DEST_OPTS, pad.clone());
        let both = with_extension(&inner, HOP_BY_HOP, pad.clone());
        let p = parse(&both).unwrap();
        assert_eq!((p.proto, p.src, p.dst), (Proto::Udp, src, dst));
        assert_eq!(p.payload(&both), b"hello");
        // 走完了的路由头可以跳过，还有中转地址的不行
        let routing = |left| with_extension(&packet, ROUTING, vec![0, 0, 4, left, 0, 0, 0, 0]);
        assert!(parse(&routing(0)).is_some());
        assert!(parse(&routing(1)).is_none());
        // AH、分片头不认；扩展头的长度超出包
        assert!(parse(&with_extension(&packet, 51, pad.clone())).is_none());
        assert!(parse(&with_extension(&packet, FRAGMENT, pad.clone())).is_none());
        let mut long = with_extension(&packet, DEST_OPTS, pad.clone());
        long[41] = 200;
        assert!(parse(&long).is_none());
        // 要求不认识就丢包的选项（Jumbo Payload，类型 0xc2）
        let jumbo = with_extension(&packet, HOP_BY_HOP, vec![0, 0, 0xc2, 4, 0, 0, 0, 0]);
        assert!(parse(&jumbo).is_none());
        // 扩展头太多
        let mut many = packet.clone();
        for _ in 0..=MAX_EXTENSIONS {
            many = with_extension(&many, DEST_OPTS, pad.clone());
        }
        assert!(parse(&many).is_none());
    }
}
