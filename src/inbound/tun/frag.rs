//! IP 分片：网卡收到的分片重组成完整的包再解析，写回网卡的包超过 MTU 时分成几片。
//!
//! 重组表有上限（[`MAX_PENDING`] 个没收齐的包，每个最多 64 KiB），收不齐的包 [`TIMEOUT`] 后丢掉：
//! 收包循环按 [`Reassembler::next_deadline`] 定时调 [`Reassembler::expire`]，没有没收齐的包时不定时；
//! 不靠下一个分片进来时顺带清理（最后一批收不齐、之后再没有分片时，那些内存会一直占着）。换网时全部丢掉。
//! 分片重叠时整个包丢掉（IPv6 是 RFC 5722 的要求，IPv4 也这样做，重叠的分片多半是攻击）；
//! 完全相同的重复分片只算一次，位置相同、内容不同的也整个丢掉（RFC 8200 4.5 节）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

use super::packet::{self, FRAGMENT, fold, sum, u16_at};

/// 同时在重组的包最多几个。分片只会来自本机，正常情况下同时没收齐的包很少。
const MAX_PENDING: usize = 64;
/// 一个包最多几片。按 1280 的最小 MTU 算（config::build 检查），64 KiB 的包也只有 50 多片。
const MAX_FRAGMENTS: usize = 64;
/// 从收到第一片算起，和 Linux 的 ipfrag_time 一样（RFC 8200 给 IPv6 的是 60 秒，这里统一用短的）。
const TIMEOUT: Duration = Duration::from_secs(30);
/// 重组后的包最大多长：IP 头里的长度字段是 16 位，IPv4 算整个包，IPv6 不算 40 字节的固定头。
const MAX_LEN: usize = u16::MAX as usize;

/// 同一个包的分片：源、目标、标识，IPv4 还有协议号（IPv6 的写 0）。
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    proto: u8,
}

/// 一个分片。
struct Fragment<'a> {
    key: Key,
    /// 内容在原包里的偏移。
    offset: usize,
    more: bool,
    /// 不分片的部分（IP 头，IPv6 还有分片头前面的扩展头）。
    header: &'a [u8],
    /// IPv6：分片头里写的下一个头，和 `header` 里写着下一个头的字段的位置。
    next: Option<(u8, usize)>,
    data: &'a [u8],
}

/// `buf` 是分片时解析出来，不是分片或者格式不对时返回 None。
fn fragment(buf: &[u8]) -> Option<Fragment<'_>> {
    match buf.first()? >> 4 {
        4 if buf.len() >= 20 => {
            let ihl = usize::from(buf[0] & 0x0f) * 4;
            let len = usize::from(u16_at(buf, 2));
            let flags = u16_at(buf, 6);
            if flags & 0x3fff == 0 || ihl < 20 || len < ihl || len > buf.len() {
                return None;
            }
            Some(Fragment {
                key: Key {
                    src: <[u8; 4]>::try_from(&buf[12..16]).ok()?.into(),
                    dst: <[u8; 4]>::try_from(&buf[16..20]).ok()?.into(),
                    id: u16_at(buf, 4).into(),
                    proto: buf[9],
                },
                offset: usize::from(flags & 0x1fff) * 8,
                more: flags & 0x2000 != 0,
                header: &buf[..ihl],
                next: None,
                data: &buf[ihl..len],
            })
        }
        6 if buf.len() >= 40 => {
            let len = 40 + usize::from(u16_at(buf, 4));
            let buf = buf.get(..len)?;
            let (kind, at, field) = packet::ipv6_next(buf)?;
            let header = buf.get(at..at + 8)?;
            if kind != FRAGMENT {
                return None;
            }
            let flags = u16_at(header, 2);
            Some(Fragment {
                key: Key {
                    src: <[u8; 16]>::try_from(&buf[8..24]).ok()?.into(),
                    dst: <[u8; 16]>::try_from(&buf[24..40]).ok()?.into(),
                    id: u32::from_be_bytes(header[4..8].try_into().ok()?),
                    proto: 0,
                },
                offset: usize::from(flags & !7),
                more: flags & 1 != 0,
                header: &buf[..at],
                next: Some((header[0], field)),
                data: &buf[at + 8..],
            })
        }
        _ => None,
    }
}

/// 一个没收齐的包。
struct Pending {
    /// 第一片（偏移 0）带来的不分片部分，IPv6 的已经把分片头的下一个头填进去了。
    header: Option<Vec<u8>>,
    /// 内容，按偏移放。
    data: Vec<u8>,
    /// 收到了哪些段，互不重叠。
    ranges: Vec<(usize, usize)>,
    /// 最后一片（没有 MF）带来的内容总长。
    total: Option<usize>,
    deadline: Instant,
}

impl Pending {
    fn new(now: Instant) -> Self {
        Pending {
            header: None,
            data: Vec::new(),
            ranges: Vec::new(),
            total: None,
            deadline: now + TIMEOUT,
        }
    }

    /// 加一片，返回 false 表示这个包坏了，要整个丢掉。
    fn add(&mut self, f: &Fragment) -> bool {
        let (start, end) = (f.offset, f.offset + f.data.len());
        let fixed = if f.header[0] >> 4 == 4 { 0 } else { 40 };
        // 除了最后一片，每片的长度都是 8 的倍数
        if (f.more && !f.data.len().is_multiple_of(8)) || f.header.len() - fixed + end > MAX_LEN {
            return false;
        }
        if self.ranges.contains(&(start, end)) {
            return self.data[start..end] == *f.data;
        }
        if self.ranges.len() >= MAX_FRAGMENTS
            || self.ranges.iter().any(|&(s, e)| start < e && s < end)
        {
            return false;
        }
        // 最后一片定下总长，所有分片都不能超出
        if !f.more {
            if self.total.is_some_and(|t| t != end) {
                return false;
            }
            self.total = Some(end);
        }
        if self.total.is_some_and(|t| self.end().max(end) > t) {
            return false;
        }
        if start == 0 {
            let mut header = f.header.to_vec();
            if let Some((next, field)) = f.next {
                header[field] = next;
            }
            self.header = Some(header);
        }
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        self.data[start..end].copy_from_slice(f.data);
        self.ranges.push((start, end));
        true
    }

    fn end(&self) -> usize {
        self.ranges.iter().map(|&(_, e)| e).max().unwrap_or(0)
    }

    /// 收齐了就拼出完整的包。
    fn finish(&self) -> Option<Vec<u8>> {
        let (header, total) = (self.header.as_ref()?, self.total?);
        let received: usize = self.ranges.iter().map(|&(s, e)| e - s).sum();
        if received != total {
            return None;
        }
        let mut packet = header.clone();
        packet.extend_from_slice(&self.data[..total]);
        // `add` 检查过长度，放得进长度字段
        if packet[0] >> 4 == 4 {
            let len = packet.len() as u16;
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            packet[6..8].fill(0);
            set_ipv4_checksum(&mut packet[..header.len()]);
        } else {
            let len = (packet.len() - 40) as u16;
            packet[4..6].copy_from_slice(&len.to_be_bytes());
        }
        Some(packet)
    }
}

/// 把分片重组成完整的包。
#[derive(Default)]
pub struct Reassembler {
    pending: HashMap<Key, Pending>,
}

/// [`Reassembler::push`] 的结果。
pub enum Push {
    /// 不是分片，原样处理。
    Whole,
    /// 是分片，还没收齐（或者丢掉了）。
    Pending,
    /// 收齐了，这是重组好的包。
    Done(Vec<u8>),
}

impl Reassembler {
    /// 交给它网卡收到的一个包。是分片时才取现在的时间：每个包都取一次不划算，绝大多数包不是分片。
    pub fn push(&mut self, buf: &[u8]) -> Push {
        self.push_with(buf, Instant::now)
    }

    #[cfg(test)]
    fn push_at(&mut self, buf: &[u8], now: Instant) -> Push {
        self.push_with(buf, || now)
    }

    fn push_with(&mut self, buf: &[u8], now: impl FnOnce() -> Instant) -> Push {
        let Some(f) = fragment(buf) else {
            return Push::Whole;
        };
        let now = now();
        // 只有一片（IPv6 的 atomic fragment）：不用等，直接拼
        if f.offset == 0 && !f.more {
            let mut single = Pending::new(now);
            return match single.add(&f) {
                true => single.finish().map_or(Push::Pending, Push::Done),
                false => Push::Pending,
            };
        }
        // 已经过期、计时器还没来得及清掉的，当成没有
        if self.pending.get(&f.key).is_some_and(|p| p.deadline <= now) {
            self.pending.remove(&f.key);
        }
        if !self.pending.contains_key(&f.key) && self.pending.len() >= MAX_PENDING {
            self.expire(now);
            if self.pending.len() >= MAX_PENDING {
                tracing::debug!("没收齐的分片太多，丢掉一个分片");
                return Push::Pending;
            }
        }
        let pending = self
            .pending
            .entry(f.key)
            .or_insert_with(|| Pending::new(now));
        if !pending.add(&f) {
            tracing::debug!("分片重叠或者格式不对，丢掉整个包");
            self.pending.remove(&f.key);
            return Push::Pending;
        }
        match pending.finish() {
            Some(packet) => {
                self.pending.remove(&f.key);
                Push::Done(packet)
            }
            None => Push::Pending,
        }
    }

    /// 最早什么时候有没收齐的包到期。没有没收齐的包时是 None，不用定时。
    pub fn next_deadline(&self) -> Option<Instant> {
        self.pending.values().map(|p| p.deadline).min()
    }

    /// 丢掉到期的没收齐的包。
    pub fn expire(&mut self, now: Instant) {
        self.pending.retain(|_, p| p.deadline > now);
    }

    /// 换网了：没收齐的包全部丢掉（它们属于已经作废的连接和映射），占的内存还回去。
    pub fn clear(&mut self) {
        self.pending = HashMap::new();
    }
}

/// 把 [`packet::udp`] 构造的、超过 `mtu` 的包分片。`id` 是分片标识，IPv4 只用低 16 位。
pub fn split(packet: &[u8], mtu: usize, id: u32) -> impl Iterator<Item = Vec<u8>> + '_ {
    debug_assert!(packet.len() > mtu);
    let v4 = packet[0] >> 4 == 4;
    // 构造的包没有 IPv4 选项和 IPv6 扩展头；IPv6 每片多一个 8 字节的分片头
    let header = if v4 { 20 } else { 40 };
    let per = (mtu - header - if v4 { 0 } else { 8 }) & !7;
    let data = &packet[header..];
    let count = data.len().div_ceil(per);
    (0..count).map(move |i| {
        let chunk = &data[i * per..data.len().min((i + 1) * per)];
        let more = u16::from(i + 1 < count);
        let offset = (i * per) as u16;
        let mut out = packet[..header].to_vec();
        if v4 {
            out[2..4].copy_from_slice(&((header + chunk.len()) as u16).to_be_bytes());
            out[4..6].copy_from_slice(&(id as u16).to_be_bytes());
            // 分片偏移以 8 字节为单位；DF 清掉
            out[6..8].copy_from_slice(&((offset / 8) | (more << 13)).to_be_bytes());
            set_ipv4_checksum(&mut out);
        } else {
            out[4..6].copy_from_slice(&((8 + chunk.len()) as u16).to_be_bytes());
            out[6] = FRAGMENT;
            out.extend_from_slice(&[packet[6], 0]);
            out.extend_from_slice(&(offset | more).to_be_bytes());
            out.extend_from_slice(&id.to_be_bytes());
        }
        out.extend_from_slice(chunk);
        out
    })
}

fn set_ipv4_checksum(header: &mut [u8]) {
    header[10..12].fill(0);
    let checksum = !fold(sum(header, 0));
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn payload() -> Vec<u8> {
        (0..4000u32).map(|i| i as u8).collect()
    }

    /// 分片后按 `order` 的顺序交给重组，最后一片交出去时重组完成。
    fn roundtrip(src: &str, dst: &str, order: impl Fn(usize) -> Vec<usize>) {
        let (src, dst) = (addr(src), addr(dst));
        let whole = packet::udp(src, dst, &payload()).unwrap();
        let fragments: Vec<_> = split(&whole, 1500, 7).collect();
        assert!(fragments.len() > 1 && fragments.iter().all(|f| f.len() <= 1500));
        let order = order(fragments.len());
        let mut r = Reassembler::default();
        let now = Instant::now();
        for (n, &i) in order.iter().enumerate() {
            // 分片自己解析不出来
            assert!(packet::parse(&fragments[i]).is_none());
            match r.push_at(&fragments[i], now) {
                Push::Done(packet) => {
                    assert_eq!(n, order.len() - 1);
                    assert!(packet::checksums_ok(&packet));
                    let p = packet::parse(&packet).unwrap();
                    assert_eq!(
                        (p.src, p.dst, p.payload(&packet)),
                        (src, dst, &payload()[..])
                    );
                    // IPv4 头里只有 DF 位和原来不一样
                    if src.is_ipv4() {
                        assert_eq!(packet[20..], whole[20..]);
                    } else {
                        assert_eq!(packet, whole);
                    }
                }
                Push::Pending => assert!(n < order.len() - 1),
                Push::Whole => panic!("是分片"),
            }
        }
        assert!(r.pending.is_empty());
    }

    #[test]
    fn split_and_reassemble() {
        for (src, dst) in [
            ("1.2.3.4:53", "172.19.0.1:5000"),
            ("[2001:db8::1]:53", "[fdfe::1]:5000"),
        ] {
            roundtrip(src, dst, |n| (0..n).collect());
            // 倒序；乱序，中间夹着重复的分片
            roundtrip(src, dst, |n| (0..n).rev().collect());
            roundtrip(src, dst, |n| {
                let mut order: Vec<_> = (1..n).collect();
                order.insert(1, 1);
                order.push(0);
                order
            });
        }
    }

    #[test]
    fn atomic_fragment() {
        let whole = packet::udp(addr("[2001:db8::1]:53"), addr("[fdfe::1]:5000"), b"hi").unwrap();
        // 在固定头后面插一个偏移 0、没有 M 的分片头
        let mut atomic = whole[..40].to_vec();
        atomic[6] = FRAGMENT;
        atomic[4..6].copy_from_slice(&(u16_at(&whole, 4) + 8).to_be_bytes());
        atomic.extend_from_slice(&[whole[6], 0, 0, 0, 0, 0, 0, 9]);
        atomic.extend_from_slice(&whole[40..]);
        let mut r = Reassembler::default();
        assert!(matches!(r.push(&atomic), Push::Done(p) if p == whole));
        assert!(r.pending.is_empty());
    }

    #[test]
    fn whole_packets_pass() {
        let packet = packet::udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), b"x").unwrap();
        assert!(matches!(Reassembler::default().push(&packet), Push::Whole));
    }

    #[test]
    fn bad_fragments() {
        let now = Instant::now();
        let packet = packet::udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), &payload()).unwrap();
        let fragments: Vec<_> = split(&packet, 1500, 7).collect();

        // 重叠：第二片往前挪 8 字节，整个包丢掉，之后补上的分片也凑不齐
        let mut r = Reassembler::default();
        let mut overlap = fragments[1].clone();
        let flags = u16_at(&overlap, 6) - 1;
        overlap[6..8].copy_from_slice(&flags.to_be_bytes());
        set_ipv4_checksum(&mut overlap[..20]);
        assert!(matches!(r.push_at(&fragments[0], now), Push::Pending));
        assert!(matches!(r.push_at(&overlap, now), Push::Pending));
        assert!(r.pending.is_empty());
        for f in &fragments[1..] {
            assert!(matches!(r.push_at(f, now), Push::Pending));
        }

        // 超时：前面收到的分片过期，只剩后面的
        let mut r = Reassembler::default();
        assert!(matches!(r.push_at(&fragments[0], now), Push::Pending));
        let later = now + TIMEOUT;
        for f in &fragments[1..] {
            assert!(matches!(r.push_at(f, later), Push::Pending));
        }

        // 没收齐的包太多时，新的包的分片丢掉，已经在收的照收
        let mut r = Reassembler::default();
        for id in 0..MAX_PENDING as u32 {
            let p = packet::udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), &payload()).unwrap();
            r.push_at(&split(&p, 1500, id + 100).next().unwrap(), now);
        }
        assert!(matches!(r.push_at(&fragments[0], now), Push::Pending));
        assert!(!r.pending.keys().any(|k| k.id == 7));

        // 同一位置、内容不同的重复分片：整个包丢掉
        let mut r = Reassembler::default();
        let mut changed = fragments[1].clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(matches!(r.push_at(&fragments[1], now), Push::Pending));
        assert!(matches!(r.push_at(&changed, now), Push::Pending));
        assert!(r.pending.is_empty());
    }

    /// 没收齐的包按定时清理：有没收齐的包才有期限，到期就丢掉（不等下一个分片进来）；换网时全部丢掉。
    #[test]
    fn expires_on_its_own() {
        let now = Instant::now();
        let packet = packet::udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), &payload()).unwrap();
        let fragments: Vec<_> = split(&packet, 1500, 7).collect();
        let mut r = Reassembler::default();
        assert_eq!(r.next_deadline(), None);
        assert!(matches!(r.push_at(&fragments[0], now), Push::Pending));
        let later = now + Duration::from_secs(1);
        let other = packet::udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), &payload()).unwrap();
        assert!(matches!(
            r.push_at(&split(&other, 1500, 8).next().unwrap(), later),
            Push::Pending
        ));
        assert_eq!(r.next_deadline(), Some(now + TIMEOUT));
        r.expire(now + TIMEOUT - Duration::from_millis(1));
        assert_eq!(r.pending.len(), 2);
        r.expire(now + TIMEOUT);
        assert_eq!(r.pending.len(), 1);
        assert_eq!(r.next_deadline(), Some(later + TIMEOUT));
        r.clear();
        assert_eq!(r.next_deadline(), None);
        // 过期了、还没被清理的：后面的分片当成新的包，拼不出旧的
        let mut r = Reassembler::default();
        assert!(matches!(r.push_at(&fragments[0], now), Push::Pending));
        for f in &fragments[1..] {
            assert!(matches!(r.push_at(f, now + TIMEOUT), Push::Pending));
        }
    }

    /// IPv6 的长度字段不算固定头：内容正好 65535 字节的包能重组，再多就不行。
    #[test]
    fn ipv6_max_length() {
        let (src, dst) = (addr("[2001:db8::1]:53"), addr("[fdfe::1]:5000"));
        let now = Instant::now();
        let whole = packet::udp(src, dst, &vec![1; 65535 - 8]).unwrap();
        let mut r = Reassembler::default();
        let done = split(&whole, 1500, 1).filter_map(|f| match r.push_at(&f, now) {
            Push::Done(p) => Some(p),
            _ => None,
        });
        assert_eq!(done.collect::<Vec<_>>(), vec![whole.clone()]);

        // 最后一片多 8 字节，超出长度字段
        let mut r = Reassembler::default();
        let mut fragments: Vec<_> = split(&whole, 1500, 2).collect();
        let last = fragments.last_mut().unwrap();
        last.extend_from_slice(&[0; 8]);
        let len = u16_at(last, 4) + 8;
        last[4..6].copy_from_slice(&len.to_be_bytes());
        for f in &fragments {
            assert!(matches!(r.push_at(f, now), Push::Pending));
        }
    }
}
