//! TLS ClientHello 的 SNI（RFC 8446 4.1.2、RFC 6066 第 3 节）。
//!
//! TCP 上的 ClientHello 装在握手记录里：一般一个记录就装下了，但可以拆成多个记录（带 ML-KEM 的、
//! 带 ECH 的比较大），记录也可能分在几个 TCP 段里。QUIC 没有记录层，CRYPTO 帧拼出来的就是握手消息，
//! 直接用 [`client_hello`]。

use std::borrow::Cow;

use super::{Parsed, domain};

/// 记录头：类型、版本、长度。
const RECORD_HEADER: usize = 5;
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
/// 一个记录的载荷最多这么长（RFC 8446 5.1）。
const MAX_RECORD: usize = 1 << 14;
const SERVER_NAME: u16 = 0;
const HOST_NAME: u8 = 0;

/// 从连接开头的字节里找 ClientHello 的 SNI。
pub(super) fn stream(data: &[u8]) -> Parsed {
    // 多数时候一个记录就装下了整个 ClientHello，直接在原数据上解析；跨记录的才拼起来
    let mut message: Cow<[u8]> = Cow::Borrowed(&[]);
    let mut rest = data;
    loop {
        let Some(header) = rest.get(..RECORD_HEADER) else {
            // 记录头不全：已有的几个字节对得上才算还可能是
            return if record_prefix_ok(rest) {
                Parsed::More
            } else {
                Parsed::No
            };
        };
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if !record_prefix_ok(header) || len == 0 || len > MAX_RECORD {
            return Parsed::No;
        }
        let Some(fragment) = rest.get(RECORD_HEADER..RECORD_HEADER + len) else {
            return Parsed::More;
        };
        rest = &rest[RECORD_HEADER + len..];
        message = if message.is_empty() {
            Cow::Borrowed(fragment)
        } else {
            let mut joined = message.into_owned();
            joined.extend_from_slice(fragment);
            Cow::Owned(joined)
        };
        match message_len(&message) {
            Some(Ok(total)) if message.len() >= total => return client_hello(&message[..total]),
            Some(Err(())) => return Parsed::No,
            _ => {}
        }
    }
}

/// 记录头的前几个字节（够几个看几个）：握手类型，版本 3.x（ClientHello 的记录版本是 3.1 或 3.3）。
fn record_prefix_ok(header: &[u8]) -> bool {
    header.first().is_none_or(|&t| t == HANDSHAKE)
        && header.get(1).is_none_or(|&major| major == 3)
        && header.get(2).is_none_or(|&minor| (1..=4).contains(&minor))
}

/// 握手消息的总长（含 4 字节的消息头）。头还没收全是 None；不是 ClientHello 是 `Err`。
fn message_len(message: &[u8]) -> Option<Result<usize, ()>> {
    let &[kind, a, b, c, ..] = message else {
        return match message.first() {
            Some(&kind) if kind != CLIENT_HELLO => Some(Err(())),
            _ => None,
        };
    };
    if kind != CLIENT_HELLO {
        return Some(Err(()));
    }
    Some(Ok(4
        + (usize::from(a) << 16
            | usize::from(b) << 8
            | usize::from(c))))
}

/// 解析一个完整的 ClientHello 握手消息（含消息头），取 SNI 的 host_name。
pub(super) fn client_hello(message: &[u8]) -> Parsed {
    sni(message)
        .and_then(domain)
        .map_or(Parsed::No, Parsed::Host)
}

fn sni(message: &[u8]) -> Option<&[u8]> {
    let mut r = Reader(message);
    if r.u8()? != CLIENT_HELLO {
        return None;
    }
    let len = r.u24()?;
    let mut r = Reader(r.take(len)?);
    r.take(2 + 32)?; // legacy_version, random
    r.vec8()?; // legacy_session_id
    r.vec16()?; // cipher_suites
    r.vec8()?; // legacy_compression_methods
    let mut extensions = Reader(r.vec16()?);
    // 整个扩展表都要合法；server_name 只能有一个，里面的 host_name 也只能有一个（RFC 6066 第 3 节）
    let mut sni = None;
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let body = extensions.vec16()?;
        if kind != SERVER_NAME {
            continue;
        }
        if sni.is_some() {
            return None;
        }
        let mut body = Reader(body);
        let mut names = Reader(body.vec16()?);
        if !body.0.is_empty() {
            return None;
        }
        let mut host = None;
        while !names.0.is_empty() {
            let name_type = names.u8()?;
            let name = names.vec16()?;
            if name_type == HOST_NAME {
                if host.is_some() {
                    return None;
                }
                host = Some(name);
            }
        }
        sni = Some(host?);
    }
    sni
}

/// 按大端读的游标，越界返回 None。
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        let b = self.take(2)?;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Option<usize> {
        let b = self.take(3)?;
        Some(usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n.into())
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n.into())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// 一个最小的 ClientHello 握手消息（含消息头），带 `extensions`。
    pub fn hello(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.push(0); // session id
        body.extend([0, 2, 0x13, 0x01]); // cipher suites
        body.extend([1, 0]); // compression
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        let mut message = vec![CLIENT_HELLO];
        message.extend(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend(body);
        message
    }

    pub fn sni_extension(name: &str) -> Vec<u8> {
        let mut entry = vec![HOST_NAME];
        entry.extend((name.len() as u16).to_be_bytes());
        entry.extend(name.as_bytes());
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend(entry);
        let mut ext = SERVER_NAME.to_be_bytes().to_vec();
        ext.extend((list.len() as u16).to_be_bytes());
        ext.extend(list);
        ext
    }

    /// 把握手消息切成若干个记录，每个最多 `chunk` 字节。
    fn records(message: &[u8], chunk: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for part in message.chunks(chunk) {
            out.extend([HANDSHAKE, 3, 1]);
            out.extend((part.len() as u16).to_be_bytes());
            out.extend(part);
        }
        out
    }

    #[test]
    fn single_record() {
        // 前面放个别的扩展，SNI 不在第一个
        let mut ext = vec![0x00, 0x2b, 0, 3, 2, 3, 4];
        ext.extend(sni_extension("a.test"));
        let data = records(&hello(&ext), MAX_RECORD);
        assert_eq!(stream(&data), Parsed::Host("a.test".into()));
        // 每个前缀都是还要更多
        for n in 0..data.len() {
            assert_eq!(stream(&data[..n]), Parsed::More, "前 {n} 字节");
        }
        // 后面跟着别的数据不影响
        let mut more = data.clone();
        more.extend(b"trailing");
        assert_eq!(stream(&more), Parsed::Host("a.test".into()));
    }

    #[test]
    fn split_records() {
        let message = hello(&sni_extension("split.example.test"));
        for chunk in [1, 7, 40, 64] {
            let data = records(&message, chunk);
            assert_eq!(
                stream(&data),
                Parsed::Host("split.example.test".into()),
                "每段 {chunk} 字节"
            );
            assert_eq!(stream(&data[..data.len() - 1]), Parsed::More);
        }
    }

    /// 真实的 Chrome 158 ClientHello（带 ML-KEM、ECH GREASE），见 src/transport/testdata。
    #[test]
    fn chrome() {
        let data = include_bytes!("../transport/testdata/chrome158-wss.bin");
        assert_eq!(stream(data), Parsed::Host("probe.test".into()));
        // 按 TCP 段到达：每个前缀都还要更多
        for n in [0, 3, 5, 100, 1000, data.len() - 1] {
            assert_eq!(stream(&data[..n]), Parsed::More, "前 {n} 字节");
        }
    }

    #[test]
    fn not_client_hello() {
        assert_eq!(stream(b"GET / HTTP/1.1\r\n"), Parsed::No);
        // 应用数据记录
        assert_eq!(stream(&[23, 3, 3, 0, 1, 0]), Parsed::No);
        // 握手记录里不是 ClientHello（ServerHello）
        assert_eq!(stream(&[HANDSHAKE, 3, 3, 0, 4, 2, 0, 0, 0]), Parsed::No);
        assert_eq!(stream(&[HANDSHAKE, 3, 3, 0, 1, 2]), Parsed::No);
        // 空记录、超长记录
        assert_eq!(stream(&[HANDSHAKE, 3, 1, 0, 0]), Parsed::No);
        assert_eq!(stream(&[HANDSHAKE, 3, 1, 0x40, 1]), Parsed::No);
        // 没有 SNI
        assert_eq!(stream(&records(&hello(&[]), MAX_RECORD)), Parsed::No);
        // 两个 server_name 扩展、扩展里两个 host_name
        let mut two = sni_extension("a.test");
        two.extend(sni_extension("b.test"));
        assert_eq!(client_hello(&hello(&two)), Parsed::No);
        let mut ext = sni_extension("a.test");
        let entry = [&[HOST_NAME, 0, 6][..], b"b.test"].concat();
        ext.extend(&entry);
        let (list, total) = (ext.len() as u16 - 6, ext.len() as u16 - 4);
        ext[2..4].copy_from_slice(&total.to_be_bytes());
        ext[4..6].copy_from_slice(&list.to_be_bytes());
        assert_eq!(client_hello(&hello(&ext)), Parsed::No);
        // 截断的扩展
        let mut message = hello(&sni_extension("a.test"));
        let n = message.len();
        message[n - 3] = 0xff;
        assert_eq!(client_hello(&message), Parsed::No);
    }
}
