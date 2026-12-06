//! HTTP/3（RFC 9114）里 hysteria2 认证用到的最小子集：帧、QPACK（RFC 9204）只用静态表。
//!
//! - 我们发：控制流（单向流类型 0）上一个 SETTINGS，告诉对方动态表容量是 0（默认就是 0，写出来更像普通客户端）；
//!   请求流上一个 HEADERS 帧。字段只用静态表引用和不压缩的字面量。
//! - 我们收：响应的 HEADERS 帧。对方不能引用动态表（我们没给它容量），字面量可能是 Huffman 编码的。
//!
//! 只有编解码，不碰网络。

use std::io;
use std::sync::LazyLock;

use super::hysteria2::{get_varint, put_varint};

/// 帧类型。
pub const FRAME_HEADERS: u64 = 0x01;
pub const FRAME_SETTINGS: u64 = 0x04;

/// 单向流的类型：控制流。
pub const STREAM_CONTROL: u64 = 0x00;

/// SETTINGS 的参数：QPACK 动态表容量、可以阻塞的流数。
const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// 追加一个帧：类型、长度、内容。
pub fn put_frame(buf: &mut Vec<u8>, kind: u64, payload: &[u8]) {
    put_varint(buf, kind);
    put_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

/// 控制流的开头：流类型 + SETTINGS。
pub fn control_stream() -> Vec<u8> {
    let mut settings = Vec::new();
    for (id, value) in [
        (SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0),
        (SETTINGS_QPACK_BLOCKED_STREAMS, 0),
    ] {
        put_varint(&mut settings, id);
        put_varint(&mut settings, value);
    }
    let mut buf = Vec::new();
    put_varint(&mut buf, STREAM_CONTROL);
    put_frame(&mut buf, FRAME_SETTINGS, &settings);
    buf
}

/// 从 `buf` 开头读一个完整的帧：返回类型、内容的范围、整个帧占几个字节。不完整时返回 None。
pub fn parse_frame(buf: &[u8]) -> Option<(u64, std::ops::Range<usize>, usize)> {
    let (kind, a) = get_varint(buf)?;
    let (len, b) = get_varint(&buf[a..])?;
    let start = a + b;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    (buf.len() >= end).then_some((kind, start..end, end))
}

// ---- QPACK 的整数和字符串（RFC 7541 5.1、5.2，QPACK 沿用） ----

/// 前缀整数：第一个字节的低 `bits` 位放得下就放，放不下就全 1，余数按 7 位一组接在后面。
/// `first` 是第一个字节里前缀以外的高位。
fn put_int(buf: &mut Vec<u8>, first: u8, bits: u8, v: usize) {
    let max = (1usize << bits) - 1;
    if v < max {
        buf.push(first | v as u8);
        return;
    }
    buf.push(first | max as u8);
    let mut rest = v - max;
    while rest >= 128 {
        buf.push((rest % 128) as u8 | 0x80);
        rest /= 128;
    }
    buf.push(rest as u8);
}

/// 读前缀整数，返回值和占了几个字节。
fn get_int(buf: &[u8], bits: u8) -> io::Result<(usize, usize)> {
    let max = (1usize << bits) - 1;
    let first = *buf.first().ok_or_else(|| invalid("QPACK 整数不完整"))?;
    let mut v = usize::from(first) & max;
    if v < max {
        return Ok((v, 1));
    }
    let mut shift = 0;
    for (i, b) in buf[1..].iter().enumerate() {
        if shift > 28 {
            return Err(invalid("QPACK 整数太大"));
        }
        v += usize::from(b & 0x7f) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            return Ok((v, i + 2));
        }
    }
    Err(invalid("QPACK 整数不完整"))
}

/// 字符串：H 位（是否 Huffman）+ 前缀长度 + 内容。我们发的都不压缩。
fn put_str(buf: &mut Vec<u8>, first: u8, bits: u8, s: &[u8]) {
    put_int(buf, first, bits, s.len());
    buf.extend_from_slice(s);
}

/// 读字符串，`h` 是 Huffman 标志位在第一个字节里的位置（它下面的 `bits` 位是长度前缀）。
fn get_str(buf: &[u8], h: u8, bits: u8) -> io::Result<(Vec<u8>, usize)> {
    let huffman = buf.first().is_some_and(|b| b & h != 0);
    let (len, n) = get_int(buf, bits)?;
    let raw = buf
        .get(
            n..n.checked_add(len)
                .ok_or_else(|| invalid("QPACK 字符串太长"))?,
        )
        .ok_or_else(|| invalid("QPACK 字符串不完整"))?;
    let s = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    Ok((s, n + len))
}

/// 编码请求的头部块。`fields` 是 (名字, 值)，名字要小写。伪头部在静态表里有完全一样的条目时用下标引用，
/// 只有名字一样时引用名字，其余写字面量。
pub fn encode_headers(fields: &[(&str, &str)]) -> Vec<u8> {
    // 头部块前缀：Required Insert Count = 0，Base = 0（不用动态表）
    let mut buf = vec![0, 0];
    for &(name, value) in fields {
        if let Some(i) = STATIC.iter().position(|&(n, v)| n == name && v == value) {
            // 1 T=1 下标（6 位前缀）
            put_int(&mut buf, 0xc0, 6, i);
        } else if let Some(i) = STATIC.iter().position(|&(n, _)| n == name) {
            // 0 1 N=0 T=1 下标（4 位前缀），值：H=0 + 7 位前缀长度
            put_int(&mut buf, 0x50, 4, i);
            put_str(&mut buf, 0, 7, value.as_bytes());
        } else {
            // 0 0 1 N=0 H=0 名字长度（3 位前缀）名字，值：H=0 + 7 位前缀长度
            put_str(&mut buf, 0x20, 3, name.as_bytes());
            put_str(&mut buf, 0, 7, value.as_bytes());
        }
    }
    buf
}

/// 解码头部块，返回 (名字, 值)。引用动态表（我们没给对方容量）的报错。
/// 一个头部块最多解出多少个字段、名字和值一共多少字节（短的静态表引用能展开成很多字段）。
const MAX_FIELDS: usize = 128;
const MAX_DECODED: usize = 64 * 1024;

pub fn decode_headers(block: &[u8]) -> io::Result<Vec<(String, String)>> {
    let (required, n) = get_int(block, 8)?;
    if required != 0 {
        return Err(invalid("QPACK 引用了动态表"));
    }
    // Base 的符号位和差值：不用动态表时没有意义
    let (_, m) = get_int(&block[n..], 7)?;
    let mut at = n + m;
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut decoded = 0usize;
    let text = |b: Vec<u8>| String::from_utf8(b).map_err(|_| invalid("头部不是 UTF-8"));
    while at < block.len() {
        if fields.len() >= MAX_FIELDS {
            return Err(invalid("HTTP/3 的头部太多"));
        }
        let b = block[at];
        let rest = &block[at..];
        if b & 0x80 != 0 {
            // 1 T 下标（6 位）
            if b & 0x40 == 0 {
                return Err(invalid("QPACK 引用了动态表"));
            }
            let (i, n) = get_int(rest, 6)?;
            let &(name, value) = STATIC
                .get(i)
                .ok_or_else(|| invalid("QPACK 静态表下标越界"))?;
            fields.push((name.to_owned(), value.to_owned()));
            at += n;
        } else if b & 0x40 != 0 {
            // 0 1 N T 下标（4 位），值
            if b & 0x10 == 0 {
                return Err(invalid("QPACK 引用了动态表"));
            }
            let (i, n) = get_int(rest, 4)?;
            let &(name, _) = STATIC
                .get(i)
                .ok_or_else(|| invalid("QPACK 静态表下标越界"))?;
            let (value, m) = get_str(&rest[n..], 0x80, 7)?;
            fields.push((name.to_owned(), text(value)?));
            at += n + m;
        } else if b & 0x20 != 0 {
            // 0 0 1 N H 名字长度（3 位），名字，值
            let (name, n) = get_str(rest, 0x08, 3)?;
            let (value, m) = get_str(&rest[n..], 0x80, 7)?;
            fields.push((text(name)?, text(value)?));
            at += n + m;
        } else {
            // 0001、0000：post-base 的动态表引用
            return Err(invalid("QPACK 引用了动态表"));
        }
    }
    for (n, v) in &fields {
        decoded += n.len() + v.len();
    }
    if decoded > MAX_DECODED {
        return Err(invalid("HTTP/3 的头部太大"));
    }
    Ok(fields)
}

// ---- Huffman 解码 ----

/// 按位数分组、组内按码字排序的（码字，字节值），解码时按当前位数二分查找。
static HUFFMAN_BY_LEN: LazyLock<Vec<Vec<(u32, u8)>>> = LazyLock::new(|| {
    let mut groups = vec![Vec::new(); 31];
    for (sym, &(code, len)) in HUFFMAN.iter().enumerate() {
        groups[usize::from(len)].push((code, sym as u8));
    }
    for g in &mut groups {
        g.sort_unstable();
    }
    groups
});

/// Huffman 解码（RFC 7541 5.2）：末尾不足一个码字的填充必须是 EOS 的前缀（全 1）且不到 8 位。
pub fn huffman_decode(input: &[u8]) -> io::Result<Vec<u8>> {
    let groups = &*HUFFMAN_BY_LEN;
    let mut out = Vec::with_capacity(input.len() * 8 / 5);
    let mut code = 0u32;
    let mut len = 0u8;
    for byte in input {
        for bit in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> bit) & 1);
            len += 1;
            if let Ok(i) = groups[usize::from(len)].binary_search_by_key(&code, |&(c, _)| c) {
                out.push(groups[usize::from(len)][i].1);
                code = 0;
                len = 0;
            } else if len >= 30 {
                // 30 位还没对上：EOS 或者坏数据
                return Err(invalid("Huffman 编码不对"));
            }
        }
    }
    if len >= 8 || code != (1 << len) - 1 {
        return Err(invalid("Huffman 编码的填充不对"));
    }
    Ok(out)
}

/// QPACK 静态表（RFC 9204 附录 A），下标就是表里的序号。
pub const STATIC: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

/// HPACK 的 Huffman 码（RFC 7541 附录 B，QPACK 沿用）：每个字节值的（码字，位数）。EOS 是 30 个 1。
const HUFFMAN: [(u32, u8); 256] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用的 Huffman 编码（服务端测试也用它编出 Huffman 字面量）。
    pub fn huffman_encode(s: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc = 0u64;
        let mut bits = 0u32;
        for &b in s {
            let (code, len) = HUFFMAN[usize::from(b)];
            acc = (acc << len) | u64::from(code);
            bits += u32::from(len);
            while bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        if bits > 0 {
            out.push(((acc << (8 - bits)) | ((1 << (8 - bits)) - 1)) as u8);
        }
        out
    }

    #[test]
    fn huffman_rfc7541() {
        // RFC 7541 C.4.1：www.example.com
        let enc = [
            0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
        ];
        assert_eq!(huffman_decode(&enc).unwrap(), b"www.example.com");
        assert_eq!(huffman_encode(b"www.example.com"), enc);
        // C.4.2：no-cache
        assert_eq!(
            huffman_decode(&[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf]).unwrap(),
            b"no-cache"
        );
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(huffman_decode(&huffman_encode(&all)).unwrap(), all);
        // 填充不是全 1、填充满 8 位
        assert!(
            huffman_decode(&[
                0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xfe
            ])
            .is_err()
        );
        assert!(huffman_decode(&[0xff]).is_err());
        assert!(huffman_decode(&[0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn int_codec() {
        // RFC 7541 C.1
        let mut buf = Vec::new();
        put_int(&mut buf, 0, 5, 10);
        assert_eq!(buf, [10]);
        buf.clear();
        put_int(&mut buf, 0, 5, 1337);
        assert_eq!(buf, [31, 154, 10]);
        assert_eq!(get_int(&buf, 5).unwrap(), (1337, 3));
        assert!(get_int(&buf[..2], 5).is_err());
    }

    #[test]
    fn headers_roundtrip() {
        let fields = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "hysteria"),
            (":path", "/auth"),
            ("hysteria-auth", "pass word"),
            ("hysteria-cc-rx", "0"),
        ];
        let block = encode_headers(&fields);
        // :method POST、:scheme https 是静态表引用
        assert_eq!(&block[..4], &[0, 0, 0xc0 | 20, 0xc0 | 23]);
        let decoded = decode_headers(&block).unwrap();
        let want: Vec<(String, String)> = fields
            .iter()
            .map(|&(n, v)| (n.to_owned(), v.to_owned()))
            .collect();
        assert_eq!(decoded, want);
    }

    /// 服务端常见的编法：`:status` 引用名字、值和别的头都 Huffman。
    #[test]
    fn decode_huffman_response() {
        let mut block = vec![0, 0];
        // :status 233：引用静态表 24 的名字（4 位前缀放不下，要续字节），值 Huffman
        put_int(&mut block, 0x50, 4, 24);
        let v = huffman_encode(b"233");
        put_int(&mut block, 0x80, 7, v.len());
        block.extend_from_slice(&v);
        // hysteria-udp: true，名字和值都 Huffman
        let n = huffman_encode(b"hysteria-udp");
        put_int(&mut block, 0x28, 3, n.len());
        block.extend_from_slice(&n);
        let v = huffman_encode(b"true");
        put_int(&mut block, 0x80, 7, v.len());
        block.extend_from_slice(&v);
        // content-length: 0（静态表 4）
        block.push(0xc0 | 4);
        assert_eq!(
            decode_headers(&block).unwrap(),
            vec![
                (":status".to_owned(), "233".to_owned()),
                ("hysteria-udp".to_owned(), "true".to_owned()),
                ("content-length".to_owned(), "0".to_owned()),
            ]
        );
        // 动态表引用
        assert!(decode_headers(&[1, 0]).is_err());
        // 太多字段
        let mut many = vec![0, 0];
        many.extend(std::iter::repeat_n(0xc0 | 4, 200));
        assert!(decode_headers(&many).is_err());
        assert!(decode_headers(&[0, 0, 0x80]).is_err());
        assert!(decode_headers(&[0, 0, 0x10]).is_err());
    }

    #[test]
    fn frames() {
        let mut buf = Vec::new();
        put_frame(&mut buf, FRAME_HEADERS, b"abc");
        assert_eq!(parse_frame(&buf), Some((FRAME_HEADERS, 2..5, 5)));
        assert_eq!(parse_frame(&buf[..4]), None);
        let control = control_stream();
        assert_eq!(control[0], 0);
        assert_eq!(parse_frame(&control[1..]).unwrap().0, FRAME_SETTINGS);
    }
}
