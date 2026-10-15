//! DNS 报文的编码和解析（RFC 1035），只做"查 A / AAAA 记录"需要的部分。
//!
//! 报文结构：
//!
//! ```text
//! 头部 12 字节：ID | 标志 | 问题数 | 回答数 | 授权数 | 附加数（各 2 字节）
//! 问题：域名 | 类型 | 类别
//! 回答：域名 | 类型 | 类别 | TTL | 数据长度 | 数据（A 是 4 字节 IP，AAAA 是 16 字节）
//! ```
//!
//! 域名编码成一串"长度 + 内容"，以 0 结尾：`www.example.com` → `3 www 7 example 3 com 0`。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 标志位：这是一个应答（QR）。
const FLAG_RESPONSE: u16 = 0x8000;
/// 标志位：请服务器帮我们递归查询（RD）。
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
/// 类别：互联网（IN）。
const CLASS_IN: u16 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordType {
    A,
    Aaaa,
}

impl RecordType {
    fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Aaaa => 28,
        }
    }
}

pub fn encode_query(id: u16, domain: &str, rtype: RecordType) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(18 + domain.len());
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&FLAG_RECURSION_DESIRED.to_be_bytes());
    // 问题数 1，其余都是 0
    buf.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);

    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(invalid(format!("域名 `{domain}` 不合法")));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    if buf.len() - 12 > 255 {
        return Err(invalid(format!("域名 `{domain}` 太长")));
    }

    buf.extend_from_slice(&rtype.code().to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(buf)
}

/// 报文的 ID，用来把应答和查询对上。
pub fn id(buf: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(buf.get(..2)?.try_into().ok()?))
}

pub struct Answer {
    /// 可能为空：域名不存在，或者没有这种类型的记录。
    pub ips: Vec<IpAddr>,
    /// 这些记录里最小的 TTL（秒）。`ips` 为空时没有意义。
    pub ttl: u32,
}

/// 从应答里取出 `rtype` 类型的 IP。
///
/// 不检查回答里的域名：递归服务器会把 CNAME 链和最终的 A/AAAA 一起返回，
/// 这里直接收下所有对应类型的记录。
pub fn decode_response(buf: &[u8], rtype: RecordType) -> io::Result<Answer> {
    let mut r = Reader { buf, pos: 0 };
    let _id = r.u16()?;
    let flags = r.u16()?;
    let questions = r.u16()?;
    let answers = r.u16()?;
    r.take(4)?; // 授权数、附加数：用不到

    if flags & FLAG_RESPONSE == 0 {
        return Err(invalid("不是应答报文"));
    }
    match flags & 0x000f {
        0 => {}
        // NXDOMAIN：域名不存在。不算错误，只是没有记录
        3 => {
            return Ok(Answer {
                ips: vec![],
                ttl: 0,
            });
        }
        code => return Err(io::Error::other(format!("服务器返回错误码 {code}"))),
    }

    for _ in 0..questions {
        r.skip_name()?;
        r.take(4)?; // 类型、类别
    }

    let mut ips = Vec::new();
    let mut ttl = u32::MAX;
    for _ in 0..answers {
        r.skip_name()?;
        let record_type = r.u16()?;
        let class = r.u16()?;
        let record_ttl = r.u32()?;
        let len = r.u16()? as usize;
        let data = r.take(len)?;
        if class != CLASS_IN || record_type != rtype.code() {
            continue; // 比如 CNAME
        }
        let ip = match (rtype, data.len()) {
            (RecordType::A, 4) => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(data).unwrap())),
            (RecordType::Aaaa, 16) => {
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap()))
            }
            _ => return Err(invalid("记录长度不对")),
        };
        ips.push(ip);
        ttl = ttl.min(record_ttl);
    }
    if ips.is_empty() {
        ttl = 0;
    }
    Ok(Answer { ips, ttl })
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let data = self
            .buf
            .get(self.pos..self.pos + n)
            .ok_or_else(|| invalid("报文不完整"))?;
        self.pos += n;
        Ok(data)
    }

    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    /// 跳过一个域名。我们不需要读出它，只要知道它在哪结束。
    fn skip_name(&mut self) -> io::Result<()> {
        loop {
            let len = self.u8()?;
            match len & 0xc0 {
                0x00 if len == 0 => return Ok(()),
                0x00 => {
                    self.take(len as usize)?;
                }
                // 压缩指针：剩下的部分和前面某处的域名相同，指针共 2 字节，名字到此结束
                0xc0 => {
                    self.u8()?;
                    return Ok(());
                }
                _ => return Err(invalid("域名格式不对")),
            }
        }
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode() {
        let q = encode_query(0x1234, "a.bc", RecordType::A).unwrap();
        let expected = [
            0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, // 头部
            1, b'a', 2, b'b', b'c', 0, // 域名
            0, 1, 0, 1, // 类型 A、类别 IN
        ];
        assert_eq!(q, expected);
        assert!(encode_query(1, "a..b", RecordType::A).is_err());
    }

    #[test]
    fn decode() {
        let mut resp = encode_query(0x1234, "a.bc", RecordType::A).unwrap();
        resp[2] = 0x81; // 应答 + RD
        resp[3] = 0x80; // RA
        resp[7] = 2; // 两条回答
        // 第一条：CNAME，名字用压缩指针指向问题里的域名（偏移 12）
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
        // 第二条：A 1.2.3.4，TTL 30
        resp.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);

        let answer = decode_response(&resp, RecordType::A).unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([1, 2, 3, 4])]);
        assert_eq!(answer.ttl, 30);

        // 截断的报文
        assert!(decode_response(&resp[..resp.len() - 2], RecordType::A).is_err());
    }
}
