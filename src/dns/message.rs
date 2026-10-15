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
use std::net::IpAddr;

/// 标志位：这是一个应答（QR）。
const FLAG_RESPONSE: u16 = 0x8000;
/// 标志位：应答被截断了（TC），完整结果要用 TCP 查。
const FLAG_TRUNCATED: u16 = 0x0200;
/// 标志位：请服务器帮我们递归查询（RD）。
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
/// 类别：互联网（IN）。
const CLASS_IN: u16 = 1;
/// 记录类型：SOA。查不到记录时，服务器用它告诉我们这个"查不到"能缓存多久。
const TYPE_SOA: u16 = 6;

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

/// 报文里的问题：问的是哪个域名的哪种记录。
#[derive(Debug)]
pub struct Question {
    /// 原样读出，没有 normalize。
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

impl Question {
    /// 域名不区分大小写。
    fn same_as(&self, other: &Question) -> bool {
        self.name.eq_ignore_ascii_case(&other.name)
            && self.qtype == other.qtype
            && self.qclass == other.qclass
    }
}

/// 读出客户端查询里的问题。只接受正好一个问题的查询：实际上没有服务器支持一次问多个。
pub fn decode_query(buf: &[u8]) -> io::Result<Question> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    if header.flags & FLAG_RESPONSE != 0 {
        return Err(invalid("不是查询报文"));
    }
    r.question(header.questions)
}

/// 检查上游的应答是不是在回答 `question`。只看头部和问题，回答内容原样交给客户端。
pub fn check_response(buf: &[u8], question: &Question) -> io::Result<()> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    if header.flags & FLAG_RESPONSE == 0 {
        return Err(invalid("不是应答报文"));
    }
    if !r.question(header.questions)?.same_as(question) {
        return Err(invalid(format!("应答对应的问题不是 {}", question.name)));
    }
    Ok(())
}

/// 改写报文的 ID。转发客户端的查询时换成我们自己的随机 ID，拿到应答后再换回去。
pub fn set_id(buf: &mut [u8], id: u16) {
    buf[..2].copy_from_slice(&id.to_be_bytes());
}

pub struct Answer {
    /// 可能为空：域名不存在，或者没有这种类型的记录。
    pub ips: Vec<IpAddr>,
    /// 这个结果能缓存多久（秒）。None = 不该缓存。
    pub ttl: Option<u32>,
}

/// 从应答里取出 `rtype` 类型的 IP。`domain` 是查询时的域名（已 normalize）。
///
/// 先核对应答里的问题是不是我们问的那个，对不上就当作错误的包。
/// 不检查回答记录的域名：递归服务器会把 CNAME 链和最终的 A/AAAA 一起返回，
/// 这里直接收下所有对应类型的记录。
pub fn decode_response(buf: &[u8], domain: &str, rtype: RecordType) -> io::Result<Answer> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    let flags = header.flags;
    let (answers, authorities) = (header.answers, header.authorities);

    if flags & FLAG_RESPONSE == 0 {
        return Err(invalid("不是应答报文"));
    }
    if flags & FLAG_TRUNCATED != 0 {
        // 完整的结果要用 TCP 重新查。还没做 TCP，先报错，也不缓存
        return Err(io::Error::other("应答被截断（暂不支持用 TCP 重查）"));
    }

    // 问题部分：必须正好是我们问的那一个
    let question = r.question(header.questions)?;
    let expected = Question {
        name: domain.to_string(),
        qtype: rtype.code(),
        qclass: CLASS_IN,
    };
    if !question.same_as(&expected) {
        return Err(invalid(format!(
            "应答对应的问题是 {}，不是 {domain}",
            question.name
        )));
    }

    match flags & 0x000f {
        // 3 = NXDOMAIN：域名不存在。不算错误，只是没有记录
        0 | 3 => {}
        code => return Err(io::Error::other(format!("服务器返回错误码 {code}"))),
    }

    // 回答部分。TTL 取所有记录（包括 CNAME）里最小的：别名过期了，结果也就不能再用
    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..answers {
        let record = r.record()?;
        if record.class != CLASS_IN {
            continue;
        }
        min_ttl = min_ttl.min(record.ttl);
        if record.rtype != rtype.code() {
            continue; // 比如 CNAME
        }
        let ip = match (rtype, record.data.len()) {
            (RecordType::A, 4) => IpAddr::from(<[u8; 4]>::try_from(record.data).unwrap()),
            (RecordType::Aaaa, 16) => IpAddr::from(<[u8; 16]>::try_from(record.data).unwrap()),
            _ => return Err(invalid("记录长度不对")),
        };
        ips.push(ip);
    }
    if !ips.is_empty() {
        return Ok(Answer {
            ips,
            ttl: Some(min_ttl),
        });
    }

    // 没有记录：能缓存多久由授权部分的 SOA 记录决定（RFC 2308），
    // 取 SOA 记录本身的 TTL 和它数据里最后一个字段 MINIMUM 中较小的。没有 SOA 就不缓存。
    // 回答部分可能有 CNAME 链（别名指向的域名没有这种记录），同样不能超过它们的 TTL
    let mut ttl = None;
    for _ in 0..authorities {
        let record = r.record()?;
        if record.class == CLASS_IN && record.rtype == TYPE_SOA && record.data.len() >= 4 {
            let minimum =
                u32::from_be_bytes(record.data[record.data.len() - 4..].try_into().unwrap());
            ttl = Some(record.ttl.min(sanitize_ttl(minimum)).min(min_ttl));
            break;
        }
    }
    Ok(Answer { ips, ttl })
}

struct Record<'a> {
    rtype: u16,
    class: u16,
    ttl: u32,
    data: &'a [u8],
}

/// 最高位为 1 的 TTL 按 0 处理（RFC 2181 §8）。
fn sanitize_ttl(ttl: u32) -> u32 {
    if ttl > i32::MAX as u32 { 0 } else { ttl }
}

struct Header {
    flags: u16,
    questions: u16,
    answers: u16,
    authorities: u16,
    _additionals: u16,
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

    /// 读头部。ID 不在这里核对：发送方各自比较。
    fn header(&mut self) -> io::Result<Header> {
        let _id = self.u16()?;
        Ok(Header {
            flags: self.u16()?,
            questions: self.u16()?,
            answers: self.u16()?,
            authorities: self.u16()?,
            _additionals: self.u16()?,
        })
    }

    /// 读问题部分，必须正好一个问题。
    fn question(&mut self, count: u16) -> io::Result<Question> {
        if count != 1 {
            return Err(invalid(format!("问题数是 {count}，应为 1")));
        }
        Ok(Question {
            name: self.read_name()?,
            qtype: self.u16()?,
            qclass: self.u16()?,
        })
    }

    /// 读一条资源记录：域名 | 类型 | 类别 | TTL | 数据长度 | 数据。
    fn record(&mut self) -> io::Result<Record<'a>> {
        self.skip_name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = sanitize_ttl(self.u32()?);
        let len = self.u16()? as usize;
        let data = self.take(len)?;
        Ok(Record {
            rtype,
            class,
            ttl,
            data,
        })
    }

    /// 读出问题部分的域名。它紧跟在头部后面，前面没有可以指向的名字，所以不会有压缩指针。
    fn read_name(&mut self) -> io::Result<String> {
        let mut labels = Vec::new();
        loop {
            let len = self.u8()?;
            if len == 0 {
                break;
            }
            if len & 0xc0 != 0 {
                return Err(invalid("问题里的域名格式不对"));
            }
            labels.push(String::from_utf8_lossy(self.take(len as usize)?).into_owned());
        }
        Ok(labels.join("."))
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

    /// 在 `a.bc` 的 A 查询上改出一个应答。
    fn response(answers: u8, authorities: u8) -> Vec<u8> {
        let mut resp = encode_query(0x1234, "a.bc", RecordType::A).unwrap();
        resp[2] = 0x81; // 应答 + RD
        resp[3] = 0x80; // RA
        resp[7] = answers;
        resp[9] = authorities;
        resp
    }

    #[test]
    fn decode() {
        let mut resp = response(2, 0);
        // 第一条：CNAME，TTL 10，名字用压缩指针指向问题里的域名（偏移 12）
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 12]);
        // 第二条：A 1.2.3.4，TTL 30
        resp.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);

        let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([1, 2, 3, 4])]);
        // 取整条链里最小的 TTL（CNAME 的 10）
        assert_eq!(answer.ttl, Some(10));

        // 问的不是这个域名 / 类型
        assert!(decode_response(&resp, "x.bc", RecordType::A).is_err());
        assert!(decode_response(&resp, "a.bc", RecordType::Aaaa).is_err());
        // 截断的报文
        assert!(decode_response(&resp[..resp.len() - 2], "a.bc", RecordType::A).is_err());

        // TC 标志
        resp[2] |= 0x02;
        assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());
    }

    #[test]
    fn forward() {
        let query = encode_query(0x1234, "A.bc", RecordType::A).unwrap();
        let question = decode_query(&query).unwrap();
        assert_eq!((question.name.as_str(), question.qtype), ("A.bc", 1));
        // 应答不能当查询
        assert!(decode_query(&response(0, 0)).is_err());

        let mut resp = response(0, 0);
        assert!(check_response(&resp, &question).is_ok());
        assert!(check_response(&query, &question).is_err());
        // 问题不同的应答
        let other = decode_query(&encode_query(1, "a.bc", RecordType::Aaaa).unwrap()).unwrap();
        assert!(check_response(&resp, &other).is_err());

        set_id(&mut resp, 0xabcd);
        assert_eq!(id(&resp), Some(0xabcd));
    }

    #[test]
    fn negative_ttl() {
        // 没有 SOA：不缓存
        let resp = response(0, 0);
        let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
        assert!(answer.ips.is_empty());
        assert_eq!(answer.ttl, None);

        // SOA 记录 TTL 300，MINIMUM 60 → 60
        let mut resp = response(0, 1);
        resp.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
        resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]); // MNAME、RNAME
        resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
        let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
        assert_eq!(answer.ttl, Some(60));

        // 前面有一条 TTL 10 的 CNAME，别名指向的域名没有 A 记录 → 不能超过 10
        let mut resp = response(1, 1);
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 12]);
        resp.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
        resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
        resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
        let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
        assert!(answer.ips.is_empty());
        assert_eq!(answer.ttl, Some(10));
    }
}
