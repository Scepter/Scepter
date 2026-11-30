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
/// 标志位：服务器支持递归查询（RA）。
const FLAG_RECURSION_AVAILABLE: u16 = 0x0080;
/// 标志位：请服务器帮我们递归查询（RD）。
const FLAG_RECURSION_DESIRED: u16 = 0x0100;
/// 类别：互联网（IN）。
const CLASS_IN: u16 = 1;
/// 记录类型：别名。
const TYPE_CNAME: u16 = 5;
/// 记录类型：SOA。查不到记录时，服务器用它告诉我们这个"查不到"能缓存多久。
const TYPE_SOA: u16 = 6;
/// 记录类型：EDNS 的 OPT（RFC 6891）。
const TYPE_OPT: u16 = 41;
/// OPT 的 TTL 字段里的 DO 位：客户端要 DNSSEC 记录。
const EDNS_DO: u32 = 0x8000;
/// 本地应答的 OPT 里声明的 UDP 报文上限（DNS Flag Day 2020 的建议值）。
const EDNS_UDP_SIZE: u16 = 1232;
/// 错误码：报文格式不对。
const RCODE_FORMERR: u16 = 1;
/// 扩展错误码：不支持这个 EDNS 版本（高 8 位放在 OPT 里）。
const RCODE_BADVERS: u16 = 16;
/// 编码后的域名最长 255 字节（RFC 1035 2.3.4）。
const MAX_NAME: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordType {
    A,
    Aaaa,
}

impl RecordType {
    pub fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Aaaa => 28,
        }
    }
}

/// 编码后的域名（不压缩），字母都转成小写，可以直接比较：`www.Example.com` → `3 www 7 example 3 com 0`。
#[derive(Clone, Debug, PartialEq, Eq)]
struct Name(Vec<u8>);

impl Name {
    /// `domain` 已经 normalize。
    fn encode(domain: &str) -> io::Result<Name> {
        let mut buf = Vec::with_capacity(domain.len() + 2);
        for label in domain.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(invalid(format!("域名 `{domain}` 不合法")));
            }
            buf.push(label.len() as u8);
            buf.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
        }
        buf.push(0);
        if buf.len() > MAX_NAME {
            return Err(invalid(format!("域名 `{domain}` 太长")));
        }
        Ok(Name(buf))
    }

    /// 每个标签，不含最后的空标签。
    fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut rest = &self.0[..];
        std::iter::from_fn(move || {
            let (&len, tail) = rest.split_first()?;
            if len == 0 {
                return None;
            }
            let (label, tail) = tail.split_at(len.into());
            rest = tail;
            Some(label)
        })
    }

    /// 本身或者子域名。`a.example.com` 在 `example.com` 下，`badexample.com` 不在。
    fn is_under(&self, zone: &Name) -> bool {
        let mut pos = 0;
        loop {
            if self.0[pos..] == zone.0[..] {
                return true;
            }
            match self.0[pos] {
                0 => return false,
                len => pos += 1 + usize::from(len),
            }
        }
    }
}

pub fn encode_query(id: u16, domain: &str, rtype: RecordType) -> io::Result<Vec<u8>> {
    let name = Name::encode(domain)?;
    let mut buf = Vec::with_capacity(16 + name.0.len());
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&FLAG_RECURSION_DESIRED.to_be_bytes());
    // 问题数 1，其余都是 0
    buf.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    buf.extend_from_slice(&name.0);
    buf.extend_from_slice(&rtype.code().to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(buf)
}

/// 报文的 ID，用来把应答和查询对上。
pub fn id(buf: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(buf.get(..2)?.try_into().ok()?))
}

/// 报文里的问题：问的是哪个域名的哪种记录。
#[derive(Debug, PartialEq, Eq)]
pub struct Question {
    name: Name,
    qtype: u16,
    qclass: u16,
}

impl Question {
    pub fn qtype(&self) -> u16 {
        self.qtype
    }

    /// 问的是 IN 类的 A 或 AAAA 时是哪一种，别的为 None。
    pub fn record_type(&self) -> Option<RecordType> {
        match (self.qclass, self.qtype) {
            (CLASS_IN, 1) => Some(RecordType::A),
            (CLASS_IN, 28) => Some(RecordType::Aaaa),
            _ => None,
        }
    }

    /// 问的域名写成文本（已经 normalize），给分流表和日志用。
    /// 可见的 ASCII 字符原样写，别的字节写成 `\DDD`（RFC 1035 5.1），不同的名字不会写成同一个文本。
    pub fn domain(&self) -> String {
        let mut text = String::new();
        for label in self.name.labels() {
            if !text.is_empty() {
                text.push('.');
            }
            for &b in label {
                if b.is_ascii_graphic() && b != b'\\' {
                    text.push(char::from(b));
                } else {
                    text.push_str(&format!("\\{b:03}"));
                }
            }
        }
        text
    }
}

/// 读出客户端查询里的问题。只接受正好一个问题的查询：实际上没有服务器支持一次问多个。
pub fn decode_query(buf: &[u8]) -> io::Result<Question> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    if header.flags & FLAG_RESPONSE != 0 {
        return Err(invalid("不是查询报文"));
    }
    let question = r.question(header.questions)?;
    // 标签里带 `.` 的名字写成文本后会变成另一个域名，按它分流就错了
    if question.name.labels().any(|l| l.contains(&b'.')) {
        return Err(invalid("域名的标签里有 `.`"));
    }
    Ok(question)
}

/// 检查上游的应答是不是在回答 `question`。只看头部和问题，回答内容原样交给客户端。
pub fn check_response(buf: &[u8], question: &Question) -> io::Result<()> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    if header.flags & FLAG_RESPONSE == 0 {
        return Err(invalid("不是应答报文"));
    }
    if r.question(header.questions)? != *question {
        return Err(invalid(format!("应答对应的问题不是 {}", question.domain())));
    }
    Ok(())
}

/// 本地构造的应答的错误码。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rcode {
    NoError = 0,
    ServFail = 2,
    NotImp = 4,
}

/// 查询的操作码是不是标准查询（QUERY）。别的操作码（NOTIFY、UPDATE……）不能当查询回答。
fn is_query(request: &[u8]) -> bool {
    request.get(2).is_some_and(|b| b & 0x78 == 0)
}

/// 查询里本地应答要用到的部分，见 [`inspect`]。
pub struct Inspected {
    flags: u16,
    /// 问题部分在报文里的结尾。
    question_end: usize,
    /// 查询带着 OPT 时，它的 DO 位。
    opt: Option<u32>,
    /// 查询本身的毛病对应的错误码，没有毛病时为 0。
    rcode: u16,
}

impl Inspected {
    /// 查询本身没有毛病（不是标准查询、EDNS 部分不对）。有毛病时本地应答只能回错误码，见 [`local_answer`]。
    /// fake-ip 先用它检查，再分配地址：坏的查询不该占掉一个槽。
    pub fn acceptable(&self) -> bool {
        self.rcode == 0
    }
}

/// 读出查询里本地应答要用到的部分，同一个查询只读一次。`request` 要先通过 [`decode_query`]。
pub fn inspect(request: &[u8]) -> io::Result<Inspected> {
    let mut r = Reader {
        buf: request,
        pos: 0,
    };
    let header = r.header()?;
    r.question(header.questions)?;
    let question_end = r.pos;
    let mut rcode = if is_query(request) {
        0
    } else {
        Rcode::NotImp as u16
    };
    let mut opt = None;
    // 找 OPT：查询里回答、授权部分通常是空的，都读过去。读不下去的报文是 FORMERR
    let records = u32::from(header.answers) + u32::from(header.authorities);
    for i in 0..records + u32::from(header.additionals) {
        let Ok((root, rtype, flags, data)) = r.raw_record() else {
            rcode = RCODE_FORMERR;
            break;
        };
        if i < records || rtype != TYPE_OPT {
            if data.is_err() {
                rcode = RCODE_FORMERR;
                break;
            }
            continue;
        }
        if opt.is_some() {
            rcode = RCODE_FORMERR;
            break;
        }
        // TTL 字段：扩展错误码 | 版本 | DO | 保留。数据截断了也先记下，FORMERR 的应答照样带 OPT
        opt = Some(flags & EDNS_DO);
        if !root || !data.is_ok_and(options_fit) {
            rcode = RCODE_FORMERR;
            break;
        }
        if (flags >> 16) as u8 != 0 && rcode == 0 {
            rcode = RCODE_BADVERS;
        }
    }
    Ok(Inspected {
        flags: header.flags,
        question_end,
        opt,
        rcode,
    })
}

/// OPT 的数据是一串选项：代码（2 字节）| 长度（2 字节）| 内容，要正好用完。内容不看。
fn options_fit(mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let Some(len) = data.get(2..4) else {
            return false;
        };
        let end = 4 + usize::from(u16::from_be_bytes([len[0], len[1]]));
        let Some(rest) = data.get(end..) else {
            return false;
        };
        data = rest;
    }
    true
}

/// 在本地构造应答（fake-ip、拒绝转发时用）：沿用查询的 ID、操作码、RD、CD，问题部分原样复制（保留大小写），
/// `ips` 每个一条回答记录，名字用压缩指针指向问题里的名字。`ips` 为空时没有回答记录（NOERROR 就是 NODATA）。
///
/// EDNS（RFC 6891）：查询带 OPT 时应答也带一个空的 OPT（复制 DO，不带任何选项）。查询本身有毛病时
/// （见 [`acceptable`]：不是标准查询回 NOTIMP，多个 OPT、OPT 不在根名字上、选项长度不对、
/// 记录读不下去回 FORMERR，版本不是 0 回 BADVERS）不管 `rcode` 和 `ips`，只回错误码。
/// `request` 要先通过 [`decode_query`]。
pub fn local_answer(request: &[u8], rcode: Rcode, ips: &[IpAddr], ttl: u32) -> io::Result<Vec<u8>> {
    Ok(answer(request, &inspect(request)?, rcode, ips, ttl))
}

/// 同 [`local_answer`]，`inspected` 是 [`inspect`] 读出的。
pub fn answer(
    request: &[u8],
    inspected: &Inspected,
    rcode: Rcode,
    ips: &[IpAddr],
    ttl: u32,
) -> Vec<u8> {
    let &Inspected {
        flags: query_flags,
        question_end,
        opt,
        rcode: problem,
    } = inspected;
    let question = &request[12..question_end];
    let code = if problem != 0 { problem } else { rcode as u16 };
    let ips = if code == 0 { ips } else { &[] };

    // 操作码、RD、CD 照抄，置上 QR、RA，其余（AA、TC、AD）都是 0
    let flags = FLAG_RESPONSE | FLAG_RECURSION_AVAILABLE | (query_flags & 0x7910) | (code & 0x000f);
    let mut buf = Vec::with_capacity(12 + question.len() + ips.len() * 28 + 11);
    buf.extend_from_slice(&request[..2]);
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes());
    buf.extend_from_slice(&(ips.len() as u16).to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&u16::from(opt.is_some()).to_be_bytes());
    buf.extend_from_slice(question);
    for ip in ips {
        // 0xc00c：指向第 12 字节，即问题里的名字
        buf.extend_from_slice(&[0xc0, 0x0c]);
        let (rtype, data) = match ip {
            IpAddr::V4(ip) => (RecordType::A, &ip.octets()[..]),
            IpAddr::V6(ip) => (RecordType::Aaaa, &ip.octets()[..]),
        };
        buf.extend_from_slice(&rtype.code().to_be_bytes());
        buf.extend_from_slice(&CLASS_IN.to_be_bytes());
        buf.extend_from_slice(&ttl.to_be_bytes());
        buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
        buf.extend_from_slice(data);
    }
    if let Some(dnssec_ok) = opt {
        buf.push(0); // 根名字
        buf.extend_from_slice(&TYPE_OPT.to_be_bytes());
        buf.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
        // 扩展错误码是完整错误码的高 8 位
        let flags = (u32::from(code >> 4) << 24) | dnssec_ok;
        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
    }
    buf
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
/// 报文本身不对（问题对不上、格式错）时返回 [`io::ErrorKind::InvalidData`]：多半是伪造或者损坏的包，
/// 收包的一方丢掉它继续等。服务器明确报错（错误码、截断）时是别的错误。
///
/// 回答部分从问的域名出发沿着 CNAME 链走，只收链末端的名字的记录，防止应答顺带塞进别的域名的地址。
/// 记录的先后顺序不要求；链绕成环的应答不对，返回 [`io::ErrorKind::InvalidData`]。
pub fn decode_response(buf: &[u8], domain: &str, rtype: RecordType) -> io::Result<Answer> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    let flags = header.flags;
    let (answers, authorities) = (header.answers, header.authorities);

    if flags & FLAG_RESPONSE == 0 {
        return Err(invalid("不是应答报文"));
    }
    // 问题部分：必须正好是我们问的那一个
    let expected = Question {
        name: Name::encode(domain)?,
        qtype: rtype.code(),
        qclass: CLASS_IN,
    };
    if r.question(header.questions)? != expected {
        return Err(invalid(format!("应答对应的问题不是 {domain}")));
    }
    if flags & FLAG_TRUNCATED != 0 {
        // 完整的结果要用 TCP 重新查。还没做 TCP，先报错，也不缓存
        return Err(io::Error::other("应答被截断（暂不支持用 TCP 重查）"));
    }
    match flags & 0x000f {
        // 3 = NXDOMAIN：域名不存在。不算错误，只是没有记录
        0 | 3 => {}
        code => return Err(io::Error::other(format!("服务器返回错误码 {code}"))),
    }

    // 回答部分：先收下 CNAME 和要查的那种记录，再从问的域名出发沿着 CNAME 走到链的末端
    let mut cnames = Vec::new();
    let mut records = Vec::new();
    for _ in 0..answers {
        let record = r.record()?;
        if record.class != CLASS_IN {
            continue;
        }
        if record.rtype == TYPE_CNAME {
            cnames.push((r.cname(&record)?, record));
        } else if record.rtype == rtype.code() {
            records.push(record);
        }
    }
    // TTL 取链上所有记录（包括 CNAME）里最小的：别名过期了，结果也就不能再用。
    // 有 CNAME 的名字不该再有别的记录（RFC 1034 3.6.2），有也不认
    let mut name = expected.name;
    let mut min_ttl = u32::MAX;
    let mut hops = 0;
    while let Some((target, record)) = cnames.iter().find(|(_, c)| c.owner == name) {
        hops += 1;
        if hops > cnames.len() {
            return Err(invalid("CNAME 链绕成了环"));
        }
        min_ttl = min_ttl.min(record.ttl);
        name = target.clone();
    }
    let mut ips = Vec::new();
    for record in records.iter().filter(|r| r.owner == name) {
        let ip = match (rtype, record.data.len()) {
            (RecordType::A, 4) => IpAddr::from(<[u8; 4]>::try_from(record.data).unwrap()),
            (RecordType::Aaaa, 16) => IpAddr::from(<[u8; 16]>::try_from(record.data).unwrap()),
            _ => return Err(invalid("记录长度不对")),
        };
        min_ttl = min_ttl.min(record.ttl);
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
    // SOA 必须是链末端的名字所在的区的，别的区的不认。
    // 回答部分可能有 CNAME 链（别名指向的域名没有这种记录），同样不能超过它们的 TTL
    let mut ttl = None;
    for _ in 0..authorities {
        let record = r.record()?;
        if record.class == CLASS_IN && record.rtype == TYPE_SOA && name.is_under(&record.owner) {
            let minimum = r.soa_minimum(&record)?;
            ttl = Some(record.ttl.min(sanitize_ttl(minimum)).min(min_ttl));
            break;
        }
    }
    Ok(Answer { ips, ttl })
}

struct Record<'a> {
    owner: Name,
    rtype: u16,
    class: u16,
    ttl: u32,
    /// 数据在报文里从哪开始。数据里的域名可能有压缩指针，要按整个报文去读。
    data_pos: usize,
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
    additionals: u16,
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
            .ok_or_else(incomplete)?;
        self.pos += n;
        Ok(data)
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
            additionals: self.u16()?,
        })
    }

    /// 读问题部分，必须正好一个问题。
    fn question(&mut self, count: u16) -> io::Result<Question> {
        if count != 1 {
            return Err(invalid(format!("问题数是 {count}，应为 1")));
        }
        Ok(Question {
            name: self.name()?,
            qtype: self.u16()?,
            qclass: self.u16()?,
        })
    }

    /// 读一条资源记录：域名 | 类型 | 类别 | TTL | 数据长度 | 数据。
    fn record(&mut self) -> io::Result<Record<'a>> {
        let owner = self.name()?;
        let rtype = self.u16()?;
        let class = self.u16()?;
        let ttl = sanitize_ttl(self.u32()?);
        let len = self.u16()? as usize;
        let data_pos = self.pos;
        let data = self.take(len)?;
        Ok(Record {
            owner,
            rtype,
            class,
            ttl,
            data_pos,
            data,
        })
    }

    /// 读一条记录，不解释：（名字是不是根，类型，TTL 字段原样，数据）。
    /// 数据截断时前面几项照样返回（OPT 的 TTL 字段里有 EDNS 版本和 DO）。
    #[allow(clippy::type_complexity)]
    fn raw_record(&mut self) -> io::Result<(bool, u16, u32, io::Result<&'a [u8]>)> {
        let root = self.name()? == Name(vec![0]);
        let rtype = self.u16()?;
        let _class = self.u16()?;
        let flags = self.u32()?;
        let len = self.u16()?;
        Ok((root, rtype, flags, self.take(len.into())))
    }

    /// 读一个域名。可能有压缩指针：剩下的部分和前面某处的域名相同，指针 2 字节，名字到此结束。
    /// 指针只能往前指，而且一次比一次靠前，这样不会绕成环。
    fn name(&mut self) -> io::Result<Name> {
        let mut name = Vec::new();
        let mut pos = self.pos;
        // 指针能指向的位置的上限，开始时是名字自己的开头
        let mut limit = self.pos;
        // 遇到第一个指针后，读位置停在指针后面
        let mut end = None;
        loop {
            let len = *self.buf.get(pos).ok_or_else(incomplete)?;
            match len & 0xc0 {
                0x00 => {
                    let label = self
                        .buf
                        .get(pos..pos + 1 + usize::from(len))
                        .ok_or_else(incomplete)?;
                    name.extend(label.iter().map(u8::to_ascii_lowercase));
                    if name.len() > MAX_NAME {
                        return Err(invalid("域名太长"));
                    }
                    pos += label.len();
                    if len == 0 {
                        break;
                    }
                }
                0xc0 => {
                    let low = *self.buf.get(pos + 1).ok_or_else(incomplete)?;
                    let target = usize::from(len & 0x3f) << 8 | usize::from(low);
                    if target >= limit {
                        return Err(invalid("域名的压缩指针不对"));
                    }
                    end.get_or_insert(pos + 2);
                    limit = target;
                    pos = target;
                }
                _ => return Err(invalid("域名格式不对")),
            }
        }
        self.pos = end.unwrap_or(pos);
        Ok(Name(name))
    }

    /// 读一条记录数据里的内容，数据必须正好用完。
    fn data<T>(
        &self,
        record: &Record,
        read: impl FnOnce(&mut Self) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut r = Reader {
            buf: self.buf,
            pos: record.data_pos,
        };
        let value = read(&mut r)?;
        if r.pos != record.data_pos + record.data.len() {
            return Err(invalid("记录数据的长度不对"));
        }
        Ok(value)
    }

    /// CNAME 记录指向的名字。
    fn cname(&self, record: &Record) -> io::Result<Name> {
        self.data(record, Self::name)
    }

    /// SOA 记录的 MINIMUM。数据是 MNAME | RNAME | 5 个 4 字节的数，MINIMUM 是最后一个。
    fn soa_minimum(&self, record: &Record) -> io::Result<u32> {
        self.data(record, |r| {
            r.name()?;
            r.name()?;
            r.take(16)?;
            r.u32()
        })
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn incomplete() -> io::Error {
    invalid("报文不完整")
}

/// 记录类型：HTTPS（RFC 9460），ECH 的配置在它的 SvcParam 里。
pub const TYPE_HTTPS: u16 = 65;
/// SvcParam 的 key：mandatory、alpn、no-default-alpn、port、ipv4hint、ech、ipv6hint（RFC 9460 14.3.2）。
const SVC_MANDATORY: u16 = 0;
const SVC_PORT: u16 = 3;
const SVC_ECH: u16 = 5;
/// 我们认识的 key（mandatory 里出现别的就不能用这条记录）。
const SVC_KNOWN: u16 = 6;

/// 查 HTTPS 记录的请求：带 EDNS（声明能收 1232 字节，HTTPS 记录带地址提示时可能超过 512）。
pub fn encode_https_query(id: u16, domain: &str) -> io::Result<Vec<u8>> {
    let name = Name::encode(domain)?;
    let mut buf = Vec::with_capacity(16 + name.0.len() + 11);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&FLAG_RECURSION_DESIRED.to_be_bytes());
    // 问题数 1，附加数 1（OPT）
    buf.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
    buf.extend_from_slice(&name.0);
    buf.extend_from_slice(&TYPE_HTTPS.to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());
    // OPT：根名字、类型 41、class 是 UDP 报文上限、TTL 0（版本 0、不要 DNSSEC）、没有数据
    buf.push(0);
    buf.extend_from_slice(&TYPE_OPT.to_be_bytes());
    buf.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    Ok(buf)
}

/// HTTPS 记录查到的 ECH 配置。
#[derive(Debug, PartialEq, Eq)]
pub struct EchAnswer {
    /// 能用的 ECHConfigList（原样，含 2 字节总长度），按优先级排好，外形检查过。
    /// 空：没有能用的带 ech 的记录。
    pub candidates: Vec<Vec<u8>>,
    /// 能缓存多久（秒）。None = 不该缓存。
    pub ttl: Option<u32>,
}

/// 一个 ECHConfigList 最长多少字节（多几个配置也就几百字节）。
const MAX_ECH_LIST: usize = 4096;
/// HTTPS 记录的应答最长多少字节。查询里声明的是 1232，收包缓冲却能收 64 KiB；
/// 超过的直接报错，不让一个超大的应答在缓存里留下一堆候选。
const MAX_HTTPS_RESPONSE: usize = 4096;
/// CNAME 链最多几跳。
const MAX_CNAME_HOPS: usize = 8;
/// SvcParam：alpn、no-default-alpn、ipv4hint、ipv6hint。
const SVC_ALPN: u16 = 1;
const SVC_NO_DEFAULT_ALPN: u16 = 2;
const SVC_IPV4HINT: u16 = 4;
const SVC_IPV6HINT: u16 = 6;

/// 从 HTTPS 记录的应答里取 ECH 配置（docs/design/tls.md 3.1）。`domain` 是查的名字，`port` 是要连的端口，
/// `alpn`：节点 TLS 里发的 ALPN（空 = 不发），记录要能在 TCP 上和它对上。
///
/// - 校验同 [`decode_response`]：问题、opcode 对上；截断、错误码（含 EDNS 扩展错误码）报错；
///   沿 CNAME 链走到末端（最多 8 跳），只看末端名字的记录；应答最长 4 KiB；
/// - 有 AliasMode（优先级 0）的记录就整组不用（报错，第一版不跟别名）；
/// - ServiceMode 的记录要和我们要连的端点相容：目标名是 `.` 或者就是这个名字、port 对得上、
///   mandatory 里的 key 都认识且都在、TCP 上支持的 ALPN 和节点的对得上；ech 的外形对、不超过 4 KiB；
/// - 能用的按优先级（数值小的在前）返回全部，不把几条拼起来。由调用方挑第一个 TLS 库认的。
pub fn decode_https(buf: &[u8], domain: &str, port: u16, alpn: &[&[u8]]) -> io::Result<EchAnswer> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    if header.flags & FLAG_RESPONSE == 0 {
        return Err(invalid("不是应答报文"));
    }
    // opcode 要是标准查询（0）
    if (header.flags >> 11) & 0xf != 0 {
        return Err(invalid("应答的 opcode 不对"));
    }
    let expected = Question {
        name: Name::encode(domain)?,
        qtype: TYPE_HTTPS,
        qclass: CLASS_IN,
    };
    if r.question(header.questions)? != expected {
        return Err(invalid(format!("应答对应的问题不是 {domain}")));
    }
    if header.flags & FLAG_TRUNCATED != 0 {
        // 不是 InvalidData：服务器明确回答了，只是放不下。要马上报出来，不能当成坏包接着等到超时
        return Err(io::Error::other(
            "HTTPS 记录的应答被截断（暂不支持用 TCP 重查）",
        ));
    }
    if buf.len() > MAX_HTTPS_RESPONSE {
        return Err(io::Error::other(format!(
            "HTTPS 记录的应答太大（{} 字节）",
            buf.len()
        )));
    }
    // 先把三个部分都读完：EDNS 的扩展错误码在附加部分的 OPT 里
    let mut answers = Vec::new();
    for _ in 0..header.answers {
        answers.push(r.record()?);
    }
    let mut soas = Vec::new();
    for _ in 0..header.authorities {
        let record = r.record()?;
        if record.class == CLASS_IN && record.rtype == TYPE_SOA {
            let minimum = r.soa_minimum(&record)?;
            soas.push((record.owner.clone(), record.ttl, minimum));
        }
    }
    // OPT：最多一个，名字是根，数据要完整、选项的边界要对（RFC 6891 6.1.1）
    let mut extended = 0u16;
    let mut opts = 0;
    for _ in 0..header.additionals {
        let (root, rtype, ttl, data) = r.raw_record()?;
        let data = data?;
        if rtype != TYPE_OPT {
            continue;
        }
        opts += 1;
        if !root || opts > 1 {
            return Err(invalid("OPT 记录不对（不是根名字，或者不止一个）"));
        }
        let mut rest = data;
        while !rest.is_empty() {
            let (head, tail) = rest.split_first_chunk::<4>().ok_or_else(incomplete)?;
            let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
            rest = tail.get(len..).ok_or_else(incomplete)?;
        }
        extended = (ttl >> 24) as u16;
    }
    let rcode = (extended << 4) | (header.flags & 0x000f);
    let nxdomain = match rcode {
        0 => false,
        3 => true,
        RCODE_BADVERS => return Err(io::Error::other("服务器不支持这个 EDNS 版本")),
        code => return Err(io::Error::other(format!("服务器返回错误码 {code}"))),
    };

    let mut cnames: Vec<(Name, &Record)> = Vec::new();
    let mut records = Vec::new();
    for record in &answers {
        if record.class != CLASS_IN {
            continue;
        }
        if record.rtype == TYPE_CNAME {
            let target = r.cname(record)?;
            // 一个名字只能有一个 CNAME
            if cnames.iter().any(|(_, c)| c.owner == record.owner) {
                return Err(invalid("同一个名字有多个 CNAME"));
            }
            cnames.push((target, record));
        } else if record.rtype == TYPE_HTTPS {
            records.push(record);
        }
    }
    let mut name = expected.name;
    let mut min_ttl = u32::MAX;
    let mut hops = 0;
    while let Some((target, record)) = cnames.iter().find(|(_, c)| c.owner == name) {
        hops += 1;
        if hops > MAX_CNAME_HOPS {
            return Err(invalid("CNAME 链太长或者绕成了环"));
        }
        min_ttl = min_ttl.min(record.ttl);
        name = target.clone();
    }
    let rrset: Vec<_> = if nxdomain {
        Vec::new()
    } else {
        records.into_iter().filter(|r| r.owner == name).collect()
    };
    if !rrset.is_empty() {
        let mut candidates = Vec::new();
        for record in &rrset {
            match service_ech(record.data, &name, port, alpn)? {
                Service::Alias => {
                    return Err(io::Error::other(
                        "HTTPS 记录是 AliasMode（指向别的名字），暂不支持",
                    ));
                }
                Service::Unusable => {}
                Service::Ech(priority, ech) => candidates.push((priority, ech.to_vec())),
            }
        }
        candidates.sort_by_key(|(priority, _)| *priority);
        let ttl = rrset.iter().map(|r| r.ttl).min().unwrap_or(0);
        return Ok(EchAnswer {
            candidates: candidates.into_iter().map(|(_, ech)| ech).collect(),
            ttl: Some(min_ttl.min(ttl)),
        });
    }
    // 没有记录（NXDOMAIN 或者 NODATA）：按链末端所在区的 SOA 缓存，也不能超过别名的 TTL；没有 SOA 不缓存
    let ttl = soas
        .iter()
        .find(|(owner, _, _)| name.is_under(owner))
        .map(|(_, ttl, minimum)| (*ttl).min(sanitize_ttl(*minimum)).min(min_ttl));
    Ok(EchAnswer {
        candidates: Vec::new(),
        ttl,
    })
}

enum Service<'a> {
    /// AliasMode。
    Alias,
    /// 和要连的端点不相容，或者没有 ech。
    Unusable,
    /// （优先级，ech 的值）。
    Ech(u16, &'a [u8]),
}

/// 解析一条 HTTPS 记录的数据（RFC 9460 2.2）。格式不对是 InvalidData。
fn service_ech<'a>(
    data: &'a [u8],
    owner: &Name,
    port: u16,
    node_alpn: &[&[u8]],
) -> io::Result<Service<'a>> {
    let bad = || invalid("HTTPS 记录的格式不对");
    let (priority, mut rest) = data.split_first_chunk::<2>().ok_or_else(bad)?;
    let priority = u16::from_be_bytes(*priority);
    // 目标名：不压缩（RFC 9460 2.2），连最后的 0 一起不超过 255 字节
    let mut target = Vec::new();
    loop {
        let (&len, tail) = rest.split_first().ok_or_else(bad)?;
        target.push(len);
        if target.len() > MAX_NAME {
            return Err(bad());
        }
        if len == 0 {
            rest = tail;
            break;
        }
        if len & 0xc0 != 0 || tail.len() < usize::from(len) {
            return Err(bad());
        }
        target.extend(
            tail[..usize::from(len)]
                .iter()
                .map(|b| b.to_ascii_lowercase()),
        );
        rest = &tail[usize::from(len)..];
    }
    if priority == 0 {
        return Ok(Service::Alias);
    }
    // "." 就是记录自己的名字；写成自己的完整名字也是同一个端点；别的端点我们连不了
    let same_endpoint = target == [0] || target == owner.0;
    let mut params: Vec<(u16, &[u8])> = Vec::new();
    while !rest.is_empty() {
        let (head, tail) = rest.split_first_chunk::<4>().ok_or_else(bad)?;
        let key = u16::from_be_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let value = tail.get(..len).ok_or_else(bad)?;
        rest = &tail[len..];
        // key 必须严格升序（也就不会重复）
        if params.last().is_some_and(|(last, _)| key <= *last) {
            return Err(bad());
        }
        params.push((key, value));
    }
    let get = |key: u16| params.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    // mandatory：严格升序、不含 0 自己、每个都在这条记录里、都是我们认识的（RFC 9460 8）
    if let Some(list) = get(SVC_MANDATORY) {
        if list.is_empty() || list.len() % 2 != 0 {
            return Err(bad());
        }
        let keys: Vec<u16> = list
            .chunks(2)
            .map(|k| u16::from_be_bytes([k[0], k[1]]))
            .collect();
        if keys.windows(2).any(|w| w[0] >= w[1]) || keys.contains(&SVC_MANDATORY) {
            return Err(bad());
        }
        if keys.iter().any(|k| *k > SVC_KNOWN || get(*k).is_none()) {
            return Ok(Service::Unusable);
        }
    }
    // ALPN：记录支持 alpn 里的这些，加上默认的 http/1.1（除非 no-default-alpn，它必须为空且有 alpn）
    let mut alpns = Vec::new();
    if let Some(list) = get(SVC_ALPN) {
        let mut rest = list;
        while let Some((&len, tail)) = rest.split_first() {
            let len = usize::from(len);
            if len == 0 || tail.len() < len {
                return Err(bad());
            }
            alpns.push(&tail[..len]);
            rest = &tail[len..];
        }
        if alpns.is_empty() {
            return Err(bad());
        }
    }
    let no_default = match get(SVC_NO_DEFAULT_ALPN) {
        Some([]) if !alpns.is_empty() => true,
        Some(_) => return Err(bad()),
        None => false,
    };
    // 我们走 TCP：h3（QUIC）的不算。记录在 TCP 上支持的 ALPN 要和节点发的对上；节点不发 ALPN 时有就行
    let mut tcp_alpns: Vec<&[u8]> = alpns
        .iter()
        .copied()
        .filter(|a| *a != b"h3" && !a.starts_with(b"h3-"))
        .collect();
    if !no_default {
        tcp_alpns.push(b"http/1.1");
    }
    let alpn_ok = if node_alpn.is_empty() {
        !tcp_alpns.is_empty()
    } else {
        node_alpn.iter().any(|a| tcp_alpns.contains(a))
    };
    // ipv4hint / ipv6hint：不用它们（照样连配置的地址），但格式要对
    for (key, unit) in [(SVC_IPV4HINT, 4usize), (SVC_IPV6HINT, 16)] {
        if let Some(v) = get(key)
            && (v.is_empty() || v.len() % unit != 0)
        {
            return Err(bad());
        }
    }
    let port_ok = match get(SVC_PORT) {
        Some(p) => <[u8; 2]>::try_from(p).map_err(|_| bad())? == port.to_be_bytes(),
        None => true,
    };
    let Some(ech) = get(SVC_ECH) else {
        return Ok(Service::Unusable);
    };
    if !same_endpoint || !port_ok || !alpn_ok {
        return Ok(Service::Unusable);
    }
    // ech 的外形：2 字节总长度 + 若干个（版本 2 字节，长度 2 字节，内容）；太长、不对的这条不用
    if ech.len() > MAX_ECH_LIST || !ech_list_shape(ech) {
        return Ok(Service::Unusable);
    }
    Ok(Service::Ech(priority, ech))
}

/// ECHConfigList 的外形对不对。
fn ech_list_shape(list: &[u8]) -> bool {
    let Some((len, mut rest)) = list.split_first_chunk::<2>() else {
        return false;
    };
    if usize::from(u16::from_be_bytes(*len)) != rest.len() || rest.is_empty() {
        return false;
    }
    while !rest.is_empty() {
        let Some((head, body)) = rest.split_first_chunk::<4>() else {
            return false;
        };
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if body.len() < len {
            return false;
        }
        rest = &body[len..];
    }
    true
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
        let mut resp = response(4, 0);
        // 第一条：CNAME a.bc → x.bc，TTL 10。名字用压缩指针指向问题里的域名（偏移 12），
        // 数据里的 x.bc 写成 `1 x` 加指向问题里 `bc` 的指针（偏移 14）。数据从偏移 34 开始
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 4, 1, b'x', 0xc0, 14]);
        // 第二条：x.bc 的 A 1.2.3.4，TTL 30
        resp.extend_from_slice(&[0xc0, 34, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
        // 不在链上的名字（bc）和链已经离开的名字（a.bc）的记录不认
        resp.extend_from_slice(&[0xc0, 14, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 6, 6, 6, 6]);
        resp.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 6, 6, 6, 6]);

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
        assert_eq!((question.domain().as_str(), question.qtype), ("a.bc", 1));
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

    /// 本地构造的应答能按普通应答读回来，问题部分原样（保留大小写）。
    #[test]
    fn local() {
        let mut query = encode_query(0x1234, "a.bc", RecordType::Aaaa).unwrap();
        // 问题里的名字写成大写，再带上 CD 标志
        query[13] = b'A';
        query[3] |= 0x10;
        let ip: IpAddr = "fc00::5".parse().unwrap();
        let answer = local_answer(&query, Rcode::NoError, &[ip], 30).unwrap();
        assert_eq!(id(&answer), Some(0x1234));
        assert_eq!(&answer[12..query.len()], &query[12..], "问题原样复制");
        assert_eq!(
            u16::from_be_bytes([answer[2], answer[3]]),
            0x8190,
            "QR RD RA CD"
        );
        let got = decode_response(&answer, "a.bc", RecordType::Aaaa).unwrap();
        assert_eq!((got.ips, got.ttl), (vec![ip], Some(30)));

        let empty = local_answer(&query, Rcode::NoError, &[], 30).unwrap();
        let got = decode_response(&empty, "a.bc", RecordType::Aaaa).unwrap();
        assert!(got.ips.is_empty());
        assert_eq!(got.ttl, None, "没有 SOA，客户端不缓存这个空结果");
    }

    /// 查询带 OPT 时应答也带；坏的 OPT、别的版本、别的操作码回错误码，不带回答。
    #[test]
    fn local_edns() {
        let ip: IpAddr = "198.18.0.1".parse().unwrap();
        let with_opt = |version: u8, count: usize| {
            let mut q = encode_query(7, "a.bc", RecordType::A).unwrap();
            q[11] = count as u8;
            for _ in 0..count {
                q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, version, 0x80, 0, 0, 0]);
            }
            q
        };
        let rcode = |a: &[u8]| a[3] & 0x0f;
        let counts = |a: &[u8]| (a[7], a[11]);

        let a = local_answer(&with_opt(0, 1), Rcode::NoError, &[ip], 30).unwrap();
        assert_eq!((rcode(&a), counts(&a)), (0, (1, 1)));
        // OPT 在最后：根名字、类型 41、1232、扩展错误码 0、版本 0、DO
        assert_eq!(
            &a[a.len() - 11..],
            &[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]
        );
        assert_eq!(
            decode_response(&a, "a.bc", RecordType::A).unwrap().ips,
            vec![ip]
        );

        let a = local_answer(&with_opt(1, 1), Rcode::NoError, &[ip], 30).unwrap();
        assert_eq!(
            (rcode(&a), counts(&a)),
            (0, (0, 1)),
            "BADVERS 的低 4 位是 0"
        );
        assert_eq!(a[a.len() - 6], 1, "高 8 位在 OPT 里");

        let a = local_answer(&with_opt(0, 2), Rcode::NoError, &[ip], 30).unwrap();
        assert_eq!(
            (rcode(&a), counts(&a)),
            (1, (0, 1)),
            "两个 OPT：FORMERR，照样带 OPT"
        );
        assert!(!inspect(&with_opt(0, 2)).unwrap().acceptable());
        assert!(inspect(&with_opt(0, 1)).unwrap().acceptable());
        // 选项长度不对：FORMERR
        let mut bad = with_opt(0, 1);
        let n = bad.len();
        bad[n - 1] = 4; // 数据长度 4
        bad.extend_from_slice(&[0, 10, 0, 8]); // 选项说有 8 字节，实际没有
        assert!(!inspect(&bad).unwrap().acceptable());
        let a = local_answer(&bad, Rcode::NoError, &[ip], 30).unwrap();
        assert_eq!((rcode(&a), counts(&a)), (1, (0, 1)));
        // OPT 截断：也回 FORMERR，不是返回错误（那样 UDP 上客户端什么都收不到）
        let mut cut = with_opt(0, 1);
        cut.truncate(cut.len() - 3);
        let a = local_answer(&cut, Rcode::NoError, &[ip], 30).unwrap();
        assert_eq!(
            (rcode(&a), counts(&a)),
            (1, (0, 0)),
            "固定部分都没读全，不带 OPT"
        );
        // 只有数据截断（说有 4 字节，实际没有）：FORMERR，带 OPT
        let mut short = with_opt(0, 1);
        let n = short.len();
        short[n - 1] = 4;
        let a = local_answer(&short, Rcode::NoError, &[ip], 30).unwrap();
        assert_eq!((rcode(&a), counts(&a)), (1, (0, 1)));

        let mut notify = encode_query(7, "a.bc", RecordType::A).unwrap();
        notify[2] |= 4 << 3;
        assert!(!is_query(&notify));
        let a = local_answer(&notify, Rcode::NoError, &[ip], 30).unwrap();
        assert_eq!((rcode(&a), counts(&a)), (4, (0, 0)));

        let q = encode_query(7, "a.bc", RecordType::A).unwrap();
        let a = local_answer(&q, Rcode::ServFail, &[], 30).unwrap();
        assert_eq!((rcode(&a), counts(&a)), (2, (0, 0)));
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

        // 前面有一条 TTL 10 的 CNAME a.bc → x.bc，x.bc 没有 A 记录 → 不能超过 10。SOA 是区 bc 的
        let mut resp = response(1, 1);
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 4, 1, b'x', 0xc0, 14]);
        resp.extend_from_slice(&[0xc0, 14, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
        resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
        resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
        let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
        assert!(answer.ips.is_empty());
        assert_eq!(answer.ttl, Some(10));
    }

    #[test]
    fn cname_chain() {
        // 先是 x.bc 的 A（名字从偏移 22 开始），后是 CNAME a.bc → x.bc（数据里的 x.bc 指回偏移 22）：顺序不要求
        let mut resp = response(2, 0);
        resp.extend_from_slice(&[1, b'x', 0xc0, 14, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 22]);
        let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
        assert_eq!(answer.ips, vec![IpAddr::from([1, 2, 3, 4])]);
        assert_eq!(answer.ttl, Some(10));

        // 自己指向自己：成环，不能当成"没有记录"去缓存
        let mut resp = response(1, 0);
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 12]);
        let e = decode_response(&resp, "a.bc", RecordType::A).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    /// 写成文本时不同的名字不会变成同一个。
    #[test]
    fn domain_text() {
        let mut query = encode_query(1, "a.bc", RecordType::A).unwrap();
        query[13] = 0xff;
        assert_eq!(decode_query(&query).unwrap().domain(), r"\255.bc");
        query[13] = b'\\';
        assert_eq!(decode_query(&query).unwrap().domain(), r"\092.bc");
    }

    #[test]
    fn bad_names() {
        // 指针指向自己：会绕成环
        let mut resp = response(1, 0);
        resp.extend_from_slice(&[0xc0, 22, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
        assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());
        // 指针往后指
        let mut resp = response(1, 0);
        resp.extend_from_slice(&[0xc0, 40, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
        assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());
        // 超过 255 字节的名字
        let mut resp = response(1, 0);
        for _ in 0..5 {
            resp.push(63);
            resp.extend_from_slice(&[b'a'; 63]);
        }
        resp.push(0);
        resp.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
        assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());
        // 编码时同样检查
        let long = vec!["a".repeat(63); 4].join(".");
        assert!(encode_query(1, &long, RecordType::A).is_err());
    }

    #[test]
    fn bad_soa() {
        // 数据少一个字段：格式不对
        let mut resp = response(0, 1);
        resp.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 1, 44, 0, 20]);
        resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
        resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 60]);
        assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());

        // 别的区（x.a.bc 不是 a.bc 的上级）的 SOA 不认，不缓存
        let mut resp = response(0, 1);
        resp.extend_from_slice(&[1, b'x', 0xc0, 12, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
        resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
        resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
        let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
        assert_eq!(answer.ttl, None);

        // 上级区 bc 的 SOA 可以
        let mut resp = response(0, 1);
        resp.extend_from_slice(&[0xc0, 14, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
        resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
        resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
        let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
        assert_eq!(answer.ttl, Some(60));
    }

    /// HTTPS 记录的应答：头部 + 问题（a.bc，类型 65）+ 回答。
    fn https_response(answers: &[Vec<u8>], flags: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34];
        out.extend_from_slice(&(0x8180 | flags).to_be_bytes());
        out.extend_from_slice(&[0, 1]);
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&[1, b'a', 2, b'b', b'c', 0, 0, 65, 0, 1]);
        for a in answers {
            out.extend_from_slice(a);
        }
        out
    }

    /// 一条 a.bc 的 HTTPS 记录（名字指回问题，偏移 12）。`params` 是（key，值）。
    fn https_record(priority: u16, target: &[u8], params: &[(u16, &[u8])], ttl: u32) -> Vec<u8> {
        let mut data = priority.to_be_bytes().to_vec();
        data.extend_from_slice(target);
        for (k, v) in params {
            data.extend_from_slice(&k.to_be_bytes());
            data.extend_from_slice(&(v.len() as u16).to_be_bytes());
            data.extend_from_slice(v);
        }
        let mut out = vec![0xc0, 12, 0, 65, 0, 1];
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend(data);
        out
    }

    /// ws 节点发的 ALPN。
    const WS: &[&[u8]] = &[b"http/1.1"];

    #[test]
    fn https_ech() {
        let q = encode_https_query(0x1234, "a.bc").unwrap();
        assert_eq!(&q[q.len() - 11..q.len() - 8], &[0, 0, 41], "带 OPT");
        let ech1: &[u8] = &[0, 5, 0xfe, 0x0d, 0, 1, 0xaa];
        let ech2: &[u8] = &[0, 5, 0xfe, 0x0d, 0, 1, 0xbb];
        // 两条：优先级 2 的和 1 的，按优先级排
        let resp = https_response(
            &[
                https_record(2, &[0], &[(1, b"\x02h2"), (5, ech2)], 300),
                https_record(1, &[0], &[(1, b"\x08http/1.1"), (5, ech1)], 60),
            ],
            0,
        );
        let a = decode_https(&resp, "a.bc", 443, WS).unwrap();
        assert_eq!(a.candidates, vec![ech1.to_vec(), ech2.to_vec()]);
        assert_eq!(a.ttl, Some(60));

        let one = |params: &[(u16, &[u8])], target: &[u8], alpn: &[&[u8]]| {
            let resp = https_response(&[https_record(1, target, params, 30)], 0);
            decode_https(&resp, "a.bc", 443, alpn)
        };
        let usable = |params: &[(u16, &[u8])], target: &[u8]| {
            !one(params, target, WS).unwrap().candidates.is_empty()
        };
        assert!(usable(&[(5, ech1)], &[0]));
        // 目标名写成自己的完整名字也是同一个端点；别的端点不用
        assert!(usable(&[(5, ech1)], &[1, b'a', 2, b'b', b'c', 0]));
        assert!(!usable(&[(5, ech1)], &[1, b'x', 0]));
        // port
        assert!(usable(&[(3, &[1, 0xbb]), (5, ech1)], &[0]));
        assert!(!usable(&[(3, &[0x20, 0xfb]), (5, ech1)], &[0]));
        // mandatory：认识且在的可以；不认识的、不在的不行；格式不对是错误
        assert!(usable(&[(0, &[0, 5]), (5, ech1)], &[0]));
        assert!(!usable(&[(0, &[0, 9]), (5, ech1), (9, b"")], &[0]));
        assert!(
            !usable(&[(0, &[0, 3]), (5, ech1)], &[0]),
            "mandatory 的 port 不在"
        );
        assert!(
            one(&[(0, &[0, 0]), (5, ech1)], &[0], WS).is_err(),
            "mandatory 含自己"
        );
        assert!(
            one(&[(0, &[0, 5, 0, 3]), (3, &[1, 0xbb]), (5, ech1)], &[0], WS).is_err(),
            "mandatory 不升序"
        );
        // ALPN：只有 h2、没有 no-default-alpn 时默认还有 http/1.1
        assert!(usable(&[(1, b"\x02h2"), (5, ech1)], &[0]));
        // 只有 h3（QUIC）：TCP 上用不了，不管节点发不发 ALPN
        let h3_only: &[(u16, &[u8])] = &[(1, b"\x02h3"), (2, b""), (5, ech1)];
        assert!(!usable(h3_only, &[0]));
        assert!(one(h3_only, &[0], &[]).unwrap().candidates.is_empty());
        // 纯 TLS 节点发 h2：记录要在 TCP 上支持 h2
        let h2_node: &[&[u8]] = &[b"h2"];
        assert!(
            one(&[(1, b"\x02h2"), (5, ech1)], &[0], h2_node)
                .unwrap()
                .candidates
                .len()
                == 1
        );
        assert!(
            one(&[(5, ech1)], &[0], h2_node)
                .unwrap()
                .candidates
                .is_empty()
        );
        assert!(
            one(&[(2, b""), (5, ech1)], &[0], WS).is_err(),
            "no-default-alpn 没有 alpn"
        );
        // hint 的长度不对是错误
        assert!(one(&[(4, &[1, 2, 3]), (5, ech1)], &[0], WS).is_err());
        assert!(one(&[(5, ech1), (6, &[0; 15])], &[0], WS).is_err());
        assert!(usable(&[(4, &[1, 2, 3, 4]), (5, ech1)], &[0]));
        // ech 的外形不对：这条不用
        assert!(!usable(&[(5, &[0, 9, 1])], &[0]));
        // 没有 ech：没有候选，按记录的 TTL 缓存
        assert_eq!(
            one(&[(1, b"\x02h2")], &[0], WS).unwrap(),
            EchAnswer {
                candidates: vec![],
                ttl: Some(30)
            }
        );
        // AliasMode：整组都不用，报错
        let alias = https_response(
            &[
                https_record(0, &[1, b'x', 0], &[], 30),
                https_record(1, &[0], &[(5, ech1)], 30),
            ],
            0,
        );
        let e = decode_https(&alias, "a.bc", 443, WS).unwrap_err();
        assert_ne!(e.kind(), io::ErrorKind::InvalidData);
        // 格式不对：key 不升序、重复、长度不对
        assert!(one(&[(5, ech1), (1, b"\x02h2")], &[0], WS).is_err());
        assert!(one(&[(5, ech1), (5, ech1)], &[0], WS).is_err());
        let mut broken = https_record(1, &[0], &[(5, ech1)], 30);
        broken.pop();
        assert!(decode_https(&https_response(&[broken], 0), "a.bc", 443, WS).is_err());
        // 截断：不是 InvalidData（马上报错，不当成坏包等到超时）
        let e = decode_https(&https_response(&[], 0x0200), "a.bc", 443, WS).unwrap_err();
        assert_ne!(e.kind(), io::ErrorKind::InvalidData);
        // NXDOMAIN：就算带了记录也不用
        let nx = https_response(&[https_record(1, &[0], &[(5, ech1)], 30)], 3);
        assert!(
            decode_https(&nx, "a.bc", 443, WS)
                .unwrap()
                .candidates
                .is_empty()
        );
        // 太大的应答
        let mut huge = https_response(&[https_record(1, &[0], &[(5, ech1)], 30)], 0);
        huge.resize(MAX_HTTPS_RESPONSE + 1, 0);
        assert!(
            decode_https(&huge, "a.bc", 443, WS)
                .unwrap_err()
                .to_string()
                .contains("太大")
        );
        // 问的不是这个名字
        assert_eq!(
            decode_https(&resp, "x.bc", 443, WS).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// 加一条 OPT（附加部分）：TTL 最高字节是扩展错误码，`data` 是选项。
    fn with_opt(mut resp: Vec<u8>, extended: u8, data: &[u8]) -> Vec<u8> {
        resp[11] += 1;
        resp.extend_from_slice(&[0, 0, 41, 4, 0xd0, extended, 0, 0, 0]);
        resp.extend_from_slice(&(data.len() as u16).to_be_bytes());
        resp.extend_from_slice(data);
        resp
    }

    /// EDNS 的扩展错误码（BADVERS 的低 4 位是 0）不能当成成功；OPT 要唯一、完整。
    #[test]
    fn https_extended_rcode() {
        let ech: &[u8] = &[0, 5, 0xfe, 0x0d, 0, 1, 0xaa];
        let base = https_response(&[https_record(1, &[0], &[(5, ech)], 30)], 0);
        let e = decode_https(&with_opt(base.clone(), 1, &[]), "a.bc", 443, WS).unwrap_err();
        assert!(e.to_string().contains("EDNS"), "{e}");
        // 一个正常的 OPT（带一个选项）可以
        let ok = with_opt(base.clone(), 0, &[0, 10, 0, 2, 1, 2]);
        assert_eq!(
            decode_https(&ok, "a.bc", 443, WS).unwrap().candidates.len(),
            1
        );
        // 两个 OPT
        let two = with_opt(with_opt(base.clone(), 0, &[]), 1, &[]);
        assert!(decode_https(&two, "a.bc", 443, WS).is_err());
        // OPT 的数据被截断、选项的长度超出
        let mut cut = with_opt(base.clone(), 0, &[0, 10, 0, 2, 1, 2]);
        cut.pop();
        assert!(decode_https(&cut, "a.bc", 443, WS).is_err());
        let bad_option = with_opt(base, 0, &[0, 10, 0, 9, 1, 2]);
        assert!(decode_https(&bad_option, "a.bc", 443, WS).is_err());
    }
}
