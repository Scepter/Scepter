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
/// 标志位：操作码（4 位）。
const FLAG_OPCODE: u16 = 0x7800;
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

/// 只检查 `domain`（已经 normalize）能不能编码成查询：标签非空、不超过 63 字节，总长不超过 255。
pub(super) fn check_name(domain: &str) -> io::Result<()> {
    Name::encode(domain).map(drop)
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

#[cfg(test)]
pub fn encode_query(id: u16, domain: &str, rtype: RecordType) -> io::Result<Vec<u8>> {
    encode_question(id, domain, rtype.code(), Edns::None, None)
}

/// EDNS 选项：客户端子网（ECS，RFC 7871）。
const OPTION_CLIENT_SUBNET: u16 = 8;

/// 查询里带的客户端子网（ECS，RFC 7871 6），编码好的整个选项（代码、长度、内容）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSubnet(Vec<u8>);

impl ClientSubnet {
    /// 地址只保留前缀那么多字节，前缀以外的位清零（RFC 7871 6：必须清零）。SCOPE 是 0。
    pub fn new(net: ipnet::IpNet) -> Self {
        let net = net.trunc();
        let (family, octets): (u16, Vec<u8>) = match net.network() {
            IpAddr::V4(ip) => (1, ip.octets().to_vec()),
            IpAddr::V6(ip) => (2, ip.octets().to_vec()),
        };
        let prefix = net.prefix_len();
        let bytes = usize::from(prefix).div_ceil(8);
        let mut option = Vec::with_capacity(8 + bytes);
        option.extend_from_slice(&OPTION_CLIENT_SUBNET.to_be_bytes());
        option.extend_from_slice(&(4 + bytes as u16).to_be_bytes());
        option.extend_from_slice(&family.to_be_bytes());
        option.extend_from_slice(&[prefix, 0]);
        option.extend_from_slice(&octets[..bytes]);
        ClientSubnet(option)
    }
}

/// 查询带不带 EDNS（docs/design/dns-transport.md 3.3）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edns {
    None,
    /// 带 OPT，声明能收 1232 字节。
    Plain,
    /// 带 OPT，再加 padding 补齐到 128 字节的倍数（RFC 7830、RFC 8467 4.1），发给加密的上游。
    Padded,
}

/// padding 补齐到多少字节的倍数（RFC 8467 4.1 给查询的建议）。
const PAD_BLOCK: usize = 128;
/// EDNS 选项：padding（RFC 7830）。
const OPTION_PADDING: u16 = 12;

/// 编码一个查询：一个问题，`qtype` 类型，要递归。有 `ecs` 时总是带 OPT。
pub fn encode_question(
    id: u16,
    domain: &str,
    qtype: u16,
    edns: Edns,
    ecs: Option<&ClientSubnet>,
) -> io::Result<Vec<u8>> {
    let edns = match (edns, ecs) {
        (Edns::None, Some(_)) => Edns::Plain,
        _ => edns,
    };
    let name = Name::encode(domain)?;
    let mut buf = Vec::with_capacity(PAD_BLOCK.max(16 + name.0.len() + 15));
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&FLAG_RECURSION_DESIRED.to_be_bytes());
    // 问题数 1，附加数是 OPT 的个数，其余都是 0
    let additionals = u8::from(edns != Edns::None);
    buf.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, additionals]);
    buf.extend_from_slice(&name.0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&CLASS_IN.to_be_bytes());
    if edns == Edns::None {
        return Ok(buf);
    }
    // OPT：根名字、类型 41、class 是 UDP 报文上限、TTL 0（版本 0、不要 DNSSEC），然后是数据长度和选项
    buf.push(0);
    buf.extend_from_slice(&TYPE_OPT.to_be_bytes());
    buf.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, 0]);
    let mut options = ecs.map(|e| e.0.clone()).unwrap_or_default();
    if edns == Edns::Padded {
        // 整个报文（加上数据长度 2 字节、别的选项、padding 的选项头 4 字节）补齐到 PAD_BLOCK 的倍数
        let len = buf.len() + 2 + options.len() + 4;
        let pad = (PAD_BLOCK - len % PAD_BLOCK) % PAD_BLOCK;
        options.extend_from_slice(&OPTION_PADDING.to_be_bytes());
        options.extend_from_slice(&(pad as u16).to_be_bytes());
        options.resize(options.len() + pad, 0);
    }
    buf.extend_from_slice(&(options.len() as u16).to_be_bytes());
    buf.extend_from_slice(&options);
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

/// 读出客户端查询里的问题。只接受正好一个问题的查询：实际上没有服务器支持一次问多个
/// （别的由 [`format_error`] 回 FORMERR）。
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
    // 不截断的应答要整个读得下去（每条记录的边界、OPT），不能把半条记录交给客户端。截断的后面可能是半条，交出去前会重建
    if header.flags & FLAG_TRUNCATED == 0 {
        additional(buf)?;
    }
    Ok(())
}

/// 应答是不是在回答 `request`：长度够、ID 相同、是应答、操作码相同、问题一样（名字不分大小写）。
/// 对不上时返回 [`io::ErrorKind::InvalidData`]。对上了返回它是不是被截断了（TC）：
/// 截断的应答到问题为止就够判断，后面的记录可以是半截的（docs/design/dns-transport.md 3.1）。
pub fn check_header(request: &[u8], response: &[u8]) -> io::Result<bool> {
    let mut q = Reader {
        buf: request,
        pos: 0,
    };
    let mut r = Reader {
        buf: response,
        pos: 0,
    };
    let (ask, header) = (q.header()?, r.header()?);
    if id(request) != id(response) {
        return Err(invalid("应答的 ID 不对"));
    }
    if header.flags & FLAG_RESPONSE == 0 {
        return Err(invalid("不是应答报文"));
    }
    if (header.flags ^ ask.flags) & FLAG_OPCODE != 0 {
        return Err(invalid("应答的 opcode 不对"));
    }
    if r.question(header.questions)? != q.question(ask.questions)? {
        return Err(invalid("应答对应的问题不对"));
    }
    Ok(header.flags & FLAG_TRUNCATED != 0)
}

/// 记录类型：TSIG、SIG（SIG(0)）。它们签的是整个报文，带着它们的报文不能改。
const TYPE_TSIG: u16 = 250;
const TYPE_SIG: u16 = 24;

/// 报文附加部分里的 OPT，检查过：最多一个、名字是根、选项的边界对（RFC 6891 6.1.1）。
struct Opt<'a> {
    /// 这条记录在报文里的位置。
    start: usize,
    end: usize,
    /// UDP 报文上限。
    class: u16,
    /// TTL 字段：扩展错误码、版本、DO。
    flags: u32,
    data: &'a [u8],
}

/// 报文的附加部分。
struct Additional<'a> {
    opt: Option<Opt<'a>>,
    /// 有 TSIG 或者 SIG(0)。
    signed: bool,
    /// OPT 是最后一条记录（或者没有 OPT），而且报文正好到最后一条记录结束。只有这样才能改 OPT 而不挪动别的记录。
    editable: bool,
}

/// 读报文的附加部分。OPT 不对（不是根名字、不止一个、选项边界不对）时返回 [`io::ErrorKind::InvalidData`]。
fn additional(buf: &[u8]) -> io::Result<Additional<'_>> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    for _ in 0..header.questions {
        r.name()?;
        r.take(4)?;
    }
    for _ in 0..u32::from(header.answers) + u32::from(header.authorities) {
        r.raw_record()?.data?;
    }
    r.additional(header.additionals)
}

/// OPT 数据里的选项：（代码，内容）。数据要先经过 [`options_fit`]。
fn options(mut data: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let (head, tail) = data.split_first_chunk::<4>()?;
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let value = tail.get(..len)?;
        data = &tail[len..];
        Some((u16::from_be_bytes([head[0], head[1]]), value))
    })
}

/// 重写报文的 OPT：保留 `opt` 以外的部分，OPT 换成 `options`（None 表示去掉 OPT）。`opt` 为 None 时在最后加一个。
/// 结果超过 65535 字节时返回 None。
fn rewrite_opt(
    buf: &[u8],
    opt: Option<&Opt>,
    class: u16,
    flags: u32,
    options: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let (start, end) = opt.map_or((buf.len(), buf.len()), |o| (o.start, o.end));
    let added = options.map_or(0, |o| 11 + o.len());
    let len = start + added + (buf.len() - end);
    if len > usize::from(u16::MAX) {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&buf[..start]);
    if let Some(options) = options {
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&class.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&(options.len() as u16).to_be_bytes());
        out.extend_from_slice(options);
    }
    out.extend_from_slice(&buf[end..]);
    let additionals = u16::from_be_bytes([out[10], out[11]]);
    let additionals = match (opt.is_some(), options.is_some()) {
        (false, true) => additionals + 1,
        (true, false) => additionals - 1,
        _ => additionals,
    };
    out[10..12].copy_from_slice(&additionals.to_be_bytes());
    Some(out)
}

impl ClientSubnet {
    /// 选项的内容（FAMILY、SOURCE PREFIX-LENGTH、SCOPE、地址），不含代码和长度。
    pub fn value(&self) -> &[u8] {
        &self.0[4..]
    }
}

/// 给客户端的查询加不加配置的客户端子网（docs/design/dns-transport.md 第 7 节），只看不复制。
/// 加的话返回 Some（里面是 OPT 是不是也要我们加），不加返回 None：
/// - 客户端自己带了 ECS（包括表示"别用我的子网"的 `/0`）：换掉的话上游回显的是我们的子网，和客户端问的对不上（RFC 7871 7.3）；
/// - 改不了：有 TSIG、SIG(0)（签的是整个报文）、OPT 不是最后一条、OPT 不对（让上游去报错）、
///   加上以后超过 `limit`（传输能发的上限：UDP 65507，连接上 65535）。
pub fn plan_client_subnet(request: &[u8], ecs: &ClientSubnet, limit: usize) -> Option<bool> {
    let extra = additional(request).ok()?;
    if extra.signed || !extra.editable {
        return None;
    }
    let added_opt = extra.opt.is_none();
    if let Some(opt) = &extra.opt
        && options(opt.data).any(|(code, _)| code == OPTION_CLIENT_SUBNET)
    {
        return None;
    }
    let len = request.len() + ecs.0.len() + if added_opt { 11 } else { 0 };
    (len <= limit.min(usize::from(u16::MAX))).then_some(added_opt)
}

/// 按 [`plan_client_subnet`] 的结果加上 ECS：已有 OPT 的在后面加一个选项（别的选项、DO、UDP 大小照抄），
/// 没有 OPT 的加一个（声明 1232 字节）。计划是不加时返回 None。
pub fn with_client_subnet(request: &[u8], ecs: &ClientSubnet, limit: usize) -> Option<Vec<u8>> {
    plan_client_subnet(request, ecs, limit)?;
    let extra = additional(request).ok()?;
    match &extra.opt {
        Some(opt) => {
            let mut data = opt.data.to_vec();
            data.extend_from_slice(&ecs.0);
            rewrite_opt(request, Some(opt), opt.class, opt.flags, Some(&data))
        }
        None => rewrite_opt(request, None, EDNS_UDP_SIZE, 0, Some(&ecs.0)),
    }
}

/// 查询里带的 ECS 选项的内容（[`ClientSubnet::value`] 那部分），没有时为 None。借用原报文，不复制。
pub fn client_subnet_of(request: &[u8]) -> Option<&[u8]> {
    let opt = additional(request).ok()?.opt?;
    options(opt.data)
        .find(|&(code, _)| code == OPTION_CLIENT_SUBNET)
        .map(|(_, value)| value)
}

/// 报文签过名（有 TSIG 或 SIG(0)）。读不下去的算没有。
pub fn signed(buf: &[u8]) -> bool {
    additional(buf).is_ok_and(|extra| extra.signed)
}

/// 上游的应答里有 ECS 时，要和发出去的 `sent`（[`ClientSubnet::value`]）一样（FAMILY、SOURCE PREFIX-LENGTH、地址；SCOPE 不管）。
/// 不一样的是在回答别的子网的问题（RFC 7871 7.3），返回 [`io::ErrorKind::InvalidData`]：UDP 上当作坏包丢掉继续等。
/// 没有 ECS 是可以的（上游不支持）。截断的应答不看（后面可能是半条记录，反正不会当答案用）。
pub fn check_client_subnet(response: &[u8], sent: &[u8]) -> io::Result<()> {
    if truncated_flag(response) {
        return Ok(());
    }
    let Some(opt) = additional(response)?.opt else {
        return Ok(());
    };
    for (code, value) in options(opt.data) {
        if code == OPTION_CLIENT_SUBNET
            && (value.len() != sent.len()
                || value.len() < 4
                || value[..3] != sent[..3]
                || value[4..] != sent[4..])
        {
            return Err(invalid("应答里的 ECS 和查询的不一样"));
        }
    }
    Ok(())
}

/// 把我们加的 ECS 从应答里去掉，客户端看到的和它自己问的一样（第 7 节）。`remove_opt`：OPT 也是我们加的，
/// 整个去掉（客户端没带 OPT 时应答不该有，RFC 6891 7），但带着扩展错误码时留着（不然错误码就丢了）。
/// 截断的应答不在这里处理（调用方换成本地重建的）。上游没回显 ECS、也不用去 OPT 时原样返回。
/// 回显了 ECS 却去不掉（签过名、OPT 不是最后一条）时返回 None：原样交出去会把配置的子网告诉客户端。
/// 没回显时只是多一个我们加的 OPT，去不掉就带着它原样返回，不为它丢掉能用的答案。
pub fn strip_client_subnet(response: Vec<u8>, remove_opt: bool) -> Option<Vec<u8>> {
    let extra = additional(&response).ok()?;
    let Some(opt) = &extra.opt else {
        return Some(response);
    };
    let echoed = options(opt.data).any(|(code, _)| code == OPTION_CLIENT_SUBNET);
    let editable = !extra.signed && extra.editable;
    // 没有子网要藏：上游忽略了 ECS，OPT 是客户端自己的，或者是我们加的但改不了
    if !echoed && (!remove_opt || !editable) {
        return Some(response);
    }
    if !editable {
        return None;
    }
    if remove_opt && opt.flags >> 24 == 0 {
        return rewrite_opt(&response, Some(opt), 0, 0, None);
    }
    let mut data = Vec::with_capacity(opt.data.len());
    for (code, value) in options(opt.data) {
        if code != OPTION_CLIENT_SUBNET {
            data.extend_from_slice(&code.to_be_bytes());
            data.extend_from_slice(&(value.len() as u16).to_be_bytes());
            data.extend_from_slice(value);
        }
    }
    rewrite_opt(&response, Some(opt), opt.class, opt.flags, Some(&data))
}

/// 应答有没有置上 TC。报文不到 4 字节时算没有。
pub fn truncated_flag(response: &[u8]) -> bool {
    response
        .get(2)
        .is_some_and(|b| u16::from(*b) << 8 & FLAG_TRUNCATED != 0)
}

/// 查询的操作码是不是标准查询（QUERY）。只有标准查询能放心地重发（连接坏了换一条再问）。
pub fn is_standard_query(request: &[u8]) -> bool {
    is_query(request)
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
    /// OPT 里声明的 UDP 报文上限，没有 OPT 时是 0。
    udp_size: u16,
    /// 查询本身的毛病对应的错误码，没有毛病时为 0。
    rcode: u16,
}

impl Inspected {
    /// 查询本身没有毛病（不是标准查询、EDNS 部分不对）。有毛病时本地应答只能回错误码，见 [`local_answer`]。
    /// fake-ip 先用它检查，再分配地址：坏的查询不该占掉一个槽。
    pub fn acceptable(&self) -> bool {
        self.rcode == 0
    }

    /// 用 UDP 发来这个查询的客户端能收多大的应答：OPT 声明的大小，没有 OPT 或者小于 512 时按 512（RFC 6891 6.2.5）。
    pub fn udp_limit(&self) -> usize {
        usize::from(self.udp_size).max(512)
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
    let mut udp_size = 0;
    // 找 OPT：查询里回答、授权部分通常是空的，都读过去。读不下去的报文是 FORMERR
    let records = u32::from(header.answers) + u32::from(header.authorities);
    for i in 0..records + u32::from(header.additionals) {
        let Ok(RawRecord {
            root,
            rtype,
            class,
            flags,
            data,
        }) = r.raw_record()
        else {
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
        udp_size = class;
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
        udp_size,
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

/// 头部读得出、却不是正好一个能读的问题（问题数不是 1，或者问题部分坏了）的查询的应答：FORMERR（RFC 1035 4.1.1），
/// 只有头部（各部分的个数都是 0），ID、操作码、RD、CD 照抄。没有问题部分就没法照 [`answer`] 那样复制问题；
/// 后面的部分也就读不准，不带 OPT。只带 COOKIE、没有问题的探测（RFC 7873 5.4）也这样回答：不支持 COOKIE 的服务器回 FORMERR。
/// 别的报文返回 None（不回答）：不到 12 字节的、应答报文（回答它可能来回打转）、问题读得出来的（错误由 [`decode_query`] 报）。
pub fn format_error(request: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader {
        buf: request,
        pos: 0,
    };
    let header = r.header().ok()?;
    if header.flags & FLAG_RESPONSE != 0 || r.question(header.questions).is_ok() {
        return None;
    }
    let flags = FLAG_RESPONSE | FLAG_RECURSION_AVAILABLE | (header.flags & 0x7910) | RCODE_FORMERR;
    let mut buf = Vec::with_capacity(12);
    buf.extend_from_slice(&request[..2]);
    buf.extend_from_slice(&flags.to_be_bytes());
    buf.extend_from_slice(&[0; 8]);
    Some(buf)
}

/// UDP 客户端收不下上游的应答时本地回的应答：只有头、问题（查询带 OPT 时还有一个空的 OPT），置上 TC，
/// 客户端会换 TCP 再问（docs/design/dns-transport.md 3.2）。不能按字节截断原来的应答：会留下半条记录、悬空的压缩指针。
/// 错误码照抄上游应答头里的（`response` 至少有 4 字节时），比如 TC + NXDOMAIN 不能变成 TC + NOERROR。
pub fn truncated(request: &[u8], inspected: &Inspected, response: &[u8]) -> Vec<u8> {
    let mut buf = answer(request, inspected, Rcode::NoError, &[], 0);
    if inspected.acceptable() {
        buf[2] |= (FLAG_TRUNCATED >> 8) as u8;
        if let Some(&flags) = response.get(3) {
            buf[3] = (buf[3] & 0xf0) | (flags & 0x0f);
        }
    }
    buf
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
        ..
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
/// 收包的一方丢掉它继续等。服务器明确报错（错误码、截断）、CNAME 链用不了时是别的错误（见 [`chain`]）。
///
/// 回答部分从问的域名出发沿着 CNAME 链走，只收链末端的名字的记录，防止应答顺带塞进别的域名的地址（规则见 [`chain`]）。
pub fn decode_response(buf: &[u8], domain: &str, rtype: RecordType) -> io::Result<Answer> {
    let question = Question {
        name: Name::encode(domain)?,
        qtype: rtype.code(),
        qclass: CLASS_IN,
    };
    decode_answer(buf, &question)
}

/// 同 [`decode_response`]，问题是客户端查询里读出来的（[`decode_query`]）：直接用线格式的名字比对应答，
/// 不经过文本（[`Question::domain`] 把不可见的字节写成 `\DDD`，再编码就是另一个名字了）。
/// 问的不是 IN 类的 A、AAAA 时报错。
pub fn decode_answer(buf: &[u8], question: &Question) -> io::Result<Answer> {
    let rtype = question
        .record_type()
        .ok_or_else(|| invalid("问的不是 A 或 AAAA 记录"))?;
    let chain = chain(buf, question)?;
    if chain.records.is_empty() {
        return Ok(Answer {
            ips: Vec::new(),
            ttl: chain.negative_ttl,
        });
    }
    let mut ips = Vec::with_capacity(chain.records.len());
    let mut ttl = chain.alias_ttl;
    for record in &chain.records {
        ips.push(match (rtype, record.data.len()) {
            (RecordType::A, 4) => IpAddr::from(<[u8; 4]>::try_from(record.data).unwrap()),
            (RecordType::Aaaa, 16) => IpAddr::from(<[u8; 16]>::try_from(record.data).unwrap()),
            _ => return Err(invalid("记录长度不对")),
        });
        ttl = ttl.min(record.ttl);
    }
    Ok(Answer {
        ips,
        ttl: Some(ttl),
    })
}

/// CNAME 链最多几跳。正常的链只有一两跳；递归服务器自己一般最多跟十来跳，它交来的长链也要能用，
/// 绕成环的也很快停下。
const MAX_CNAME_HOPS: usize = 16;

/// 应答里从问的名字沿 CNAME 链走到末端的结果，见 [`chain`]。
struct Chain<'a> {
    /// 链末端的名字。
    name: Name,
    /// 末端名字上问的那种记录（IN 类）。NXDOMAIN 时是空的：名字不存在，带着记录也不认。
    records: Vec<Record<'a>>,
    /// 链上 CNAME 的 TTL 里最小的（没有 CNAME 时是 `u32::MAX`）：别名过期了，结果也就不能再用。
    alias_ttl: u32,
    /// 没有记录时能缓存多久（RFC 2308）：链末端所在区的 SOA，取它的 TTL 和 MINIMUM 中小的，也不超过别名的 TTL。
    /// 授权部分没有这样的 SOA 时是 None（不缓存），别的区的 SOA 不认。
    negative_ttl: Option<u32>,
}

/// 读上游给 `question` 的应答，从问的名字出发沿 CNAME 链走到末端。A/AAAA（[`decode_answer`]）和
/// HTTPS（[`decode_https`]）都用它，规则只有这一份。
///
/// 报文本身不对时返回 [`io::ErrorKind::InvalidData`]（UDP 上丢掉它接着等，连接不再用）：
/// - 不是应答、opcode 不是标准查询、问题不是 `question`；
/// - 整个报文读不下去：每条记录的边界、CNAME 和授权部分 SOA 的数据、附加部分的 OPT（见 [`additional`]）。
///
/// 服务器明确回答了、只是用不了时是别的错误（UDP 上马上失败，连接照样还回池里）：
/// - 截断（TC），NOERROR、NXDOMAIN 以外的错误码（连 OPT 里的扩展错误码一起看）；
/// - CNAME 链超过 [`MAX_CNAME_HOPS`] 跳（绕成环的也算），同一个名字有两个指向不同的 CNAME（RFC 2181 10.1）。
///   报文本身没毛病，是服务器（或者域名的主人）这样回答的：当成坏包的话，UDP 上要白等到超时，
///   每查一个这样的名字还要拆一条连接，谁都能发布这样的域名。
///
/// 完全一样的重复 CNAME 当一条（RFC 2181 5），TTL 取小的。记录的先后顺序不要求；
/// 有 CNAME 的名字不该再有别的记录（RFC 1034 3.6.2），有也不认。
fn chain<'a>(buf: &'a [u8], question: &Question) -> io::Result<Chain<'a>> {
    let mut r = Reader { buf, pos: 0 };
    let header = r.header()?;
    if header.flags & FLAG_RESPONSE == 0 {
        return Err(invalid("不是应答报文"));
    }
    if header.flags & FLAG_OPCODE != 0 {
        return Err(invalid("应答的 opcode 不对"));
    }
    if r.question(header.questions)? != *question {
        return Err(invalid(format!("应答对应的问题不是 {}", question.domain())));
    }
    if header.flags & FLAG_TRUNCATED != 0 {
        // 不是 InvalidData：服务器明确回答了，只是放不下，要马上报出来，不能当成坏包接着等到超时。
        // UDP 上游的截断在传输层就换 TCP 重查了，到这里的是 TCP、DoT、DoH 也放不下的
        return Err(io::Error::other("应答被截断"));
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
            let minimum = sanitize_ttl(r.soa_minimum(&record)?);
            soas.push((record.owner, record.ttl.min(minimum)));
        }
    }
    let extended = r
        .additional(header.additionals)?
        .opt
        .map_or(0, |opt| (opt.flags >> 24) as u16);
    let nxdomain = match (extended << 4) | (header.flags & 0x000f) {
        0 => false,
        // NXDOMAIN：域名不存在。不算错误，只是没有记录
        3 => true,
        RCODE_BADVERS => {
            return Err(io::Error::other("服务器不支持这个 EDNS 版本（错误码 16）"));
        }
        code => return Err(io::Error::other(format!("服务器返回错误码 {code}"))),
    };
    let mut cnames: Vec<(Name, &Record)> = Vec::new();
    for record in &answers {
        if record.class != CLASS_IN || record.rtype != TYPE_CNAME {
            continue;
        }
        let target = r.cname(record)?;
        match cnames.iter_mut().find(|(_, c)| c.owner == record.owner) {
            None => cnames.push((target, record)),
            Some((same, kept)) if *same == target => {
                if record.ttl < kept.ttl {
                    *kept = record;
                }
            }
            Some(_) => {
                return Err(io::Error::other("应答里同一个名字有多个指向不同的 CNAME"));
            }
        }
    }
    let mut name = &question.name;
    let mut alias_ttl = u32::MAX;
    let mut hops = 0;
    while let Some((target, record)) = cnames.iter().find(|(_, c)| c.owner == *name) {
        hops += 1;
        if hops > MAX_CNAME_HOPS {
            return Err(io::Error::other(format!(
                "应答里的 CNAME 链超过 {MAX_CNAME_HOPS} 跳，或者绕成了环"
            )));
        }
        alias_ttl = alias_ttl.min(record.ttl);
        name = target;
    }
    let name = name.clone();
    let records = if nxdomain {
        Vec::new()
    } else {
        answers
            .into_iter()
            .filter(|r| r.class == CLASS_IN && r.rtype == question.qtype && r.owner == name)
            .collect()
    };
    let negative_ttl = soas
        .into_iter()
        .find(|(owner, _)| name.is_under(owner))
        .map(|(_, ttl)| ttl.min(alias_ttl));
    Ok(Chain {
        name,
        records,
        alias_ttl,
        negative_ttl,
    })
}

/// 应答在 HTTP 缓存里放了 `age` 秒（DoH 应答的 `Age` 头，RFC 8484 5.1）：每条记录的 TTL 原地减去它，不低于 0。
/// - OPT 不动（它的 TTL 字段是扩展错误码、版本、DO）；最高位为 1 的 TTL 按 0 算（[`sanitize_ttl`]）。
/// - 授权部分的 SOA 的 TTL 先取它和 MINIMUM 中小的再减（否定应答能缓存多久是两者中小的，RFC 2308 5），MINIMUM 不改。
/// - 截断的应答（后面可能是半条记录）、签过名（TSIG、SIG(0)）的不改：交给客户端的截断应答反正要重建，
///   改了签名就不对了。
pub fn age(buf: &mut [u8], age: u32) -> io::Result<()> {
    if truncated_flag(buf) || additional(buf)?.signed {
        return Ok(());
    }
    let mut fields = Vec::new();
    {
        let mut r = Reader { buf, pos: 0 };
        let header = r.header()?;
        for _ in 0..header.questions {
            r.name()?;
            r.take(4)?;
        }
        let answers = u32::from(header.answers);
        let authorities = answers + u32::from(header.authorities);
        for i in 0..authorities + u32::from(header.additionals) {
            let record = r.record()?;
            if record.rtype == TYPE_OPT {
                continue;
            }
            let mut ttl = record.ttl;
            // 授权部分的 SOA 决定否定应答能缓存多久；回答部分的 SOA（直接查 SOA）就是普通记录
            if (answers..authorities).contains(&i)
                && record.rtype == TYPE_SOA
                && record.class == CLASS_IN
            {
                ttl = ttl.min(sanitize_ttl(r.soa_minimum(&record)?));
            }
            // TTL 字段在数据长度（2 字节）前面
            fields.push((record.data_pos - 6, ttl.saturating_sub(age)));
        }
    }
    for (pos, ttl) in fields {
        buf[pos..pos + 4].copy_from_slice(&ttl.to_be_bytes());
    }
    Ok(())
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

/// 没有解释的一条记录，见 [`Reader::raw_record`]。
struct RawRecord<'a> {
    /// 名字是不是根。
    root: bool,
    rtype: u16,
    /// OPT 里是 UDP 报文上限。
    class: u16,
    /// TTL 字段原样（OPT 里是扩展错误码、版本、DO）。
    flags: u32,
    data: io::Result<&'a [u8]>,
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

    /// 读一条记录，不解释。数据截断时前面几项照样返回（OPT 的 TTL 字段里有 EDNS 版本和 DO）。
    fn raw_record(&mut self) -> io::Result<RawRecord<'a>> {
        let root = self.name()? == Name(vec![0]);
        let rtype = self.u16()?;
        let class = self.u16()?;
        let flags = self.u32()?;
        let len = self.u16()?;
        Ok(RawRecord {
            root,
            rtype,
            class,
            flags,
            data: self.take(len.into()),
        })
    }

    /// 从当前位置读附加部分的 `count` 条记录，见 [`additional`]。
    fn additional(&mut self, count: u16) -> io::Result<Additional<'a>> {
        let mut result = Additional {
            opt: None,
            signed: false,
            editable: true,
        };
        for _ in 0..count {
            let start = self.pos;
            let record = self.raw_record()?;
            let data = record.data?;
            // OPT 之后还有记录：改 OPT 会挪动它们
            result.editable &= result.opt.is_none();
            match record.rtype {
                TYPE_OPT => {
                    if result.opt.is_some() || !record.root || !options_fit(data) {
                        return Err(invalid(
                            "OPT 记录不对（不是根名字、不止一个，或者选项的长度不对）",
                        ));
                    }
                    result.opt = Some(Opt {
                        start,
                        end: self.pos,
                        class: record.class,
                        flags: record.flags,
                        data,
                    });
                }
                TYPE_TSIG | TYPE_SIG => result.signed = true,
                _ => {}
            }
        }
        result.editable &= self.pos == self.buf.len();
        Ok(result)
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
/// 发给加密的上游时 `edns` 是 [`Edns::Padded`]。
pub fn encode_https_query(
    id: u16,
    domain: &str,
    edns: Edns,
    ecs: Option<&ClientSubnet>,
) -> io::Result<Vec<u8>> {
    encode_question(id, domain, TYPE_HTTPS, edns, ecs)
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
/// SvcParam：alpn、no-default-alpn、ipv4hint、ipv6hint。
const SVC_ALPN: u16 = 1;
const SVC_NO_DEFAULT_ALPN: u16 = 2;
const SVC_IPV4HINT: u16 = 4;
const SVC_IPV6HINT: u16 = 6;

/// 从 HTTPS 记录的应答里取 ECH 配置（docs/design/tls.md 3.1）。`domain` 是查的名字，`port` 是要连的端口，
/// `alpn`：节点 TLS 里发的 ALPN（空 = 不发），记录要能在 TCP 上和它对上。
///
/// - 应答最长 4 KiB；别的校验和 A/AAAA 同一套（[`chain`]）：只看 CNAME 链末端名字的记录；
/// - 有 AliasMode（优先级 0）的记录就整组不用（报错，第一版不跟别名）；
/// - ServiceMode 的记录要和我们要连的端点相容：目标名是 `.` 或者就是这个名字、port 对得上、
///   mandatory 里的 key 都认识且都在、TCP 上支持的 ALPN 和节点的对得上；ech 的外形对、不超过 4 KiB；
/// - 能用的按优先级（数值小的在前）返回全部，不把几条拼起来。由调用方挑第一个 TLS 库认的。
pub fn decode_https(buf: &[u8], domain: &str, port: u16, alpn: &[&[u8]]) -> io::Result<EchAnswer> {
    // 传输层已经核对过 ID 和问题，这里的就是上游的回答：太大是明确的失败，不当坏包
    if buf.len() > MAX_HTTPS_RESPONSE {
        return Err(io::Error::other(format!(
            "HTTPS 记录的应答太大（{} 字节）",
            buf.len()
        )));
    }
    let question = Question {
        name: Name::encode(domain)?,
        qtype: TYPE_HTTPS,
        qclass: CLASS_IN,
    };
    let chain = chain(buf, &question)?;
    if chain.records.is_empty() {
        return Ok(EchAnswer {
            candidates: Vec::new(),
            ttl: chain.negative_ttl,
        });
    }
    let mut candidates = Vec::new();
    let mut ttl = chain.alias_ttl;
    for record in &chain.records {
        match service_ech(record.data, &chain.name, port, alpn)? {
            Service::Alias => {
                return Err(io::Error::other(
                    "HTTPS 记录是 AliasMode（指向别的名字），暂不支持",
                ));
            }
            Service::Unusable => {}
            Service::Ech(priority, ech) => candidates.push((priority, ech.to_vec())),
        }
        ttl = ttl.min(record.ttl);
    }
    candidates.sort_by_key(|(priority, _)| *priority);
    Ok(EchAnswer {
        candidates: candidates.into_iter().map(|(_, ech)| ech).collect(),
        ttl: Some(ttl),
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
mod tests;
