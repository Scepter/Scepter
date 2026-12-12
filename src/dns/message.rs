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

        // 自己指向自己：成环，不能当成"没有记录"去缓存。报文本身没毛病，不当坏包
        let mut resp = response(1, 0);
        resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 12]);
        let e = decode_response(&resp, "a.bc", RecordType::A).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::Other);
    }

    /// 一条 IN 类的记录，名字不压缩。
    fn rr(owner: &str, rtype: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
        let mut out = Name::encode(owner).unwrap().0;
        out.extend_from_slice(&rtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn cname(owner: &str, target: &str, ttl: u32) -> Vec<u8> {
        rr(owner, TYPE_CNAME, ttl, &Name::encode(target).unwrap().0)
    }

    /// `a.bc` 的 A 查询的应答，回答部分是 `answers`，授权部分是 `authorities`。
    fn reply_with(answers: &[Vec<u8>], authorities: &[Vec<u8>]) -> Vec<u8> {
        let mut resp = response(answers.len() as u8, authorities.len() as u8);
        for record in answers.iter().chain(authorities) {
            resp.extend_from_slice(record);
        }
        resp
    }

    /// A/AAAA 和 HTTPS 共用的链规则（见 chain）。
    #[test]
    fn chain_rules() {
        let a = |ip: [u8; 4], name: &str| rr(name, 1, 60, &ip);
        let decode = |resp: &[u8]| decode_response(resp, "a.bc", RecordType::A);
        let kind = |resp: &[u8]| decode(resp).err().map(|e| e.kind());

        // 同一个名字两个指向不同的 CNAME：用不了，但这是服务器的回答，不是坏包；完全一样的重复当一条，TTL 取小的
        let two = reply_with(
            &[
                cname("a.bc", "x.bc", 30),
                cname("a.bc", "y.bc", 30),
                a([1, 2, 3, 4], "x.bc"),
            ],
            &[],
        );
        assert_eq!(kind(&two), Some(io::ErrorKind::Other));
        let same = reply_with(
            &[
                cname("a.bc", "x.bc", 30),
                cname("a.bc", "x.bc", 10),
                a([1, 2, 3, 4], "x.bc"),
            ],
            &[],
        );
        let answer = decode(&same).unwrap();
        assert_eq!((answer.ips.len(), answer.ttl), (1, Some(10)));

        // 最多 16 跳，再长的同样是用不了的回答
        let hops = |n: usize| {
            let names: Vec<String> = (0..=n)
                .map(|i| {
                    if i == 0 {
                        "a.bc".into()
                    } else {
                        format!("c{i}.bc")
                    }
                })
                .collect();
            let mut records: Vec<_> = names.windows(2).map(|w| cname(&w[0], &w[1], 60)).collect();
            records.push(a([1, 2, 3, 4], &names[n]));
            reply_with(&records, &[])
        };
        assert_eq!(decode(&hops(16)).unwrap().ips.len(), 1);
        assert_eq!(kind(&hops(17)), Some(io::ErrorKind::Other));

        // NXDOMAIN：名字不存在，带着地址也不认
        let mut nx = reply_with(&[a([1, 2, 3, 4], "a.bc")], &[]);
        nx[3] |= 3;
        assert!(decode(&nx).unwrap().ips.is_empty());

        // opcode 不对：坏包
        let mut status = reply_with(&[a([1, 2, 3, 4], "a.bc")], &[]);
        status[2] |= 2 << 3;
        assert_eq!(kind(&status), Some(io::ErrorKind::InvalidData));

        // 有地址时授权部分也要读得下去（SOA 的数据少一个字段）
        let mut soa = Name::encode("bc").unwrap().0;
        soa.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4]);
        let broken = reply_with(&[a([1, 2, 3, 4], "a.bc")], &[rr("bc", TYPE_SOA, 60, &soa)]);
        assert_eq!(kind(&broken), Some(io::ErrorKind::InvalidData));

        // HTTPS 走同一条链：记录在别名的末端
        let ech: &[u8] = &[0, 5, 0xfe, 0x0d, 0, 1, 0xaa];
        let mut data = vec![0, 1, 0];
        data.extend_from_slice(&[0, 5, 0, ech.len() as u8]);
        data.extend_from_slice(ech);
        let mut resp = https_response(&[cname("a.bc", "x.bc", 20)], 0);
        resp[7] = 2;
        resp.extend_from_slice(&rr("x.bc", TYPE_HTTPS, 300, &data));
        let got = decode_https(&resp, "a.bc", 443, WS).unwrap();
        assert_eq!((got.candidates, got.ttl), (vec![ech.to_vec()], Some(20)));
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
        let q = encode_https_query(0x1234, "a.bc", Edns::Plain, None).unwrap();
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

    /// 把查询改成应答：置上 QR，后面接 `rest`（回答等），各部分的个数由调用方改。
    fn reply_to(query: &[u8]) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] |= 0x80;
        r
    }

    #[test]
    fn header_check() {
        let q = encode_query(0x1234, "a.bc", RecordType::A).unwrap();
        assert!(!check_header(&q, &reply_to(&q)).unwrap());
        // 问题不分大小写
        let upper = encode_query(0x1234, "A.BC", RecordType::A).unwrap();
        assert!(check_header(&q, &reply_to(&upper)).is_ok());
        // ID、问题、操作码不对；不是应答
        let mut wrong = reply_to(&q);
        wrong[1] = 0;
        assert_eq!(
            check_header(&q, &wrong).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let other = reply_to(&encode_query(0x1234, "a.bc", RecordType::Aaaa).unwrap());
        assert!(check_header(&q, &other).is_err());
        let mut opcode = reply_to(&q);
        opcode[2] |= 0x20;
        opcode[2] |= 0x02;
        assert!(check_header(&q, &opcode).is_err(), "错操作码的 TC 不算");
        assert!(check_header(&q, &q).is_err());
        // 截断的应答：问题对了就算，后面的记录可以是半截的
        let mut tc = reply_to(&q);
        tc[2] |= 0x02;
        tc[7] = 3;
        tc.extend_from_slice(&[0xc0, 0x0c, 0, 1]);
        assert!(check_header(&q, &tc).unwrap());
        assert!(truncated_flag(&tc));
        assert!(!truncated_flag(&q));
    }

    #[test]
    fn padding() {
        for domain in [
            "a.bc",
            "a-much-longer-name.example.com",
            &"x.".repeat(60)[..119],
        ] {
            let q = encode_question(1, domain, 1, Edns::Padded, None).unwrap();
            assert_eq!(q.len() % PAD_BLOCK, 0, "{domain}");
            let inspected = inspect(&q).unwrap();
            assert!(inspected.acceptable());
            assert_eq!(inspected.udp_limit(), 1232);
            assert_eq!(decode_query(&q).unwrap().domain(), domain);
        }
        let ecs = ClientSubnet::new("1.2.3.4/24".parse().unwrap());
        let q = encode_question(1, "a.bc", 1, Edns::Padded, Some(&ecs)).unwrap();
        assert_eq!(q.len() % PAD_BLOCK, 0);
        assert!(inspect(&q).unwrap().acceptable());
        // 明文：没有 OPT；有 ECS 时带 OPT，不 padding
        assert_eq!(
            encode_question(1, "a.bc", 1, Edns::None, None).unwrap()[11],
            0
        );
        let q = encode_question(1, "a.bc", 1, Edns::None, Some(&ecs)).unwrap();
        assert_eq!(q[11], 1);
        assert!(q.ends_with(&[0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3]));
    }

    #[test]
    fn client_subnet_encoding() {
        let ecs = |net: &str| ClientSubnet::new(net.parse().unwrap()).0;
        // 前缀以外的位清零，地址只留前缀那么多字节
        assert_eq!(ecs("1.2.3.4/24"), [0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3]);
        assert_eq!(ecs("1.2.255.4/23"), [0, 8, 0, 7, 0, 1, 23, 0, 1, 2, 254]);
        assert_eq!(ecs("0.0.0.0/0"), [0, 8, 0, 4, 0, 1, 0, 0]);
        assert_eq!(
            ecs("2001:db8:aaaa:bbff::/56"),
            [
                0, 8, 0, 11, 0, 2, 56, 0, 0x20, 0x01, 0x0d, 0xb8, 0xaa, 0xaa, 0xbb
            ]
        );
    }

    /// 加了 OPT 的查询（ECS 之前的部分是 `q`）：根名字、类型、`class`、TTL、数据。
    fn with_opt_record(q: &[u8], class: u16, flags: u32, data: &[u8]) -> Vec<u8> {
        let mut out = q.to_vec();
        out[11] += 1;
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&class.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    const MAX: usize = 65535;

    #[test]
    fn add_client_subnet() {
        let ecs = ClientSubnet::new("1.2.3.0/24".parse().unwrap());
        let q = encode_query(1, "a.bc", RecordType::A).unwrap();
        // 没有 OPT：加一个，OPT 也是我们加的
        assert_eq!(plan_client_subnet(&q, &ecs, MAX), Some(true));
        let out = with_client_subnet(&q, &ecs, MAX).unwrap();
        assert_eq!(out, with_opt_record(&q, EDNS_UDP_SIZE, 0, &ecs.0));
        assert!(inspect(&out).unwrap().acceptable());
        assert_eq!(client_subnet_of(&out).unwrap(), ecs.value());
        // 有 OPT、没有 ECS：保留别的选项、DO、UDP 大小，加在后面
        let cookie = [0, 10, 0, 4, 9, 9, 9, 9];
        let opt = with_opt_record(&q, 512, 0x8000, &cookie);
        assert_eq!(plan_client_subnet(&opt, &ecs, MAX), Some(false));
        assert_eq!(
            with_client_subnet(&opt, &ecs, MAX).unwrap(),
            with_opt_record(&q, 512, 0x8000, &[&cookie[..], &ecs.0].concat())
        );
        // 客户端自己带了 ECS（包括 /0）：不改
        let own = with_opt_record(&q, 512, 0, &[0, 8, 0, 4, 0, 1, 0, 0]);
        assert_eq!(plan_client_subnet(&own, &ecs, MAX), None);
        assert_eq!(client_subnet_of(&own).unwrap(), [0, 1, 0, 0]);
        // 签过名的（有没有 OPT 都一样）、OPT 后面还有记录的：不改
        let mut tsig = q.clone();
        tsig[11] = 1;
        tsig.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
        assert!(signed(&tsig));
        assert!(!signed(&q));
        assert_eq!(plan_client_subnet(&tsig, &ecs, MAX), None);
        let mut after = opt.clone();
        after[11] = 2;
        after.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(plan_client_subnet(&after, &ecs, MAX), None);
        // OPT 不对：不改，让上游报错
        let bad = with_opt_record(&q, 512, 0, &[0, 10, 0, 9, 1]);
        assert_eq!(plan_client_subnet(&bad, &ecs, MAX), None);
        // 加上以后超过上限：不改（UDP 的上限更小）
        let room = q.len() + 11 + ecs.0.len();
        assert_eq!(plan_client_subnet(&q, &ecs, room), Some(true));
        assert_eq!(plan_client_subnet(&q, &ecs, room - 1), None);
        assert!(with_client_subnet(&q, &ecs, room - 1).is_none());
    }

    #[test]
    fn client_subnet_echo() {
        let ecs = ClientSubnet::new("1.2.3.0/24".parse().unwrap());
        let sent = ecs.value();
        let q = encode_query(1, "a.bc", RecordType::A).unwrap();
        let r = reply_to(&q);
        // 没有 OPT、OPT 里没有 ECS：可以
        check_client_subnet(&r, sent).unwrap();
        check_client_subnet(&with_opt_record(&r, 512, 0, &[]), sent).unwrap();
        // 回显一样（SCOPE 不管）
        let same = [0, 8, 0, 7, 0, 1, 24, 16, 1, 2, 3];
        check_client_subnet(&with_opt_record(&r, 512, 0, &same), sent).unwrap();
        // 别的子网、别的前缀长度
        for other in [
            [0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 4],
            [0, 8, 0, 7, 0, 1, 23, 0, 1, 2, 2],
        ] {
            let e = check_client_subnet(&with_opt_record(&r, 512, 0, &other), sent).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        }
        // OPT 不对也是坏包
        let dup = with_opt_record(&with_opt_record(&r, 512, 0, &[]), 512, 0, &[]);
        assert!(check_client_subnet(&dup, sent).is_err());
        // 截断的不看（后面是半条记录）
        let mut tc = reply_to(&q);
        tc[2] |= 0x02;
        tc[7] = 1;
        tc.extend_from_slice(&[0xc0, 0x0c, 0, 1]);
        check_client_subnet(&tc, sent).unwrap();
    }

    #[test]
    fn strip_added_client_subnet() {
        let q = encode_query(1, "a.bc", RecordType::A).unwrap();
        let r = reply_to(&q);
        let cookie = [0, 10, 0, 4, 9, 9, 9, 9];
        let echo = [0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3];
        let echoed = with_opt_record(&r, 1232, 0, &[&cookie[..], &echo].concat());
        // 客户端有 OPT：只去掉 ECS
        assert_eq!(
            strip_client_subnet(echoed.clone(), false).unwrap(),
            with_opt_record(&r, 1232, 0, &cookie)
        );
        // OPT 也是我们加的：整个去掉
        assert_eq!(strip_client_subnet(echoed.clone(), true).unwrap(), r);
        // 没有 OPT（上游不支持 EDNS）：不用改
        assert_eq!(strip_client_subnet(r.clone(), true).unwrap(), r);
        // 带着扩展错误码时留着 OPT
        let bad_version = with_opt_record(&r, 1232, 1 << 24, &[0, 8, 0, 4, 0, 1, 0, 0]);
        assert_eq!(
            strip_client_subnet(bad_version, true).unwrap(),
            with_opt_record(&r, 1232, 1 << 24, &[])
        );
        // 签过名的、OPT 不是最后一条的：去不掉
        let mut signed = echoed.clone();
        signed[11] += 1;
        signed.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
        assert!(strip_client_subnet(signed, true).is_none());
        let mut after = echoed.clone();
        after[11] += 1;
        after.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert!(strip_client_subnet(after, true).is_none());
        // 上游没回显 ECS、OPT 是客户端自己的：OPT 不在最后也照样交出去
        let mut ignored = with_opt_record(&r, 1232, 0, &cookie);
        ignored[11] += 1;
        ignored.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            strip_client_subnet(ignored.clone(), false).unwrap(),
            ignored
        );
        // 上游没回显 ECS、OPT 是我们加的但去不掉（不在最后、签过名）：没有子网会泄露，多带着 OPT 交出去，不换成 SERVFAIL
        assert_eq!(strip_client_subnet(ignored.clone(), true).unwrap(), ignored);
        let mut signed = with_opt_record(&r, 1232, 0, &[]);
        signed[11] += 1;
        signed.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
        assert_eq!(strip_client_subnet(signed.clone(), true).unwrap(), signed);
    }

    #[test]
    fn forwarded_response_must_parse() {
        let q = encode_query(1, "a.bc", RecordType::A).unwrap();
        let question = decode_query(&q).unwrap();
        let mut r = reply_to(&q);
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        check_response(&r, &question).unwrap();
        // 最后一条记录的长度超出报文
        let mut bad = r.clone();
        let n = bad.len();
        bad[n - 5] = 9;
        let e = check_response(&bad, &question).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // 截断的可以是半条（交出去前会重建）
        bad[2] |= 0x02;
        check_response(&bad, &question).unwrap();
    }

    #[test]
    fn age_subtracts_ttls() {
        let q = encode_query(1, "a.bc", RecordType::A).unwrap();
        let mut r = reply_to(&q);
        r[7] = 2;
        r[11] = 1;
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 100, 0, 4, 1, 2, 3, 4]);
        // 最高位为 1 的 TTL 按 0 算
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0x80, 0, 0, 0, 0, 4, 1, 2, 3, 5]);
        // OPT 的 TTL 字段是扩展错误码、版本、DO，不动
        r.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0x80, 0, 0, 0]);
        let mut aged = r.clone();
        age(&mut aged, 30).unwrap();
        let answer = decode_response(&aged, "a.bc", RecordType::A).unwrap();
        assert_eq!(answer.ttl, Some(0));
        let end = q.len();
        assert_eq!(&aged[end + 6..end + 10], &70u32.to_be_bytes());
        assert_eq!(&aged[end + 22..end + 26], &0u32.to_be_bytes());
        assert_eq!(&aged[aged.len() - 6..aged.len() - 2], &[0, 0, 0x80, 0]);
        age(&mut aged, u32::MAX).unwrap();
        assert_eq!(&aged[end + 6..end + 10], &0u32.to_be_bytes());
        // 读不下去的报文报错，不改
        let mut cut = r[..r.len() - 3].to_vec();
        assert!(age(&mut cut, 1).is_err());
        // 截断的不改（后面可能是半条记录）
        let mut tc = cut.clone();
        tc[2] |= 0x02;
        let before = tc.clone();
        age(&mut tc, 1).unwrap();
        assert_eq!(tc, before);

        // 否定应答：SOA 的 TTL 300、MINIMUM 30，在缓存里放了 40 秒，剩 0
        let mut neg = reply_to(&q);
        neg[9] = 1;
        neg.extend_from_slice(&[0xc0, 0x0e, 0, 6, 0, 1, 0, 0, 1, 44, 0, 22, 0, 0]);
        neg.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 30]);
        age(&mut neg, 40).unwrap();
        assert_eq!(
            decode_response(&neg, "a.bc", RecordType::A).unwrap().ttl,
            Some(0)
        );
        let mut neg2 = neg.clone();
        let end = q.len();
        neg2[end + 6..end + 10].copy_from_slice(&300u32.to_be_bytes());
        age(&mut neg2, 10).unwrap();
        assert_eq!(
            decode_response(&neg2, "a.bc", RecordType::A).unwrap().ttl,
            Some(20)
        );

        // 直接查 SOA：回答部分的 SOA 是普通记录，TTL 3600 减 10 是 3590，不取 MINIMUM
        let soa_q = encode_question(1, "a.bc", TYPE_SOA, Edns::None, None).unwrap();
        let mut soa = reply_to(&soa_q);
        soa[7] = 1;
        soa.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0x0e, 0x10, 0, 22, 0, 0]);
        soa.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
        age(&mut soa, 10).unwrap();
        let end = soa_q.len();
        assert_eq!(&soa[end + 6..end + 10], &3590u32.to_be_bytes());
    }

    #[test]
    fn extended_rcode_is_error() {
        let q = encode_question(1, "a.bc", 1, Edns::Plain, None).unwrap();
        let mut r = reply_to(&q);
        assert!(
            decode_response(&r, "a.bc", RecordType::A)
                .unwrap()
                .ips
                .is_empty()
        );
        // BADVERS：扩展错误码 1（高 8 位），头里的 0
        let opt = r.len() - 11;
        r[opt + 5] = 1;
        let Err(e) = decode_response(&r, "a.bc", RecordType::A) else {
            panic!("应该报错")
        };
        assert!(e.to_string().contains("16"), "{e}");
        assert_ne!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn truncated_answer() {
        let mut q = encode_query(0x0909, "A.bc", RecordType::A).unwrap();
        let tc = truncated(&q, &inspect(&q).unwrap(), &[]);
        assert_eq!(&tc[..2], &[9, 9]);
        assert!(truncated_flag(&tc));
        assert_eq!(&tc[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&tc[12..], &q[12..], "问题原样（保留大小写）");
        // 带 OPT 的查询：TC 应答也带 OPT，UDP 上限按 OPT 声明的
        q[11] = 1;
        q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        let inspected = inspect(&q).unwrap();
        assert_eq!(inspected.udp_limit(), 4096);
        assert_eq!(truncated(&q, &inspected, &[])[11], 1);
        // 错误码照抄上游的（NXDOMAIN）
        let mut upstream = reply_to(&q);
        upstream[3] |= 3;
        assert_eq!(truncated(&q, &inspected, &upstream)[3] & 0x0f, 3);
        // 声明小于 512 的按 512
        let n = q.len();
        q[n - 8] = 1;
        assert_eq!(inspect(&q).unwrap().udp_limit(), 512);
    }
}
