//! Control API 用的 HTTP/1.1：读一个请求，写一个响应，分块输出（事件流）。设计见 docs/design/control-api.md 第 2、7 节。
//!
//! 服务端这一侧 HTTP/1.1 要求的都做：origin-form 和 absolute-form 的请求目标、`Content-Length` 或分块的请求体、
//! keep-alive 和管道化、`Expect: 100-continue`、HEAD。不做的明确拒绝：HTTP/1.0、升级、`chunked` 以外的传输编码。
//! 请求体一定读完才交出去；任何一步不合法都回一个状态然后关连接（后面的字节已经对不齐）。每一步都有上限，上限是这里的常数。

use std::io;
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 请求行加请求头最长多少字节。
pub(super) const HEAD_LIMIT: usize = 8 << 10;
/// 最多几个请求头。
const HEADERS_LIMIT: usize = 64;
/// 请求体最长多少字节。
pub(super) const BODY_LIMIT: usize = 64 << 10;
/// 分块请求体里一行（块的长度、trailer）最长多少字节。
const LINE_LIMIT: usize = 1 << 10;
/// 一次从 socket 最多读多少。
const READ_CHUNK: usize = 4 << 10;

/// 接口的连接：TCP 或者 Unix socket。
pub(super) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Method {
    Get,
    /// 同 GET，响应不带正文。
    Head,
    Put,
    Post,
    Delete,
    Options,
    /// 别的方法：路由时回 405。
    Other,
}

#[derive(Debug)]
pub(super) struct Request {
    pub method: Method,
    /// 路径按 `/` 分开、解过百分号编码的各段（`/v1/groups/a%2Fb` 是 `["v1", "groups", "a/b"]`）。
    pub path: Vec<String>,
    /// 查询参数，解过编码，按出现的顺序。
    pub query: Vec<(String, String)>,
    /// 头的名字都是小写。
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// 回完这个请求就关连接（客户端要求的）。
    pub close: bool,
}

impl Request {
    /// 头的值（名字用小写）。出现多次时是第一个。
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// 查询参数的值。出现多次时是第一个。
    pub fn param(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// 读请求没读成。
#[derive(Debug)]
pub(super) enum ReadError {
    /// 对端关了、读错了、超时了：不回复，直接关连接。
    Closed,
    /// 请求不合法：回这个状态，然后关连接（后面的字节已经没法对齐）。
    Bad(u16, String),
}

impl From<io::Error> for ReadError {
    fn from(_: io::Error) -> Self {
        ReadError::Closed
    }
}

fn bad(status: u16, detail: impl Into<String>) -> ReadError {
    ReadError::Bad(status, detail.into())
}

pub(super) struct Conn {
    io: Box<dyn Io>,
    /// 正在回的请求是 HEAD：响应只写头。
    head: bool,
    /// 读到、还没用掉的字节：没读完的请求，或者客户端接着发来的下一个请求。
    buf: BytesMut,
}

/// 请求头解析出来、还要从 `buf` 里拿请求体的部分。
struct Head {
    request: Request,
    /// 请求行加请求头的长度。
    len: usize,
    body: Body,
    expect_continue: bool,
}

/// 请求体怎么分帧。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Body {
    Length(usize),
    Chunked,
}

impl Conn {
    pub fn new(io: Box<dyn Io>) -> Self {
        Conn {
            io,
            head: false,
            buf: BytesMut::new(),
        }
    }

    /// 读一个请求。等第一个字节最多 `idle`（keep-alive 的空闲），之后整个请求最多 `total`。
    pub async fn read_request(
        &mut self,
        idle: Duration,
        total: Duration,
    ) -> Result<Request, ReadError> {
        if self.buf.is_empty() {
            match tokio::time::timeout(idle, self.fill(HEAD_LIMIT)).await {
                Ok(Ok(true)) => {}
                _ => return Err(ReadError::Closed),
            }
        }
        match tokio::time::timeout(total, self.read_rest()).await {
            Ok(result) => result,
            Err(_) => Err(ReadError::Closed),
        }
    }

    /// 再读一些进 `buf`，`buf` 不超过 `limit`。对端关了返回 false。
    async fn fill(&mut self, limit: usize) -> io::Result<bool> {
        let room = limit.saturating_sub(self.buf.len()).min(READ_CHUNK);
        if room == 0 {
            return Ok(true);
        }
        self.buf.reserve(room);
        let n = (&mut self.io)
            .take(room as u64)
            .read_buf(&mut self.buf)
            .await?;
        Ok(n > 0)
    }

    async fn read_rest(&mut self) -> Result<Request, ReadError> {
        let head = loop {
            if let Some(head) = parse_head(&self.buf)? {
                break head;
            }
            if self.buf.len() >= HEAD_LIMIT {
                return Err(bad(431, "请求头太长"));
            }
            if !self.fill(HEAD_LIMIT).await? {
                return Err(ReadError::Closed);
            }
        };
        self.buf.advance(head.len);
        self.head = head.request.method == Method::Head;
        let waiting = match head.body {
            Body::Length(length) => length > self.buf.len(),
            Body::Chunked => true,
        };
        if head.expect_continue && waiting {
            self.io.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }
        let mut request = head.request;
        request.body = match head.body {
            Body::Length(length) => {
                while self.buf.len() < length {
                    if !self.fill(length).await? {
                        return Err(ReadError::Closed);
                    }
                }
                self.buf.split_to(length).to_vec()
            }
            Body::Chunked => self.read_chunked().await?,
        };
        Ok(request)
    }

    /// 读分块的请求体（RFC 9112 7.1）：块的扩展和 trailer 读掉、不用。合起来不超过 [`BODY_LIMIT`]。
    async fn read_chunked(&mut self) -> Result<Vec<u8>, ReadError> {
        let mut body = Vec::new();
        loop {
            let line = self.read_line().await?;
            let size = line.split(';').next().unwrap_or_default().trim();
            if size.is_empty() || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(bad(400, "分块的长度不对"));
            }
            // 太长的十六进制数解析不了，也一定超过上限
            let size = usize::from_str_radix(size, 16).unwrap_or(usize::MAX);
            if size == 0 {
                break;
            }
            if size > BODY_LIMIT - body.len() {
                return Err(bad(413, format!("请求体最长 {BODY_LIMIT} 字节")));
            }
            while self.buf.len() < size + 2 {
                if !self.fill(size + 2).await? {
                    return Err(ReadError::Closed);
                }
            }
            body.extend_from_slice(&self.buf.split_to(size));
            if &self.buf.split_to(2)[..] != b"\r\n" {
                return Err(bad(400, "分块后面要跟 CRLF"));
            }
        }
        // trailer：一直到空行。条数有上限，不让客户端没完没了地发
        for _ in 0..HEADERS_LIMIT {
            if self.read_line().await?.is_empty() {
                return Ok(body);
            }
        }
        Err(bad(431, "trailer 太多"))
    }

    /// 从 `buf` 里取一行（不含 CRLF），最长 [`LINE_LIMIT`]。
    async fn read_line(&mut self) -> Result<String, ReadError> {
        loop {
            // 只在上限里找：一次读进来的字节多（后面的块也在缓冲里）时，超长的行也要拒绝
            let window = &self.buf[..self.buf.len().min(LINE_LIMIT)];
            if let Some(end) = window.windows(2).position(|w| w == b"\r\n") {
                let line = self.buf.split_to(end);
                self.buf.advance(2);
                return String::from_utf8(line.to_vec())
                    .map_err(|_| bad(400, "请求体的分块格式不对"));
            }
            if self.buf.len() >= LINE_LIMIT {
                return Err(bad(400, "请求体的分块格式不对"));
            }
            if !self.fill(LINE_LIMIT).await? {
                return Err(ReadError::Closed);
            }
        }
    }

    /// 写一个完整的响应。HEAD 请求的响应只写头（`Content-Length` 照 GET 的写）；204 没有正文，也不写长度。
    pub async fn respond(&mut self, response: &Response, close: bool) -> io::Result<()> {
        let mut out = Vec::with_capacity(256 + response.body.len());
        write_head(&mut out, response.status, &response.headers);
        if close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        if response.status == 204 {
            debug_assert!(response.body.is_empty());
            out.extend_from_slice(b"\r\n");
        } else {
            out.extend_from_slice(
                format!("Content-Length: {}\r\n\r\n", response.body.len()).as_bytes(),
            );
            if !self.head {
                out.extend_from_slice(&response.body);
            }
        }
        self.io.write_all(&out).await?;
        self.io.flush().await
    }

    /// 开始分块输出：之后用 [`chunk`](Self::chunk) 一块一块写，流结束就关连接。
    pub async fn begin_stream(&mut self, headers: &[(&'static str, String)]) -> io::Result<()> {
        let mut out = Vec::with_capacity(256);
        write_head(&mut out, 200, headers);
        out.extend_from_slice(b"Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n");
        self.io.write_all(&out).await?;
        self.io.flush().await
    }

    /// 写一块。`data` 不能是空的（空块是流的结束）。
    pub async fn chunk(&mut self, data: &[u8]) -> io::Result<()> {
        debug_assert!(!data.is_empty());
        let mut out = Vec::with_capacity(data.len() + 16);
        out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
        self.io.write_all(&out).await?;
        self.io.flush().await
    }

    /// 结束分块输出。
    pub async fn end_stream(&mut self) -> io::Result<()> {
        self.io.write_all(b"0\r\n\r\n").await?;
        self.io.flush().await
    }

    /// 等对端关闭（或者读出错）。流开着时用它发现客户端走了；这期间客户端发来的字节都丢掉。
    pub async fn closed(&mut self) {
        let mut scratch = [0u8; 256];
        self.buf.clear();
        while matches!(self.io.read(&mut scratch).await, Ok(n) if n > 0) {}
    }
}

/// `buf` 里有完整的请求行和请求头就解析出来；还不完整返回 None。
fn parse_head(buf: &[u8]) -> Result<Option<Head>, ReadError> {
    let mut headers = [httparse::EMPTY_HEADER; HEADERS_LIMIT];
    let mut parsed = httparse::Request::new(&mut headers);
    let len = match parsed.parse(buf) {
        Ok(httparse::Status::Complete(len)) => len,
        Ok(httparse::Status::Partial) => return Ok(None),
        Err(httparse::Error::TooManyHeaders) => return Err(bad(431, "请求头太多")),
        Err(e) => return Err(bad(400, format!("请求格式不对：{e}"))),
    };
    if parsed.version != Some(1) {
        return Err(bad(505, "只支持 HTTP/1.1"));
    }
    let method = match parsed.method.unwrap_or_default() {
        "GET" => Method::Get,
        "HEAD" => Method::Head,
        "PUT" => Method::Put,
        "POST" => Method::Post,
        "DELETE" => Method::Delete,
        "OPTIONS" => Method::Options,
        _ => Method::Other,
    };
    let (path, query) = parse_target(parsed.path.unwrap_or_default())?;

    let mut content_length = None;
    let mut chunked = false;
    let mut hosts = 0;
    let mut close = false;
    let mut expect_continue = false;
    let mut list = Vec::with_capacity(parsed.headers.len());
    for header in parsed.headers.iter() {
        let name = header.name.to_ascii_lowercase();
        let value = std::str::from_utf8(header.value)
            .map_err(|_| bad(400, format!("请求头 {name} 的值不是 UTF-8")))?
            .trim();
        match name.as_str() {
            "host" => {
                hosts += 1;
                if !valid_host(value) {
                    return Err(bad(400, "Host 不对"));
                }
            }
            "content-length" => {
                // 只收十进制数字：`parse` 还认前面的 `+`
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(bad(400, "Content-Length 不是数字"));
                }
                // 位数太多解析不了的，也一定超过上限
                let n: usize = value.parse().unwrap_or(usize::MAX);
                if content_length.is_some_and(|old| old != n) {
                    return Err(bad(400, "Content-Length 出现了两个不同的值"));
                }
                if n > BODY_LIMIT {
                    return Err(bad(413, format!("请求体最长 {BODY_LIMIT} 字节")));
                }
                content_length = Some(n);
            }
            "transfer-encoding" => {
                if chunked || !value.eq_ignore_ascii_case("chunked") {
                    return Err(bad(501, "传输编码只支持 chunked"));
                }
                chunked = true;
            }
            "connection" => {
                close |= value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"));
            }
            "expect" => {
                if !value.eq_ignore_ascii_case("100-continue") {
                    return Err(bad(417, "不支持的 Expect"));
                }
                expect_continue = true;
            }
            _ => {}
        }
        list.push((name, value.to_string()));
    }
    // HTTP/1.1 的请求正好一个 Host（RFC 9112 3.2）
    if hosts != 1 {
        return Err(bad(400, "请求要正好一个 Host 头"));
    }
    // 两种分帧都写了：分不清请求到哪结束（RFC 9112 6.3）
    if chunked && content_length.is_some() {
        return Err(bad(400, "Transfer-Encoding 和 Content-Length 不能都写"));
    }
    let body = if chunked {
        Body::Chunked
    } else {
        Body::Length(content_length.unwrap_or(0))
    };
    Ok(Some(Head {
        request: Request {
            method,
            path,
            query,
            headers: list,
            body: Vec::new(),
            close,
        },
        len,
        body,
        expect_continue,
    }))
}

/// `Host` 的值：`主机[:端口]`，主机是域名、IPv4 或者方括号里的 IPv6。只看写法，不限定是谁
/// （每个请求都要令牌，不靠 Host 防别的网页，docs/design/control-api.md 4.2）。
fn valid_host(value: &str) -> bool {
    let (host, port) = match value.rfind(':') {
        // `[::1]` 里的冒号不是端口的分隔
        Some(i) if !value[i..].contains(']') => (&value[..i], Some(&value[i + 1..])),
        _ => (value, None),
    };
    let host_ok = if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        inner.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    };
    host_ok && port.is_none_or(|p| p.is_empty() || p.parse::<u16>().is_ok() && !p.starts_with('+'))
}

/// 请求目标：origin-form（`/路径?查询`），或者 absolute-form（`http://主机/路径?查询`，只用它的路径）。
#[allow(clippy::type_complexity)]
fn parse_target(target: &str) -> Result<(Vec<String>, Vec<(String, String)>), ReadError> {
    let origin = match target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        // 主机到第一个 `/`、`?` 为止：没有路径、查询里带 `/` 时（`http://主机?a=/b`）不能把查询认成路径
        Some(rest) => match rest.find(['/', '?']) {
            Some(i) => &rest[i..],
            None => "/",
        },
        None => target,
    };
    let (path, query) = origin.split_once('?').unwrap_or((origin, ""));
    // absolute-form 可以没有路径，那就是 `/`
    let path = if path.is_empty() && origin.len() != target.len() {
        "/"
    } else {
        path
    };
    let Some(path) = path.strip_prefix('/') else {
        return Err(bad(400, "请求目标要以 / 开头"));
    };
    let segments = path
        .split('/')
        .map(|segment| decode(segment, false))
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| bad(400, "路径的百分号编码不对"))?;
    let params = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            Some((decode(name, true)?, decode(value, true)?))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| bad(400, "查询参数的百分号编码不对"))?;
    Ok((segments, params))
}

/// 解百分号编码，结果要是 UTF-8。`form` 时 `+` 是空格（查询参数）。
fn decode(text: &str, form: bool) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                // 正好两个十六进制字符：`from_str_radix` 还认前面的 `+`
                let hex = bytes.get(i + 1..i + 3)?;
                if !hex.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                let hex = std::str::from_utf8(hex).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 3;
            }
            b'+' if form => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

#[derive(Debug)]
pub(super) struct Response {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn empty(status: u16) -> Self {
        Response {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

fn write_head(out: &mut Vec<u8>, status: u16, headers: &[(&'static str, String)]) {
    out.extend_from_slice(format!("HTTP/1.1 {status} {}\r\n", reason(status)).as_bytes());
    for (name, value) in headers {
        // 值里不能有换行：都是自己生成的，或者从名单里原样取的
        debug_assert!(!value.contains(['\r', '\n']));
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
}

pub(super) fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        409 => "Conflict",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        417 => "Expectation Failed",
        422 => "Unprocessable Content",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    const WAIT: Duration = Duration::from_secs(5);

    async fn read(input: &[u8]) -> Result<Request, ReadError> {
        let (mut client, server) = duplex(1 << 20);
        client.write_all(input).await.unwrap();
        drop(client);
        Conn::new(Box::new(server)).read_request(WAIT, WAIT).await
    }

    fn status(result: Result<Request, ReadError>) -> u16 {
        match result {
            Err(ReadError::Bad(status, _)) => status,
            other => panic!("要的是拒绝：{other:?}"),
        }
    }

    /// 路径分段、解码；查询参数；头的名字不分大小写；请求体按 Content-Length。
    #[tokio::test]
    async fn parses_a_request() {
        let request = read(
            b"PUT /v1/groups/a%2Fb%20c/selection?x=1&y=a+b%26&z HTTP/1.1\r\nHost: localhost\r\n\
              Content-Type: application/json\r\ncontent-length: 4\r\n\r\n{}  ",
        )
        .await
        .unwrap();
        assert_eq!(request.method, Method::Put);
        assert_eq!(request.path, ["v1", "groups", "a/b c", "selection"]);
        assert_eq!(request.param("x"), Some("1"));
        assert_eq!(request.param("y"), Some("a b&"));
        assert_eq!(request.param("z"), Some(""));
        assert_eq!(request.header("content-type"), Some("application/json"));
        assert_eq!(request.body, b"{}  ");
        assert!(!request.close);
    }

    /// 一次发来两个请求（管道化）：一个一个读出来，第二个带 Connection: close。
    #[tokio::test]
    async fn pipelined_requests() {
        let (mut client, server) = duplex(1 << 20);
        client
            .write_all(
                b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhiGET /b HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut conn = Conn::new(Box::new(server));
        let first = conn.read_request(WAIT, WAIT).await.unwrap();
        assert_eq!((first.path[0].as_str(), &first.body[..]), ("a", &b"hi"[..]));
        let second = conn.read_request(WAIT, WAIT).await.unwrap();
        assert_eq!(second.path, ["b"]);
        assert!(second.close);
        drop(client);
        assert!(matches!(
            conn.read_request(WAIT, WAIT).await,
            Err(ReadError::Closed)
        ));
    }

    /// 不合法的、超限的请求各回各的状态。
    #[tokio::test]
    async fn rejects_bad_requests() {
        let with = |line: &str, headers: &str| format!("{line}\r\nHost: a\r\n{headers}\r\n");
        let get = |target: &str| with(&format!("GET {target} HTTP/1.1"), "");
        let post = |headers: &str| with("POST / HTTP/1.1", headers);
        assert_eq!(
            status(read(b"GET /a HTTP/1.0\r\nHost: a\r\n\r\n").await),
            505
        );
        assert_eq!(status(read(get("a").as_bytes()).await), 400);
        assert_eq!(status(read(get("*").as_bytes()).await), 400);
        assert_eq!(status(read(get("/%zz").as_bytes()).await), 400);
        assert_eq!(status(read(get("/%+f").as_bytes()).await), 400);
        assert_eq!(status(read(get("/%ff").as_bytes()).await), 400);
        assert_eq!(
            status(read(b"G\x00T / HTTP/1.1\r\nHost: a\r\n\r\n").await),
            400
        );
        // Host：没有、两个、写法不对
        assert_eq!(status(read(b"GET / HTTP/1.1\r\n\r\n").await), 400);
        assert_eq!(
            status(read(get("/").replace("Host: a", "Host: a\r\nHost: a").as_bytes()).await),
            400
        );
        for host in ["", "a b", "a/b", "a:port", "a:+80", "[::1", "user@a"] {
            let text = get("/").replace("Host: a", &format!("Host: {host}"));
            assert_eq!(status(read(text.as_bytes()).await), 400, "{host}");
        }
        for host in [
            "localhost",
            "192.168.1.1:9090",
            "[::1]:9090",
            "[::1]",
            "router.lan:",
        ] {
            let text = get("/").replace("Host: a", &format!("Host: {host}"));
            assert!(read(text.as_bytes()).await.is_ok(), "{host}");
        }
        assert_eq!(
            status(read(post("Transfer-Encoding: gzip, chunked\r\n").as_bytes()).await),
            501
        );
        assert_eq!(
            status(
                read(post("Transfer-Encoding: chunked\r\nContent-Length: 1\r\n").as_bytes()).await
            ),
            400
        );
        assert_eq!(
            status(read(post("Content-Length: 1\r\nContent-Length: 2\r\n").as_bytes()).await),
            400
        );
        assert_eq!(
            status(read(post("Content-Length: +2\r\n").as_bytes()).await),
            400
        );
        assert_eq!(
            status(read(post("Content-Length: 99999999\r\n").as_bytes()).await),
            413
        );
        assert_eq!(
            status(read(post("Content-Length: 99999999999999999999999999\r\n").as_bytes()).await),
            413
        );
        let long = format!(
            "GET / HTTP/1.1\r\nHost: a\r\nX: {}\r\n\r\n",
            "a".repeat(HEAD_LIMIT)
        );
        assert_eq!(status(read(long.as_bytes()).await), 431);
        let many = format!(
            "GET / HTTP/1.1\r\n{}\r\n",
            "X: 1\r\n".repeat(HEADERS_LIMIT + 1)
        );
        assert_eq!(status(read(many.as_bytes()).await), 431);
    }

    /// absolute-form 的请求目标只用路径；分块的请求体合起来，扩展和 trailer 不要。
    #[tokio::test]
    async fn absolute_form_and_chunked_body() {
        let request = read(
            b"GET http://router.lan:9090/v1/mode?x=1 HTTP/1.1\r\nHost: router.lan:9090\r\n\r\n",
        )
        .await
        .unwrap();
        assert_eq!(request.path, ["v1", "mode"]);
        assert_eq!(request.param("x"), Some("1"));
        let request = read(b"GET http://router.lan HTTP/1.1\r\nHost: router.lan\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(request.path, [""]);
        // 没有路径、查询里带 `/`：查询还是查询
        let request =
            read(b"GET http://router.lan?x=/v1/mode HTTP/1.1\r\nHost: router.lan\r\n\r\n")
                .await
                .unwrap();
        assert_eq!(request.path, [""]);
        assert_eq!(request.param("x"), Some("/v1/mode"));

        let (mut client, server) = duplex(1 << 20);
        client
            .write_all(
                b"PUT /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                  4;ext=1\r\n{\"a\"\r\nA\r\n:\"0123456\"\r\n1\r\n}\r\n0\r\nX-Trailer: 1\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n",
            )
            .await
            .unwrap();
        let mut conn = Conn::new(Box::new(server));
        let first = conn.read_request(WAIT, WAIT).await.unwrap();
        assert_eq!(first.body, br#"{"a":"0123456"}"#);
        assert_eq!(conn.read_request(WAIT, WAIT).await.unwrap().path, ["b"]);

        let chunked = |body: &str| {
            format!("PUT /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{body}")
        };
        assert_eq!(status(read(chunked("zz\r\n").as_bytes()).await), 400);
        // 块长度那一行太长：整个一次到（后面的字节也在缓冲里）也拒绝
        let long = format!("1;{}\r\na\r\n0\r\n\r\n", "x".repeat(LINE_LIMIT));
        assert_eq!(status(read(chunked(&long).as_bytes()).await), 400);
        assert_eq!(
            status(read(chunked("+1\r\na\r\n0\r\n\r\n").as_bytes()).await),
            400
        );
        assert_eq!(
            status(read(chunked("1\r\nab\r\n0\r\n\r\n").as_bytes()).await),
            400
        );
        assert_eq!(
            status(read(chunked("fffffffffffffffffffff\r\n").as_bytes()).await),
            413
        );
        let big = format!("{:x}\r\n{}\r\n", BODY_LIMIT, "a".repeat(BODY_LIMIT));
        assert_eq!(
            status(read(chunked(&format!("{big}1\r\na\r\n0\r\n\r\n")).as_bytes()).await),
            413
        );
        assert!(
            read(chunked(&format!("{big}0\r\n\r\n")).as_bytes())
                .await
                .is_ok()
        );
    }

    /// HEAD 的响应只有头，长度照 GET 的写；204 不写长度。
    #[tokio::test]
    async fn head_and_no_content() {
        let (mut client, server) = duplex(1 << 20);
        client
            .write_all(b"HEAD /a HTTP/1.1\r\nHost: a\r\n\r\nGET /a HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        let mut conn = Conn::new(Box::new(server));
        let mut response = Response::empty(200);
        response.body = b"{}".to_vec();
        assert_eq!(
            conn.read_request(WAIT, WAIT).await.unwrap().method,
            Method::Head
        );
        conn.respond(&response, false).await.unwrap();
        conn.read_request(WAIT, WAIT).await.unwrap();
        conn.respond(&Response::empty(204), false).await.unwrap();
        drop(conn);
        let mut out = String::new();
        client.read_to_string(&mut out).await.unwrap();
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"
        );
    }

    /// 请求没发完对端就关了、迟迟不发完：不回复。
    #[tokio::test(start_paused = true)]
    async fn incomplete_requests() {
        assert!(matches!(
            read(b"GET / HTTP/1.1\r\nHost").await,
            Err(ReadError::Closed)
        ));
        assert!(matches!(
            read(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab").await,
            Err(ReadError::Closed)
        ));
        let (mut client, server) = duplex(1 << 20);
        client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let mut conn = Conn::new(Box::new(server));
        assert!(matches!(
            conn.read_request(WAIT, WAIT).await,
            Err(ReadError::Closed)
        ));
        drop(client);
    }

    /// Expect: 100-continue：请求体还没到时先回 100。
    #[tokio::test]
    async fn expect_continue() {
        let (mut client, server) = duplex(1 << 20);
        let task = tokio::spawn(async move {
            let mut conn = Conn::new(Box::new(server));
            conn.read_request(WAIT, WAIT).await.unwrap()
        });
        client
            .write_all(
                b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();
        let mut interim = [0u8; 25];
        client.read_exact(&mut interim).await.unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        client.write_all(b"ok").await.unwrap();
        assert_eq!(task.await.unwrap().body, b"ok");
    }

    /// 响应带 Content-Length；分块输出的格式。
    #[tokio::test]
    async fn writes_responses() {
        let (mut client, server) = duplex(1 << 20);
        let mut conn = Conn::new(Box::new(server));
        let mut response = Response::empty(404).with("Content-Type", "application/json");
        response.body = b"{}".to_vec();
        conn.respond(&response, true).await.unwrap();
        conn.begin_stream(&[("Content-Type", "text/event-stream".into())])
            .await
            .unwrap();
        conn.chunk(b"data: 0123456789abcdef\n\n").await.unwrap();
        conn.end_stream().await.unwrap();
        drop(conn);
        let mut out = String::new();
        client.read_to_string(&mut out).await.unwrap();
        assert_eq!(
            out,
            "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}\
             HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n\
             18\r\ndata: 0123456789abcdef\n\n\r\n0\r\n\r\n"
        );
    }
}
