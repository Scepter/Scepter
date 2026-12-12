//! DoH（RFC 8484）的 HTTP/1.1 部分：发一个 POST，读一个有界的应答。见 docs/design/dns-transport.md 第 6 节。
//!
//! 只做 DoH 用得到的：头部用 `httparse` 解析；正文支持 `Content-Length`、`chunked`、读到 EOF 三种边界。
//! 读入的字节都有上限：头部（含 1xx、chunk 的长度行、trailer）一共 8 KiB，正文 65535 字节。

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::dial::Stream;

/// 头部（含 1xx 应答、chunk 的长度行、trailer）一共最多多少字节。
const MAX_HEAD: usize = 8 * 1024;
/// chunk 的长度行（含扩展）最长多少字节。
const MAX_CHUNK_LINE: usize = 1024;
/// 正文（DNS 报文）最长多少字节。
const MAX_BODY: usize = 65535;
/// 最多跳过几个 1xx 应答。
const MAX_INFORMATIONAL: usize = 4;
/// 最多认几个头。
const MAX_HEADERS: usize = 32;
const MEDIA_TYPE: &str = "application/dns-message";

/// 发往哪里：`Host` 头和请求路径（含查询串），加载配置时检查过没有空白、控制字符。
#[derive(Debug)]
pub struct Target {
    pub host: String,
    pub path: String,
}

/// 读到的应答。
pub struct Reply {
    pub body: Vec<u8>,
    /// `Age` 头（秒），没有时是 0。
    pub age: u32,
    /// 连接还能不能接着用（边界清楚、没让关、没有多余的字节）。
    pub reusable: bool,
}

/// 失败。`stale`：还没收到应答的任何字节连接就坏了，见 stream.rs。
pub struct Failure {
    pub error: io::Error,
    pub stale: bool,
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Failure {
            error,
            stale: false,
        }
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("DoH: {}", msg.into()))
}

pub async fn round_trip(
    stream: &mut Stream,
    target: &Target,
    body: &[u8],
) -> Result<Reply, Failure> {
    let mut request = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: {MEDIA_TYPE}\r\nAccept: {MEDIA_TYPE}\r\nContent-Length: {}\r\n\r\n",
        target.path,
        target.host,
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    let write = async {
        stream.write_all(&request).await?;
        stream.flush().await
    };
    write.await.map_err(|error| Failure {
        stale: super::stream::broken(&error),
        error,
    })?;
    read_reply(stream).await
}

/// 应答头里我们关心的。
struct Head {
    status: u16,
    /// HTTP/1.0 的连接默认不保持。
    keep_alive: bool,
    content_length: Option<usize>,
    chunked: bool,
    age: u32,
    media_ok: bool,
}

async fn read_reply<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> Result<Reply, Failure> {
    let mut r = Reader {
        stream,
        buf: Vec::new(),
        pos: 0,
        head_budget: MAX_HEAD,
        received: false,
    };
    let mut informational = 0;
    let head = loop {
        let head = r.head().await?;
        match head.status {
            101 => return Err(invalid("服务器要换协议（101）").into()),
            100..=199 => {
                informational += 1;
                if informational > MAX_INFORMATIONAL {
                    return Err(invalid("1xx 应答太多").into());
                }
            }
            // 204、205 在头部结束时就结束了，等正文只会等到超时
            204 | 205 => {
                return Err(invalid(format!("HTTP 状态 {}，没有 DNS 报文", head.status)).into());
            }
            200..=299 => break head,
            // 不跟随重定向：不能把查询交给没配置的地方
            code => return Err(invalid(format!("HTTP 状态 {code}")).into()),
        }
    };
    if !head.media_ok {
        return Err(invalid(format!("应答的 Content-Type 不是 {MEDIA_TYPE}")).into());
    }
    let (body, delimited) = if head.chunked {
        (r.chunked().await?, true)
    } else if let Some(len) = head.content_length {
        if len > MAX_BODY {
            return Err(invalid(format!("正文太长（{len} 字节）")).into());
        }
        (r.exact(len).await?, true)
    } else {
        (r.until_eof().await?, false)
    };
    if body.len() < 12 {
        return Err(invalid(format!("正文只有 {} 字节", body.len())).into());
    }
    // 读完了还有多余的字节：服务器提前发了别的，这条连接的边界不可信
    let reusable = delimited && head.keep_alive && r.pos == r.buf.len();
    Ok(Reply {
        body,
        age: head.age,
        reusable,
    })
}

struct Reader<'a, S> {
    stream: &'a mut S,
    buf: Vec<u8>,
    /// `buf` 里从这里往后是还没用的字节。
    pos: usize,
    /// 头部额度还剩多少字节。
    head_budget: usize,
    /// 收到过应答的字节。
    received: bool,
}

impl<S: tokio::io::AsyncRead + Unpin> Reader<'_, S> {
    /// 再读一些进缓冲。EOF 时报 `UnexpectedEof`；一个字节都还没收到时算 stale。
    async fn fill(&mut self) -> Result<(), Failure> {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        self.buf.reserve(2048);
        let first = !self.received;
        match self.stream.read_buf(&mut self.buf).await {
            Ok(0) => Err(Failure {
                error: io::Error::new(io::ErrorKind::UnexpectedEof, "DoH: 应答没收完连接就关了"),
                stale: first,
            }),
            Ok(_) => {
                self.received = true;
                Ok(())
            }
            Err(error) => Err(Failure {
                stale: first && super::stream::broken(&error),
                error,
            }),
        }
    }

    fn pending(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// 读一个应答头（状态行和头部）。
    async fn head(&mut self) -> Result<Head, Failure> {
        loop {
            let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut response = httparse::Response::new(&mut headers);
            let pending = &self.buf[self.pos..];
            match response.parse(pending) {
                Ok(httparse::Status::Complete(n)) => {
                    if n > self.head_budget {
                        return Err(invalid("应答头太长").into());
                    }
                    let head = parse_head(&response)?;
                    self.head_budget -= n;
                    self.pos += n;
                    return Ok(head);
                }
                Ok(httparse::Status::Partial) => {
                    if pending.len() >= self.head_budget {
                        return Err(invalid("应答头太长").into());
                    }
                }
                Err(e) => return Err(invalid(format!("应答头不对: {e}")).into()),
            }
            self.fill().await?;
        }
    }

    /// 读一行（到 `\n`，去掉 `\r`），算在头部额度里，单行最长 `max`。
    async fn line(&mut self, max: usize) -> Result<Vec<u8>, Failure> {
        loop {
            let pending = self.pending();
            if let Some(end) = pending.iter().position(|&b| b == b'\n') {
                let used = end + 1;
                if used > max || used > self.head_budget {
                    return Err(invalid("chunk 的长度行或 trailer 太长").into());
                }
                let mut line = pending[..end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.head_budget -= used;
                self.pos += used;
                return Ok(line);
            }
            if pending.len() >= max || pending.len() >= self.head_budget {
                return Err(invalid("chunk 的长度行或 trailer 太长").into());
            }
            self.fill().await?;
        }
    }

    /// 读正好 `n` 个字节，追加到 `out`。
    async fn read_into(&mut self, out: &mut Vec<u8>, n: usize) -> Result<(), Failure> {
        let have = self.pending().len().min(n);
        out.extend_from_slice(&self.buf[self.pos..self.pos + have]);
        self.pos += have;
        let rest = n - have;
        if rest > 0 {
            let start = out.len();
            out.resize(start + rest, 0);
            self.stream.read_exact(&mut out[start..]).await?;
        }
        Ok(())
    }

    async fn exact(&mut self, n: usize) -> Result<Vec<u8>, Failure> {
        let mut body = Vec::with_capacity(n);
        self.read_into(&mut body, n).await?;
        Ok(body)
    }

    async fn chunked(&mut self) -> Result<Vec<u8>, Failure> {
        let mut body = Vec::new();
        loop {
            let line = self.line(MAX_CHUNK_LINE).await?;
            // 扩展（`;` 后面的）不管
            let size = line.split(|&b| b == b';').next().unwrap_or_default();
            let size = std::str::from_utf8(size)
                .ok()
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 8)
                .and_then(|s| usize::from_str_radix(s, 16).ok())
                .ok_or_else(|| invalid("chunk 的长度不对"))?;
            if size == 0 {
                break;
            }
            // 用减法比（`body` 不会超过 MAX_BODY）：长度最多 8 位十六进制，32 位平台上 `body.len() + size` 会回绕成小数
            if size > MAX_BODY - body.len() {
                return Err(invalid("正文太长").into());
            }
            self.read_into(&mut body, size).await?;
            // chunk 的数据后面是 CRLF
            if !self.line(2).await?.is_empty() {
                return Err(invalid("chunk 的数据后面不是 CRLF").into());
            }
        }
        // trailer，直到空行
        while !self.line(MAX_CHUNK_LINE).await?.is_empty() {}
        Ok(body)
    }

    /// 没有长度：读到 EOF。
    async fn until_eof(&mut self) -> Result<Vec<u8>, Failure> {
        let mut body = self.pending().to_vec();
        self.pos = self.buf.len();
        if body.len() > MAX_BODY {
            return Err(invalid("正文太长").into());
        }
        let mut limited = (&mut *self.stream).take((MAX_BODY - body.len() + 1) as u64);
        limited.read_to_end(&mut body).await?;
        if body.len() > MAX_BODY {
            return Err(invalid("正文太长").into());
        }
        Ok(body)
    }
}

fn parse_head(response: &httparse::Response) -> Result<Head, Failure> {
    let status = response.code.ok_or_else(|| invalid("没有状态码"))?;
    let mut head = Head {
        status,
        keep_alive: response.version == Some(1),
        content_length: None,
        chunked: false,
        age: 0,
        media_ok: false,
    };
    let mut transfer_encoding = false;
    for h in response.headers.iter() {
        let name = h.name;
        // 只有用到的头才按文本读：别的头可以有不是 UTF-8 的字节（HTTP 允许 obs-text，比如 CDN、WAF 加的
        // Set-Cookie、Server 里的 Latin-1），不能因为它们让整个应答失败
        let text = || {
            std::str::from_utf8(h.value)
                .map(str::trim)
                .map_err(|_| invalid(format!("{name} 头不是 ASCII")))
        };
        if name.eq_ignore_ascii_case("content-length") {
            let value = text()?;
            let len: usize = value
                .parse()
                .ok()
                .filter(|_| value.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| invalid("Content-Length 不对"))?;
            if head.content_length.is_some_and(|l| l != len) {
                return Err(invalid("Content-Length 前后不一致").into());
            }
            head.content_length = Some(len);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            let value = text()?;
            // 只认单独的 chunked（再套别的编码我们解不了）
            if transfer_encoding || !value.eq_ignore_ascii_case("chunked") {
                return Err(invalid(format!("不支持 Transfer-Encoding: {value}")).into());
            }
            transfer_encoding = true;
            head.chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding") {
            let value = text()?;
            if !value.eq_ignore_ascii_case("identity") {
                return Err(invalid(format!("不支持 Content-Encoding: {value}")).into());
            }
        } else if name.eq_ignore_ascii_case("connection") {
            for token in text()?.split(',').map(str::trim) {
                if token.eq_ignore_ascii_case("close") {
                    head.keep_alive = false;
                } else if token.eq_ignore_ascii_case("keep-alive") && response.version == Some(0) {
                    head.keep_alive = true;
                }
            }
        } else if name.eq_ignore_ascii_case("age") {
            // 不是非负整数的忽略；太大的按上限算（TTL 最后都减到 0）
            let value = text()?;
            if value.bytes().all(|b| b.is_ascii_digit()) && !value.is_empty() {
                head.age = value.parse().unwrap_or(u32::MAX);
            }
        } else if name.eq_ignore_ascii_case("content-type") {
            let media = text()?.split(';').next().unwrap_or_default().trim();
            head.media_ok = media.eq_ignore_ascii_case(MEDIA_TYPE);
        }
    }
    if head.chunked && head.content_length.is_some() {
        return Err(invalid("Transfer-Encoding 和 Content-Length 都有").into());
    }
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DNS: [u8; 12] = [0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];

    async fn read(response: &[u8]) -> Result<Reply, Failure> {
        let mut input = response;
        read_reply(&mut input).await
    }

    fn with_body(head: &str, body: &[u8]) -> Vec<u8> {
        let mut v = head.as_bytes().to_vec();
        v.extend_from_slice(body);
        v
    }

    fn error(result: Result<Reply, Failure>) -> String {
        match result {
            Ok(_) => panic!("应该失败"),
            Err(f) => f.error.to_string(),
        }
    }

    #[tokio::test]
    async fn content_length() {
        let reply = read(&with_body(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n",
            &DNS,
        ))
        .await
        .ok()
        .unwrap();
        assert_eq!(reply.body, DNS);
        assert_eq!(reply.age, 0);
        assert!(reply.reusable);
    }

    #[tokio::test]
    async fn chunked_with_trailer_and_informational() {
        let mut v = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: Application/DNS-Message; x=1\r\nAge: 30\r\n\r\n5;ext=1\r\n".to_vec();
        v.extend_from_slice(&DNS[..5]);
        v.extend_from_slice(b"\r\n7\r\n");
        v.extend_from_slice(&DNS[5..]);
        v.extend_from_slice(b"\r\n0\r\nX-Trailer: y\r\n\r\n");
        let reply = read(&v).await.ok().unwrap();
        assert_eq!(reply.body, DNS);
        assert_eq!(reply.age, 30);
        assert!(reply.reusable);
    }

    /// 不关心的头可以有不是 UTF-8 的字节（HTTP 允许 obs-text，比如 CDN、WAF 加的 Set-Cookie、Server 里的 Latin-1）。
    #[tokio::test]
    async fn non_utf8_header_ignored() {
        let mut v = b"HTTP/1.1 200 OK\r\nServer: caf\xe9\r\nSet-Cookie: n=\xff\xfe\r\n".to_vec();
        v.extend_from_slice(b"Content-Type: application/dns-message\r\nContent-Length: 12\r\n\r\n");
        v.extend_from_slice(&DNS);
        let reply = read(&v).await.ok().unwrap();
        assert_eq!(reply.body, DNS);
        assert!(reply.reusable);
        // 关心的头还是要能读
        let mut v = b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n".to_vec();
        v.extend_from_slice(b"Content-Length: 1\xff\r\n\r\n");
        assert!(error(read(&v).await).contains("Content-Length"));
    }

    #[tokio::test]
    async fn not_reusable() {
        let ct = "Content-Type: application/dns-message\r\n";
        // 读到 EOF 的
        let reply = read(&with_body(&format!("HTTP/1.1 200 OK\r\n{ct}\r\n"), &DNS))
            .await
            .ok()
            .unwrap();
        assert_eq!(reply.body, DNS);
        assert!(!reply.reusable);
        // Connection: close
        let reply = read(&with_body(
            &format!("HTTP/1.1 200 OK\r\n{ct}Connection: close\r\nContent-Length: 12\r\n\r\n"),
            &DNS,
        ))
        .await
        .ok()
        .unwrap();
        assert!(!reply.reusable);
        // HTTP/1.0
        let reply = read(&with_body(
            &format!("HTTP/1.0 200 OK\r\n{ct}Content-Length: 12\r\n\r\n"),
            &DNS,
        ))
        .await
        .ok()
        .unwrap();
        assert!(!reply.reusable);
        // 多余的字节
        let mut v = with_body(
            &format!("HTTP/1.1 200 OK\r\n{ct}Content-Length: 12\r\n\r\n"),
            &DNS,
        );
        v.extend_from_slice(b"HTTP/1.1");
        assert!(!read(&v).await.ok().unwrap().reusable);
    }

    #[tokio::test]
    async fn rejects() {
        let ct = "Content-Type: application/dns-message\r\n";
        assert!(error(read(b"HTTP/1.1 302 Found\r\nLocation: x\r\n\r\n").await).contains("302"));
        assert!(error(read(b"HTTP/1.1 101 Switching\r\n\r\n").await).contains("101"));
        assert!(
            error(read(format!("HTTP/1.1 204 No Content\r\n{ct}\r\n").as_bytes()).await)
                .contains("204")
        );
        assert!(
            error(
                read(&with_body(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\n\r\n",
                    &DNS
                ))
                .await
            )
            .contains("Content-Type")
        );
        assert!(
            error(
                read(&with_body(
                    &format!(
                        "HTTP/1.1 200 OK\r\n{ct}Content-Length: 12\r\nContent-Length: 13\r\n\r\n"
                    ),
                    &DNS
                ))
                .await
            )
            .contains("不一致")
        );
        assert!(
            error(read(&with_body(&format!("HTTP/1.1 200 OK\r\n{ct}Content-Length: 12\r\nTransfer-Encoding: chunked\r\n\r\n"), &DNS)).await)
                .contains("都有")
        );
        assert!(
            error(read(&with_body(&format!("HTTP/1.1 200 OK\r\n{ct}Content-Encoding: gzip\r\nContent-Length: 12\r\n\r\n"), &DNS)).await)
                .contains("gzip")
        );
        assert!(
            error(
                read(format!("HTTP/1.1 200 OK\r\n{ct}Content-Length: 70000\r\n\r\n").as_bytes())
                    .await
            )
            .contains("太长")
        );
        // 1xx 太多
        let many = "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(MAX_INFORMATIONAL + 1);
        assert!(error(read(many.as_bytes()).await).contains("1xx"));
        // 头太长
        let long = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert!(error(read(long.as_bytes()).await).contains("太长"));
        // chunk 长度行没有尽头
        let endless = format!(
            "HTTP/1.1 200 OK\r\n{ct}Transfer-Encoding: chunked\r\n\r\n{}",
            "0".repeat(2000)
        );
        assert!(error(read(endless.as_bytes()).await).contains("太长"));
        // chunk 的长度不对、正文太短、正文没收完
        let bad = format!("HTTP/1.1 200 OK\r\n{ct}Transfer-Encoding: chunked\r\n\r\nzz\r\n");
        assert!(error(read(bad.as_bytes()).await).contains("chunk"));
        // 已经有正文时再来一个最大的 chunk 长度：太长（不能让累计长度回绕）
        let huge = format!(
            "HTTP/1.1 200 OK\r\n{ct}Transfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\nffffffff\r\n"
        );
        assert!(error(read(huge.as_bytes()).await).contains("太长"));
        let short = with_body(
            &format!("HTTP/1.1 200 OK\r\n{ct}Content-Length: 3\r\n\r\n"),
            b"abc",
        );
        assert!(error(read(&short).await).contains("3 字节"));
        let cut = with_body(
            &format!("HTTP/1.1 200 OK\r\n{ct}Content-Length: 12\r\n\r\n"),
            &DNS[..4],
        );
        assert!(read(&cut).await.is_err());
    }

    #[tokio::test]
    async fn eof_before_reply_is_stale() {
        match read(b"").await {
            Err(f) => assert!(f.stale),
            Ok(_) => panic!(),
        }
        match read(b"HTTP/1.1 2").await {
            Err(f) => assert!(!f.stale),
            Ok(_) => panic!(),
        }
    }
}
