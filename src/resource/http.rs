//! 下载远程资源用的 HTTP/1.1 GET（docs/design/rule-set.md 7.4）：一次请求、`Connection: close`。
//! 边界检查照 DoH（`src/dns/https.rs`）：头部用 `httparse` 解析，正文支持 `Content-Length`、`chunked`、
//! 读到 EOF 三种边界；额度按资源下载另设（正文最多几 MiB，chunk 的长度行另算额度）。
//! 读到 EOF 时，TLS 没有 close_notify 的截断由 `TlsStream` 报成错误，这里照样往上传。

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 头部（状态行和所有头，含跳过的 1xx）最多多少字节。
const MAX_HEAD: usize = 16 * 1024;
/// 最多几个头。
const MAX_HEADERS: usize = 64;
/// 最多跳过几个 1xx 应答。
const MAX_INFORMATIONAL: usize = 4;
/// chunk 的长度行、数据后的 CRLF、trailer 合计最多多少字节（和头部额度分开：几 MiB 的正文按 1 KiB 一块要几千行）。
const MAX_CHUNK_OVERHEAD: usize = 64 * 1024;
/// chunk 的一个长度行（或一行 trailer）最长多少字节。
const MAX_CHUNK_LINE: usize = 1024;
/// ETag 最长多少字节，再长就不记。
const MAX_ETAG: usize = 256;

/// 发往哪里。
pub struct Request<'a> {
    /// `Host` 头的值（IPv6 已加方括号，非默认端口已带上）。
    pub host: &'a str,
    /// 路径和查询串。
    pub path: &'a str,
    /// 有可用的旧版本时带上它的 ETag。
    pub if_none_match: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Response {
    Ok {
        body: Vec<u8>,
        etag: Option<String>,
    },
    /// 304：只在带了 `If-None-Match` 时认。
    NotModified,
}

/// 正文的额度：同时进行的几次下载共用一份，正文读进内存之前先扣（声明了 `Content-Length` 的先整份预留），
/// 几份合起来也不会超过它。
pub struct BodyBudget {
    used: std::sync::atomic::AtomicUsize,
    limit: usize,
}

impl BodyBudget {
    pub fn new(limit: usize) -> Self {
        BodyBudget {
            used: std::sync::atomic::AtomicUsize::new(0),
            limit,
        }
    }

    /// 扣 `n` 字节；不够时不扣（退回），报错。
    fn take(&self, n: usize) -> io::Result<()> {
        use std::sync::atomic::Ordering;
        let before = self.used.fetch_add(n, Ordering::Relaxed);
        if before.saturating_add(n) > self.limit {
            self.used.fetch_sub(n, Ordering::Relaxed);
            return Err(invalid(format!("正文合计超过 {} 字节", self.limit)));
        }
        Ok(())
    }

    /// 还回 `n` 字节：正文用完（写进缓存、丢掉）之后调用。
    pub fn release(&self, n: usize) {
        use std::sync::atomic::Ordering;
        self.used.fetch_sub(n, Ordering::Relaxed);
    }
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// 发请求、读完应答。`max_body` 是这一份正文的上限（按实际读到的算），`budget` 是几份合起来的。
pub async fn get<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &Request<'_>,
    max_body: usize,
    budget: &BodyBudget,
) -> io::Result<Response> {
    let mut text = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: scepter\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        req.path, req.host
    );
    // 清单里读出来的值也要合法（坏了的不带，退回无条件 GET；这时也不认 304）
    let conditional = req.if_none_match.filter(|e| entity_tag(e));
    if let Some(etag) = conditional {
        text.push_str(&format!("If-None-Match: {etag}\r\n"));
    }
    text.push_str("\r\n");
    stream.write_all(text.as_bytes()).await?;
    // TLS、ws 这类带缓冲的流不 flush 可能一直不发
    stream.flush().await?;
    read_response(stream, conditional.is_some(), max_body, budget).await
}

/// 应答头里我们关心的。
#[derive(Debug, Default)]
struct Head {
    status: u16,
    content_length: Option<usize>,
    chunked: bool,
    etag: Option<String>,
}

async fn read_response<S: AsyncRead + Unpin>(
    stream: &mut S,
    conditional: bool,
    max_body: usize,
    budget: &BodyBudget,
) -> io::Result<Response> {
    let mut r = Reader {
        budget,
        taken: 0,
        keep: false,
        stream,
        buf: Vec::new(),
        pos: 0,
        head_budget: MAX_HEAD,
        chunk_budget: MAX_CHUNK_OVERHEAD,
    };
    let result = read_with(&mut r, conditional, max_body).await;
    // 成功时正文的额度由调用方用完后还（`BodyBudget::release`）；失败、被丢弃（超时）时 Reader 析构时还
    r.keep = result.is_ok();
    result
}

async fn read_with<S: AsyncRead + Unpin>(
    r: &mut Reader<'_, S>,
    conditional: bool,
    max_body: usize,
) -> io::Result<Response> {
    let mut informational = 0;
    let head = loop {
        let head = r.head().await?;
        match head.status {
            101 => return Err(invalid("服务器要换协议（101）")),
            100..=199 => {
                informational += 1;
                if informational > MAX_INFORMATIONAL {
                    return Err(invalid("1xx 应答太多"));
                }
            }
            200 => break head,
            // 304 在头部结束时就结束了
            304 if conditional => return Ok(Response::NotModified),
            // 不跟随重定向：配置要写最终地址
            code => return Err(invalid(format!("HTTP 状态 {code}"))),
        }
    };
    let body = if head.chunked {
        r.chunked(max_body).await?
    } else if let Some(len) = head.content_length {
        if len > max_body {
            return Err(invalid(format!("正文太大（{len} 字节，最多 {max_body}）")));
        }
        // 先整份预留，再分配
        r.take(len)?;
        r.exact(len).await?
    } else {
        r.until_eof(max_body).await?
    };
    Ok(Response::Ok {
        body,
        etag: head.etag,
    })
}

struct Reader<'a, S> {
    budget: &'a BodyBudget,
    /// 这次从 `budget` 扣了多少。
    taken: usize,
    /// 成功读完：扣的额度交给调用方，析构时不还。
    keep: bool,
    stream: &'a mut S,
    buf: Vec<u8>,
    /// `buf` 里从这里往后是还没用的字节。
    pos: usize,
    /// 头部额度还剩多少字节。
    head_budget: usize,
    /// chunk 开销的额度还剩多少字节。
    chunk_budget: usize,
}

impl<S> Drop for Reader<'_, S> {
    fn drop(&mut self) {
        if !self.keep {
            self.budget.release(self.taken);
        }
    }
}

impl<S: AsyncRead + Unpin> Reader<'_, S> {
    fn take(&mut self, n: usize) -> io::Result<()> {
        self.budget.take(n)?;
        self.taken += n;
        Ok(())
    }

    /// 再读一些进缓冲；EOF 时报 `UnexpectedEof`。
    async fn fill(&mut self) -> io::Result<()> {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        self.buf.reserve(8 * 1024);
        match self.stream.read_buf(&mut self.buf).await? {
            0 => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "应答没收完连接就关了",
            )),
            _ => Ok(()),
        }
    }

    fn pending(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    async fn head(&mut self) -> io::Result<Head> {
        loop {
            let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
            let mut response = httparse::Response::new(&mut headers);
            let pending = &self.buf[self.pos..];
            match response.parse(pending) {
                Ok(httparse::Status::Complete(n)) => {
                    if n > self.head_budget {
                        return Err(invalid("应答头太长"));
                    }
                    let head = parse_head(&response)?;
                    self.head_budget -= n;
                    self.pos += n;
                    return Ok(head);
                }
                Ok(httparse::Status::Partial) => {
                    if pending.len() >= self.head_budget {
                        return Err(invalid("应答头太长"));
                    }
                }
                Err(e) => return Err(invalid(format!("应答头不对: {e}"))),
            }
            self.fill().await?;
        }
    }

    /// 读一行（到 `\n`，去掉 `\r`），算在 chunk 开销的额度里，单行最长 `max`。
    async fn line(&mut self, max: usize) -> io::Result<Vec<u8>> {
        loop {
            let pending = self.pending();
            if let Some(end) = pending.iter().position(|&b| b == b'\n') {
                let used = end + 1;
                if used > max || used > self.chunk_budget {
                    return Err(invalid("chunk 的长度行或 trailer 太长"));
                }
                let mut line = pending[..end].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                self.chunk_budget -= used;
                self.pos += used;
                return Ok(line);
            }
            if pending.len() >= max || pending.len() >= self.chunk_budget {
                return Err(invalid("chunk 的长度行或 trailer 太长"));
            }
            self.fill().await?;
        }
    }

    /// 读正好 `n` 个字节，追加到 `out`。
    async fn read_into(&mut self, out: &mut Vec<u8>, n: usize) -> io::Result<()> {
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

    async fn exact(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut body = Vec::with_capacity(n);
        self.read_into(&mut body, n).await?;
        Ok(body)
    }

    async fn chunked(&mut self, max_body: usize) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        loop {
            let line = self.line(MAX_CHUNK_LINE).await?;
            // 扩展（`;` 后面的）不管
            let size = line.split(|&b| b == b';').next().unwrap_or_default();
            // 只有十六进制数字（`from_str_radix` 还认 `+`），前后的空白容忍
            let size = std::str::from_utf8(size)
                .ok()
                .map(|s| s.trim_matches([' ', '\t']))
                .filter(|s| {
                    !s.is_empty() && s.len() <= 8 && s.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .and_then(|s| usize::from_str_radix(s, 16).ok())
                .ok_or_else(|| invalid("chunk 的长度不对"))?;
            if size == 0 {
                break;
            }
            if body.len() + size > max_body {
                return Err(invalid(format!("正文太大（最多 {max_body} 字节）")));
            }
            self.take(size)?;
            self.read_into(&mut body, size).await?;
            // 数据后面要正好是 CRLF（不收单独的 LF），也算 chunk 的开销
            if self.chunk_budget < 2 {
                return Err(invalid("chunk 的长度行或 trailer 太长"));
            }
            self.chunk_budget -= 2;
            let mut crlf = Vec::with_capacity(2);
            self.read_into(&mut crlf, 2).await?;
            if crlf != b"\r\n" {
                return Err(invalid("chunk 的数据后面不是 CRLF"));
            }
        }
        // trailer，直到空行
        while !self.line(MAX_CHUNK_LINE).await?.is_empty() {}
        Ok(body)
    }

    /// 没有长度：读到 EOF（TLS 截断由下层报错）。
    async fn until_eof(&mut self, max_body: usize) -> io::Result<Vec<u8>> {
        let mut body = self.pending().to_vec();
        self.pos = self.buf.len();
        if body.len() > max_body {
            return Err(invalid(format!("正文太大（最多 {max_body} 字节）")));
        }
        self.take(body.len())?;
        // 一段段读，读进来之前先扣额度
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = self.stream.read(&mut chunk).await?;
            if n == 0 {
                return Ok(body);
            }
            if body.len() + n > max_body {
                return Err(invalid(format!("正文太大（最多 {max_body} 字节）")));
            }
            self.take(n)?;
            body.extend_from_slice(&chunk[..n]);
        }
    }
}

/// 一个实体标签（RFC 9110 8.8.3）：`"…"` 或 `W/"…"`，引号里是 etagc（可见 ASCII 除了 `"`，加上 0x80 以上），不太长。
fn entity_tag(v: &str) -> bool {
    let opaque = v.strip_prefix("W/").unwrap_or(v);
    v.len() <= MAX_ETAG
        && opaque.len() >= 2
        && opaque.starts_with('"')
        && opaque.ends_with('"')
        && opaque[1..opaque.len() - 1]
            .bytes()
            .all(|b| b == 0x21 || (0x23..=0x7e).contains(&b) || b >= 0x80)
}

fn parse_head(response: &httparse::Response) -> io::Result<Head> {
    let mut head = Head {
        status: response.code.unwrap_or_default(),
        ..Default::default()
    };
    let mut transfer_encoding = false;
    for h in response.headers.iter() {
        let name = h.name;
        let value = std::str::from_utf8(h.value)
            .map(str::trim)
            .map_err(|_| invalid(format!("头 {name} 不是 UTF-8")));
        if name.eq_ignore_ascii_case("content-length") {
            // 只有十进制数字（`parse` 还认 `+`）
            let len = value?;
            let len =
                (!len.is_empty() && len.len() <= 12 && len.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| len.parse::<usize>().ok())
                    .flatten()
                    .ok_or_else(|| invalid("Content-Length 不对"))?;
            if head.content_length.is_some_and(|old| old != len) {
                return Err(invalid("Content-Length 前后不一致"));
            }
            head.content_length = Some(len);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            // 只认单独的 chunked（再套别的编码我们解不了）
            if transfer_encoding || !value?.eq_ignore_ascii_case("chunked") {
                return Err(invalid("Transfer-Encoding 只支持 chunked"));
            }
            transfer_encoding = true;
            head.chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding") {
            if !value?.eq_ignore_ascii_case("identity") {
                return Err(invalid("Content-Encoding 只支持 identity（不压缩）"));
            }
        } else if name.eq_ignore_ascii_case("etag") {
            // 不是一个合法的实体标签（包括 `*`、几个拼在一起的）就不记，不影响这次下载
            if let Ok(v) = value
                && entity_tag(v)
            {
                head.etag = Some(v.to_string());
            }
        }
    }
    if head.chunked && head.content_length.is_some() {
        return Err(invalid("Transfer-Encoding 和 Content-Length 都有"));
    }
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read(bytes: &[u8], conditional: bool, max: usize) -> io::Result<Response> {
        let mut s = bytes;
        read_response(&mut s, conditional, max, &BodyBudget::new(usize::MAX)).await
    }

    fn ok(body: &[u8], etag: Option<&str>) -> Response {
        Response::Ok {
            body: body.to_vec(),
            etag: etag.map(Into::into),
        }
    }

    #[tokio::test]
    async fn bodies() {
        let r = read(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: W/\"s1-ab\"\r\n\r\nhello",
            false,
            16,
        )
        .await
        .unwrap();
        assert_eq!(r, ok(b"hello", Some("W/\"s1-ab\"")));
        // chunked，带扩展、trailer；1xx 先跳过
        let r = read(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=1\r\nhel\r\n2\r\nlo\r\n0\r\nX-T: 1\r\n\r\n",
            false,
            16,
        )
        .await
        .unwrap();
        assert_eq!(r, ok(b"hello", None));
        // 读到 EOF
        let r = read(b"HTTP/1.1 200 OK\r\n\r\nhello", false, 16)
            .await
            .unwrap();
        assert_eq!(r, ok(b"hello", None));
        // 304 只在条件请求时认
        assert_eq!(
            read(b"HTTP/1.1 304 Not Modified\r\n\r\n", true, 16)
                .await
                .unwrap(),
            Response::NotModified
        );
        assert!(
            read(b"HTTP/1.1 304 Not Modified\r\n\r\n", false, 16)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn many_small_chunks_are_not_limited_by_the_head_budget() {
        let mut v = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..5000 {
            v.extend_from_slice(b"1\r\nx\r\n");
        }
        v.extend_from_slice(b"0\r\n\r\n");
        let Response::Ok { body, .. } = read(&v, false, 8192).await.unwrap() else {
            panic!()
        };
        assert_eq!(body.len(), 5000);
    }

    #[tokio::test]
    async fn errors() {
        let err = |r: io::Result<Response>| r.unwrap_err().to_string();
        assert!(
            err(read(b"HTTP/1.1 302 Found\r\nLocation: x\r\n\r\n", false, 16).await)
                .contains("302")
        );
        assert!(err(read(b"HTTP/1.1 101 Switching\r\n\r\n", false, 16).await).contains("101"));
        assert!(
            err(read(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n", false, 16).await)
                .contains("太大")
        );
        assert!(
            err(read(b"HTTP/1.1 200 OK\r\n\r\n01234567890123456", false, 16).await)
                .contains("太大")
        );
        assert!(
            err(read(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n11\r\n",
                false,
                16
            )
            .await)
            .contains("太大")
        );
        assert!(
            err(read(
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nx",
                false,
                16
            )
            .await)
            .contains("identity")
        );
        assert!(
            err(read(
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx",
                false,
                16
            )
            .await)
            .contains("不一致")
        );
        assert!(
            err(read(
                b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                false,
                16
            )
            .await)
            .contains("都有")
        );
        // 正文没收完：Content-Length 和 chunked 都要读足
        assert!(
            read(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel",
                false,
                16
            )
            .await
            .is_err()
        );
        assert!(
            read(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
                false,
                16
            )
            .await
            .is_err()
        );
        let long = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert!(err(read(long.as_bytes(), false, 16).await).contains("太长"));
        let mut many = String::from("HTTP/1.1 100 Continue\r\n\r\n").repeat(5);
        many.push_str("HTTP/1.1 200 OK\r\n\r\n");
        assert!(err(read(many.as_bytes(), false, 16).await).contains("1xx"));
    }

    #[tokio::test]
    async fn strict_lengths_and_entity_tags() {
        let e = |r: io::Result<Response>| r.unwrap_err().to_string();
        assert!(
            e(read(b"HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\nx", false, 16).await)
                .contains("Content-Length")
        );
        assert!(
            e(read(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\nx\r\n0\r\n\r\n",
                false,
                16
            )
            .await)
            .contains("chunk")
        );
        assert!(
            e(read(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\n0\r\n\r\n",
                false,
                16
            )
            .await)
            .contains("CRLF")
        );
        for (etag, kept) in [
            ("\"a\"", true),
            ("W/\"a\"", true),
            ("*", false),
            ("\"a\", \"b\"", false),
            ("a", false),
            ("\"a\"b\"", false),
        ] {
            let text = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nETag: {etag}\r\n\r\nx");
            let want = ok(b"x", kept.then_some(etag));
            assert_eq!(
                read(text.as_bytes(), false, 16).await.unwrap(),
                want,
                "{etag}"
            );
        }
        // 坏了的 ETag 不发
        let mut out = Vec::new();
        let mut stream = tokio::io::join(
            &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"[..],
            &mut out,
        );
        let req = Request {
            host: "h",
            path: "/",
            if_none_match: Some("\"a\r\nX: y\""),
        };
        let budget = BodyBudget::new(usize::MAX);
        get(&mut stream, &req, 16, &budget).await.unwrap();
        assert!(!String::from_utf8_lossy(&out).contains("If-None-Match"));
        // 没发条件头（ETag 不合法，没带上）时不认 304
        let mut out = Vec::new();
        let mut stream = tokio::io::join(&b"HTTP/1.1 304 Not Modified\r\n\r\n"[..], &mut out);
        let req = Request {
            host: "h",
            path: "/",
            if_none_match: Some("*"),
        };
        assert!(get(&mut stream, &req, 16, &budget).await.is_err());
        // 几份共用的额度：合起来超了就停
        let shared = BodyBudget::new(8);
        let five = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let mut s = &five[..];
        read_response(&mut s, false, 16, &shared).await.unwrap();
        let mut s = &five[..];
        assert!(
            read_response(&mut s, false, 16, &shared)
                .await
                .unwrap_err()
                .to_string()
                .contains("合计")
        );
        // 失败的那次不占额度；用完还回去后又能下
        let mut s = &five[..];
        assert!(read_response(&mut s, false, 16, &shared).await.is_err());
        shared.release(5);
        let mut s = &five[..];
        read_response(&mut s, false, 16, &shared).await.unwrap();
        // 正文没收完：扣的还回去
        let partial = BodyBudget::new(8);
        let mut s = &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"[..];
        assert!(read_response(&mut s, false, 16, &partial).await.is_err());
        let mut s = &b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n12345678"[..];
        read_response(&mut s, false, 16, &partial).await.unwrap();
    }

    #[tokio::test]
    async fn long_etags_are_dropped() {
        let text = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nETag: \"{}\"\r\n\r\nx",
            "e".repeat(MAX_ETAG)
        );
        assert_eq!(
            read(text.as_bytes(), false, 16).await.unwrap(),
            ok(b"x", None)
        );
    }
}
