//! 一次 HTTP(S) 测试：经过节点拨到测试地址（https 再握一次 TLS），发 `HEAD`，读到状态行为止。
//!
//! 只连到代理服务器的端口不够：会漏掉认证、代理握手、远端解析和到测试站这一段。
//! 延迟从开始拨号算到收到状态行；`timeout` 覆盖整个过程（解析、拨号、握手、写请求、读状态行）。

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use super::{Condition, Failure};
use crate::dial::Stream;
use crate::dns::Dns;
use crate::outbound::{Node, Picked, Via};
use crate::session::{Address, Dial};
use crate::transport::tls;

/// 状态行（和跳过的 1xx 响应里每一行）最长多少字节，含行尾的 `\r`。
const MAX_LINE: usize = 1024;
/// 最多跳过几个 1xx 响应。
const MAX_INFORMATIONAL: usize = 4;
/// 读到最终的状态行之前，最多一共读多少字节（含跳过的 1xx 头部）。
const MAX_HEAD: usize = 8 * 1024;

/// 经过 `node`（和它的 detour 路径 `via`）测一次，成功返回延迟。
pub async fn probe(
    node: &Node,
    via: Option<&Picked>,
    condition: &Condition,
    dns: &Dns,
) -> Result<Duration, Failure> {
    let start = Instant::now();
    let via = match via {
        Some(picked) => Via::Detour(picked),
        None => Via::Local,
    };
    match tokio::time::timeout(condition.timeout, attempt(node, via, condition, dns)).await {
        Ok(Ok(())) => Ok(start.elapsed()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Failure::Timeout),
    }
}

async fn attempt(
    node: &Node,
    via: Via<'_>,
    condition: &Condition,
    dns: &Dns,
) -> Result<(), Failure> {
    let url = &condition.url;
    let dst = Address::from_host(&url.host, url.port);
    // 内核自己拨号：没有入站，也没有路由时的解析结果
    let dial = Dial {
        dst: &dst,
        inbound: None,
        resolved: None,
    };
    let stream = node
        .connect(via, dial, dns)
        .await
        .map_err(|e| Failure::Dial(e.to_string()))?;
    // https：在节点给的流上再握一次 TLS，外层（如果有）验证的是节点，这一层验证测试站
    let mut stream: Stream = if url.https {
        let tls = tls::connect_https(stream, &url.host)
            .await
            .map_err(|e| Failure::Dial(format!("TLS: {e}")))?;
        Box::new(tls)
    } else {
        stream
    };
    // Host 头：IPv6 要加方括号，非默认端口要带上
    let host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    let host = if url.port == url.default_port() {
        host
    } else {
        format!("{host}:{}", url.port)
    };
    let request = format!(
        "HEAD {} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: spectra\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path
    );
    // flush：TLS、ws 这类带缓冲的流不 flush 可能一直不发，两边都在等
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| Failure::Dial(e.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|e| Failure::Dial(e.to_string()))?;
    let status = read_status(&mut stream).await?;
    if status == condition.expect {
        Ok(())
    } else {
        Err(Failure::Status(status))
    }
}

/// 读出最终响应的状态码：跳过 `1xx`（RFC 9110 15.2），不跟随重定向。
async fn read_status<R: AsyncRead + Unpin>(stream: &mut R) -> Result<u16, Failure> {
    let mut reader = Lines::new(stream);
    for _ in 0..=MAX_INFORMATIONAL {
        let line = reader.next().await?;
        let status = parse_status(&line)?;
        if !(100..200).contains(&status) {
            return Ok(status);
        }
        // 1xx 只有头部没有正文，读到空行为止
        while !reader.next().await?.is_empty() {}
    }
    Err(Failure::Protocol("1xx 响应太多".into()))
}

/// `HTTP/1.1 204 No Content` → 204。
fn parse_status(line: &[u8]) -> Result<u16, Failure> {
    let bad = || Failure::Protocol(format!("状态行 {:?}", String::from_utf8_lossy(line)));
    let rest = line.strip_prefix(b"HTTP/1.").ok_or_else(bad)?;
    let code = match rest {
        [b'0' | b'1', b' ', a, b, c, ..] if rest.len() == 5 || rest[5] == b' ' => [*a, *b, *c],
        _ => return Err(bad()),
    };
    if !code.iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    let code = std::str::from_utf8(&code).map_err(|_| bad())?;
    code.parse().map_err(|_| bad())
}

/// 按行读，每行最多 [`MAX_LINE`] 字节，一共最多 [`MAX_HEAD`] 字节。多读到的留在缓冲里给下一行。
struct Lines<'a, R> {
    stream: &'a mut R,
    buf: Vec<u8>,
    /// 一共读了多少字节。
    total: usize,
}

impl<'a, R: AsyncRead + Unpin> Lines<'a, R> {
    fn new(stream: &'a mut R) -> Self {
        Lines {
            stream,
            buf: Vec::new(),
            total: 0,
        }
    }

    /// 下一行，不含行尾的 `\r\n`（也接受只有 `\n`）。行长按换行的位置算，
    /// 和对方怎么分包无关：一次读到超长的一行连同换行，也要拒绝。
    async fn next(&mut self) -> Result<Vec<u8>, Failure> {
        let too_long = || Failure::Protocol("一行太长".into());
        loop {
            if let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
                if end > MAX_LINE {
                    return Err(too_long());
                }
                let mut line: Vec<u8> = self.buf.drain(..=end).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(line);
            }
            if self.buf.len() > MAX_LINE {
                return Err(too_long());
            }
            if self.total >= MAX_HEAD {
                return Err(Failure::Protocol("响应头太长".into()));
            }
            // 最多读到正好 MAX_HEAD：否则最后一次读可能越过上限，又带着一个换行先被当成一行返回
            let mut chunk = [0u8; 512];
            let room = chunk.len().min(MAX_HEAD - self.total);
            let n = self
                .stream
                .read(&mut chunk[..room])
                .await
                .map_err(|e| Failure::Protocol(e.to_string()))?;
            if n == 0 {
                return Err(Failure::Protocol("还没收到状态行，连接就关闭了".into()));
            }
            self.total += n;
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn status(response: &[u8]) -> Result<u16, Failure> {
        let mut reader = response;
        read_status(&mut reader).await
    }

    /// 先返回 `first` 字节，之后每次最多 `chunk` 字节：读取的边界和 512 对不齐。
    struct Uneven<'a> {
        data: &'a [u8],
        first: usize,
        chunk: usize,
    }

    impl AsyncRead for Uneven<'_> {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let limit = std::mem::replace(&mut self.first, 0);
            let limit = if limit > 0 { limit } else { self.chunk };
            let n = limit.min(buf.remaining()).min(self.data.len());
            buf.put_slice(&self.data[..n]);
            self.data = &self.data[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn status_uneven(response: &[u8]) -> Result<u16, Failure> {
        let mut reader = Uneven {
            data: response,
            first: 100,
            chunk: 4096,
        };
        read_status(&mut reader).await
    }

    #[tokio::test]
    async fn statuses() {
        assert_eq!(status(b"HTTP/1.1 204 No Content\r\n\r\n").await, Ok(204));
        assert_eq!(status(b"HTTP/1.0 200 OK\r\n").await, Ok(200));
        // 没有原因短语也行
        assert_eq!(status(b"HTTP/1.1 204\r\n").await, Ok(204));
        assert_eq!(
            status(b"HTTP/1.1 302 Found\nLocation: x\n\n").await,
            Ok(302)
        );
        // 跳过 1xx
        assert_eq!(
            status(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n")
                .await,
            Ok(204)
        );
        let protocol = |r: Result<u16, Failure>| matches!(r, Err(Failure::Protocol(_)));
        assert!(protocol(status(b"").await));
        assert!(protocol(status(b"HTTP/1.1 20").await));
        assert!(protocol(status(b"SSH-2.0-OpenSSH\r\n").await));
        assert!(protocol(status(b"HTTP/2 204\r\n").await));
        assert!(protocol(status(b"HTTP/1.1 2x4 OK\r\n").await));
        assert!(protocol(status(b"HTTP/1.1 2044 OK\r\n").await));
        assert!(protocol(status(&[b'x'; 4096]).await), "太长");
        // 超长的一行和换行一起到达（读到的一块里就有换行）也要拒绝
        let mut long = b"HTTP/1.1 204 ".to_vec();
        long.extend_from_slice(&[b'x'; MAX_LINE]);
        long.extend_from_slice(b"\r\n");
        assert!(protocol(status(&long).await), "超长的状态行");
        // 正好不超过的可以（行长含行尾的 \r）
        let mut ok = b"HTTP/1.1 204 ".to_vec();
        ok.resize(MAX_LINE - 1, b'x');
        ok.extend_from_slice(b"\r\n");
        assert_eq!(status(&ok).await, Ok(204));
        // 1xx 的头部一共太长
        let mut head = b"HTTP/1.1 100 Continue\r\n".to_vec();
        for _ in 0..20 {
            head.extend_from_slice(&[b'x'; 1000]);
            head.extend_from_slice(b"\r\n");
        }
        assert!(protocol(status(&head).await), "1xx 头部太长");
        // 临界点：最终状态行的换行正好是第 MAX_HEAD 个字节时可以，多一个字节就不行
        let ending_at = |len: usize| {
            let mut head = b"HTTP/1.1 100 Continue\r\n".to_vec();
            // 填充行每行 502 字节，最后留下 500 到 1000 字节给空行和最终状态行（单行不超过 MAX_LINE）
            while len - head.len() - 2 > 1000 {
                head.extend_from_slice(&[b'x'; 500]);
                head.extend_from_slice(b"\r\n");
            }
            head.extend_from_slice(b"\r\n");
            let mut last = b"HTTP/1.1 204 ".to_vec();
            last.resize(len - head.len() - 2, b'x');
            last.extend_from_slice(b"\r\n");
            head.extend_from_slice(&last);
            assert_eq!(head.len(), len);
            head
        };
        for len in [MAX_HEAD, MAX_HEAD + 1] {
            let want_ok = len == MAX_HEAD;
            for result in [
                status(&ending_at(len)).await,
                status_uneven(&ending_at(len)).await,
            ] {
                assert_eq!(result.is_ok(), want_ok, "{len}: {result:?}");
            }
        }
        let many = b"HTTP/1.1 100 Continue\r\n\r\n".repeat(MAX_INFORMATIONAL + 1);
        assert!(protocol(status(&many).await));
    }
}
