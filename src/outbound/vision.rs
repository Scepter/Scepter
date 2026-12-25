//! vless 的 `flow: xtls-rprx-vision`：开头几段数据加填充，确认内层是 TLS 1.3 后从记录边界开始绕过外层 TLS，
//! 见 docs/design/vless.md 第 4 节。
//!
//! 每个方向：UUID(16)，然后是一串块 `命令(1) 内容长度(2) 填充长度(2) 内容 填充`。

use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, ready};

use boring::ssl::SslVersion;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::vless::{Reply, poll_some};
use crate::protocol::vless::Uuid;
use crate::transport::tls::{NoCloseNotify, TlsStream};

/// 块的命令：后面还有块。
const CONTINUE: u8 = 0;
/// 块到此为止，之后是普通的数据，还在外层 TLS 里。
const END: u8 = 1;
/// 块到此为止，之后直接在外层 TLS 下面的流上。
const DIRECT: u8 = 2;

const UUID_LEN: usize = 16;
const HEAD_LEN: usize = 5;

/// 一个块最多带多少内容。有的服务端按 8 KiB 的缓冲处理，整个块（含 UUID 和最多 255 字节的填充）要放得下。
const MAX_CONTENT: usize = 8192 - UUID_LEN - HEAD_LEN - 255;
/// 内层在 TLS 握手时，短的块填充到至少这么长，再加 0 到 499 字节；别的块填充 0 到 255 字节。
const LONG_BLOCK: usize = 900;

/// 两个方向一共看多少段数据，还认不出内层是 TLS 就不再填充。
const SNIFF: u32 = 8;

/// 叠在外层 TLS 上的流。
pub struct Vision<S> {
    tls: Reply<TlsStream<S>>,
    read: Read,
    write: Write,
    /// 拼好了、还没交给 TLS 的块：`out[out_pos..]`。
    out: Vec<u8>,
    out_pos: usize,
    sniff: Sniff,
    uuid: Uuid,
}

enum Read {
    /// 块头（第一个块前面还有 UUID），收到了几个字节、一共几个。
    Head([u8; UUID_LEN + HEAD_LEN], usize, usize),
    /// 块里还没读的内容、填充，和块的命令。
    Block {
        content: usize,
        padding: usize,
        command: u8,
    },
    Plain,
    Direct,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Write {
    Padding,
    Plain,
    Direct,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Vision<S> {
    /// `request`（不填充）和第一个块放在一起，第一次 flush 时发出：填充到长块，盖住请求头的长度。
    /// `udp_open` 是 UDP 通道的第一个帧，放在这个块里，写方向的填充到此为止：之后都是带帧头的 UDP 包，
    /// 不能去认内层的 TLS，包的内容凑巧（或者故意）像 TLS 时会错切到直通。
    pub fn new(
        tls: Reply<TlsStream<S>>,
        uuid: Uuid,
        request: Vec<u8>,
        udp_open: Option<&[u8]>,
    ) -> io::Result<Self> {
        // 直通以后外面看到的是内层的 TLS 1.3 记录，外层也得是 TLS 1.3；服务端同样要求
        if tls.get_ref().ssl().version2() != Some(SslVersion::TLS1_3) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "flow 要求服务器用 TLS 1.3",
            ));
        }
        let mut out = request;
        out.extend_from_slice(&uuid);
        let (command, write) = match udp_open {
            None => (CONTINUE, Write::Padding),
            Some(_) => (END, Write::Plain),
        };
        push_block(&mut out, command, udp_open.unwrap_or_default(), true);
        Ok(Vision {
            tls,
            read: Read::Head([0; _], 0, UUID_LEN + HEAD_LEN),
            write,
            out,
            out_pos: 0,
            sniff: Sniff::new(),
            uuid,
        })
    }

    /// 把拼好的块都交给 TLS。
    fn poll_out(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if self.out.is_empty() {
            return Poll::Ready(Ok(()));
        }
        while self.out_pos < self.out.len() {
            let n = ready!(Pin::new(&mut self.tls).poll_write(cx, &self.out[self.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += n;
        }
        self.out.clear();
        self.out_pos = 0;
        if self.write != Write::Padding {
            // 不会再有块了
            self.out = Vec::new();
        }
        if self.write == Write::Direct {
            self.tls.get_mut().bypass_write();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            match &mut self.read {
                Read::Plain => return Pin::new(&mut self.tls).poll_read(cx, buf),
                Read::Direct => return self.tls.get_mut().poll_read_raw(cx, buf),
                Read::Head(head, have, need) => {
                    let started = *have > 0;
                    let n = ready!(poll_some(&mut self.tls, cx, &mut head[*have..*need]))
                        .map_err(|e| if started { mid_block(e) } else { e })?;
                    if n == 0 {
                        // 块之间关闭是正常的：内层不是 TLS、很快就说完了
                        return Poll::Ready(match have {
                            0 => Ok(()),
                            _ => Err(truncated()),
                        });
                    }
                    *have += n;
                    if have < need {
                        continue;
                    }
                    let (uuid, block) = head[..*need].split_at(*need - HEAD_LEN);
                    if !uuid.is_empty() && uuid != self.uuid {
                        return Poll::Ready(Err(invalid("服务器的数据没有按 flow 填充".into())));
                    }
                    if block[0] > DIRECT {
                        return Poll::Ready(Err(invalid(format!("不认识的块: {}", block[0]))));
                    }
                    self.read = Read::Block {
                        command: block[0],
                        content: usize::from(u16::from_be_bytes([block[1], block[2]])),
                        padding: usize::from(u16::from_be_bytes([block[3], block[4]])),
                    };
                }
                Read::Block {
                    content: n @ 1.., ..
                } => {
                    let want = buf.remaining().min(*n);
                    let part = buf.initialize_unfilled_to(want);
                    let got = ready!(poll_some(&mut self.tls, cx, part)).map_err(mid_block)?;
                    if got == 0 {
                        return Poll::Ready(Err(truncated()));
                    }
                    *n -= got;
                    self.sniff.downlink(&part[..got]);
                    buf.advance(got);
                    return Poll::Ready(Ok(()));
                }
                Read::Block {
                    padding: n @ 1.., ..
                } => {
                    let mut scratch = [0; 512];
                    let want = scratch.len().min(*n);
                    let got = ready!(poll_some(&mut self.tls, cx, &mut scratch[..want]))
                        .map_err(mid_block)?;
                    if got == 0 {
                        return Poll::Ready(Err(truncated()));
                    }
                    *n -= got;
                }
                Read::Block { command, .. } => {
                    self.read = match *command {
                        CONTINUE => Read::Head([0; _], 0, HEAD_LEN),
                        END => Read::Plain,
                        _ => Read::Direct,
                    }
                }
            }
        }
    }
}

/// 块收到一半时读出的错。
fn mid_block(e: io::Error) -> io::Error {
    NoCloseNotify::or_truncated(e, truncated)
}

fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "填充的块没收完连接就断了")
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Vision<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // 接受了还没交给 TLS 的块，只读的调用方也要推进它。什么时候报写的错误，同 TlsStream
        let out = this.poll_out(cx);
        match (this.poll_read_inner(cx, buf), out) {
            (Poll::Pending, Poll::Ready(Err(e))) => Poll::Ready(Err(e)),
            (read, _) => read,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Vision<S> {
    /// 填充时一次最多接受一个块的内容。上一个块全交给 TLS 之前不看新数据：返回 Pending 的调用不改变状态。
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        match this.write {
            Write::Plain => return Pin::new(&mut this.tls).poll_write(cx, data),
            Write::Direct => return this.tls.get_mut().poll_write_raw(cx, data),
            Write::Padding if data.is_empty() => return Poll::Ready(Ok(0)),
            Write::Padding => {}
        }
        let data = &data[..data.len().min(MAX_CONTENT)];
        let (len, command) = this.sniff.uplink(data);
        push_block(&mut this.out, command, &data[..len], this.sniff.tls());
        this.write = match command {
            CONTINUE => Write::Padding,
            END => Write::Plain,
            _ => Write::Direct,
        };
        // 数据已经接受了：发不完、出错都留给下一次读写（TLS 写坏了以后每次写都报错，不会漏掉）
        let _ = this.poll_out(cx);
        Poll::Ready(Ok(len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        Pin::new(&mut this.tls).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_out(cx))?;
        match this.write {
            Write::Direct => this.tls.get_mut().poll_shutdown_raw(cx),
            _ => Pin::new(&mut this.tls).poll_shutdown(cx),
        }
    }
}

/// 追加一个块。`long`：内层在 TLS 握手，或者要盖住前面的请求头。
fn push_block(out: &mut Vec<u8>, command: u8, content: &[u8], long: bool) {
    let mut random = [0; 2];
    boring::rand::rand_bytes(&mut random).expect("BoringSSL 的 RAND_bytes 不返回失败");
    let random = usize::from(u16::from_be_bytes(random));
    let padding = if long && content.len() < LONG_BLOCK {
        LONG_BLOCK - content.len() + random % 500
    } else {
        random % 256
    };
    out.reserve(HEAD_LEN + content.len() + padding);
    out.push(command);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding, 0);
}

const RECORD_HEAD: usize = 5;
const APPLICATION_DATA: u8 = 23;

/// 从两个方向的明文认出内层的 TLS，决定写方向什么时候不再填充。
struct Sniff {
    /// 还能看几段数据。
    left: u32,
    /// 看到了 ClientHello：跟着写方向的记录走。
    records: Option<Records>,
    /// 读方向的 ServerHello（整条记录），收齐为止。
    server: Vec<u8>,
    /// ServerHello 选的是不是 TLS 1.3。
    tls13: Option<bool>,
}

impl Sniff {
    fn new() -> Self {
        Sniff {
            left: SNIFF,
            records: None,
            server: Vec::new(),
            tls13: None,
        }
    }

    fn tls(&self) -> bool {
        self.records.is_some()
    }

    /// 读到了一段内容。
    fn downlink(&mut self, data: &[u8]) {
        if self.tls13.is_some() || (self.left == 0 && self.server.is_empty()) {
            return;
        }
        self.left = self.left.saturating_sub(1);
        if self.server.is_empty() && !(data.starts_with(&[22, 3, 3]) && data.get(5) == Some(&2)) {
            return;
        }
        self.server.extend_from_slice(data);
        let len = RECORD_HEAD + usize::from(u16::from_be_bytes([self.server[3], self.server[4]]));
        if self.server.len() >= len {
            self.tls13 = Some(is_tls13(&self.server[RECORD_HEAD..len]));
            self.server = Vec::new();
        }
    }

    /// 要写一段内容：这个块带多少字节、用什么命令。
    fn uplink(&mut self, data: &[u8]) -> (usize, u8) {
        self.left = self.left.saturating_sub(1);
        if self.records.is_none() && data.starts_with(&[22, 3]) && data.get(5) == Some(&1) {
            self.records = Some(Records::default());
        }
        let Some(records) = &mut self.records else {
            let command = if self.left == 0 { END } else { CONTINUE };
            return (data.len(), command);
        };
        match records.application_data_end(data) {
            Ok(None) => (data.len(), CONTINUE),
            Ok(Some(end)) if self.tls13 == Some(true) => (end, DIRECT),
            Ok(Some(end)) => (end, END),
            Err(NotTls) => (data.len(), END),
        }
    }
}

/// 顺着一串 TLS 记录走，记录头和内容都可以分几段到。
#[derive(Default)]
struct Records {
    head: [u8; RECORD_HEAD],
    have: usize,
    /// 当前记录的内容还有多少字节。
    body: usize,
}

struct NotTls;

impl Records {
    /// `data` 是接着上一次的数据。里面有应用数据记录结束的话，返回第一条结束的位置。
    fn application_data_end(&mut self, data: &[u8]) -> Result<Option<usize>, NotTls> {
        let mut pos = 0;
        while pos < data.len() {
            if self.have < RECORD_HEAD {
                self.head[self.have] = data[pos];
                self.have += 1;
                pos += 1;
                if self.have == RECORD_HEAD {
                    if !(20..=APPLICATION_DATA).contains(&self.head[0]) || self.head[1] != 3 {
                        return Err(NotTls);
                    }
                    self.body = usize::from(u16::from_be_bytes([self.head[3], self.head[4]]));
                }
            } else {
                let n = self.body.min(data.len() - pos);
                self.body -= n;
                pos += n;
            }
            if self.have == RECORD_HEAD && self.body == 0 {
                self.have = 0;
                if self.head[0] == APPLICATION_DATA {
                    return Ok(Some(pos));
                }
            }
        }
        Ok(None)
    }
}

/// ServerHello 的 supported_versions 扩展选了 TLS 1.3（RFC 8446 4.2.1）。
fn is_tls13(hello: &[u8]) -> bool {
    let parse = || {
        // 类型(1) 长度(3) 版本(2) 随机数(32)
        let rest = hello.get(38..)?;
        let (&session, rest) = rest.split_first()?;
        // 套件(2) 压缩(1) 扩展总长(2)
        let mut rest = rest.get(usize::from(session) + 5..)?;
        while let Some((head, tail)) = rest.split_first_chunk::<4>() {
            let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
            let body = tail.get(..len)?;
            if head[..2] == [0, 43] {
                return Some(body == [3, 4]);
            }
            rest = &tail[len..];
        }
        None
    };
    parse().unwrap_or(false)
}

#[cfg(test)]
mod tests;
