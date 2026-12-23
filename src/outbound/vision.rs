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
use crate::transport::tls::TlsStream;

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
                    let n = ready!(poll_some(&mut self.tls, cx, &mut head[*have..*need]))?;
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
                    let got = ready!(poll_some(&mut self.tls, cx, part))?;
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
                    let got = ready!(poll_some(&mut self.tls, cx, &mut scratch[..want]))?;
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
mod tests {
    use super::*;
    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslMethod};
    use boring::x509::X509;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio_boring::SslStream;

    use crate::transport::tls::{Connector, Fingerprint, Require, Trust};

    const UUID: Uuid = [7; UUID_LEN];
    const REQUEST: &[u8] = b"REQUEST";
    /// 应答头：版本、两个字节的附加信息。
    const REPLY: &[u8] = &[0, 2, 9, 9];

    /// 客户端的 TLS 和对端。对端用 BoringSSL：它不预读，切换后能直接读写下面的管道。
    async fn tls(
        capacity: usize,
        max: SslVersion,
    ) -> (TlsStream<DuplexStream>, SslStream<DuplexStream>) {
        let cert = rcgen::generate_simple_self_signed(vec!["v.test".to_owned()]).unwrap();
        let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        server
            .set_certificate(&X509::from_pem(cert.cert.pem().as_bytes()).unwrap())
            .unwrap();
        let key = PKey::private_key_from_pem(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        server.set_private_key(&key).unwrap();
        server.set_max_proto_version(Some(max)).unwrap();
        let server = server.build();
        let client = Connector::new(
            Trust::Insecure,
            "v.test",
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .unwrap();
        let (mine, theirs) = tokio::io::duplex(capacity);
        let (client, server) =
            tokio::join!(client.connect(mine), tokio_boring::accept(&server, theirs));
        (client.unwrap(), server.unwrap())
    }

    /// 建好的客户端（首段已经发了）和收完请求头、UUID 的对端。
    async fn pair(capacity: usize) -> (Vision<DuplexStream>, SslStream<DuplexStream>) {
        let (client, mut server) = tls(capacity, SslVersion::TLS1_3).await;
        let mut client = Vision::new(Reply::new(client), UUID, REQUEST.to_vec(), None).unwrap();
        let first = async {
            let mut head = [0; REQUEST.len() + UUID_LEN];
            server.read_exact(&mut head).await.unwrap();
            assert_eq!(head, [REQUEST, &UUID].concat()[..]);
            block(&mut server).await
        };
        let (flushed, (command, content, padding)) = tokio::join!(client.flush(), first);
        flushed.unwrap();
        assert_eq!((command, content.len()), (0, 0));
        assert!(
            (900..1400).contains(&padding),
            "首段要盖住请求头: {padding}"
        );
        (client, server)
    }

    /// 对端读一个块：命令、内容、填充长度。
    async fn block(server: &mut SslStream<DuplexStream>) -> (u8, Vec<u8>, usize) {
        let command = server.read_u8().await.unwrap();
        let content = server.read_u16().await.unwrap();
        let padding = usize::from(server.read_u16().await.unwrap());
        let mut body = vec![0; usize::from(content)];
        server.read_exact(&mut body).await.unwrap();
        server.read_exact(&mut vec![0; padding]).await.unwrap();
        (command, body, padding)
    }

    /// 对端发的块。
    fn framed(command: u8, content: &[u8], padding: usize) -> Vec<u8> {
        let mut out = vec![command];
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.extend_from_slice(&(padding as u16).to_be_bytes());
        out.extend_from_slice(content);
        out.resize(out.len() + padding, 0xaa);
        out
    }

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    fn client_hello() -> Vec<u8> {
        record(22, &[&[1][..], &[0; 300]].concat())
    }

    fn server_hello(tls13: bool) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0, 3, 3];
        body.extend([5; 32]);
        body.push(32);
        body.extend([6; 32]);
        body.extend([0x13, 0x01, 0]);
        let mut extensions = vec![0, 51, 0, 4, 1, 2, 3, 4];
        if tls13 {
            extensions.extend([0, 43, 0, 2, 3, 4]);
        }
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
        record(22, &body)
    }

    /// 收块直到不是"继续"，返回内容和最后的命令。
    async fn padded(server: &mut SslStream<DuplexStream>) -> (Vec<u8>, u8) {
        let mut all = Vec::new();
        loop {
            let (command, content, _) = block(server).await;
            all.extend(content);
            if command != CONTINUE {
                return (all, command);
            }
        }
    }

    /// 对端先回 ServerHello，客户端读到以后再发 `up`（按 `step` 切开写）。返回对端收到的两部分：
    /// 填充的内容（连同 ClientHello）、之后的，和切换的命令。
    async fn uplink(tls13: bool, up: &[u8], step: usize) -> (Vec<u8>, Vec<u8>, u8) {
        let (mut client, mut server) = pair(1 << 20).await;
        client.write_all(&client_hello()).await.unwrap();
        let hello = server_hello(tls13);
        let down = [REPLY, &UUID, &framed(CONTINUE, &hello, 30)].concat();
        server.write_all(&down).await.unwrap();
        let mut got = vec![0; hello.len()];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, hello);
        let write = async {
            for part in up.chunks(step) {
                client.write_all(part).await.unwrap();
            }
            client.shutdown().await.unwrap();
        };
        let read = async {
            let (content, command) = padded(&mut server).await;
            let mut rest = Vec::new();
            if command == DIRECT {
                // 直通：下面的管道上就是原样的数据，之后是 EOF，没有 close_notify
                server.get_mut().read_to_end(&mut rest).await.unwrap();
            } else {
                server.read_to_end(&mut rest).await.unwrap();
            }
            (content, rest, command)
        };
        tokio::join!(write, read).1
    }

    /// 内层是 TLS 1.3：不管应用怎么切着写，都正好在第一条应用数据记录结束的地方切到直通；
    /// 1.2 在同一个位置停止填充，但留在外层 TLS 里。
    #[tokio::test]
    async fn uplink_switches_at_record_boundary() {
        let before = [record(20, &[1]), record(23, &[8; 9000])].concat();
        let after = [record(23, &[9; 700]), record(23, &[1; 20_000])].concat();
        let up = [&before[..], &after].concat();
        for step in [3, 777, before.len(), before.len() + 3, up.len()] {
            for (tls13, command) in [(true, DIRECT), (false, END)] {
                let (padded, rest, got) = uplink(tls13, &up, step).await;
                assert_eq!(got, command, "step {step}");
                assert!(padded == [client_hello(), before.clone()].concat());
                assert!(rest == after, "step {step}");
            }
        }
    }

    /// 内层不是 TLS：看完几段就不再填充，内容不变。
    #[tokio::test]
    async fn plain_uplink_stops_padding() {
        let (mut client, mut server) = pair(1 << 20).await;
        let parts: Vec<Vec<u8>> = (0..12u8).map(|i| vec![i; 100]).collect();
        for part in &parts {
            client.write_all(part).await.unwrap();
        }
        client.shutdown().await.unwrap();
        let (mut all, command) = padded(&mut server).await;
        assert_eq!((command, all.len()), (END, 800));
        server.read_to_end(&mut all).await.unwrap();
        assert_eq!(all, parts.concat());
    }

    /// 下行：块可以跨记录，直通的数据可以和切换的那条记录一起到、甚至有一部分还在那条记录里；
    /// 直通之后的 EOF 是正常的 EOF。
    #[tokio::test]
    async fn downlink() {
        for size in [1, 5, 4096] {
            for (command, tail) in [(DIRECT, &b"in-tls"[..]), (DIRECT, b""), (END, b"in-tls")] {
                let (mut client, mut server) = pair(1 << 20).await;
                let down = [
                    REPLY,
                    &UUID,
                    &framed(CONTINUE, b"", 0),
                    &framed(CONTINUE, b"one", 600),
                    &framed(CONTINUE, b"", 40),
                    &framed(command, &[3; 5000], 7),
                    tail,
                ]
                .concat();
                let (first, second) = down.split_at(REPLY.len() + 9);
                server.write_all(first).await.unwrap();
                server.write_all(second).await.unwrap();
                if command == DIRECT {
                    server.get_mut().write_all(b"raw").await.unwrap();
                    server.get_mut().shutdown().await.unwrap();
                } else {
                    server.write_all(b"raw").await.unwrap();
                    server.shutdown().await.unwrap();
                }
                let mut all = Vec::new();
                let mut buf = vec![0; size];
                loop {
                    match client.read(&mut buf).await.unwrap() {
                        0 => break,
                        n => all.extend_from_slice(&buf[..n]),
                    }
                }
                assert!(all == [b"one", &[3; 5000][..], tail, b"raw"].concat());
            }
        }
    }

    /// UDP 通道：第一个帧在首块里，填充到此为止；之后的内容再像 TLS 1.3 也一直留在外层 TLS 里。
    #[tokio::test]
    async fn udp_never_switches() {
        let (client, mut server) = tls(1 << 20, SslVersion::TLS1_3).await;
        let mut client =
            Vision::new(Reply::new(client), UUID, REQUEST.to_vec(), Some(b"open")).unwrap();
        client.flush().await.unwrap();
        let mut head = [0; REQUEST.len() + UUID_LEN];
        server.read_exact(&mut head).await.unwrap();
        let (command, content, padding) = block(&mut server).await;
        assert_eq!((command, &content[..]), (END, &b"open"[..]));
        assert!(padding >= 800);
        client.write_all(&client_hello()).await.unwrap();
        let hello = server_hello(true);
        let down = [REPLY, &UUID, &framed(CONTINUE, &hello, 0)].concat();
        server.write_all(&down).await.unwrap();
        client.read_exact(&mut vec![0; hello.len()]).await.unwrap();
        let app = record(23, &[1; 50]).repeat(3);
        client.write_all(&app).await.unwrap();
        client.shutdown().await.unwrap();
        let mut all = Vec::new();
        server.read_to_end(&mut all).await.unwrap();
        assert!(all == [client_hello(), app].concat());
    }

    /// 只有一个方向直通时，另一个方向照常走 TLS。
    #[tokio::test]
    async fn directions_switch_separately() {
        let (mut client, mut server) = pair(1 << 20).await;
        let down = [REPLY, &UUID, &framed(DIRECT, b"a", 0)].concat();
        server.write_all(&down).await.unwrap();
        server.get_mut().write_all(b"b").await.unwrap();
        let mut got = [0; 2];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ab");
        client.write_all(b"up").await.unwrap();
        client.flush().await.unwrap();
        let (command, content, _) = block(&mut server).await;
        assert_eq!((command, &content[..]), (CONTINUE, &b"up"[..]));
    }

    /// 写方向直通以后，读方向的 TLS 收到坏记录：BoringSSL 写的 alert 不混进直通的数据。
    #[tokio::test]
    async fn no_alert_after_switch() {
        let (mut client, mut server) = pair(1 << 20).await;
        client.write_all(&client_hello()).await.unwrap();
        let hello = server_hello(true);
        let down = [REPLY, &UUID, &framed(CONTINUE, &hello, 0)].concat();
        server.write_all(&down).await.unwrap();
        client.read_exact(&mut vec![0; hello.len()]).await.unwrap();
        let app = record(23, &[1; 50]);
        client.write_all(&app.repeat(2)).await.unwrap();
        server
            .get_mut()
            .write_all(&record(23, &[0; 40]))
            .await
            .unwrap();
        client.read_u8().await.unwrap_err();
        client.shutdown().await.unwrap();
        assert_eq!(padded(&mut server).await.1, DIRECT);
        let mut rest = Vec::new();
        server.get_mut().read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, app);
    }

    /// 管道很窄、对端读得慢：切换前后的字节不丢、不重、不乱序（排队的密文先发完才发直通的）。
    #[tokio::test]
    async fn backpressure() {
        let (mut client, mut server) = pair(300).await;
        let hello = server_hello(true);
        let mut before = client_hello();
        let up = [record(23, &[8; 16_000]), record(23, &[9; 16_000])].concat();
        let after = up[16_005..].to_vec();
        before.extend_from_slice(&up[..16_005]);
        let client = async move {
            client.write_all(&client_hello()).await.unwrap();
            let mut got = vec![0; hello.len()];
            client.read_exact(&mut got).await.unwrap();
            client.write_all(&up).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let server = async move {
            let down = [REPLY, &UUID, &framed(CONTINUE, &server_hello(true), 0)].concat();
            server.write_all(&down).await.unwrap();
            server.flush().await.unwrap();
            let (content, command) = padded(&mut server).await;
            let mut rest = Vec::new();
            server.get_mut().read_to_end(&mut rest).await.unwrap();
            (content, command, rest)
        };
        let (_, (content, command, rest)) = tokio::join!(client, server);
        assert_eq!(command, DIRECT);
        assert!(content == before && rest == after);
    }

    /// 对方不填充、块不认识、块没收完就断了，都是错误；一个字节都没回、在块之间关掉是 EOF。
    #[tokio::test]
    async fn bad_downlink() {
        use io::ErrorKind::{InvalidData, UnexpectedEof};
        let good = [REPLY, &UUID, &framed(CONTINUE, b"abc", 9)].concat();
        let mut unknown = good.clone();
        unknown[REPLY.len() + UUID_LEN] = 3;
        let cases = [
            (&[][..], None),
            (&good, None),
            (REPLY, None),
            (&REPLY[..1], Some(UnexpectedEof)),
            (&REPLY[..3], Some(UnexpectedEof)),
            (&good[..10], Some(UnexpectedEof)),
            (&good[..REPLY.len() + UUID_LEN + 6], Some(UnexpectedEof)),
            (&good[..good.len() - 1], Some(UnexpectedEof)),
            (&[REPLY, &[1; 40]].concat(), Some(InvalidData)),
            (&[1; 40], Some(InvalidData)),
            (&unknown, Some(InvalidData)),
        ];
        for (down, expected) in cases {
            let (mut client, mut server) = pair(1 << 20).await;
            if !down.is_empty() {
                server.write_all(down).await.unwrap();
            }
            server.shutdown().await.unwrap();
            let result = client.read_to_end(&mut Vec::new()).await;
            assert_eq!(result.err().map(|e| e.kind()), expected, "{down:?}");
        }
    }

    /// 外层不是 TLS 1.3 时不用。
    #[tokio::test]
    async fn outer_tls12_is_refused() {
        let (client, _server) = tls(1 << 16, SslVersion::TLS1_2).await;
        let e = Vision::new(Reply::new(client), UUID, Vec::new(), None).err();
        assert_eq!(e.unwrap().kind(), io::ErrorKind::Unsupported);
    }
}
