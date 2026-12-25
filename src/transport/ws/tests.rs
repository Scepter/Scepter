use super::*;
use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream};

/// 加（去）掩码，逐字节照 RFC 6455 5.3 的写法，不和实现共用代码。
fn unmask(data: &[u8], mask: [u8; 4]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ mask[i % 4])
        .collect()
}

/// 按组异或和逐字节（RFC 6455 5.3 的写法）结果一样，各种长度（含不满一组的尾巴）都对。
#[test]
fn mask_matches_bytewise() {
    let mask = [0x12, 0x34, 0x56, 0x78];
    for len in 0..40 {
        let data: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
        // 追加在已有的数据后面（不从缓冲开头写）
        let mut fast = vec![9u8; 3];
        extend_masked(&mut fast, &data, mask);
        assert_eq!(fast[..3], [9; 3]);
        assert_eq!(fast[3..], unmask(&data, mask), "长度 {len}");
    }
}

/// 底层：记下每次写了什么、flush 了几次；`blocked` 时写不动（Pending）。读一直 Pending。
#[derive(Default)]
struct Wire {
    writes: Vec<Vec<u8>>,
    flushes: usize,
    blocked: bool,
}

impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Wire {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.blocked {
            return Poll::Pending;
        }
        self.writes.push(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// 底层一次写里的帧：（opcode，载荷）。每次写底层的都是整帧。
async fn frames_in(write: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut rest = write;
    let mut frames = Vec::new();
    while !rest.is_empty() {
        frames.push(read_frame(&mut rest).await);
    }
    frames
}

/// 大量传输（一次写 64 KiB、中间不 flush）：帧都是满的（一帧正好一条 TLS 记录），不会每次写多出一个小帧；
/// 只有 flush 时封口的最后一帧不满。每次写底层最多一批四帧，写缓冲不超过一批。数据原样到达。
#[tokio::test]
async fn frames_stay_full_until_flush() {
    let mut ws = WsStream::established(Wire::default(), Random::default(), Vec::new());
    let data: Vec<u8> = (0..10 * 65536u32)
        .map(|i| (i * 7 + i / 251) as u8)
        .collect();
    for chunk in data.chunks(65536) {
        ws.write_all(chunk).await.unwrap();
        assert!(ws.wbuf.len() <= 4 * (FRAME_HEAD + MAX_FRAME_PAYLOAD));
    }
    ws.flush().await.unwrap();
    let mut payload = Vec::new();
    let mut sizes = Vec::new();
    for write in &ws.inner.writes {
        let frames = frames_in(write).await;
        assert!(frames.len() <= 4, "一次写底层 {} 帧", frames.len());
        for (op, p) in frames {
            assert_eq!(op, OP_BINARY);
            sizes.push(p.len());
            payload.extend(p);
        }
    }
    assert!(payload == data, "数据不一致");
    let (last, full) = sizes.split_last().unwrap();
    assert!(full.iter().all(|&n| n == MAX_FRAME_PAYLOAD), "{sizes:?}");
    assert_eq!(*last, data.len() % MAX_FRAME_PAYLOAD);
}

/// 不满一帧的先不发，flush 时一起发：几次奇数长度的小写入进同一帧，掩码接得上；
/// 载荷不到 126 字节时长度用一个字节写（最短的写法）。
#[tokio::test]
async fn small_writes_go_out_on_flush() {
    let mut ws = WsStream::established(Wire::default(), Random::default(), Vec::new());
    let mut sent = Vec::new();
    for (i, n) in [1usize, 3, 5, 7, 2].into_iter().enumerate() {
        let part = vec![i as u8 + 1; n];
        ws.write_all(&part).await.unwrap();
        sent.extend(part);
    }
    assert!(ws.inner.writes.is_empty(), "flush 之前不发");
    ws.flush().await.unwrap();
    assert_eq!(ws.inner.writes.len(), 1);
    let wire = &ws.inner.writes[0];
    assert_eq!(usize::from(wire[1] & 0x7f), sent.len());
    assert_eq!(frames_in(wire).await, [(OP_BINARY, sent)]);
    assert!(ws.inner.flushes > 0, "底层也要 flush");
}

/// 有没封口的数据时要回 pong：数据先封口发出去，pong 排在它后面。
#[tokio::test]
async fn pong_follows_pending_data() {
    let mut ws = WsStream::established(Wire::default(), Random::default(), Vec::new());
    ws.write_all(b"abc").await.unwrap();
    ws.pong = Some(b"p".to_vec());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut buf = [0u8; 4];
    let mut read = ReadBuf::new(&mut buf);
    assert!(Pin::new(&mut ws).poll_read(&mut cx, &mut read).is_pending());
    let wire = ws.inner.writes.concat();
    assert_eq!(
        frames_in(&wire).await,
        [(OP_BINARY, b"abc".to_vec()), (OP_PONG, b"p".to_vec())]
    );
}

/// 底层写不动时最多接一批（四个满帧），之后 Pending；flush 发完后大的写缓冲还掉。
#[tokio::test]
async fn write_buffer_is_bounded_and_released() {
    let wire = Wire {
        blocked: true,
        ..Default::default()
    };
    let mut ws = WsStream::established(wire, Random::default(), Vec::new());
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let data = vec![5u8; 1 << 20];
    let mut accepted = 0;
    while let Poll::Ready(Ok(n)) = Pin::new(&mut ws).poll_write(&mut cx, &data[accepted..]) {
        accepted += n;
    }
    assert_eq!(accepted, WRITE_BATCH);
    assert_eq!(ws.wbuf.len(), 4 * (FRAME_HEAD + MAX_FRAME_PAYLOAD));
    ws.inner.blocked = false;
    ws.flush().await.unwrap();
    let sent: usize = ws.inner.writes.iter().map(Vec::len).sum();
    assert_eq!(sent, 4 * (FRAME_HEAD + MAX_FRAME_PAYLOAD));
    assert!(ws.wbuf.capacity() <= KEEP_WRITE_CAPACITY, "发完不还大缓冲");
}

/// 随机数不是常量：连续两批不一样，也不全是 0（随机源坏了最先是这个样子）。跨过一次补池。
#[test]
fn random_varies() {
    let mut random = Random::default();
    let (mut a, mut b) = ([0u8; 24], [0u8; 24]);
    random.fill(&mut a).unwrap();
    random.fill(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0; 24]);
    assert_ne!(b, [0; 24]);
}

/// 测试用的服务端：读完请求头，回 101，返回请求头和流。
/// 这里的 accept 值用的是 RFC 的算法，常量另外由 `accept_key_example` 用 RFC 的例子锁住。
async fn accept(stream: DuplexStream) -> (String, BufReader<DuplexStream>) {
    let mut stream = BufReader::new(stream);
    let mut head = String::new();
    loop {
        let n = stream.read_line(&mut head).await.unwrap();
        assert!(n > 0);
        if head.ends_with("\r\n\r\n") {
            break;
        }
    }
    let key = head
        .lines()
        .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
        .unwrap()
        .to_string();
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(ACCEPT_GUID);
    let accept = BASE64.encode(sha.finalize());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.get_mut().write_all(resp.as_bytes()).await.unwrap();
    (head, stream)
}

/// 服务端发的帧（不加掩码）。
fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
    match payload.len() {
        n if n < 126 => out.push(n as u8),
        n if n <= 65535 => {
            out.push(126);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            out.push(127);
            out.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

/// 服务端读一个客户端帧，检查加了掩码，返回（opcode，载荷）。
async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
    let mut head = [0u8; 2];
    r.read_exact(&mut head).await.unwrap();
    assert!(head[1] & 0x80 != 0, "客户端的帧要加掩码");
    let len = match head[1] & 0x7f {
        126 => u64::from(r.read_u16().await.unwrap()),
        127 => r.read_u64().await.unwrap(),
        n => u64::from(n),
    };
    let mut mask = [0u8; 4];
    r.read_exact(&mut mask).await.unwrap();
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await.unwrap();
    (head[0] & 0x0f, unmask(&payload, mask))
}

fn request() -> Request {
    Request {
        path: "/ws?ed=2048".into(),
        host: "example.com".into(),
        headers: vec![("User-Agent".into(), "x".into())],
        early: None,
    }
}

/// RFC 6455 1.3 的例子：期望值是字面量，不和任何实现共用常量。
#[test]
fn accept_key_example() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let ok = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\
                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    check_response(ok.as_bytes(), key, None).unwrap();
    for bad in [
        // 没有 Connection: Upgrade
        "HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        // 两个 Accept
        "HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\
             Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        // 选了没提出的扩展
        "HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
             Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
        // 版本不对
        "HTTP/1.0 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    ] {
        assert!(check_response(bad.as_bytes(), key, None).is_err(), "{bad}");
    }
}

#[tokio::test]
async fn roundtrip() {
    let (client, server) = tokio::io::duplex(1 << 20);
    let server = tokio::spawn(async move {
        let (head, mut s) = accept(server).await;
        assert!(head.starts_with("GET /ws?ed=2048 HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(head.contains("\r\nUser-Agent: x\r\n"));
        // 分片的消息，中间插一个 ping；大帧；空帧
        let mut out = frame(false, OP_BINARY, b"hel");
        out.extend(frame(true, OP_PING, b"p1"));
        out.extend(frame(true, OP_CONTINUATION, b"lo"));
        out.extend(frame(true, OP_BINARY, &vec![7u8; 70000]));
        out.extend(frame(true, OP_BINARY, b""));
        s.get_mut().write_all(&out).await.unwrap();
        // 客户端发来的：pong 和数据
        let mut got = Vec::new();
        let mut pong = false;
        while got.len() < 40000 {
            let (op, payload) = read_frame(&mut s).await;
            match op {
                OP_PONG => {
                    assert_eq!(payload, b"p1");
                    pong = true;
                }
                OP_BINARY => got.extend(payload),
                op => panic!("意外的帧 {op}"),
            }
        }
        assert!(pong);
        got
    });
    let mut ws = connect(client, &request()).await.unwrap();
    let mut data = vec![0u8; 5 + 70000];
    ws.read_exact(&mut data).await.unwrap();
    assert_eq!(&data[..5], b"hello");
    assert!(data[5..].iter().all(|&b| b == 7));
    // 大的写入分成多个帧
    let payload: Vec<u8> = (0..40000u32).map(|i| i as u8).collect();
    ws.write_all(&payload).await.unwrap();
    ws.flush().await.unwrap();
    assert_eq!(server.await.unwrap(), payload);
}

/// 收到 close：读是 EOF，回一个同样状态码的 close，之后写报错。
#[tokio::test]
async fn close_is_answered() {
    let (client, server) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let (_, mut s) = accept(server).await;
        let mut out = frame(true, OP_BINARY, b"bye");
        out.extend(frame(true, OP_CLOSE, &[3, 232, b'x']));
        s.get_mut().write_all(&out).await.unwrap();
        read_frame(&mut s).await
    });
    let mut ws = connect(client, &request()).await.unwrap();
    let mut data = Vec::new();
    ws.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"bye");
    let (op, payload) = server.await.unwrap();
    assert_eq!((op, payload), (OP_CLOSE, vec![3, 232]));
    let e = ws.write_all(b"more").await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
}

/// 只有 flush 才把数据交给对方的流（像 TLS）：pong 要靠 flush 才发得出去，
/// 应用一直不写、只在读的时候也要发出去。
#[tokio::test]
async fn pong_is_flushed() {
    let (client, server) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let (_, mut s) = accept(server).await;
        s.get_mut()
            .write_all(&frame(true, OP_PING, b"hi"))
            .await
            .unwrap();
        let pong = read_frame(&mut s).await;
        s.get_mut()
            .write_all(&frame(true, OP_BINARY, b"x"))
            .await
            .unwrap();
        pong
    });
    let mut ws = connect(FlushOnly::new(client), &request()).await.unwrap();
    let mut byte = [0u8; 1];
    tokio::time::timeout(std::time::Duration::from_secs(5), ws.read_exact(&mut byte))
        .await
        .expect("对方在等 pong，没 flush 就卡住了")
        .unwrap();
    assert_eq!(server.await.unwrap(), (OP_PONG, b"hi".to_vec()));
}

/// 读的时候回 pong 写失败：读报这个错；之后的写、flush 报同一个错，不再去写坏掉的底层。
#[tokio::test]
async fn pong_failure_is_remembered() {
    let (client, server) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let (_, mut s) = accept(server).await;
        s.get_mut()
            .write_all(&frame(true, OP_PING, b"p"))
            .await
            .unwrap();
        // 开着，错误要来自写失败，不是 EOF
        std::future::pending::<()>().await;
    });
    let breakable = Breakable::new(client);
    let failed = breakable.failed.clone();
    let mut ws = connect(breakable, &request()).await.unwrap();
    ws.inner.broken = true;
    let e = ws.read(&mut [0u8; 8]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    let tried = failed.load(std::sync::atomic::Ordering::Relaxed);
    assert!(tried > 0);
    assert_eq!(
        ws.write(b"x").await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        ws.flush().await.unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(
        failed.load(std::sync::atomic::Ordering::Relaxed),
        tried,
        "写方向坏了之后又去写底层"
    );
    server.abort();
}

/// `broken` 之后写都失败（数一下失败了几次）。
struct Breakable {
    inner: DuplexStream,
    broken: bool,
    failed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl Breakable {
    fn new(inner: DuplexStream) -> Self {
        Breakable {
            inner,
            broken: false,
            failed: Default::default(),
        }
    }
}

impl AsyncRead for Breakable {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Breakable {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.broken {
            self.failed
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 帧中间、分片消息中间断开是错误，不能当成正常结束。
#[tokio::test]
async fn truncated() {
    for out in [
        frame(true, OP_BINARY, b"abc")[..3].to_vec(),
        frame(true, OP_BINARY, &[0; 300])[..3].to_vec(),
        frame(true, OP_PING, b"abc")[..3].to_vec(),
        frame(false, OP_BINARY, b"abc"),
    ] {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut().write_all(&out).await.unwrap();
        });
        let mut ws = connect(client, &request()).await.unwrap();
        let mut data = Vec::new();
        let e = ws.read_to_end(&mut data).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }
}

/// 底层是 TLS、对方没发 close_notify 就关了：帧之间原样报上去（可能只是对方不发），帧中间换成截断的错。
#[tokio::test]
async fn truncated_without_close_notify() {
    use crate::transport::tls::NoCloseNotify;

    /// EOF 换成 TLS 层报的那种错。
    struct Tls(tokio::io::DuplexStream);

    impl AsyncRead for Tls {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            ready!(Pin::new(&mut self.0).poll_read(cx, buf))?;
            if buf.filled().len() == before {
                let e = io::Error::new(io::ErrorKind::UnexpectedEof, NoCloseNotify);
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Tls {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, data)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    let whole = frame(true, OP_BINARY, b"abc");
    for (out, unclear) in [
        (whole.clone(), true),
        // 半个负载、半个帧头、没收完的分片
        (whole[..3].to_vec(), false),
        (whole[..1].to_vec(), false),
        (frame(false, OP_BINARY, b"abc"), false),
    ] {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut().write_all(&out).await.unwrap();
        });
        let mut ws = connect(Tls(client), &request()).await.unwrap();
        let e = ws.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(NoCloseNotify::is(&e), unclear, "{e}");
    }
}

/// 协议错误：文本帧、服务器加掩码、孤立的续帧、分片中间开新消息、close 只有 1 字节。
#[tokio::test]
async fn protocol_errors() {
    let mut masked = frame(true, OP_BINARY, b"");
    masked[1] |= 0x80;
    masked.extend_from_slice(&[0; 4]);
    let mut interleaved = frame(false, OP_BINARY, b"a");
    interleaved.extend(frame(true, OP_BINARY, b"b"));
    for out in [
        frame(true, OP_TEXT, b"hello"),
        masked,
        frame(true, OP_CONTINUATION, b"a"),
        interleaved,
        frame(true, OP_CLOSE, &[3]),
    ] {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut().write_all(&out).await.unwrap();
            // 不关：错误要来自帧本身，不是 EOF
            std::future::pending::<()>().await;
        });
        let mut ws = connect(client, &request()).await.unwrap();
        let mut data = Vec::new();
        let e = ws.read_to_end(&mut data).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    }
}

/// 本地关闭写方向就是关掉整个连接：先发完已经写的，再发状态码 1000 的 close，底层也关写方向；
/// 之后已经到了的下行照样交出，读到要等时是 EOF（不等对方），写报错。
#[tokio::test]
async fn shutdown_closes() {
    let (client, server) = tokio::io::duplex(4096);
    let (sent, arrived) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(async move {
        let (_, mut s) = accept(server).await;
        // 关闭前已经到了的下行：关闭后照样交给客户端
        s.get_mut()
            .write_all(&frame(true, OP_BINARY, b"late"))
            .await
            .unwrap();
        sent.send(()).unwrap();
        let data = read_frame(&mut s).await;
        let close = read_frame(&mut s).await;
        // close 之后底层是 EOF。服务器不回 close，也不关：客户端不等它
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        (data, close, rest)
    });
    let mut ws = connect(client, &request()).await.unwrap();
    ws.write_all(b"req").await.unwrap();
    arrived.await.unwrap();
    tokio::task::yield_now().await;
    ws.shutdown().await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), ws.read_to_end(&mut got))
        .await
        .expect("关闭后读要很快结束")
        .unwrap();
    assert_eq!(got, b"late");
    let e = ws.write_all(b"more").await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    let (data, close, rest) = server.await.unwrap();
    assert_eq!(data, (OP_BINARY, b"req".to_vec()));
    assert_eq!(close, (OP_CLOSE, CLOSE_NORMAL.to_vec()));
    assert!(rest.is_empty());
}

/// 对方发了 close、回的 close 一时发不出去（底层写满）：先不交出 EOF，发出去以后才交，
/// 免得转发方不再读这个方向后没人推进它。
#[tokio::test]
async fn peer_close_reply_flushed_before_eof() {
    let (client, server) = tokio::io::duplex(1024);
    let (go, can_read) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let (_, mut s) = accept(server).await;
        s.get_mut()
            .write_all(&frame(true, OP_CLOSE, &[0x03, 0xe8]))
            .await
            .unwrap();
        // 先不读，让客户端的写堵住
        can_read.await.unwrap();
        let data = read_frame(&mut s).await;
        let close = read_frame(&mut s).await;
        (data.1.len(), close)
    });
    let mut ws = connect(client, &request()).await.unwrap();
    // 比底层缓冲大的一帧：发不完，回的 close 排在它后面
    ws.write_all(&[9; 4000]).await.unwrap();
    let mut buf = [0u8; 16];
    let early = tokio::time::timeout(Duration::from_millis(100), ws.read(&mut buf)).await;
    assert!(early.is_err(), "回的 close 还没发出去就交出了 EOF");
    go.send(()).unwrap();
    let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0);
    let (len, close) = server.await.unwrap();
    assert_eq!(len, 4000);
    assert_eq!(close, (OP_CLOSE, vec![0x03, 0xe8]));
}

/// 对方先发了 close 时，关闭回的是对方的状态码，不再多发一个 close。
#[tokio::test]
async fn shutdown_after_peer_close() {
    let (client, server) = tokio::io::duplex(4096);
    let server = tokio::spawn(async move {
        let (_, mut s) = accept(server).await;
        s.get_mut()
            .write_all(&frame(true, OP_CLOSE, &[0x03, 0xe9]))
            .await
            .unwrap();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.unwrap();
        rest
    });
    let mut ws = connect(client, &request()).await.unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(ws.read(&mut buf).await.unwrap(), 0);
    ws.shutdown().await.unwrap();
    let rest = server.await.unwrap();
    // 只有一个回给对方的 close（1001）：2 字节头 + 4 字节掩码 + 2 字节状态码
    assert_eq!(rest.len(), 8);
    let (op, payload) = read_frame(&mut &rest[..]).await;
    assert_eq!((op, payload), (OP_CLOSE, vec![0x03, 0xe9]));
}

/// 状态码不能出现在线上的 close、原因不是 UTF-8、长度没用最短写法：协议错误。
#[tokio::test]
async fn bad_close_and_length() {
    let mut long_short = vec![0x80 | OP_BINARY, 126, 0, 5];
    long_short.extend_from_slice(b"hello");
    for out in [
        frame(true, OP_CLOSE, &[0x03, 0xed]), // 1005
        frame(true, OP_CLOSE, &[0x03, 0xe8, 0xff]),
        frame(true, OP_CLOSE, &[0x00, 0x01]),
        long_short,
    ] {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut().write_all(&out).await.unwrap();
            std::future::pending::<()>().await;
        });
        let mut ws = connect(client, &request()).await.unwrap();
        let mut data = Vec::new();
        let e = ws.read_to_end(&mut data).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    }
}

/// Debug 里没有头的值和查询串。
#[test]
fn debug_redacts() {
    let request = Request {
        path: "/p?token=s3cret".into(),
        host: "h".into(),
        headers: vec![("Authorization".into(), "Bearer s3cret".into())],
        early: None,
    };
    let text = format!("{request:?}");
    assert!(!text.contains("s3cret"), "{text}");
    assert!(text.contains("Authorization"), "{text}");
}

/// early data 的服务端：读 GET，按 `header`（None 是路径）取出 early data，回 101（回显子协议），
/// 返回（GET 的请求行，early data，之后的流）。`status` 不是 101 时回这个状态码然后关掉。
async fn early_accept(
    stream: DuplexStream,
    header: Option<&str>,
    status: u16,
) -> Option<(String, Vec<u8>, BufReader<DuplexStream>)> {
    let mut stream = BufReader::new(stream);
    let mut head = String::new();
    loop {
        if stream.read_line(&mut head).await.ok()? == 0 {
            return None;
        }
        if head.ends_with("\r\n\r\n") {
            break;
        }
    }
    let line = head.lines().next().unwrap().to_string();
    let find = |name: &str| {
        head.lines().find_map(|l| {
            let (n, v) = l.split_once(": ")?;
            n.eq_ignore_ascii_case(name).then(|| v.to_string())
        })
    };
    let encoded = match header {
        Some(name) => find(name).unwrap_or_default(),
        None => {
            // GET /p<data>?q HTTP/1.1：路径的 /p 是约定好的前缀
            let path = line.split(' ').nth(1).unwrap();
            let path = path.split('?').next().unwrap();
            path.strip_prefix("/p").unwrap().to_string()
        }
    };
    let early = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&encoded)
        .unwrap();
    if status != 101 {
        let resp = format!("HTTP/1.1 {status} Nope\r\nContent-Length: 0\r\n\r\n");
        stream.get_mut().write_all(resp.as_bytes()).await.unwrap();
        return None;
    }
    let key = find("Sec-WebSocket-Key").unwrap();
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(ACCEPT_GUID);
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        BASE64.encode(sha.finalize())
    );
    if let Some(name) = header {
        resp.push_str(&format!("{name}: {encoded}\r\n"));
    }
    resp.push_str("\r\n");
    stream.get_mut().write_all(resp.as_bytes()).await.unwrap();
    Some((line, early, stream))
}

fn early_request(path: &str, max: usize, header: Option<&str>) -> std::sync::Arc<Request> {
    std::sync::Arc::new(Request {
        path: path.into(),
        host: "example.com".into(),
        headers: vec![],
        early: Some(EarlyData {
            max,
            header: header.map(Into::into),
        }),
    })
}

/// 读 `n` 字节的二进制帧载荷（可能跨帧）。
async fn read_payload<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Vec<u8> {
    let mut got = Vec::new();
    while got.len() < n {
        let (op, payload) = read_frame(r).await;
        assert_eq!(op, OP_BINARY);
        got.extend(payload);
    }
    got
}

/// 放在头里：请求头 ∥ 第一次写的数据的前 max 字节在 GET 里，剩下的 101 之后按顺序发；N 大于、小于请求头都对。
#[tokio::test]
async fn early_in_header() {
    for max in [4096, 10] {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let prefix = b"TROJAN-HEADER-56-BYTES-PRETEND".to_vec();
        let server = tokio::spawn(async move {
            let (_, early, mut s) = early_accept(server, Some("Sec-WebSocket-Protocol"), 101)
                .await
                .unwrap();
            let total = 30 + 5;
            let rest = read_payload(&mut s, total - early.len()).await;
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"pong"))
                .await
                .unwrap();
            (early, rest)
        });
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", max, Some("Sec-WebSocket-Protocol")),
            prefix,
        );
        ws.write_all(b"hello").await.unwrap();
        let mut back = [0u8; 4];
        ws.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"pong");
        let (early, rest) = server.await.unwrap();
        let all = [early.clone(), rest].concat();
        assert_eq!(all, b"TROJAN-HEADER-56-BYTES-PRETENDhello");
        assert_eq!(early.len(), max.min(35), "max = {max}");
    }
}

/// 放在路径里：接在路径后面、查询串之前。
#[tokio::test]
async fn early_in_path() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let (line, early, _s) = early_accept(server, None, 101).await.unwrap();
        (line, early)
    });
    let mut ws = EarlyStream::new(client, early_request("/p?x=1", 2048, None), b"H".to_vec());
    ws.write_all(b"i").await.unwrap();
    ws.flush().await.unwrap();
    let (line, early) = server.await.unwrap();
    assert_eq!(early, b"Hi");
    assert!(line.starts_with("GET /pSGk?x=1 "), "{line}");
}

/// 服务器先说话：客户端一直不写，300ms 后只带请求头握手，banner 能收到。
#[tokio::test(start_paused = true)]
async fn early_server_first() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let (_, early, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
        s.get_mut()
            .write_all(&frame(true, OP_BINARY, b"SSH-2.0"))
            .await
            .unwrap();
        early
    });
    let start = tokio::time::Instant::now();
    let mut ws = EarlyStream::new(
        client,
        early_request("/ws", 2048, Some("X-Ed")),
        b"HDR".to_vec(),
    );
    let mut banner = [0u8; 7];
    ws.read_exact(&mut banner).await.unwrap();
    assert_eq!(&banner, b"SSH-2.0");
    assert_eq!(server.await.unwrap(), b"HDR");
    assert_eq!(start.elapsed(), EARLY_WINDOW);
}

/// 101 没来（403）：写已经接受了，之后的读报错，错误里只有状态码。
#[tokio::test]
async fn early_rejected() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = early_accept(server, Some("X-Ed"), 403).await;
    });
    let mut ws = EarlyStream::new(
        client,
        early_request("/ws", 2048, Some("X-Ed")),
        b"H".to_vec(),
    );
    assert_eq!(ws.write(b"data").await.unwrap(), 4);
    let e = ws.read(&mut [0u8; 8]).await.unwrap_err();
    assert!(
        e.to_string().contains("403") && !e.to_string().contains("Nope"),
        "{e}"
    );
    // 失败之后一直失败
    assert!(ws.write(b"x").await.is_err());
}

/// 握完手（成功或者失败）以后两个计时器都丢掉，不留在时间轮里到点白唤醒任务。
#[tokio::test(start_paused = true)]
async fn early_timers_dropped_after_handshake() {
    // 先来读：挂上等第一次写的窗口，到点握手成功
    let (client, server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let (_, _, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
        s.get_mut()
            .write_all(&frame(true, OP_BINARY, b"hi"))
            .await
            .unwrap();
        s
    });
    let mut ws = EarlyStream::new(
        client,
        early_request("/ws", 2048, Some("X-Ed")),
        b"H".to_vec(),
    );
    ws.read_exact(&mut [0u8; 2]).await.unwrap();
    assert!(ws.deadline.is_none() && ws.window.is_none());
    let _s = server.await.unwrap();

    // 握手失败（403）
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = early_accept(server, Some("X-Ed"), 403).await;
    });
    let mut ws = EarlyStream::new(
        client,
        early_request("/ws", 2048, Some("X-Ed")),
        b"H".to_vec(),
    );
    ws.write_all(b"data").await.unwrap();
    assert!(ws.read(&mut [0u8; 8]).await.is_err());
    assert!(ws.deadline.is_none() && ws.window.is_none());
}

/// 服务器一直不回 101：10 秒后 TimedOut。
#[tokio::test(start_paused = true)]
async fn early_deadline() {
    let (client, _server) = tokio::io::duplex(64 * 1024);
    let mut ws = EarlyStream::new(
        client,
        early_request("/ws", 2048, Some("X-Ed")),
        b"H".to_vec(),
    );
    ws.write_all(b"data").await.unwrap();
    let e = ws.read(&mut [0u8; 8]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
}

/// 过期之后第一次 write / flush / shutdown / read：直接 TimedOut，一个字节都不发（GET 里有 trojan 的 key）。
#[tokio::test(start_paused = true)]
async fn early_expired_sends_nothing() {
    for op in 0..4 {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 2048, Some("X-Ed")),
            b"KEY".to_vec(),
        );
        tokio::time::advance(EARLY_DEADLINE + Duration::from_millis(1)).await;
        let e = match op {
            0 => ws.write(b"data").await.map(drop),
            1 => ws.flush().await,
            2 => ws.shutdown().await,
            _ => ws.read(&mut [0u8; 8]).await.map(drop),
        }
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "op {op}");
        // 之后也一直是它
        assert_eq!(
            ws.flush().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        drop(ws);
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        assert!(sent.is_empty(), "op {op}：发出了 {} 字节", sent.len());
    }
}

/// 101 来晚了（已经在缓冲里，但时限过了才去读）：不接受，TimedOut。
#[tokio::test(start_paused = true)]
async fn early_late_101_rejected() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let (_, _, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
        s.get_mut()
            .write_all(&frame(true, OP_BINARY, b"late"))
            .await
            .unwrap();
        s
    });
    let mut ws = EarlyStream::new(
        client,
        early_request("/ws", 2048, Some("X-Ed")),
        b"H".to_vec(),
    );
    assert_eq!(ws.write(b"data").await.unwrap(), 4);
    let _s = server.await.unwrap();
    tokio::time::advance(EARLY_DEADLINE).await;
    let e = ws.read(&mut [0u8; 8]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
}

/// 101 之后要先发的写堵住了（服务器先回数据、暂时不读上行）：已经到了的下行照样能读到。
#[tokio::test]
async fn early_rest_does_not_block_read() {
    let (client, server) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        let (_, _, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
        s.get_mut()
            .write_all(&frame(true, OP_BINARY, b"banner"))
            .await
            .unwrap();
        // 读到客户端收到 banner 为止才开始读上行
        s
    });
    let mut ws = EarlyStream::new(
        client,
        early_request("/ws", 10, Some("X-Ed")),
        b"TROJAN-HEADER".to_vec(),
    );
    assert_eq!(ws.write(&[1u8; 20000]).await.unwrap(), EARLY_FIRST_WRITE);
    let mut got = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(5), ws.read_exact(&mut got))
        .await
        .expect("读被要先发的写堵住了")
        .unwrap();
    assert_eq!(&got, b"banner");
    // 上行之后照样完整按序到达
    let mut s = server.await.unwrap();
    let (write, rest) = tokio::join!(
        async {
            ws.write_all(b"after").await.unwrap();
            ws.flush().await.unwrap();
        },
        read_payload(&mut s, 13 + EARLY_FIRST_WRITE - 10 + 5)
    );
    let () = write;
    assert_eq!(&rest[rest.len() - 5..], b"after");
    assert!(rest[3..rest.len() - 5].iter().all(|&b| b == 1));
}

/// 只读的调用方（服务器先说话、early data 放不下整个请求头）：101 之后剩下的请求头也要 flush 出去，
/// 不然底层要 flush 才发的（TLS）一直攒着，两边互相等。
#[tokio::test(start_paused = true)]
async fn early_rest_flushed_by_reader() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let (_, early, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
        let rest = read_payload(&mut s, 20 - early.len()).await;
        s.get_mut()
            .write_all(&frame(true, OP_BINARY, b"SSH-2.0"))
            .await
            .unwrap();
        [early, rest].concat()
    });
    let mut ws = EarlyStream::new(
        FlushOnly::new(client),
        early_request("/ws", 10, Some("X-Ed")),
        b"TROJAN-HEADER-20byte".to_vec(),
    );
    let mut banner = [0u8; 7];
    tokio::time::timeout(Duration::from_secs(5), ws.read_exact(&mut banner))
        .await
        .expect("剩下的请求头没有 flush")
        .unwrap();
    assert_eq!(&banner, b"SSH-2.0");
    assert_eq!(server.await.unwrap(), b"TROJAN-HEADER-20byte");
}

/// 101 之后发剩下的出错：之后的读写都报同一个错，不会再试着发。
#[tokio::test]
async fn early_rest_error_sticks() {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let _ = early_accept(server, Some("X-Ed"), 101).await.unwrap();
    });
    let mut ws = EarlyStream::new(
        client,
        early_request("/ws", 10, Some("X-Ed")),
        b"TROJAN-HEADER".to_vec(),
    );
    assert_eq!(ws.write(&[1u8; 100]).await.unwrap(), 100);
    server.await.unwrap();
    let first = ws.read(&mut [0u8; 8]).await.unwrap_err();
    assert!(matches!(ws.state, EarlyState::Failed(..)), "{first}");
    assert_eq!(ws.write(b"x").await.unwrap_err().kind(), first.kind());
    assert_eq!(ws.flush().await.unwrap_err().kind(), first.kind());
}

/// 用 Sec-WebSocket-Protocol 送时，服务器回别的值不行；没送时服务器回了也不行。
#[test]
fn early_protocol_echo() {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let base = "HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
    let with = |p: &str| format!("{base}Sec-WebSocket-Protocol: {p}\r\n\r\n");
    check_response(with("abc").as_bytes(), key, Some("abc")).unwrap();
    check_response(format!("{base}\r\n").as_bytes(), key, Some("abc")).unwrap();
    assert!(check_response(with("xyz").as_bytes(), key, Some("abc")).is_err());
    assert!(check_response(with("abc").as_bytes(), key, None).is_err());
    let twice = format!("{base}Sec-WebSocket-Protocol: abc\r\nSec-WebSocket-Protocol: abc\r\n\r\n");
    assert!(check_response(twice.as_bytes(), key, Some("abc")).is_err());
}

#[tokio::test]
async fn rejected() {
    let (client, mut server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let _ = server.read(&mut buf).await;
        server
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    let e = connect(client, &request()).await.err().unwrap();
    assert!(
        e.to_string().contains("404") && !e.to_string().contains("Not Found"),
        "{e}"
    );
}

/// 响应头后面紧跟着的帧不能丢。
#[tokio::test]
async fn data_after_head() {
    let (client, server) = tokio::io::duplex(4096);
    tokio::spawn(async move {
        let (_, mut s) = accept(server).await;
        s.get_mut()
            .write_all(&frame(true, OP_BINARY, b"x"))
            .await
            .unwrap();
    });
    let mut ws = connect(client, &request()).await.unwrap();
    let mut data = Vec::new();
    ws.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, b"x");
}

/// 写进来的先攒着，flush 时才交给底层，像 TLS 流一样。
struct FlushOnly {
    inner: DuplexStream,
    pending: Vec<u8>,
}

impl FlushOnly {
    fn new(inner: DuplexStream) -> Self {
        FlushOnly {
            inner,
            pending: Vec::new(),
        }
    }
}

impl AsyncRead for FlushOnly {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FlushOnly {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.pending.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.pending.is_empty() {
            let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.pending))?;
            this.pending.drain(..n);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}
