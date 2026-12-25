use super::*;
use std::task::Waker;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 一边关了写方向，另一个方向照常转发；两个方向都结束才返回，返回各自的字节数。
#[tokio::test]
async fn half_close_and_counts() {
    let (mut client, mut client_end) = tokio::io::duplex(64);
    let (mut remote_end, mut remote) = tokio::io::duplex(64);
    let relay = tokio::spawn(async move {
        copy_bidirectional(
            &mut client_end,
            &mut remote_end,
            32 << 10,
            std::future::pending(),
        )
        .await
    });
    client.write_all(b"hello").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    remote.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"hello");
    remote.write_all(b"world!").await.unwrap();
    remote.shutdown().await.unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"world!");
    assert_eq!(relay.await.unwrap().unwrap(), (5, 6));
}

/// 缓冲变大前后数据都不乱。
#[tokio::test]
async fn large_transfer_intact() {
    let (mut client, mut client_end) = tokio::io::duplex(256 << 10);
    let (mut remote_end, mut remote) = tokio::io::duplex(256 << 10);
    tokio::spawn(async move {
        let _ = copy_bidirectional(
            &mut client_end,
            &mut remote_end,
            64 << 10,
            std::future::pending(),
        )
        .await;
    });
    let data: Vec<u8> = (0..4 << 20).map(|i: u32| (i * 7 + i / 251) as u8).collect();
    let sent = data.clone();
    tokio::spawn(async move {
        client.write_all(&sent).await.unwrap();
        client.shutdown().await.unwrap();
        // 留着读的一端，免得另一个方向的 shutdown 写失败
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
    });
    let mut got = Vec::new();
    remote.read_to_end(&mut got).await.unwrap();
    assert!(got == data, "数据不一致");
}

/// 一个方向读完以后，两个方向连续 HALF_CLOSE_IDLE 都没有进展就结束（HalfClosedIdle）；期间有进展就再等一个周期。
/// 两个方向都开着时空闲多久都不结束。
#[tokio::test(start_paused = true)]
async fn half_closed_idle_ends() {
    let (mut client, mut client_end) = tokio::io::duplex(64);
    let (mut remote_end, mut remote) = tokio::io::duplex(64);
    let relay = tokio::spawn(async move {
        copy_bidirectional(
            &mut client_end,
            &mut remote_end,
            START,
            std::future::pending(),
        )
        .await
    });
    tokio::time::sleep(HALF_CLOSE_IDLE * 3).await;
    assert!(!relay.is_finished(), "两个方向都开着，不结束");
    // 远端关了写方向；本地客户端读到了 EOF，但不关也不写
    remote.shutdown().await.unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    let start = tokio::time::Instant::now();
    // 快到点时客户端发了点东西：到点时看到有进展，再等一个周期
    tokio::time::sleep(HALF_CLOSE_IDLE - Duration::from_secs(1)).await;
    client.write_all(b"x").await.unwrap();
    remote.read_exact(&mut [0u8; 1]).await.unwrap();
    let e = relay.await.unwrap().unwrap_err();
    let idle = HalfClosedIdle::of(&e).expect("半关闭空闲结束");
    assert!(idle.to_a_done, "远端的数据和 EOF 都交给了客户端");
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), HALF_CLOSE_IDLE * 2);
}

/// 反过来：客户端发完关了写方向、在等回复，远端一直不说话。到点结束时说明发给客户端的方向没完成
/// （调用方据此让客户端知道连接是被切断的）。
#[tokio::test(start_paused = true)]
async fn half_closed_idle_while_client_waits() {
    let (mut client, mut client_end) = tokio::io::duplex(64);
    let (mut remote_end, mut remote) = tokio::io::duplex(64);
    let relay = tokio::spawn(async move {
        copy_bidirectional(
            &mut client_end,
            &mut remote_end,
            START,
            std::future::pending(),
        )
        .await
    });
    client.write_all(b"req").await.unwrap();
    client.shutdown().await.unwrap();
    let mut got = Vec::new();
    remote.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"req");
    let e = relay.await.unwrap().unwrap_err();
    let idle = HalfClosedIdle::of(&e).expect("半关闭空闲结束");
    assert!(!idle.to_a_done, "客户端还在等回复");
}

/// 按顺序读满给的缓冲 `full` 次，之后一直返回 Pending（没数据可读）。
struct Source {
    full: u32,
}

impl AsyncRead for Source {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.full == 0 {
            return Poll::Pending;
        }
        self.full -= 1;
        let n = buf.remaining();
        buf.put_slice(&vec![1; n]);
        Poll::Ready(Ok(()))
    }
}

struct Sink;

impl AsyncWrite for Sink {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// 每次只交出 4 KiB、一直就绪的读端：攒满缓冲再写，一次写 8 KiB 而不是两次 4 KiB。
struct Trickle;

impl AsyncRead for Trickle {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = buf.remaining().min(FILL_MIN);
        buf.put_slice(&vec![2; n]);
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct Writes(Vec<usize>);

impl AsyncWrite for Writes {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.push(buf.len());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn fills_before_writing() {
    let mut dir = Direction::new(START);
    let mut writes = Writes::default();
    // 两端一直就绪：靠协作式预算让出，poll 一次就够看
    let _ = std::future::poll_fn(|cx| {
        let _ = dir.poll(cx, &mut Trickle, &mut writes);
        Poll::Ready(())
    })
    .await;
    assert!(!writes.0.is_empty());
    assert!(writes.0.iter().all(|&n| n == START), "{:?}", writes.0);
}

/// 一直读满就翻倍到上限；读空了先留着，空闲满 IDLE_SHRINK 才整个还掉（期间读到过就不还），
/// 下次一读满直接回到长到过的大小。
#[tokio::test(start_paused = true)]
async fn grows_shrinks_and_regrows() {
    let poll = |dir: &mut Direction, source: &mut Source| {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(dir.poll(&mut cx, source, &mut Sink).is_pending());
    };
    let mut dir = Direction::new(64 << 10);
    // 栈上的 4K 读满了，分配 8K 接着读满；16K、32K 各读满一次后到 64K，再读满一次，然后没数据可读
    let mut source = Source { full: 6 };
    poll(&mut dir, &mut source);
    assert_eq!(dir.amt, (8 + 16 + 32 + 64 + 64) << 10);
    assert_eq!(dir.buf.len(), 64 << 10, "读空一下不还");
    // 快到点时又读到一次：重新计时
    tokio::time::advance(IDLE_SHRINK - Duration::from_millis(100)).await;
    source.full = 1;
    poll(&mut dir, &mut source);
    tokio::time::advance(Duration::from_millis(200)).await;
    poll(&mut dir, &mut source);
    assert_eq!(dir.buf.len(), 64 << 10, "期间读到过，不还");
    tokio::time::advance(IDLE_SHRINK).await;
    poll(&mut dir, &mut source);
    assert_eq!(dir.buf.capacity(), 0, "空闲够久就整个还掉");
    assert!(dir.idle_timer.is_none());
    // 又有数据：栈上的读满了，起步的缓冲再读满一次就回到 64K
    let before = dir.amt;
    source.full = 3;
    poll(&mut dir, &mut source);
    assert_eq!(dir.amt - before, (8 + 64) << 10);
}

/// 按顺序交出给的几段，之后一直 Pending（没数据可读）。
struct Chunks(std::collections::VecDeque<Vec<u8>>);

impl AsyncRead for Chunks {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.0.pop_front() {
            Some(chunk) => {
                buf.put_slice(&chunk);
                Poll::Ready(Ok(()))
            }
            None => Poll::Pending,
        }
    }
}

/// 记下写出去的字节；`blocked` 时写不动（Pending）。
#[derive(Default)]
struct Gate {
    got: Vec<u8>,
    blocked: bool,
}

impl AsyncWrite for Gate {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.blocked {
            return Poll::Pending;
        }
        self.got.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// 没读到过数据的方向不分配缓冲；读到的小消息写端收得下时直接写出去，也不分配。
#[tokio::test]
async fn small_messages_need_no_buffer() {
    let mut cx = Context::from_waker(Waker::noop());
    let mut dir = Direction::new(64 << 10);
    let mut gate = Gate::default();
    assert!(
        dir.poll(&mut cx, &mut Source { full: 0 }, &mut gate)
            .is_pending()
    );
    assert_eq!(dir.buf.capacity(), 0);
    let mut reader = Chunks([b"hello".to_vec(), vec![7; SMALL - 1]].into());
    assert!(dir.poll(&mut cx, &mut reader, &mut gate).is_pending());
    assert_eq!(dir.buf.capacity(), 0, "小消息不用分配缓冲");
    assert_eq!(gate.got.len(), 5 + SMALL - 1);
    assert_eq!(dir.amt, gate.got.len() as u64);
    assert!(dir.idle_timer.is_none());
}

/// 写端要等：读到的小消息搬进缓冲留着，写端好了照样按顺序写出去。
#[tokio::test]
async fn blocked_writer_keeps_small_message() {
    let mut cx = Context::from_waker(Waker::noop());
    let mut dir = Direction::new(64 << 10);
    let mut gate = Gate {
        blocked: true,
        ..Default::default()
    };
    let mut reader = Chunks([b"abc".to_vec(), b"def".to_vec()].into());
    assert!(dir.poll(&mut cx, &mut reader, &mut gate).is_pending());
    assert_eq!(dir.buf.len(), START);
    gate.blocked = false;
    assert!(dir.poll(&mut cx, &mut reader, &mut gate).is_pending());
    assert_eq!(gate.got, b"abcdef");
}

/// 方向结束时缓冲和它的空闲计时器一起丢掉（计时器留着会到点白唤醒一次任务）。
#[tokio::test(start_paused = true)]
async fn finished_direction_drops_its_timer() {
    struct ThenEof(Source, bool);
    impl AsyncRead for ThenEof {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.1 {
                return Poll::Ready(Ok(()));
            }
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    let mut cx = Context::from_waker(Waker::noop());
    let mut dir = Direction::new(64 << 10);
    let mut reader = ThenEof(Source { full: 2 }, false);
    assert!(dir.poll(&mut cx, &mut reader, &mut Sink).is_pending());
    assert!(dir.idle_timer.is_some(), "有缓冲、读到要等时挂上计时器");
    reader.1 = true;
    assert!(dir.poll(&mut cx, &mut reader, &mut Sink).is_ready());
    assert!(dir.idle_timer.is_none() && dir.buf.capacity() == 0);
}

/// 读到 4 KiB 后接着读出错：读到的先写出去，再报错。
#[tokio::test]
async fn fill_error_keeps_prefix() {
    struct ThenFail(bool);
    impl AsyncRead for ThenFail {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.0 {
                return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
            }
            self.0 = true;
            buf.put_slice(&[3; FILL_MIN]);
            Poll::Ready(Ok(()))
        }
    }
    let mut dir = Direction::new(START);
    let mut writes = Writes::default();
    let e = std::future::poll_fn(|cx| dir.poll(cx, &mut ThenFail(false), &mut writes))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(writes.0, vec![FILL_MIN]);
}

/// 按顺序：`Some(段)` 交出这一段，`None` 这次要等（Pending）；都交完了读出错（连接被重置）。
/// 写都收下（丢掉）。
struct ThenReset(std::collections::VecDeque<Option<Vec<u8>>>);

impl AsyncRead for ThenReset {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.0.pop_front() {
            Some(Some(chunk)) => {
                buf.put_slice(&chunk);
                Poll::Ready(Ok(()))
            }
            Some(None) => Poll::Pending,
            None => Poll::Ready(Err(io::ErrorKind::ConnectionReset.into())),
        }
    }
}

impl AsyncWrite for ThenReset {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// 写进来的先攒着，flush 时才算发出去（像 ws 没封口的帧）。
#[derive(Default)]
struct Held {
    held: Vec<u8>,
    sent: Vec<u8>,
}

impl AsyncWrite for Held {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.held.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        this.sent.append(&mut this.held);
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// 客户端发完最后一段马上 RST：读到的写出去、写端 flush 了才报读的错，攒在写端里的最后一段不丢。
/// 三条路：栈上小缓冲读到的直接写出后读错；读满了接着读（fill_more）时出错；有缓冲以后的下一次读出错。
#[tokio::test]
async fn read_error_flushes_what_was_written() {
    for script in [
        vec![Some(vec![1; 100])],
        vec![Some(vec![2; SMALL]), Some(vec![3; 904])],
        vec![Some(vec![4; SMALL]), None],
    ] {
        let read: Vec<u8> = script.iter().flatten().flatten().copied().collect();
        let mut reader = ThenReset(script.into());
        let mut held = Held::default();
        let mut dir = Direction::new(START);
        let e = std::future::poll_fn(|cx| dir.poll(cx, &mut reader, &mut held))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
        assert!(
            held.sent == read,
            "读到 {} 字节，发出去 {}",
            read.len(),
            held.sent.len()
        );
    }
}

/// 同上，远端是真的 ws（不满一帧的尾巴 flush 才封口发出），对面是独立实现的服务端：转发报错、ws 被 drop 以后，
/// 服务端照样收全客户端 RST 前发的数据。
#[tokio::test]
async fn read_error_does_not_lose_ws_tail() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    for script in [
        vec![Some(vec![1; 100])],
        vec![Some(vec![2; SMALL]), Some(vec![3; 904])],
    ] {
        let read: Vec<u8> = script.iter().flatten().flatten().copied().collect();
        let (near, far) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(far).await.unwrap();
            let mut got = Vec::new();
            // 客户端不发 close 就断开：读到错误为止
            while let Some(Ok(message)) = ws.next().await {
                if let Message::Binary(data) = message {
                    got.extend_from_slice(&data);
                }
            }
            got
        });
        let request = crate::transport::ws::Request {
            path: "/".into(),
            host: "example.com".into(),
            headers: Vec::new(),
            early: None,
        };
        let mut ws = crate::transport::ws::connect(near, &request).await.unwrap();
        let mut client = ThenReset(script.into());
        let e = copy_bidirectional(&mut client, &mut ws, START, std::future::pending())
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
        drop(ws);
        let got = server.await.unwrap();
        assert!(
            got == read,
            "读到 {} 字节，服务端收到 {}",
            read.len(),
            got.len()
        );
    }
}

/// 读出错时写端的 flush 要等：错误留着，flush 完了才报。
#[tokio::test]
async fn read_error_waits_for_flush() {
    /// 第一次 flush 要等，之后照常。
    #[derive(Default)]
    struct SlowFlush(Held, bool);
    impl AsyncWrite for SlowFlush {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            if !std::mem::replace(&mut self.1, true) {
                return Poll::Pending;
            }
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }
    let mut cx = Context::from_waker(Waker::noop());
    let mut reader = ThenReset([Some(b"last".to_vec())].into());
    let mut writer = SlowFlush::default();
    let mut dir = Direction::new(START);
    assert!(dir.poll(&mut cx, &mut reader, &mut writer).is_pending());
    assert!(writer.0.sent.is_empty());
    let Poll::Ready(Err(e)) = dir.poll(&mut cx, &mut reader, &mut writer) else {
        panic!("flush 完了要报读的错");
    };
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(writer.0.sent, b"last");
}

/// 两端一直有数据：两个方向轮流先 poll，都能推进（不会一个方向把协作式预算用光、另一个一直轮不到）。
#[tokio::test]
async fn both_directions_progress() {
    struct Busy;
    impl AsyncRead for Busy {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = buf.remaining();
            buf.put_slice(&vec![4; n]);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Busy {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let mut both = Both::new(START);
    for _ in 0..4 {
        // 每次 poll 是新的一轮协作式预算（像任务被重新调度）
        let _ = std::future::poll_fn(|cx| {
            let _ = both.poll(cx, &mut Busy, &mut Busy);
            Poll::Ready(())
        })
        .await;
        tokio::task::yield_now().await;
    }
    assert!(both.a_to_b.amt > 0 && both.b_to_a.amt > 0);
}

/// 只会读出错的一端：`UnexpectedEof` 或者 `ConnectionReset`，写照常。
struct Broken(Option<io::Error>);

impl AsyncRead for Broken {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.take().map_or(Poll::Pending, |e| Poll::Ready(Err(e)))
    }
}

impl AsyncWrite for Broken {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(b.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// b 读到一半出错：带着 `Cut`，取得出原来的错误，种类、文字不变。
#[tokio::test]
async fn cut_while_a_waits() {
    let (_client, mut a) = tokio::io::duplex(64);
    let mut b = Broken(Some(io::Error::new(io::ErrorKind::ConnectionReset, "断了")));
    let e = copy_bidirectional(&mut a, &mut b, START, std::future::pending())
        .await
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    assert_eq!(e.to_string(), "断了");
    assert_eq!(Cut::of(&e).unwrap().to_string(), "断了");
}

/// 发给 a 的方向已经完成、之后 a 才出错：a 没有被切断，不带 `Cut`。
#[tokio::test]
async fn error_after_a_is_done() {
    let (mut far, mut b) = tokio::io::duplex(64);
    far.shutdown().await.unwrap();
    let mut a = Broken(None);
    let mut both = Both::new(START);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(both.poll(&mut cx, &mut a, &mut b).is_pending());
    a.0 = Some(io::Error::new(io::ErrorKind::ConnectionReset, "断了"));
    let Poll::Ready(Err(e)) = both.poll(&mut cx, &mut a, &mut b) else {
        panic!("应该出错");
    };
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    assert!(Cut::of(&e).is_none());
}
