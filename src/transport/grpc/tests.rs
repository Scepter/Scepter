use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn decode(wire: &[u8], step: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut decoder = Decoder::default();
    let mut out = Vec::new();
    for part in wire.chunks(step) {
        let mut buf = Bytes::copy_from_slice(part);
        loop {
            let n = decoder.feed(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            buf.advance(n);
            decoder.take(n);
        }
    }
    Ok((out, decoder.at_boundary()))
}

fn message(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[test]
fn encode_shape() {
    assert_eq!(&encode(b"abc")[..], b"\0\0\0\0\x05\x0a\x03abc");
    let big = encode(&[7; MAX_HUNK]);
    assert_eq!(big.len(), MAX_HUNK + 9);
    assert_eq!(&big[..9], [0, 0, 1, 0, 4, 0x0a, 0x80, 0x80, 0x04]);
}

#[test]
fn decode_split_anywhere() {
    let mut wire = Vec::new();
    let mut want = Vec::new();
    for len in [0usize, 1, 127, 128, 300, 20_000] {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        wire.extend_from_slice(&encode(&data));
        want.extend_from_slice(&data);
    }
    // 空消息（默认值的字段不编码）；不认识的字段；data 出现两次
    wire.extend(message(&[]));
    wire.extend(message(
        b"\x10\x96\x01\x0a\x01A\x1a\x02zz\x25abcd\x31abcdefgh",
    ));
    wire.extend(message(b"\x0a\x01B\x0a\x00\x0a\x01C"));
    want.extend_from_slice(b"ABC");
    for step in [1, 2, 3, 7, 1000, wire.len()] {
        assert_eq!(decode(&wire, step).unwrap(), (want.clone(), true), "{step}");
    }
    // 切在任何不是消息边界的地方都看得出来
    let one = message(b"\x10\x01\x0a\x03abc\x10\x01");
    for end in 1..one.len() {
        assert!(!decode(&one[..end], 1).unwrap().1, "{end}");
    }
}

#[test]
fn decode_rejects() {
    for bad in [
        &b"\x01\0\0\0\x02\x0a\x00"[..],
        // 字段比消息长；长度的 varint 被消息截断；varint 太长
        &message(b"\x0a\x05ab"),
        &[message(b"\x0a\x80"), message(b"")].concat(),
        &message(&[0x0a, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1]),
        // 消息在标签中间结束，后面还有正常的消息；字段编号 0；组
        &[message(&[0x80; 5]), encode(b"x").to_vec()].concat(),
        &message(b"\x02\x00"),
        &message(b"\x0b"),
    ] {
        assert!(decode(bad, 1).is_err(), "{bad:?}");
    }
}

const WINDOWS: Windows = Windows {
    stream: 1 << 20,
    connection: 4 << 20,
    send: 16 << 10,
};

fn request() -> Request {
    Request::new(true, "a.test", "/S/Tun", &[]).unwrap()
}

type Server = h2::server::Connection<tokio::io::DuplexStream, Bytes>;

async fn pair() -> (Arc<Conn>, tokio::task::JoinHandle<()>, Server) {
    let (near, far) = tokio::io::duplex(1 << 20);
    let peer = "127.0.0.1:1".parse().unwrap();
    // 前言由驱动发出去，所以先起驱动
    let (conn, driver) = Conn::start(near, peer, WINDOWS).await.unwrap();
    let driver = tokio::spawn(driver);
    let server = h2::server::handshake(far).await.unwrap();
    (Arc::new(conn), driver, server)
}

/// 接受一个流，之后让服务端的连接在后台继续跑。
async fn accept(mut server: Server) -> (h2::RecvStream, h2::server::SendResponse<Bytes>) {
    let (request, respond) = server.accept().await.unwrap().unwrap();
    tokio::spawn(async move { while server.accept().await.is_some() {} });
    (request.into_body(), respond)
}

fn grpc_head() -> http::Response<()> {
    let head = http::Response::builder().header("content-type", "application/grpc+proto");
    head.body(()).unwrap()
}

#[tokio::test]
async fn end_of_stream() {
    // （最后发什么，读到的结果）：没有 trailers、成功、失败、消息中间断
    for case in ["none", "ok", "error", "cut", "reset", "bad"] {
        let (conn, _driver, server) = pair().await;
        let mut stream = conn.open(&request(), 9).unwrap().unwrap();
        stream.write_all(b"hi").await.unwrap();
        stream.flush().await.unwrap();
        let (_body, mut respond) = accept(server).await;
        let mut send = respond.send_response(grpc_head(), false).unwrap();
        let mut data = encode(b"data");
        if case == "cut" {
            data.truncate(8);
        } else if case == "bad" {
            data = Bytes::from_static(b"\x01\0\0\0\x05junk!");
        }
        send.send_data(data, matches!(case, "none" | "cut"))
            .unwrap();
        let mut trailers = HeaderMap::new();
        match case {
            "ok" => trailers.insert("grpc-status", HeaderValue::from_static("0")),
            "error" => trailers.insert("grpc-status", HeaderValue::from_static("14")),
            _ => None,
        };
        if !trailers.is_empty() {
            send.send_trailers(trailers).unwrap();
        }
        if case == "reset" {
            tokio::time::sleep(Duration::from_millis(50)).await;
            send.send_reset(Reason::INTERNAL_ERROR);
        }
        let mut got = Vec::new();
        let result = stream.read_to_end(&mut got).await;
        assert_eq!(result.is_ok(), matches!(case, "none" | "ok"), "{case}");
        if case == "bad" {
            // 取出来的窗口还了，不等流 drop
            let state = conn.shared.state.lock().unwrap();
            let used: usize = state.flows.values().map(FlowControl::used_capacity).sum();
            assert_eq!(used, 0);
        } else if case != "reset" {
            assert_eq!(got, &b"data"[..if case == "cut" { 1 } else { 4 }]);
        }
        // 再读还是一样的结果
        assert_eq!(stream.read(&mut [0; 4]).await.is_ok(), result.is_ok());
    }
}

/// 对方不给窗口：写到上限就等，flush 不会提前返回；流被重置时等着的写报错，不卡住。
#[tokio::test]
async fn backpressure_and_reset() {
    let (conn, _driver, server) = pair().await;
    let mut stream = conn.open(&request(), 9).unwrap().unwrap();
    stream.write_all(b"x").await.unwrap();
    let (_body, mut respond) = accept(server).await;
    // 默认窗口 64 KiB，服务端不还
    let mut total = 0;
    let wait = Duration::from_millis(100);
    while let Ok(n) = tokio::time::timeout(wait, stream.write(&[0; 65536])).await {
        total += n.unwrap();
    }
    assert!(total <= 65535 + 2 * WINDOWS.send, "{total}");
    assert!(tokio::time::timeout(wait, stream.flush()).await.is_err());
    respond.send_reset(Reason::CANCEL);
    let e = tokio::time::timeout(Duration::from_secs(2), stream.write(&[0; 10]))
        .await
        .expect("写卡住了")
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
}

/// flush 过的数据，马上 drop 流也不会丢。
#[tokio::test]
async fn flushed_data_survives_drop() {
    let (conn, _driver, server) = pair().await;
    let mut stream = conn.open(&request(), 9).unwrap().unwrap();
    stream.write_all(&[5; 30_000]).await.unwrap();
    let (_, (mut body, _respond)) = tokio::join!(
        async {
            stream.flush().await.unwrap();
            drop(stream);
            drop(conn);
        },
        accept(server)
    );
    let mut got = 0;
    while let Some(Ok(data)) = body.data().await {
        got += data.len();
    }
    // 按 WINDOWS.send 分成两个消息
    let rest = encode(&[5; 30_000 - (16 << 10)]);
    assert_eq!(got, encode(&[5; 16 << 10]).len() + rest.len());
}

/// 没有流 90 秒后关；期间开过流就重新算。
#[tokio::test(start_paused = true)]
async fn idle_close() {
    let (conn, driver, server) = pair().await;
    tokio::spawn(async move {
        let mut server = server;
        while server.accept().await.is_some() {}
    });
    tokio::time::sleep(IDLE - Duration::from_secs(5)).await;
    assert!(conn.usable(1));
    let stream = conn.open(&request(), 9).unwrap().unwrap();
    assert!(!conn.usable(1));
    assert!(conn.open(&request(), 1).unwrap().is_none());
    assert!(conn.usable(2));
    tokio::time::sleep(Duration::from_secs(10)).await;
    drop(stream);
    tokio::time::sleep(IDLE - Duration::from_secs(5)).await;
    assert!(conn.usable(1));
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(!conn.usable(1));
    assert!(conn.open(&request(), 9).is_err());
    driver.await.unwrap();
}

/// 很久没动静：对方还在，PING 有回音，接着用；对方不在了，几秒内看出来。
#[tokio::test(start_paused = true)]
async fn verify_quiet_connection() {
    let (conn, _driver, mut server) = pair().await;
    assert!(!conn.quiet());
    let gone = tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(1), server.accept()).await;
        server
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    conn.shared.meter.last.store(0, Ordering::Relaxed);
    assert!(conn.quiet());
    assert!(conn.verify().await);
    assert!(!conn.quiet());
    // 服务端从这里起不再收发
    let _server = gone.await.unwrap();
    conn.shared.meter.last.store(0, Ordering::Relaxed);
    // 上次 PING 以后没有流的数据：不再发 PING，直接当作不能用
    assert!(!conn.verify().await);
    conn.shared.meter.answered.store(true, Ordering::Relaxed);
    let start = Instant::now();
    assert!(!conn.verify().await);
    assert!(start.elapsed() <= VERIFY + Duration::from_millis(10));
}

/// 对方不给发送窗口、驱动睡着时写的数据：HTTP/2 不会叫醒驱动，保活照样要开始计时。
#[tokio::test(start_paused = true)]
async fn dead_while_window_is_zero() {
    let (conn, driver, server) = pair().await;
    let mut stream = conn.open(&request(), 9).unwrap().unwrap();
    stream.write_all(b"x").await.unwrap();
    let stop = Arc::new(Notify::new());
    let stopped = stop.clone();
    let frozen = tokio::spawn(async move {
        let mut server = server;
        let mut streams = Vec::new();
        loop {
            tokio::select! {
                stream = server.accept() => streams.push(stream),
                _ = stopped.notified() => break,
            }
        }
        (server, streams)
    });
    // 默认窗口 64 KiB：写满它，之后的写只在排队；等到都安静下来（期间的 PING 有应答）
    let filled = async { while stream.write(&[0; 16384]).await.is_ok() {} };
    assert!(
        tokio::time::timeout(Duration::from_secs(1), filled)
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert!(!driver.is_finished());
    // 第一个流留着：它占满的窗口不还
    let _full = stream;
    let mut stream = conn.open(&request(), 9).unwrap().unwrap();
    conn.shared.meter.answered.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(20)).await;
    stop.notify_one();
    let _frozen = frozen.await.unwrap();
    conn.shared.meter.answered.store(true, Ordering::Relaxed);
    let start = Instant::now();
    // 整条连接的窗口已经用完
    stream.write_all(b"queued").await.unwrap();
    let e = stream.flush().await.unwrap_err();
    assert!(
        start.elapsed() <= ANSWER + PING_WAIT + Duration::from_secs(1),
        "{e}"
    );
}

/// 排着队没发出去的数据被对方的重置丢掉了：关写方向不能说成功。
#[tokio::test]
async fn shutdown_reports_dropped_data() {
    // NO_ERROR 也一样：它只说明对方不要了，不说明都发出去了
    for reason in [Reason::CANCEL, Reason::NO_ERROR] {
        let (conn, _driver, server) = pair().await;
        let mut stream = conn.open(&request(), 9).unwrap().unwrap();
        stream.write_all(b"x").await.unwrap();
        let (_body, mut respond) = accept(server).await;
        let wait = Duration::from_millis(50);
        while tokio::time::timeout(wait, stream.write(&[0; 16384]))
            .await
            .is_ok()
        {}
        let reset = async {
            tokio::time::sleep(wait).await;
            respond.send_reset(reason);
        };
        let (done, ()) = tokio::join!(stream.shutdown(), reset);
        assert!(done.is_err());
        assert!(stream.flush().await.is_err());
    }
    // 数据都发出去了，对方应答完、说不要剩下的：关写方向是成功的
    let (conn, _driver, server) = pair().await;
    let mut stream = conn.open(&request(), 9).unwrap().unwrap();
    stream.write_all(b"x").await.unwrap();
    stream.flush().await.unwrap();
    let (_body, mut respond) = accept(server).await;
    let mut send = respond.send_response(grpc_head(), false).unwrap();
    send.send_data(encode(b"bye"), true).unwrap();
    // 等应答发出去：reset 会清掉还在排队的
    tokio::time::sleep(Duration::from_millis(50)).await;
    respond.send_reset(Reason::NO_ERROR);
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"bye");
    tokio::time::sleep(Duration::from_millis(50)).await;
    stream.shutdown().await.unwrap();
}

/// 应答头和 trailers 的检查。
#[test]
fn response_checks() {
    let status = |values: &[&'static str]| {
        let mut headers = HeaderMap::new();
        for v in values {
            headers.append("grpc-status", HeaderValue::from_static(v));
        }
        check_status(&headers).is_ok()
    };
    assert!(status(&["0"]));
    assert!(status(&["0", "0"]));
    assert!(!status(&[]));
    assert!(!status(&["0", "14"]));
    assert!(!status(&["14"]));
}

/// 发了数据一直没有回音：PING，再没有回音就断开，流报错。
#[tokio::test(start_paused = true)]
async fn dead_connection_is_closed() {
    let (conn, driver, _server) = pair().await;
    let mut stream = conn.open(&request(), 9).unwrap().unwrap();
    stream.write_all(b"hello").await.unwrap();
    let start = Instant::now();
    assert!(stream.read(&mut [0; 1]).await.is_err());
    assert!(start.elapsed() <= ANSWER + PING_WAIT + Duration::from_secs(1));
    driver.await.unwrap();
    assert!(!conn.usable(1));
}
