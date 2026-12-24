use super::*;
use crate::budget::ByteBudget;
use crate::protocol::trojan;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, ReadBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// 直接在一条管道上建 UDP 通道两端，另一头是"服务器"。
fn channel(capacity: usize, budget: usize) -> (UdpSend, UdpRecv, DuplexStream, Arc<ByteBudget>) {
    let (mine, theirs) = tokio::io::duplex(capacity);
    let rejected = REJECTED.with(|r| r.clone());
    let budget = Arc::new(ByteBudget::with_rejection(budget, move || {
        rejected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }));
    let first = Address::parse("9.9.9.9:9").unwrap();
    let (send, recv) = split(Box::new(mine), &trojan::UDP, &first, &budget);
    (send, recv, theirs, budget)
}

thread_local! {
    /// 这个测试线程上预算不够被拒绝的次数。
    static REJECTED: Arc<std::sync::atomic::AtomicU64> = Arc::default();
}

fn rejected() -> u64 {
    REJECTED.with(|r| r.load(std::sync::atomic::Ordering::Relaxed))
}

fn held(budget: &Arc<ByteBudget>, data: &[u8]) -> Held {
    Held::with_headroom(budget, data, crate::budget::HEADROOM).unwrap()
}

fn frame(from: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    trojan::write_udp(&mut out, &Address::parse(from).unwrap(), data).unwrap();
    out
}

/// 等一个包。
async fn next(recv: &mut UdpRecv) -> (Vec<u8>, Address) {
    let mut buf = vec![0u8; 65535];
    loop {
        match recv.try_recv(&mut buf) {
            Ok(Some((range, from))) => return (buf[range].to_vec(), from),
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::timeout(Duration::from_secs(5), recv.ready())
                    .await
                    .expect("等包超时")
                    .unwrap()
            }
            Err(e) => panic!("{e}"),
        }
    }
}

/// 对方一直不说话：只靠入队把收包任务叫醒，包也要发出去。
#[tokio::test]
async fn send_wakes_reader() {
    let (mut send, mut recv, mut server, budget) = channel(4096, 1 << 20);
    let reader = tokio::spawn(async move {
        // 一直等，直到通道关闭
        let _ = recv.ready().await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    send.send_to(held(&budget, b"hi"), &Address::parse("1.2.3.4:53").unwrap())
        .unwrap();
    let expected = frame("1.2.3.4:53", b"hi");
    let mut got = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut got))
        .await
        .expect("入队后没人写")
        .unwrap();
    assert_eq!(got, expected);
    reader.abort();
    // 写完才还预算
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(budget.available(), 1 << 20);
}

/// 写被堵住（对方不读）时照样收包；对方开始读后，写完的部分不重发。
#[tokio::test]
async fn write_blocked_still_reads() {
    let (mut send, mut recv, mut server, budget) = channel(256, 1 << 20);
    let to = Address::parse("1.2.3.4:53").unwrap();
    for _ in 0..4 {
        send.send_to(held(&budget, &[7; 200]), &to).unwrap();
    }
    server
        .write_all(&frame("5.6.7.8:9", b"back"))
        .await
        .unwrap();
    let (data, from) = next(&mut recv).await;
    assert_eq!(
        (data.as_slice(), from),
        (&b"back"[..], Address::parse("5.6.7.8:9").unwrap())
    );
    // 现在对方读：4 个帧完整、按顺序
    let reader = tokio::spawn(async move {
        loop {
            if recv.ready().await.is_err() {
                break;
            }
        }
    });
    let one = frame("1.2.3.4:53", &[7; 200]);
    let mut got = vec![0u8; one.len() * 4];
    tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, one.repeat(4));
    reader.abort();
}

/// 对方一直在发：上行的包也能发出去，不被下行饿死。
#[tokio::test]
async fn downlink_does_not_starve_uplink() {
    let (mut send, mut recv, server, budget) = channel(64 * 1024, 1 << 20);
    let (mut server_read, mut server_write) = tokio::io::split(server);
    let flood = tokio::spawn(async move {
        let f = frame("5.6.7.8:9", &[1; 100]);
        while server_write.write_all(&f).await.is_ok() {}
    });
    // 先收几个，确认在下行
    next(&mut recv).await;
    send.send_to(held(&budget, b"up"), &Address::parse("1.2.3.4:53").unwrap())
        .unwrap();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            if recv.ready().await.is_err() {
                break;
            }
            while let Ok(Some(_)) = recv.try_recv(&mut buf) {}
        }
    });
    let expected = frame("1.2.3.4:53", b"up");
    let mut got = vec![0u8; expected.len()];
    tokio::time::timeout(Duration::from_secs(5), server_read.read_exact(&mut got))
        .await
        .expect("上行被饿死")
        .unwrap();
    assert_eq!(got, expected);
    flood.abort();
    reader.abort();
}

/// 帧一个字节一个字节地到，每到一个字节都取消一次 ready：正好收到一次，不丢不重。
#[tokio::test]
async fn ready_is_cancel_safe() {
    let (_send, mut recv, mut server, _budget) = channel(65536, 1 << 20);
    let mut bytes = frame("a.com:80", &[9; 3000]);
    bytes.extend(frame("1.2.3.4:5", b"next"));
    for b in &bytes {
        server.write_all(&[*b]).await.unwrap();
        // 只 poll 一次（读到这个字节），然后取消
        let mut ready = recv.ready();
        poll_fn(|cx| {
            let _ = ready.as_mut().poll(cx);
            Poll::Ready(())
        })
        .await;
    }
    let (data, from) = next(&mut recv).await;
    assert_eq!(data, vec![9; 3000]);
    assert_eq!(from, Address::parse("a.com:80").unwrap());
    let (data, _) = next(&mut recv).await;
    assert_eq!(data, b"next");
}

/// 预算不够收大帧：扔掉这一帧，下一帧照样对齐；交出去时额度还回去。
#[tokio::test]
async fn big_frame_without_budget_is_skipped() {
    let (_send, mut recv, mut server, budget) = channel(65536, 4000);
    let mut bytes = frame("1.2.3.4:5", &[1; 5000]);
    bytes.extend(frame("1.2.3.4:5", &[2; 3000]));
    bytes.extend(frame("1.2.3.4:5", b"small"));
    // 分两次写，让大帧不能一次就在缓冲里收齐
    server.write_all(&bytes[..100]).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_millis(10), recv.ready()).await;
    server.write_all(&bytes[100..]).await.unwrap();
    let (data, _) = next(&mut recv).await;
    assert_eq!(data, vec![2; 3000]);
    let (data, _) = next(&mut recv).await;
    assert_eq!(data, b"small");
    assert_eq!(budget.available(), 4000);
    assert_eq!(rejected(), 1, "扔掉的帧记一次拒绝");
}

/// 不是包的帧连同数据跳过、不算丢包，没写发送方的帧算建通道时的目标：不管帧是一起到还是分开到。
#[tokio::test]
async fn control_frames_and_implicit_sender() {
    use crate::protocol::vless;
    let bytes = [
        &[0, 4, 0, 0, 2, 1, 0, 1, b'a'][..],
        &[0, 4, 0, 0, 4, 0],
        &[0, 4, 0, 0, 4, 1, 0, 3, 9, 9, 9],
        &[0, 4, 0, 0, 2, 1, 0, 2, b'h', b'i'],
    ]
    .concat();
    for step in [1, bytes.len()] {
        let (_send, mut recv, mut server, _budget) = channel(4096, 1 << 20);
        recv.framing = &vless::UDP;
        let write = async {
            for part in bytes.chunks(step) {
                server.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
        };
        let (_, (data, from)) = tokio::join!(write, next(&mut recv));
        assert_eq!((&data[..], from), (&b"a"[..], recv.first.clone()));
        if step > 1 {
            let e = recv.try_recv(&mut [0; 16]).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "控制帧不算丢掉的包");
        }
        let (data, from) = next(&mut recv).await;
        assert_eq!((&data[..], from), (&b"hi"[..], recv.first.clone()));
    }
}

/// 服务器正好在帧之间关闭、在帧中间断开，都让通道报错。
#[tokio::test]
async fn eof_closes_channel() {
    for cut in [0, 5] {
        let (_send, mut recv, mut server, _budget) = channel(4096, 1 << 20);
        server
            .write_all(&frame("1.2.3.4:5", b"hello")[..cut])
            .await
            .unwrap();
        drop(server);
        let e = recv.ready().await.unwrap_err();
        let kind = if cut == 0 {
            io::ErrorKind::ConnectionAborted
        } else {
            io::ErrorKind::UnexpectedEof
        };
        assert_eq!(e.kind(), kind);
    }
}

/// 写失败：通道坏了，ready 报错（对方一直不发，错误只能来自写）。
#[tokio::test]
async fn write_error_closes_channel() {
    struct BrokenWrite;
    impl AsyncRead for BrokenWrite {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for BrokenWrite {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let (mut send, mut recv, _server, budget) = channel(4096, 1 << 20);
    recv.stream = Box::new(BrokenWrite);
    send.send_to(held(&budget, b"x"), &Address::parse("1.2.3.4:5").unwrap())
        .unwrap();
    let e = tokio::time::timeout(Duration::from_secs(5), recv.ready())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
}

/// 最大的包（65535 字节、域名地址）两个方向都能过，额度用完还回去。
#[tokio::test]
async fn largest_packet() {
    let (mut send, mut recv, mut server, budget) = channel(1 << 20, 1 << 20);
    let to = Address::Domain("a".repeat(255), 9);
    let data: Vec<u8> = (0..65535u32).map(|i| i as u8).collect();
    send.send_to(held(&budget, &data), &to).unwrap();
    let expected = frame(&format!("{}:9", "a".repeat(255)), &data);
    // 下行：同一个帧原样发回来，分两段到
    server.write_all(&expected[..1000]).await.unwrap();
    let reader = async {
        let mut got = vec![0u8; expected.len()];
        server.read_exact(&mut got).await.unwrap();
        server.write_all(&expected[1000..]).await.unwrap();
        got
    };
    let (got, (back, from)) = tokio::join!(reader, next(&mut recv));
    assert!(got == expected, "上行的帧不对");
    assert!(back == data, "下行的包不对");
    assert_eq!(from, to);
    assert_eq!(budget.available(), 1 << 20);
}

/// 调用方的缓冲放不下：丢掉这个包，下一个照样收。
#[tokio::test]
async fn small_buffer_drops_packet() {
    let (_send, mut recv, mut server, _budget) = channel(4096, 1 << 20);
    let mut bytes = frame("1.2.3.4:5", &[1; 100]);
    bytes.extend(frame("1.2.3.4:5", b"ok"));
    server.write_all(&bytes).await.unwrap();
    recv.ready().await.unwrap();
    let mut small = [0u8; 10];
    assert!(recv.try_recv(&mut small).unwrap().is_none());
    let (range, _) = recv.try_recv(&mut small).unwrap().unwrap();
    assert_eq!(&small[range], b"ok");
}

/// 记下每次写了多少的流：前 `accept` 次写照收，之后的写都 Pending（像写满了的 socket）；
/// 写进去的要 flush 了才算发出去。读一直 Pending。
struct Recorder {
    accept: usize,
    writes: Arc<std::sync::Mutex<Vec<usize>>>,
    sent: Arc<std::sync::Mutex<Vec<u8>>>,
    buffered: Vec<u8>,
}

impl AsyncRead for Recorder {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Recorder {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut writes = self.writes.lock().unwrap();
        if writes.len() >= self.accept {
            return Poll::Pending;
        }
        writes.push(buf.len());
        drop(writes);
        self.buffered.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let buffered = std::mem::take(&mut self.buffered);
        self.sent.lock().unwrap().extend(buffered);
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// 把通道的流换成 [`Recorder`]，返回它记下的每次写的长度和 flush 出去的字节。
#[allow(clippy::type_complexity)]
fn record(
    recv: &mut UdpRecv,
    accept: usize,
) -> (
    Arc<std::sync::Mutex<Vec<usize>>>,
    Arc<std::sync::Mutex<Vec<u8>>>,
) {
    let (writes, sent) = (Arc::default(), Arc::default());
    recv.stream = Box::new(Recorder {
        accept,
        writes: Arc::clone(&writes),
        sent: Arc::clone(&sent),
        buffered: Vec::new(),
    });
    (writes, sent)
}

/// 只 poll 一次 `ready`（写、读各推进一次）。
async fn poll_once(recv: &mut UdpRecv) {
    let mut ready = recv.ready();
    poll_fn(|cx| {
        let _ = ready.as_mut().poll(cx);
        Poll::Ready(())
    })
    .await;
}

/// 队列里排着的帧拼起来一次写（不超过 COALESCE，拼不下的下一次写），顺序不变；
/// 只有一个帧时直接写它。帧的预算写完才还。
#[tokio::test]
async fn queued_frames_are_coalesced() {
    let to = Address::parse("1.2.3.4:53").unwrap();
    let one = frame("1.2.3.4:53", &[7; 1000]).len();
    for (count, expected) in [
        (1, vec![one]),
        (10, vec![10 * one]),
        (20, vec![COALESCE / one * one, (20 - COALESCE / one) * one]),
    ] {
        let (mut send, mut recv, _server, budget) = channel(4096, 1 << 20);
        let (writes, sent) = record(&mut recv, usize::MAX);
        for i in 0..count {
            send.send_to(held(&budget, &[i as u8; 1000]), &to).unwrap();
        }
        assert!(budget.available() < 1 << 20);
        poll_once(&mut recv).await;
        assert_eq!(*writes.lock().unwrap(), expected, "{count} 个帧");
        let all: Vec<u8> = (0..count)
            .flat_map(|i| frame("1.2.3.4:53", &[i as u8; 1000]))
            .collect();
        assert!(*sent.lock().unwrap() == all, "{count} 个帧的内容和顺序");
        assert_eq!(budget.available(), 1 << 20, "写完了预算都还回来");
    }
}

/// 写到一半底层写满了：之前写进去的帧照样 flush 出去，不会卡在缓冲里等下一次唤醒。
#[tokio::test]
async fn pending_write_still_flushes() {
    let (mut send, mut recv, _server, budget) = channel(4096, 1 << 20);
    let (writes, sent) = record(&mut recv, 1);
    let to = Address::parse("1.2.3.4:53").unwrap();
    // 每个帧都超过 COALESCE 的一半，拼不到一起，一个帧写一次
    for i in 0..3 {
        send.send_to(held(&budget, &[i; 10_000]), &to).unwrap();
    }
    poll_once(&mut recv).await;
    assert_eq!(writes.lock().unwrap().len(), 1);
    assert!(
        *sent.lock().unwrap() == frame("1.2.3.4:53", &[0; 10_000]),
        "第一个帧 flush 出去了"
    );
}

/// 太大的包、队列满了：只丢这个包。
#[tokio::test]
async fn send_limits() {
    let (mut send, recv, _server, budget) = channel(4096, 1 << 20);
    let to = Address::parse("1.2.3.4:5").unwrap();
    let too_big = Held::new(&budget, &vec![0; 65536]).unwrap();
    assert_eq!(
        send.send_to(too_big, &to).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    for _ in 0..SEND_QUEUE {
        send.send_to(held(&budget, b"x"), &to).unwrap();
    }
    assert_eq!(
        send.send_to(held(&budget, b"x"), &to).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(budget.counters.channel_queue_rejects.get(), 1);
    drop(recv);
    assert_eq!(
        send.send_to(held(&budget, b"x"), &to).unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    assert_eq!(budget.counters.channel_queue_rejects.get(), 1);
}
