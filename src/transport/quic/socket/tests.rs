use std::future::poll_fn;
use std::time::Duration;

use super::*;

async fn send(sockets: &mut Sockets, data: &[u8]) {
    poll_fn(|cx| sockets.poll_send(cx, data)).await
}

async fn recv(sockets: &mut Sockets) -> io::Result<BytesMut> {
    poll_fn(|cx| sockets.poll_recv(cx)).await
}

/// 一次提交放不下所有段，续发从准确的字节位置开始，短尾段不补齐。
#[tokio::test]
async fn partial_batch_and_short_tail() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(addr).await.unwrap();
    let mut sockets = Sockets::new(Outer::Udp(socket), addr, None, Arc::default());
    let data: Vec<u8> = (0..35).collect();
    let mut offset = 0;
    #[cfg(target_os = "macos")]
    if sockets.max_segments() > 1 {
        offset = poll_fn(|cx| sockets.poll_batch(cx, &data, 3))
            .await
            .unwrap_or(0);
        assert!(offset < data.len());
        assert_eq!(offset % 3, 0);
        assert_eq!(sockets.counters.outer_sent.get(), (offset / 3) as u64);
        // 模拟批量发送不可用，走逐包回退。
        sockets.batch_send = false;
    }
    poll_fn(|cx| {
        offset += sockets.send_segments(cx, &data[offset..], 3);
        if offset == data.len() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    assert_eq!(sockets.counters.outer_sent.get(), 12);
    assert_eq!(sockets.counters.outer_send_failures.get(), 0);
    for expected in data.chunks(3) {
        let mut buf = [0; 8];
        let n = tokio::time::timeout(Duration::from_secs(2), server.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], expected);
    }
}

#[tokio::test]
async fn hop_and_obfs() {
    let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = server_a.local_addr().unwrap();
    let b = server_b.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(a).await.unwrap();
    let mut sockets = Sockets::new(
        Outer::Udp(client),
        a,
        Some(Salamander::new(b"pass")),
        Arc::default(),
    );
    send(&mut sockets, b"hello").await;
    let mut buf = [0u8; 64];
    let (n, from) = server_a.recv_from(&mut buf).await.unwrap();
    assert_eq!(n, 5 + SALT_LEN);
    let obfs = Salamander::new(b"pass");
    let r = obfs.open(&mut buf[..n]).unwrap();
    assert_eq!(&buf[r], b"hello");

    // 跳到 b：之后从新的 socket 发往 b；a 回给旧 socket 的包照样收到
    let next = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    next.connect(b).await.unwrap();
    sockets.hop(Outer::Udp(next));
    assert_eq!(sockets.target().unwrap(), b);
    send(&mut sockets, b"world").await;
    let (n, _) = server_b.recv_from(&mut buf).await.unwrap();
    let r = obfs.open(&mut buf[..n]).unwrap();
    assert_eq!(&buf[r], b"world");

    let mut sealed = Vec::new();
    obfs.seal(b"late", &mut sealed);
    server_a.send_to(&sealed, from).await.unwrap();
    assert_eq!(&recv(&mut sockets).await.unwrap()[..], b"late");
    // 解不开的（太短）丢掉，不影响后面的
    server_a.send_to(&[1, 2, 3], from).await.unwrap();
    obfs.seal(b"after", &mut sealed);
    server_a.send_to(&sealed, from).await.unwrap();
    assert_eq!(&recv(&mut sockets).await.unwrap()[..], b"after");
    assert_eq!(sockets.counters.outer_received.get(), 3);
    assert_eq!(sockets.counters.outer_sent.get(), 2);
    assert_eq!(sockets.counters.outer_send_failures.get(), 0);
}

#[tokio::test]
async fn outer_send_failure() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(addr).await.unwrap();
    let mut sockets = Sockets::new(Outer::Udp(client), addr, None, Arc::default());
    let big = vec![0; dial::MAX_PACKET];
    send(&mut sockets, &big).await;
    assert_eq!(sockets.counters.outer_send_failures.get(), 1);
    sockets.send_now(&big);
    assert_eq!(sockets.counters.outer_send_failures.get(), 2);
    assert_eq!(sockets.counters.outer_sent.get(), 0);
}

/// 新的外层一直有包时，旧的外层里的包照样轮得到（两个轮流收）。
#[tokio::test]
async fn previous_not_starved() {
    let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = server_a.local_addr().unwrap();
    let b = server_b.local_addr().unwrap();
    let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    old.connect(a).await.unwrap();
    let old_addr = old.local_addr().unwrap();
    let mut sockets = Sockets::new(Outer::Udp(old), a, None, Arc::default());
    let next = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    next.connect(b).await.unwrap();
    let next_addr = next.local_addr().unwrap();
    sockets.hop(Outer::Udp(next));
    for i in 0..20u8 {
        server_b.send_to(&[b'n', i], next_addr).await.unwrap();
    }
    for i in 0..3u8 {
        server_a.send_to(&[b'o', i], old_addr).await.unwrap();
    }
    // 等包都到了 socket 里
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut first = Vec::new();
    for _ in 0..6 {
        first.push(recv(&mut sockets).await.unwrap()[0]);
    }
    assert_eq!(first.iter().filter(|&&c| c == b'o').count(), 3, "{first:?}");
}

/// 短的包（ACK 一类）复制一份正好大小的交出去，收包缓冲留着收下一个；长的包直接交出收包缓冲。
#[tokio::test]
async fn short_packets_get_exact_buffers() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(addr).await.unwrap();
    let to = client.local_addr().unwrap();
    let mut sockets = Sockets::new(Outer::Udp(client), addr, None, Arc::default());
    server.send_to(&[1; 40], to).await.unwrap();
    server.send_to(&[2; 1400], to).await.unwrap();
    let short = recv(&mut sockets).await.unwrap();
    assert_eq!(&short[..], &[1; 40]);
    assert_eq!(short.capacity(), 40, "短的包拿着整块收包缓冲");
    let long = recv(&mut sockets).await.unwrap();
    assert_eq!(&long[..], &[2; 1400]);
    assert!(long.capacity() >= RECV_BUFFER / 2);
}

/// 连到一个没人听的端口：ICMP 端口不可达只当丢了一个包，socket 照样能收后面的包。
/// 这里只造得出端口不可达；别的错误码怎么分见 [`transient_error_codes`]。
#[tokio::test]
async fn icmp_errors_are_transient() {
    let closed = {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.local_addr().unwrap()
    };
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.connect(closed).await.unwrap();
    let mut sockets = Sockets::new(Outer::Udp(client), closed, None, Arc::default());
    for _ in 0..5 {
        send(&mut sockets, b"x").await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    // 没有包可收，也不报错
    let got = tokio::time::timeout(Duration::from_millis(100), recv(&mut sockets)).await;
    assert!(got.is_err(), "{got:?}");
}

/// 已经 connect 的 socket 收包时报的 ICMP 一类错误（端口、主机、网络不可达，网络断了，包太大）
/// 只算之前某个包没送到；socket 本身的错误才算外层坏了。
#[cfg(unix)]
#[test]
fn transient_error_codes() {
    for code in [
        libc::ECONNREFUSED,
        libc::ECONNRESET,
        libc::EHOSTUNREACH,
        libc::ENETUNREACH,
        libc::ENETDOWN,
        libc::EHOSTDOWN,
        libc::EMSGSIZE,
    ] {
        let e = io::Error::from_raw_os_error(code);
        assert!(transient(&e), "{e} 应当只算丢了一个包");
    }
    for code in [libc::EBADF, libc::ENOTSOCK, libc::EINVAL, libc::ENOTCONN] {
        let e = io::Error::from_raw_os_error(code);
        assert!(!transient(&e), "{e} 是 socket 坏了");
    }
}
