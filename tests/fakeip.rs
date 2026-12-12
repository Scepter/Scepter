//! fake-ip 和 real-ip 反查的端到端测试：经 direct 入站问 DNS，再经 socks 入站连拿到的 IP。
//!
//! 路由只有一条域名规则 `+.test → direct`，兜底是一个 socks 出站，指向一个只记次数、马上关闭连接的监听：
//! 连接能通，说明目标 IP 被换回（或者提示成）了域名，命中了域名规则；兜底被连过几次也能看到。
#![cfg(desktop)]

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use scepter::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use common::{Client, TIMEOUT, echo, fake_dns, free_port, ip_addr, server, start};

struct Setup {
    dns_port: u16,
    socks_port: u16,
    /// 兜底出站被连过几次。
    fallback: Arc<AtomicUsize>,
    /// 上游 DNS 被问过几次。
    queries: Arc<AtomicUsize>,
    _instance: Instance,
}

/// 记次数的上游假 DNS（回答同 [`fake_dns`]）。
async fn counting_dns() -> (SocketAddr, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            let _ = socket.send_to(&fake_dns(&buf[..n], from), from).await;
        }
    });
    (addr, count)
}

/// 记次数、接受后马上关闭的监听：兜底出站连它会失败。
async fn counting_listener() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    tokio::spawn(async move {
        loop {
            drop(listener.accept().await.unwrap());
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    (addr, count)
}

/// 起实例。`dns_extra` 加在 `dns:` 下面。
async fn start_with(dns_extra: &str) -> Setup {
    let (upstream, queries) = counting_dns().await;
    let (fallback_addr, fallback) = counting_listener().await;
    let (dns_port, socks_port) = (free_port().await, free_port().await);
    let text = format!(
        "dns:
  servers:
    - {{ tag: up, address: 'udp://{upstream}' }}
    - {{ tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }}
  final: up
{dns_extra}
inbounds:
  - {{ tag: dns-in, type: direct, listen: '127.0.0.1:{dns_port}' }}
  - {{ tag: socks-in, type: socks, listen: '127.0.0.1:{socks_port}' }}
outbounds:
  - {{ tag: direct, type: direct }}
  - {{ tag: fallback, type: socks, server: '{fallback_addr}' }}
route:
  rules:
    - {{ match: {{ inbound: dns-in }}, action: {{ type: hijack-dns }} }}
    - {{ match: {{ domain: '+.test' }}, action: {{ type: route, outbound: direct }} }}
  final: fallback"
    );
    Setup {
        dns_port,
        socks_port,
        fallback,
        queries,
        _instance: start(&text).await,
    }
}

const FAKE_RULES: &str = "  rules:
    - { match: { purpose: client, qtype: [A, AAAA, HTTPS, SVCB] }, server: fake }";

/// 问 `domain` 的 A 记录，返回回答里的 IP（没有记录时为 None）。
async fn resolve(dns_port: u16, domain: &str) -> Option<IpAddr> {
    let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in domain.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&query, ("127.0.0.1", dns_port))
        .await
        .unwrap();
    let mut buf = vec![0u8; 512];
    let n = tokio::time::timeout(TIMEOUT, socket.recv(&mut buf))
        .await
        .expect("等 DNS 应答超时")
        .unwrap();
    let answer = &buf[..n];
    assert_eq!(answer[..2], query[..2]);
    (answer[7] == 1).then(|| {
        let ip: [u8; 4] = answer[n - 4..].try_into().unwrap();
        IpAddr::from(ip)
    })
}

/// 经 socks5 CONNECT 到 `dst`。失败时返回 None。
async fn connect(proxy: u16, dst: SocketAddr) -> Option<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&ip_addr(dst));
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut reply))
        .await
        .expect("等 CONNECT 回复超时")
        .ok()?;
    (reply[1] == 0).then_some(stream)
}

async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

async fn round_trip(stream: &mut TcpStream) {
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("等回显超时")
        .unwrap();
    assert_eq!(&buf, b"ping");
}

/// 拿到假 IP，连它：换回域名，命中域名规则，direct 再真解析（假 DNS 回答 127.0.0.1）连上。
#[tokio::test]
async fn tcp_through_fake_ip() {
    let backend = tcp_echo().await;
    let setup = start_with(FAKE_RULES).await;
    let (dns_port, socks_port) = (setup.dns_port, setup.socks_port);

    let ip = resolve(dns_port, "Echo.Test").await.expect("要有假 IP");
    assert!(
        matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && v4.octets()[1] & 0xfe == 18),
        "{ip} 要在地址池里"
    );
    assert_eq!(
        resolve(dns_port, "echo.test").await,
        Some(ip),
        "同一个域名同一个地址"
    );
    assert_ne!(resolve(dns_port, "other.test").await, Some(ip));

    let mut stream = connect(socks_port, (ip, backend.port()).into())
        .await
        .expect("连假 IP 要成功");
    round_trip(&mut stream).await;

    assert_eq!(
        setup.queries.load(Ordering::SeqCst),
        2,
        "只有 direct 拨号时真解析（A、AAAA 各一次）"
    );

    // 池里、但没有映射的地址：拒绝，不会落到兜底的出站
    let unknown = SocketAddr::from((Ipv4Addr::new(198, 19, 1, 1), backend.port()));
    assert!(connect(socks_port, unknown).await.is_none());
    assert_eq!(setup.fallback.load(Ordering::SeqCst), 0);
}

/// UDP 发往假 IP：flow 按假 IP 记，回包的发送方还是假 IP。
#[tokio::test]
async fn udp_through_fake_ip() {
    let echo = server(echo).await;
    let setup = start_with(FAKE_RULES).await;
    let (dns_port, socks_port) = (setup.dns_port, setup.socks_port);
    let ip = resolve(dns_port, "udp.test").await.unwrap();
    let fake = SocketAddr::from((ip, echo.port()));

    let client = Client::associate(socks_port).await;
    for data in [&b"one"[..], b"two"] {
        let (from, got) = client.exchange(&ip_addr(fake), data).await;
        assert_eq!(from, ip_addr(fake), "回包的发送方换回假 IP");
        assert_eq!(got, data);
    }
}

/// real-ip 反查：先问过 DNS 的 IP，连接时用反查出的域名匹配域名规则，目标还是这个 IP。
#[tokio::test]
async fn reverse_mapping_hint() {
    let backend = tcp_echo().await;
    let setup = start_with("  reverse-mapping: true").await;
    let (dns_port, socks_port) = (setup.dns_port, setup.socks_port);

    // 还没问过：只有 IP，落到兜底的出站，连不上
    assert!(connect(socks_port, backend).await.is_none());
    assert_eq!(setup.fallback.load(Ordering::SeqCst), 1);

    // 假 DNS 回答 127.0.0.1（不是假 IP：没有规则指向 fake）
    assert_eq!(
        resolve(dns_port, "hint.test").await,
        Some(IpAddr::from([127, 0, 0, 1]))
    );
    let mut stream = connect(socks_port, backend)
        .await
        .expect("反查出 hint.test");
    round_trip(&mut stream).await;
}
