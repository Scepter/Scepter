//! 嗅探（docs/design/sniff.md）：目标是 IP 的连接，按首包里的域名走后面的规则。

#![cfg(desktop)]

mod common;

use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 真实的 Chrome ClientHello（SNI probe.test）和 QUIC Initial（三个 1250 字节的数据报，SNI probe.test）。
const CHROME_HELLO: &[u8] = include_bytes!("../src/transport/testdata/chrome158-wss.bin");
const CHROME_QUIC: &[u8] = include_bytes!("../src/sniff/testdata/chrome158-quic-initials.bin");

/// socks 入站；direct 入站改写到 `echo` 后再嗅探。嗅出 `blocked.test`、`probe.test` 的拒绝，其他直连。
async fn instance(socks: u16, direct: u16, echo: SocketAddr) -> scepter::Instance {
    let dns = server(fake_dns).await;
    start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds:
  - {{ tag: socks-in, type: socks, listen: '127.0.0.1:{socks}' }}
  - {{ tag: direct-in, type: direct, listen: '127.0.0.1:{direct}' }}
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules:
    - {{ match: {{ inbound: direct-in }}, action: {{ type: override, target: '{echo}' }} }}
    - {{ match: {{ network: tcp }}, action: {{ type: sniff, protocol: [tls, http] }} }}
    - {{ match: {{ network: udp }}, action: {{ type: sniff, protocol: quic, skip-domain: skipped.test }} }}
    - {{ match: {{ domain: [blocked.test, probe.test] }}, action: {{ type: reject }} }}
  final: direct"
    ))
    .await
}

/// TCP 回声服务器：收到什么回什么。
async fn tcp_echo() -> SocketAddr {
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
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

/// socks5 CONNECT 到 `dst`（IP），返回回复码和连接。
async fn socks_connect(proxy: u16, dst: SocketAddr) -> (u8, TcpStream) {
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
        .unwrap()
        .unwrap();
    (reply[1], stream)
}

/// 发 `data`，读回同样多的字节。
async fn round_trip(stream: &mut TcpStream, data: &[u8]) -> Vec<u8> {
    stream.write_all(data).await.unwrap();
    let mut back = vec![0u8; data.len()];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    back
}

async fn assert_reset(stream: &mut TcpStream) {
    let mut buf = [0u8; 16];
    match tokio::time::timeout(TIMEOUT, stream.read(&mut buf))
        .await
        .unwrap()
    {
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
        Ok(n) => panic!("应该被重置，读到 {n} 字节"),
    }
}

/// 嗅探的默认时限（300ms），留一点余量。
const SNIFF_WAIT: Duration = Duration::from_millis(250);

/// 服务器先说话：连上就发 `GREETING`，之后收到什么回什么。
const GREETING: &[u8] = b"220 ready\r\n";

async fn tcp_greeter() -> SocketAddr {
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                if stream.write_all(GREETING).await.is_ok() {
                    let (mut r, mut w) = stream.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                }
            });
        }
    });
    addr
}

/// socks5 目标是 IP：先回复成功，按 Host 续判。嗅出的被拒绝（RST）；别的连上，读走的首包原样交给对端。
#[tokio::test]
async fn socks_http_host() {
    let echo = tcp_echo().await;
    let (socks, direct) = (free_port().await, free_port().await);
    let instance = instance(socks, direct, echo).await;

    let request = b"GET / HTTP/1.1\r\nHost: ok.test\r\n\r\n";
    let (rep, mut stream) = socks_connect(socks, echo).await;
    assert_eq!(rep, 0);
    assert_eq!(round_trip(&mut stream, request).await, request);
    // 之后的数据照常转发
    assert_eq!(round_trip(&mut stream, b"more").await, b"more");

    let (rep, mut stream) = socks_connect(socks, echo).await;
    assert_eq!(rep, 0, "嗅探前先回复成功");
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n")
        .await
        .unwrap();
    assert_reset(&mut stream).await;
    assert_eq!(instance.control().stats().route_rejects, 1);
}

/// 首包分几段到：拼起来再判。
#[tokio::test]
async fn split_client_hello() {
    let echo = tcp_echo().await;
    let (socks, direct) = (free_port().await, free_port().await);
    let _instance = instance(socks, direct, echo).await;
    let mut stream = TcpStream::connect(("127.0.0.1", direct)).await.unwrap();
    stream.set_nodelay(true).unwrap();
    for part in CHROME_HELLO.chunks(700) {
        stream.write_all(part).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_reset(&mut stream).await;
}

/// 服务器先说话的协议，客户端一直不发：等到时限就按没嗅出拨号，收得到服务器的欢迎语；之后发的数据照常转发。
#[tokio::test]
async fn silent_client_times_out() {
    let greeter = tcp_greeter().await;
    let (socks, direct) = (free_port().await, free_port().await);
    let _instance = instance(socks, direct, greeter).await;
    let start = std::time::Instant::now();
    let mut stream = TcpStream::connect(("127.0.0.1", direct)).await.unwrap();
    let mut greeting = vec![0u8; GREETING.len()];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut greeting))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(greeting, GREETING);
    assert!(start.elapsed() >= SNIFF_WAIT, "等到时限才拨号");
    assert_eq!(round_trip(&mut stream, b"late").await, b"late");
}

/// 不是 TLS / HTTP 的首包：马上判完，照常转发。
#[tokio::test]
async fn other_protocol_passes() {
    let echo = tcp_echo().await;
    let (socks, direct) = (free_port().await, free_port().await);
    let _instance = instance(socks, direct, echo).await;
    let mut stream = TcpStream::connect(("127.0.0.1", direct)).await.unwrap();
    let data = b"SSH-2.0-OpenSSH_9.9\r\n";
    assert_eq!(round_trip(&mut stream, data).await, data);
}

/// socks5 UDP：Chrome 的 QUIC Initial 分在几个数据报里，拼出 SNI 后拒绝，回声服务器一个包也收不到回；
/// 不是 QUIC 的包照常转发。
#[tokio::test]
async fn socks_udp_quic() {
    let echo_tcp = tcp_echo().await;
    let (socks, direct) = (free_port().await, free_port().await);
    let instance = instance(socks, direct, echo_tcp).await;
    let quic = server(echo).await;
    let client = Client::associate(socks).await;

    for datagram in CHROME_QUIC.chunks(1250) {
        client.send(&ip_addr(quic), datagram).await;
    }
    assert!(client.try_recv(Duration::from_millis(500)).await.is_none());
    assert_eq!(instance.control().stats().route_rejects, 1);

    let other = server(echo).await;
    let (from, data) = client.exchange(&ip_addr(other), b"ping").await;
    assert_eq!((from, data), (ip_addr(other), b"ping".to_vec()));
}

/// QUIC 的 ClientHello 只到了一部分，之后没有包：定时器到时按没嗅出接着路由，攒着的包照常发出。
/// 嗅探期间攒着的包和嗅探器收下的 CRYPTO 数据（这个包里 970 字节）都算在 udp-buffer 里，嗅完都还回去。
#[tokio::test]
async fn partial_quic_times_out() {
    let echo_tcp = tcp_echo().await;
    let (socks, direct) = (free_port().await, free_port().await);
    let instance = instance(socks, direct, echo_tcp).await;
    let quic = server(echo).await;
    let client = Client::associate(socks).await;

    let first = &CHROME_QUIC[..1250];
    let start = std::time::Instant::now();
    client.send(&ip_addr(quic), first).await;
    let reply = client.recv();
    tokio::pin!(reply);
    let mut charged = 0;
    let (from, data) = loop {
        tokio::select! {
            reply = &mut reply => break reply,
            _ = tokio::time::sleep(Duration::from_millis(2)) => {
                charged = charged.max(instance.control().stats().udp_buffer);
            }
        }
    };
    assert!(
        charged >= first.len() + 970,
        "嗅探期间占的 udp-buffer：{charged}"
    );
    assert!(start.elapsed() >= SNIFF_WAIT, "等到时限才路由");
    assert!(
        client.try_recv(Duration::from_millis(200)).await.is_none(),
        "只发出一次"
    );
    assert_eq!((from, data), (ip_addr(quic), first.to_vec()));
    assert_eq!(instance.control().stats().route_rejects, 0);
    let released = async {
        while instance.control().stats().udp_buffer != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(2), released)
        .await
        .expect("udp-buffer 没有还回去");
}

/// 客户端发完请求就关了写方向（半关闭）：读到 EOF 不算出错，读走的请求照样转发，回应照样收到。
#[tokio::test]
async fn half_close_after_request() {
    let echo = tcp_echo().await;
    let (socks, direct) = (free_port().await, free_port().await);
    let _instance = instance(socks, direct, echo).await;
    let mut stream = TcpStream::connect(("127.0.0.1", direct)).await.unwrap();
    let request = b"GET / HTTP/1.1\r\nHost: ok.test\r\n";
    stream.write_all(request).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, request);
}
