//! grpc 传输层的端到端测试：socks 客户端 → 内核（socks 入站 → trojan 出站 + grpc）→ 本机的服务端 → 目标。
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use scepter::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use common::trojan::{self, BANNER, BANNER_PORT, Grpc, PASSWORD, TrojanServer};
use common::{TIMEOUT, free_port, start};

const TRANSPORT: &str = "type: grpc, service-name: GunService";

/// 所有流量走一个 trojan + grpc 节点。
async fn client(server: &TrojanServer, tls: bool, transport: &str) -> (u16, Instance) {
    client_with(server, tls, transport, "").await
}

/// 同 [`client`]，`extra` 是顶层额外的一行配置。
async fn client_with(
    server: &TrojanServer,
    tls: bool,
    transport: &str,
    extra: &str,
) -> (u16, Instance) {
    let port = free_port().await;
    let tls = if tls {
        let ca = server.ca.replace('\n', "\\n");
        format!("enabled: true, server-name: trojan.test, trusted-certificate: \"{ca}\"")
    } else {
        "enabled: false".to_owned()
    };
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: proxy, type: trojan, server: '{addr}', password: {PASSWORD}, tls: {{ {tls} }}, transport: {{ {transport} }} }}
route: {{ final: proxy }}
{extra}",
        addr = server.addr
    ))
    .await;
    (port, instance)
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });
    addr
}

async fn connect(proxy: u16, dst: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![5, 1, 0];
    req.extend_from_slice(dst);
    stream.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut reply))
        .await
        .expect("CONNECT 超时")
        .unwrap();
    assert_eq!(reply[1], 0, "CONNECT 失败");
    stream
}

async fn roundtrip(stream: &mut TcpStream, len: usize) {
    let data: Vec<u8> = (0..len).map(|i| (i * 7 + i / 256) as u8).collect();
    let mut got = vec![0u8; len];
    let (mut r, mut w) = stream.split();
    let both = async { tokio::try_join!(w.write_all(&data), r.read_exact(&mut got)) };
    tokio::time::timeout(TIMEOUT, both)
        .await
        .expect("转发超时")
        .unwrap();
    assert!(got == data, "数据不一致");
}

/// 几条连接共用一条 TCP；请求的样子；服务器先说话；半关闭。
#[tokio::test]
async fn shares_one_connection() {
    for tls in [true, false] {
        let server = trojan::start_grpc(Grpc {
            tls,
            ..Default::default()
        })
        .await;
        let transport = format!("{TRANSPORT}, host: 'cdn.test:8443', headers: {{ X-Token: abc }}");
        let (port, _instance) = client(&server, tls, &transport).await;
        let echo = common::ip_addr(echo_server().await);
        let mut streams = Vec::new();
        for _ in 0..4 {
            streams.push(connect(port, &echo).await);
        }
        for stream in &mut streams {
            roundtrip(stream, 1 << 20).await;
        }
        let mut banner = connect(port, &common::domain_addr("banner.test", BANNER_PORT)).await;
        let mut got = vec![0u8; BANNER.len()];
        tokio::time::timeout(TIMEOUT, banner.read_exact(&mut got))
            .await
            .expect("等 banner 超时")
            .unwrap();
        assert_eq!(got, BANNER);
        // 关了写方向，还能把剩下的读完，然后是 EOF
        let mut half = connect(port, &echo).await;
        half.write_all(b"last words").await.unwrap();
        half.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(TIMEOUT, half.read_to_end(&mut got))
            .await
            .expect("等 EOF 超时")
            .unwrap();
        assert_eq!(got, b"last words");

        assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
        let seen = server.seen.lock().unwrap()[0].clone();
        let header = |name: &str| {
            let found = seen.headers.iter().find(|(n, _)| n == name);
            found.map(|(_, v)| v.as_str())
        };
        assert_eq!(header("host"), Some("cdn.test:8443"));
        assert_eq!(header("x-token"), Some("abc"));
        if tls {
            assert_eq!(seen.alpn.as_deref(), Some(&b"h2"[..]));
            assert_eq!(seen.sni.as_deref(), Some("trojan.test"));
        }
    }
}

/// 同时来的请求只建一条连接。
#[tokio::test]
async fn concurrent_opens_dial_once() {
    let server = trojan::start_grpc(Grpc {
        tls: true,
        ..Default::default()
    })
    .await;
    let (port, _instance) = client(&server, true, TRANSPORT).await;
    let echo = common::ip_addr(echo_server().await);
    let tasks = (0..30).map(|_| async {
        let mut stream = connect(port, &echo).await;
        roundtrip(&mut stream, 100_000).await;
    });
    futures_util::future::join_all(tasks).await;
    assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
}

/// 流数到了服务端允许的上限就再建一条，不排队等。
#[tokio::test]
async fn respects_max_streams() {
    let server = trojan::start_grpc(Grpc {
        max_streams: Some(2),
        ..Default::default()
    })
    .await;
    let (port, _instance) = client(&server, false, TRANSPORT).await;
    let echo = common::ip_addr(echo_server().await);
    let mut streams = Vec::new();
    for _ in 0..5 {
        let mut stream = connect(port, &echo).await;
        roundtrip(&mut stream, 1000).await;
        streams.push(stream);
    }
    assert_eq!(server.accepts.load(Ordering::SeqCst), 3);
}

/// 同时来的请求比上限多：不能挤进已经满了的连接里排队（每个流都一直占着，排队的永远轮不到）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_opens_respect_max_streams() {
    let server = trojan::start_grpc(Grpc {
        max_streams: Some(3),
        ..Default::default()
    })
    .await;
    let (port, _instance) = client(&server, false, TRANSPORT).await;
    let echo = common::ip_addr(echo_server().await);
    let tasks: Vec<_> = (0..24)
        .map(|_| {
            let echo = echo.clone();
            tokio::spawn(async move {
                let mut stream = connect(port, &echo).await;
                roundtrip(&mut stream, 1000).await;
                stream
            })
        })
        .collect();
    let mut streams = Vec::new();
    for task in tasks {
        streams.push(task.await.unwrap());
    }
    assert_eq!(server.accepts.load(Ordering::SeqCst), 8);
}

/// GOAWAY：已有的流照常用完，新的换连接。
#[tokio::test]
async fn goaway_moves_new_streams() {
    let server = trojan::start_grpc(Grpc {
        goaway_after: Some(1),
        ..Default::default()
    })
    .await;
    let (port, _instance) = client(&server, false, TRANSPORT).await;
    let echo = common::ip_addr(echo_server().await);
    let mut old = connect(port, &echo).await;
    roundtrip(&mut old, 1000).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut new = connect(port, &echo).await;
    roundtrip(&mut new, 100_000).await;
    roundtrip(&mut old, 100_000).await;
    assert_eq!(server.accepts.load(Ordering::SeqCst), 2);
}

/// 换网：连接都断开，之后用新的。
#[tokio::test]
async fn network_change_reconnects() {
    let server = trojan::start_grpc(Grpc::default()).await;
    let (port, instance) = client(&server, false, TRANSPORT).await;
    let echo = common::ip_addr(echo_server().await);
    let mut old = connect(port, &echo).await;
    roundtrip(&mut old, 1000).await;
    instance.control().network_changed();
    let ended = tokio::time::timeout(TIMEOUT, old.read(&mut [0u8; 1])).await;
    assert!(matches!(ended, Ok(Ok(0) | Err(_))));
    let mut new = connect(port, &echo).await;
    roundtrip(&mut new, 1000).await;
    assert_eq!(server.accepts.load(Ordering::SeqCst), 2);
}

/// 服务名不对（404）：连接关掉，同一条 HTTP/2 连接还能用，不会卡住。
#[tokio::test]
async fn wrong_service_name() {
    let server = trojan::start_grpc(Grpc::default()).await;
    let (port, _instance) = client(&server, false, "type: grpc, service-name: Other").await;
    let echo = common::ip_addr(echo_server().await);
    for _ in 0..2 {
        let mut stream = connect(port, &echo).await;
        let ended = tokio::time::timeout(TIMEOUT, stream.read(&mut [0u8; 1])).await;
        assert!(matches!(ended, Ok(Ok(0) | Err(_))), "{ended:?}");
    }
    assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
}

/// 不读数据的流：一条占不满连接的窗口，别的流照样走；几条加起来占满了，新的流另建一条连接。
#[tokio::test]
async fn stalled_streams_do_not_block_others() {
    let server = trojan::start_grpc(Grpc::default()).await;
    let limits = "limits: { quic-window: 1MiB }";
    let (port, _instance) = client_with(&server, false, TRANSPORT, limits).await;
    // 目标一直发，客户端不读
    let source = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = common::ip_addr(source.local_addr().unwrap());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = source.accept().await {
            tokio::spawn(async move { while stream.write_all(&[1u8; 65536]).await.is_ok() {} });
        }
    });
    let echo = common::ip_addr(echo_server().await);
    let mut stalled = vec![connect(port, &addr).await];
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut other = connect(port, &echo).await;
    roundtrip(&mut other, 4 << 20).await;
    assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
    for _ in 0..3 {
        stalled.push(connect(port, &addr).await);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let mut other = connect(port, &echo).await;
    roundtrip(&mut other, 4 << 20).await;
    assert_eq!(server.accepts.load(Ordering::SeqCst), 2);
    // 不读的都走了，第一条又能用
    drop(stalled);
}

/// UDP 通道也是共用连接上的流。
#[tokio::test]
async fn udp_shares_connection() {
    let server = trojan::start_grpc(Grpc::default()).await;
    let (port, _instance) = client(&server, false, TRANSPORT).await;
    let target = common::server(|data, _| data.to_vec()).await;
    let mut tcp = connect(port, &common::ip_addr(echo_server().await)).await;
    roundtrip(&mut tcp, 1000).await;

    let mut control = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    control.read_exact(&mut [0u8; 2]).await.unwrap();
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    control.read_exact(&mut reply).await.unwrap();
    let relay = u16::from_be_bytes([reply[8], reply[9]]);
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for len in [1usize, 1200, 8000] {
        let mut packet = vec![0, 0, 0];
        packet.extend_from_slice(&common::ip_addr(target));
        let head = packet.len();
        packet.resize(head + len, 7);
        socket.send_to(&packet, ("127.0.0.1", relay)).await.unwrap();
        let mut buf = vec![0u8; 65535];
        let n = tokio::time::timeout(TIMEOUT, socket.recv(&mut buf))
            .await
            .expect("等回包超时")
            .unwrap();
        assert_eq!(buf[..n], packet);
    }
    assert_eq!(server.accepts.load(Ordering::SeqCst), 1);
}
