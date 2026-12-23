//! vless 出站的端到端测试：socks 客户端 → 内核（socks 入站 → vless 出站）→ 本机的 vless 服务端 → 目标。
//! `flow` 的测试在 src/outbound/vision.rs。
#![cfg(desktop)]

mod common;

use scepter::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use common::trojan::{BANNER, BANNER_PORT};
use common::vless::{self, UUID, VlessServer};
use common::{Client, TIMEOUT, free_port, start};

/// 所有流量走一个 vless 节点。`extra` 以逗号开头。
async fn client(server: &VlessServer, uuid: &str, tls: bool, extra: &str) -> (u16, Instance) {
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
  - {{ tag: proxy, type: vless, server: '{addr}', uuid: {uuid}, tls: {{ {tls} }}{extra} }}
route: {{ final: proxy }}",
        addr = server.addr
    ))
    .await;
    (port, instance)
}

/// 经过 socks5 代理连到 `dst`（socks5 地址）。
async fn socks_connect(proxy: u16, dst: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    stream.write_all(&[&[5, 1, 0], dst].concat()).await.unwrap();
    let mut reply = [0u8; 12];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut reply))
        .await
        .expect("CONNECT 超时")
        .unwrap();
    assert_eq!(reply[..4], [5, 0, 5, 0], "CONNECT 失败");
    stream
}

const EARLY: &str = ", transport: { type: ws, path: /w, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol }";

/// 各种下层：TCP 大数据来回、服务器先说话。
#[tokio::test]
async fn tcp() {
    for (ws, tls, extra) in [
        (false, false, ""),
        (false, true, ""),
        (true, true, ", transport: { type: ws, path: /w }"),
        (true, false, EARLY),
    ] {
        let server = vless::start(ws, tls).await;
        let (port, _client) = client(&server, UUID, tls, extra).await;
        let echo = common::name_server(b'E').await;
        let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
        let data: Vec<u8> = (0..1 << 20).map(|i| (i * 7) as u8).collect();
        let (mut r, mut w) = stream.split();
        let mut got = vec![0u8; data.len() + 1];
        let both = async { tokio::try_join!(w.write_all(&data), r.read_exact(&mut got)) };
        tokio::time::timeout(TIMEOUT, both).await.unwrap().unwrap();
        assert_eq!(got[0], b'E');
        assert!(got[1..] == data, "数据不一致");
        assert_eq!(*server.seen.lock().unwrap(), [(1, echo)]);

        let dst = common::domain_addr("banner.test", BANNER_PORT);
        let mut stream = socks_connect(port, &dst).await;
        let mut banner = vec![0u8; BANNER.len()];
        tokio::time::timeout(TIMEOUT, stream.read_exact(&mut banner))
            .await
            .expect("等 banner 超时")
            .unwrap();
        assert_eq!(banner, BANNER);
    }
}

/// 同一个来源发往两个目标只有一条连接；超过 8192 字节的包只丢它自己，通道还在。
#[tokio::test]
async fn udp() {
    for (ws, tls, extra) in [
        (false, true, ""),
        (true, false, ", transport: { type: ws, path: /w }"),
    ] {
        let server = vless::start(ws, tls).await;
        let (port, _client) = client(&server, UUID, tls, extra).await;
        let (a, b) = (
            common::server(common::echo).await,
            common::server(common::echo).await,
        );
        let socks = Client::associate(port).await;
        for (to, data) in [
            (a, vec![1; 10]),
            (b, vec![]),
            (a, vec![2; 8192]),
            (b, vec![3; 1200]),
        ] {
            let (from, got) = socks.exchange(&common::ip_addr(to), &data).await;
            assert_eq!(from, common::ip_addr(to));
            assert!(got == data);
        }
        socks.send(&common::ip_addr(a), &[4; 8193]).await;
        let (_, got) = socks.exchange(&common::ip_addr(a), b"still").await;
        assert_eq!(got, b"still");
        let frames: Vec<_> = [a, a, b, a, b, a].map(|to| (3, to)).into();
        assert_eq!(*server.seen.lock().unwrap(), frames);
    }
}

/// UUID 不对：服务器什么都不回就关，客户端看到连接被关。
#[tokio::test]
async fn wrong_uuid() {
    let server = vless::start(false, true).await;
    let (port, _client) = client(&server, "00000000000000000000000000000000", true, "").await;
    let echo = common::name_server(b'E').await;
    let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
    let mut got = Vec::new();
    let read = tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut got)).await;
    assert!(read.is_ok(), "没有关掉连接");
    assert!(got.is_empty());
    assert!(server.seen.lock().unwrap().is_empty());
}
