//! 规则拒绝（docs/design/reject.md）：各入站上客户端实际看到的。

#![cfg(desktop)]

mod common;

use std::io::ErrorKind;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// socks 入站和 direct 入站，`port` 9 拒绝、10 静默丢弃，其他直连。direct 入站监听 `direct`，
/// 它的目标是自己，用 override 改写成 9 端口再拒绝。
async fn instance(socks: u16, direct: u16) -> scepter::Instance {
    let dns = server(fake_dns).await;
    start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds:
  - {{ tag: socks-in, type: socks, listen: '127.0.0.1:{socks}' }}
  - {{ tag: direct-in, type: direct, listen: '127.0.0.1:{direct}' }}
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules:
    - {{ match: {{ inbound: direct-in }}, action: {{ type: override, target: '127.0.0.1:9' }} }}
    - {{ match: {{ port: 9 }}, action: {{ type: reject }} }}
    - {{ match: {{ port: 10 }}, action: {{ type: reject, method: drop }} }}
  final: direct"
    ))
    .await
}

/// socks5 CONNECT 到 127.0.0.1:`port`，返回回复码和连接。
async fn socks_connect(proxy: u16, port: u16) -> (Option<u8>, TcpStream) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut request = vec![5, 1, 0];
    request.extend_from_slice(&ip_addr((LOCAL, port).into()));
    stream.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    let rep = match tokio::time::timeout(Duration::from_millis(500), stream.read_exact(&mut reply))
        .await
    {
        Ok(Ok(_)) => Some(reply[1]),
        Ok(Err(e)) => panic!("读回复失败: {e}"),
        Err(_) => None,
    };
    (rep, stream)
}

/// socks5：`default` 回复 0x02（规则不允许）后关闭；`drop` 不回复、连接挂着；内核统计记下两次策略拒绝。
#[tokio::test]
async fn socks_connect_rejected() {
    let (socks, direct) = (free_port().await, free_port().await);
    let instance = instance(socks, direct).await;

    let (rep, mut stream) = socks_connect(socks, 9).await;
    assert_eq!(rep, Some(2));
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(TIMEOUT, stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "回复之后关闭");

    let (rep, mut stream) = socks_connect(socks, 10).await;
    assert_eq!(rep, None, "drop 不回复");
    // 还挂着：写得进去，读不到东西
    stream.write_all(b"hello").await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(300), stream.read(&mut buf))
            .await
            .is_err(),
        "drop 的连接不该结束"
    );

    let stats = instance.control().stats();
    assert_eq!((stats.route_rejects, stats.route_drops), (2, 1));
}

/// direct 入站的 TCP：`default` 零 linger 关闭，客户端看到 RST（连接被重置），不是普通的 EOF。
#[tokio::test]
async fn direct_tcp_reset() {
    let (socks, direct) = (free_port().await, free_port().await);
    let _instance = instance(socks, direct).await;
    let mut stream = TcpStream::connect(("127.0.0.1", direct)).await.unwrap();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(TIMEOUT, stream.read(&mut buf))
        .await
        .unwrap();
    match read {
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionReset),
        Ok(n) => panic!("应该被重置，读到 {n} 字节"),
    }
}

/// socks5 UDP：同一个关联里，被拒绝的目标没有回包，别的目标照常；关联本身不受影响。
#[tokio::test]
async fn socks_udp_rejects_one_target() {
    let (socks, direct) = (free_port().await, free_port().await);
    let instance = instance(socks, direct).await;
    let echo = server(echo).await;
    let client = Client::associate(socks).await;

    client.send(&ip_addr((LOCAL, 9).into()), b"knock").await;
    client.send(&ip_addr((LOCAL, 9).into()), b"knock").await;
    assert!(client.try_recv(Duration::from_millis(300)).await.is_none());
    let (from, data) = client.exchange(&ip_addr(echo), b"ping").await;
    assert_eq!((from, data), (ip_addr(echo), b"ping".to_vec()));
    // 第二个包是记住的目标，直接丢，不再算一次
    assert_eq!(instance.control().stats().route_rejects, 1);
}
