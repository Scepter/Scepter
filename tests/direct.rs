//! direct 入站当 DNS 服务器用：查询直接发到入站端口，由 hijack-dns 规则交给 DNS 模块。

use std::net::SocketAddr;
use std::time::Duration;

use spectra::{Config, Instance};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const TIMEOUT: Duration = Duration::from_secs(5);

/// 假 DNS：A 记录一律回答 127.0.0.1。
async fn fake_dns() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let mut response = buf[..n].to_vec();
            response[2] |= 0x80; // 这是应答
            response[7] = 1; // 1 条回答
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            socket.send_to(&response, from).await.unwrap();
        }
    });
    addr
}

/// 查询 example.com 的 A 记录。
fn dns_query() -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

fn check_answer(query: &[u8], answer: &[u8]) {
    assert_eq!(answer[..2], query[..2], "ID 要换回客户端的");
    assert_ne!(answer[2] & 0x80, 0, "应该是应答");
    assert!(answer.ends_with(&[127, 0, 0, 1]), "回答是假 DNS 给的地址");
}

#[tokio::test]
async fn serve_dns() {
    let dns = fake_dns().await;
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    };
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: dns-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ inbound: dns-in }}, action: hijack-dns }}]
  final: direct"
    );
    let _instance = Instance::start(Config::parse(&text).unwrap())
        .await
        .unwrap();
    let query = dns_query();

    // UDP：一个包一个查询
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&query, ("127.0.0.1", port)).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let (n, from) = tokio::time::timeout(TIMEOUT, socket.recv_from(&mut buf))
        .await
        .expect("等 UDP 应答超时")
        .unwrap();
    assert_eq!(from.port(), port, "应答从入站端口发回");
    check_answer(&query, &buf[..n]);

    // TCP：每个报文前面有 2 字节长度，一条连接上问两次
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    for _ in 0..2 {
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        stream.write_all(&framed).await.unwrap();
        let len = tokio::time::timeout(TIMEOUT, stream.read_u16())
            .await
            .expect("等 TCP 应答超时")
            .unwrap();
        let mut answer = vec![0u8; len.into()];
        stream.read_exact(&mut answer).await.unwrap();
        check_answer(&query, &answer);
    }
}
