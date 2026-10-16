//! 集成测试共用的小服务器和工具。每个测试文件只用到其中一部分。
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use spectra::{Config, Instance};
use tokio::net::{TcpListener, UdpSocket};

pub const TIMEOUT: Duration = Duration::from_secs(5);
pub const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

pub async fn start(text: &str) -> Instance {
    Instance::start(Config::parse(text).unwrap()).await.unwrap()
}

/// 拿一个当前空闲的端口。
pub async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// 起一个 UDP 服务器，每收到一个包，用 `respond(数据, 发送方)` 的结果回复。
pub async fn server(respond: fn(&[u8], SocketAddr) -> Vec<u8>) -> SocketAddr {
    server_on(LOCAL, respond).await.unwrap()
}

/// 在 `ip` 上起一个 [`server`]。这个 IP 不能用时（比如 macOS 默认没有 127.0.0.2）返回 None。
pub async fn server_on(
    ip: Ipv4Addr,
    respond: fn(&[u8], SocketAddr) -> Vec<u8>,
) -> Option<SocketAddr> {
    let socket = UdpSocket::bind((ip, 0)).await.ok()?;
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            socket
                .send_to(&respond(&buf[..n], from), from)
                .await
                .unwrap();
        }
    });
    Some(addr)
}

/// 原样发回。
pub fn echo(data: &[u8], _: SocketAddr) -> Vec<u8> {
    data.to_vec()
}

/// 假 DNS：A 记录一律回答 127.0.0.1，其他类型回答"没有记录"。
pub fn fake_dns(query: &[u8], _: SocketAddr) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] |= 0x80; // 这是应答
    let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
    if qtype == 1 {
        response[7] = 1; // 1 条回答
        // 名字指回问题里的域名，A，IN，TTL 60，4 字节
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
    }
    response
}

/// 查询 example.com 的 A 记录，ID 是 0x1234。
pub fn dns_query() -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}
