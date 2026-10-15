//! 通过 UDP 向上游服务器发一次查询，等它的应答。

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;

use super::message;

/// 每次发送后等多久。UDP 可能丢包，超时就重发。
const TIMEOUT: Duration = Duration::from_secs(2);
const ATTEMPTS: usize = 2;

pub async fn exchange(server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let id = message::id(query);
    // 每次查询用一个新的 socket：本地端口随机，别人更难伪造应答
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local).await?;
    // connect 之后只会收到这个服务器发来的包
    socket.connect(server).await?;

    // 没有 EDNS 时 UDP 应答最多 512 字节；留大一点，防止服务器不守规矩
    let mut buf = vec![0u8; 4096];
    for _ in 0..ATTEMPTS {
        socket.send(query).await?;
        let recv = async {
            loop {
                let n = socket.recv(&mut buf).await?;
                // ID 对不上的是迟到的旧应答或者伪造的包，丢掉继续等
                if message::id(&buf[..n]) == id {
                    return io::Result::Ok(n);
                }
            }
        };
        if let Ok(n) = tokio::time::timeout(TIMEOUT, recv).await {
            buf.truncate(n?);
            return Ok(buf);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("{server} 没有应答"),
    ))
}
