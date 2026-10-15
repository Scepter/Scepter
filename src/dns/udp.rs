//! 通过 UDP 向上游服务器发一次查询，等它的应答。

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use super::message;
use crate::dial;

/// 每次尝试（发送加等应答）最多多久。UDP 可能丢包，超时就重发。
const TIMEOUT: Duration = Duration::from_secs(2);
const ATTEMPTS: usize = 2;

pub async fn exchange(server: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let id = message::id(query);
    // 每次查询用一个新的 socket：本地端口随机，别人更难伪造应答
    let socket = dial::udp(server).await?;

    // 按 UDP 能装下的最大报文准备：查询带 EDNS 时应答可以超过 512 字节，
    // 缓冲小了会把应答截坏，而且不会带上 TC 标记
    let mut buf = vec![0u8; dial::MAX_PACKET];
    for _ in 0..ATTEMPTS {
        // 发送也算在这次尝试的时限里：发送缓冲满了也不会一直等
        let attempt = async {
            socket.send(query).await?;
            loop {
                let n = socket.recv(&mut buf).await?;
                // ID 对不上的是迟到的旧应答或者伪造的包，丢掉继续等
                if message::id(&buf[..n]) == id {
                    return io::Result::Ok(n);
                }
            }
        };
        if let Ok(n) = tokio::time::timeout(TIMEOUT, attempt).await {
            // 复制出来而不是 truncate：应答通常只有几百字节，不必一直占着 64 KiB 的缓冲
            return Ok(buf[..n?].to_vec());
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("{server} 没有应答"),
    ))
}
