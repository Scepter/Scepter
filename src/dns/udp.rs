//! 通过 UDP 向上游服务器发一次查询，等它的应答。

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use super::message;
use crate::dial::{self, Dialer};

/// 每次尝试（发送加等应答）最多多久。UDP 可能丢包，超时就重发。
const TIMEOUT: Duration = Duration::from_secs(2);
const ATTEMPTS: u32 = 2;
/// 一次查询最多花多久，见 [`super::Dns`] 里的总时限。
pub const MAX_TIME: Duration = TIMEOUT.saturating_mul(ATTEMPTS);

/// `parse` 检查并解析应答。它返回 [`io::ErrorKind::InvalidData`] 的包（问题对不上、格式不对）
/// 当作伪造或者迟到的包丢掉，继续等；返回别的错误说明服务器明确回答了失败，直接返回。
pub async fn exchange<T>(
    dialer: &Dialer,
    server: SocketAddr,
    query: &[u8],
    parse: impl Fn(&[u8]) -> io::Result<T>,
) -> io::Result<T> {
    let id = message::id(query);
    // 每次查询用一个新的 socket：本地端口随机，别人更难伪造应答
    let socket = dialer.udp(server).await?;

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
                if message::id(&buf[..n]) != id {
                    continue;
                }
                match parse(&buf[..n]) {
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        tracing::debug!("丢掉 {server} 发来的错误应答: {e}");
                    }
                    result => return result,
                }
            }
        };
        if let Ok(result) = tokio::time::timeout(TIMEOUT, attempt).await {
            return result;
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("{server} 没有应答"),
    ))
}
