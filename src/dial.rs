//! 拨号：内核里所有向外的 socket 都从这里创建。
//!
//! 出站连目标、代理出站连节点、DNS 发查询，都走这里，不各自建 socket。这样以后的
//! 平台能力（Android 的 protect、绑定网卡）、detour 都只需要接在这一处。
//!
//! 这里只管"怎么连上"，不管"该连哪个 IP"：解析由调用方决定（见 direct 的 `resolve`）。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;

/// 双向字节流。出站返回它而不是 `TcpStream`：经过 TLS、代理协议或 detour 得到的连接都不是 `TcpStream`。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type Stream = Box<dyn AsyncStream>;

/// 建一条 TCP 连接。
pub async fn tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    TcpStream::connect(addr).await
}

/// 建一个只和 `server` 通信的 UDP socket。本地端口由系统随机分配。
pub async fn udp(server: SocketAddr) -> io::Result<UdpSocket> {
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local).await?;
    // connect 之后只会收到这个地址发来的包
    socket.connect(server).await?;
    Ok(socket)
}

/// 两次尝试之间最多等多久（RFC 8305 建议 250ms）。
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// 从多个候选 IP 里连上一个（Happy Eyeballs，RFC 8305 的简化版）。
///
/// 先连第一个；ATTEMPT_DELAY 内没有结果就不再等它，同时开始连下一个，谁先连上用谁。
/// 某个尝试失败时立刻开始下一个。IPv4 和 IPv6 交替排列，
/// 这样一种协议不通时，另一种协议最多只晚 ATTEMPT_DELAY 开始。
pub async fn tcp_any(ips: &[IpAddr], port: u16) -> io::Result<TcpStream> {
    let mut queue = interleave(ips).into_iter();
    let mut attempts = JoinSet::new();
    let first = queue.next().expect("Resolved 保证至少有一个 IP");
    attempts.spawn(tcp(SocketAddr::new(first, port)));

    // 循环里 attempts 始终不为空：每次有尝试结束，要么返回，要么补上下一个
    loop {
        tokio::select! {
            Some(joined) = attempts.join_next() => {
                let err = match joined.expect("连接任务不会 panic") {
                    // 返回时 attempts 被丢弃，其余还在进行的尝试会被自动取消
                    Ok(stream) => return Ok(stream),
                    Err(e) => e,
                };
                match queue.next() {
                    Some(ip) => {
                        attempts.spawn(tcp(SocketAddr::new(ip, port)));
                    }
                    // 全部失败，返回最后一个错误
                    None if attempts.is_empty() => return Err(err),
                    None => {}
                }
            }
            _ = tokio::time::sleep(ATTEMPT_DELAY), if !queue.as_slice().is_empty() => {
                let ip = queue.next().expect("刚检查过不为空");
                attempts.spawn(tcp(SocketAddr::new(ip, port)));
            }
        }
    }
}

/// 把 IP 按 v4/v6 交替排列，以解析结果里第一个 IP 的协议开头，同协议内保持原顺序。
/// 例如 [v6a, v6b, v4a] → [v6a, v4a, v6b]
fn interleave(ips: &[IpAddr]) -> Vec<IpAddr> {
    let Some(first) = ips.first() else {
        return Vec::new();
    };
    let first_is_v6 = first.is_ipv6();
    let (primary, secondary): (Vec<IpAddr>, Vec<IpAddr>) =
        ips.iter().partition(|ip| ip.is_ipv6() == first_is_v6);
    let mut secondary = secondary.into_iter();
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    for ip in primary {
        out.push(ip);
        out.extend(secondary.next());
    }
    out.extend(secondary);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleave_families() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let input = vec![ip("::1"), ip("::2"), ip("::3"), ip("1.1.1.1")];
        let expected = vec![ip("::1"), ip("1.1.1.1"), ip("::2"), ip("::3")];
        assert_eq!(interleave(&input), expected);
        assert_eq!(interleave(&[]), Vec::<IpAddr>::new());
    }
}
