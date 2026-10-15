//! 拨号：内核里所有向外的 socket 都从这里创建。
//!
//! 出站连目标、代理出站连节点、DNS 发查询，都走这里，不各自建 socket。这样以后的
//! 平台能力（Android 的 protect、绑定网卡）、detour 都只需要接在这一处。
//!
//! 这里只管"怎么连上"，不管"该连哪个 IP"：解析由调用方决定（见 direct 的 `resolve`）。

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;

use crate::session::Address;

/// 双向字节流。出站返回它而不是 `TcpStream`：经过 TLS、代理协议或 detour 得到的连接都不是 `TcpStream`。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type Stream = Box<dyn AsyncStream>;

/// UDP 包最大 65535 字节（含 IP、UDP 头），收包缓冲按这个准备。
pub const MAX_PACKET: usize = 65535;

pub type PacketFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// 报文通道，UDP 的出站返回它，对应 TCP 的 [`Stream`]。分成发送端和接收端，
/// 分别归映射和它的收包任务所有（见 tunnel/udp.rs），两端可以并行使用。
///
/// 和流不同，要保留报文边界，每个包都带着对方的地址：一个通道可以同时发往很多目标（见 tunnel/udp.rs 的
/// NAT 映射）；经过代理时，回包的地址由代理告诉我们，不一定是 IP。
///
/// 通道坏了（比如上游关闭了控制连接、后台写失败）只通过接收端报告：[`PacketRecv::recv_from`]
/// 返回错误，调用方就关闭整个通道。两端都 drop 时，通道内部的任务也要一起结束。
pub type Packet = (Box<dyn PacketSend>, Box<dyn PacketRecv>);

/// 报文通道的发送端。
pub trait PacketSend: Send {
    /// 不等待：调用方是整个映射的任务，等在一个包上就处理不了别的包。
    /// 成功表示整个包被通道接受了：可能已经发出，也可能进了通道自己的队列（比如以后的 UDP over TCP）。
    /// 一时发不出去（socket 发送缓冲满、队列满）就丢掉这个包，返回 `WouldBlock`，和 UDP 一样。
    /// 返回错误只表示这个包丢了，通道还能继续用。
    fn send_to(&mut self, buf: &[u8], to: &Address) -> io::Result<()>;
}

/// 报文通道的接收端。
pub trait PacketRecv: Send {
    /// 收一个包，返回长度和发送方。长度为 0 是合法的空包，不表示结束。返回错误表示通道坏了。
    ///
    /// 可以在等待中途取消，不会丢掉已经收到的数据：在流上收包的通道，读了一半的帧要存在
    /// 接收端自己身上，不能放在这次调用的 future 里（直接连着几个 `read_exact().await` 做不到这一点）。
    fn recv_from<'a>(&'a mut self, buf: &'a mut [u8]) -> PacketFuture<'a, (usize, Address)>;
}

/// 建一条 TCP 连接。
pub async fn tcp(addr: SocketAddr) -> io::Result<TcpStream> {
    TcpStream::connect(addr).await
}

/// 建一个不限定对方的 UDP socket，能和任何地址收发。本地端口由系统随机分配。
///
/// 用双栈 socket：IPv4、IPv6 共用一个本地端口，发往哪种地址都不用再挑 socket。IPv4 地址收发时
/// 是 `::ffff:a.b.c.d` 的形式。Windows 上 IPv6 socket 默认只收发 IPv6，所以要显式关掉 IPV6_V6ONLY。
/// 本机不支持 IPv6 时退回只有 IPv4 的 socket；返回值说明是不是双栈。
pub async fn udp_unconnected() -> io::Result<(UdpSocket, bool)> {
    match udp_dual_stack() {
        Ok(socket) => Ok((socket, true)),
        Err(e) => {
            tracing::debug!("建不了双栈 UDP socket，只用 IPv4: {e}");
            Ok((udp_bind(false).await?, false))
        }
    }
}

fn udp_dual_stack() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
    UdpSocket::from_std(socket.into())
}

async fn udp_bind(ipv6: bool) -> io::Result<UdpSocket> {
    let local: SocketAddr = if ipv6 {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    UdpSocket::bind(local).await
}

/// 立刻发一个 UDP 包，不等 socket 可写：系统的发送缓冲满了就返回 `WouldBlock`，这个包就丢了。
/// `to` 为 None 时发给 connect 过的地址。
///
/// 直接调用一次非阻塞的 sendto，不用 tokio 的 `try_send_to`：后者先看 tokio 记下的可写状态，
/// 刚建好的 socket 在 Windows 上还没有这个状态，会无故返回 `WouldBlock`。
pub fn udp_send_now(socket: &UdpSocket, buf: &[u8], to: Option<SocketAddr>) -> io::Result<()> {
    let socket = SockRef::from(socket);
    let n = match to {
        Some(to) => socket.send_to(buf, &to.into())?,
        None => socket.send(buf)?,
    };
    if n != buf.len() {
        return Err(io::Error::other("UDP 包没有完整发出"));
    }
    Ok(())
}

/// 建一个只和 `server` 通信的 UDP socket。本地端口由系统随机分配。
pub async fn udp(server: SocketAddr) -> io::Result<UdpSocket> {
    let socket = udp_bind(server.is_ipv6()).await?;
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
