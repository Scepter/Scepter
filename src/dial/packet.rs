//! 报文通道：UDP 出站返回的 [`Packet`]，和把它当成外层 UDP 用的 [`outer`]。

use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::task::Poll;

use crate::budget::{Budget, Held};
use crate::session::Address;

pub type PacketFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

/// 报文通道，UDP 的出站返回它，对应 TCP 的 [`Stream`]。分成发送端和接收端，
/// 分别归映射和它的收包任务所有（见 tunnel/udp/mapping.rs），两端可以并行使用。
///
/// 和流不同，要保留报文边界，每个包都带着对方的地址：一个通道可以同时发往很多目标（见 tunnel/udp/mapping.rs 的
/// NAT 映射）；经过代理时，回包的地址由代理告诉我们，不一定是 IP。
///
/// 通道坏了（比如上游关闭了控制连接、后台写失败）只通过接收端报告：[`PacketRecv::ready`]
/// 或 [`PacketRecv::try_recv`] 返回错误，调用方就关闭整个通道。两端都 drop 时，通道内部的任务也要一起结束。
pub type Packet = (Box<dyn PacketSend>, Box<dyn PacketRecv>);

/// 报文通道的发送端。
pub trait PacketSend: Send {
    /// 不等待：调用方是整个映射的任务，等在一个包上就处理不了别的包。
    /// 成功表示整个包被通道接受了：可能已经发出，也可能进了通道自己的队列（流上的通道，比如 trojan）。
    /// 包连同它占着的缓冲预算一起交过来：直接发出的通道发完就丢掉（还回预算），排队的通道带着它排队，
    /// 写完才还，不用再申请一次（预算紧时第二次申请可能一直失败）。
    /// 一时发不出去（socket 发送缓冲满、队列满）就丢掉这个包，返回 `WouldBlock`，和 UDP 一样。
    /// 返回错误只表示这个包丢了，通道还能继续用。
    fn send_to(&mut self, packet: Held, to: &Address) -> io::Result<()>;
}

/// 报文通道的接收端。收包分两步：[`ready`](Self::ready) 等到可能有包，[`try_recv`](Self::try_recv)
/// 不等待地把包收进调用方给的缓冲。等待期间不占缓冲，所以收包缓冲可以所有通道共用
/// （[`with_scratch`]），不必每个通道一块 64 KiB（通道多时这是内存的大头）。
pub trait PacketRecv: Send {
    /// 等到可能有包可收。可以是假就绪（之后 `try_recv` 返回 `WouldBlock`，调用方再等）。
    /// 返回错误表示通道坏了（比如上游关闭了控制连接）。可以在等待中途取消，不丢数据。
    fn ready(&mut self) -> PacketFuture<'_, ()>;

    /// 不等待地收一次，最多消费一个包：
    /// - `Ok(Some((range, from)))`：收到一个包，载荷是 `buf[range]`（长度为 0 是合法的空包），发送方是 `from`；
    /// - `Ok(None)`：消费了一个要丢掉的包（坏包、可以忽略的错误），可以接着收；
    /// - `Err(WouldBlock)`：现在没有包，回去等 `ready`；
    /// - 其他错误：通道坏了。
    ///
    /// 在流上收包的通道（以后的 UDP over TCP），读了一半的帧存在接收端自己身上，`ready` 等到有完整的帧，
    /// 这里把它拷进 `buf`。
    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>>;
}

/// 一次可读时最多收几次（包括丢掉的坏包），收满就让出，别的任务、同一个循环里别的事也有机会处理。
pub const READ_BATCH: usize = 32;

/// 把报文通道当成外层 UDP 用：hysteria2 的 QUIC 包、WireGuard 的密文经 detour 发出时，下面是下一跳的报文通道，
/// 不是本机 socket（docs/design/layers.md 第 8 节）。发送端见 [`OuterSend`]，接收端见 [`OuterRecv`]。
pub fn outer((send, recv): Packet, budget: Budget) -> (OuterSend, OuterRecv) {
    (
        OuterSend { send, budget },
        OuterRecv {
            state: RecvState::Idle(recv),
        },
    )
}

/// 外层的发送端：每个包按 `udp-buffer` 预算复制一份（前面留出下一跳包头的空位），交给下一跳发往 `to`。
pub struct OuterSend {
    send: Box<dyn PacketSend>,
    budget: Budget,
}

impl OuterSend {
    /// 同 [`PacketSend::send_to`]：不等待，返回错误只表示这个包丢了。预算不够时返回 `WouldBlock`。
    pub fn send(&mut self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        let Some(held) = self.budget.hold(data) else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "udp-buffer 预算不够，丢掉外层的包",
            ));
        };
        self.send.send_to(held, &Address::Ip(to))
    }
}

/// 外层的接收端。可以在同步的 `poll` 里用（QUIC 的驱动在自己的 `poll` 里收发，不能 `await`）：
/// 等待时把下一跳的接收端移进一个 future（[`PacketRecv::ready`] 借用它），就绪后再交还，
/// 等待登记一直留在同一个 future 里，不会因为每次 poll 重建而丢掉唤醒。
pub struct OuterRecv {
    state: RecvState,
}

/// 等待中的 future：带着接收端，就绪后连同结果一起交还。
type Waiting = Pin<Box<dyn Future<Output = (Box<dyn PacketRecv>, io::Result<()>)> + Send>>;

enum RecvState {
    Idle(Box<dyn PacketRecv>),
    Waiting(Waiting),
    Broken(String),
}

impl OuterRecv {
    /// 收一个包进 `buf`：载荷是 `buf[range]`，来源是 IP（IPv4 映射的 IPv6 换回 IPv4）。来源是域名、坏包都丢掉接着收。
    /// 通道坏了返回 `BrokenPipe`，之后一直返回它。一次最多处理 [`READ_BATCH`] 个丢掉的包，满了让出。
    pub fn poll_recv(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<(Range<usize>, SocketAddr)>> {
        for _ in 0..READ_BATCH {
            match std::mem::replace(&mut self.state, RecvState::Broken(String::new())) {
                RecvState::Broken(why) => {
                    let e = broken(&why);
                    self.state = RecvState::Broken(why);
                    return Poll::Ready(Err(e));
                }
                RecvState::Waiting(mut waiting) => match waiting.as_mut().poll(cx) {
                    Poll::Pending => {
                        self.state = RecvState::Waiting(waiting);
                        return Poll::Pending;
                    }
                    Poll::Ready((recv, Ok(()))) => self.state = RecvState::Idle(recv),
                    Poll::Ready((_, Err(e))) => return self.fail(e),
                },
                RecvState::Idle(mut recv) => match recv.try_recv(buf) {
                    Ok(Some((range, Address::Ip(from)))) => {
                        self.state = RecvState::Idle(recv);
                        let from = match from {
                            SocketAddr::V6(v6) if let Some(v4) = v6.ip().to_ipv4_mapped() => {
                                SocketAddr::new(IpAddr::V4(v4), v6.port())
                            }
                            other => other,
                        };
                        return Poll::Ready(Ok((range, from)));
                    }
                    Ok(_) => self.state = RecvState::Idle(recv),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.state = RecvState::Waiting(Box::pin(async move {
                            let ready = recv.ready().await;
                            (recv, ready)
                        }));
                    }
                    Err(e) => return self.fail(e),
                },
            }
        }
        // 连着丢了很多包：让出，马上再来
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    /// 等着收一个包，见 [`poll_recv`](Self::poll_recv)。
    pub async fn recv(&mut self, buf: &mut [u8]) -> io::Result<(Range<usize>, SocketAddr)> {
        poll_fn(|cx| self.poll_recv(cx, buf)).await
    }

    fn fail<T>(&mut self, e: io::Error) -> Poll<io::Result<T>> {
        let why = e.to_string();
        let e = broken(&why);
        self.state = RecvState::Broken(why);
        Poll::Ready(Err(e))
    }
}

/// 通道坏了：一律是 `BrokenPipe`。下一跳报的种类可能是 `ConnectionReset` 这类：QUIC 收包时把它们当成 ICMP 报错、
/// 只丢一个包接着收，通道断了却会被当成还能用。
fn broken(why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        format!("detour 的报文通道断了: {why}"),
    )
}
