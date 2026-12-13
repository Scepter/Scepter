//! 拨号：内核里所有向外的 socket 都从这里创建。
//!
//! 出站连目标、代理出站连节点、DNS 发查询，都走这里（[`Dialer`]），不各自建 socket。
//! 防止内核自己的 socket 被 TUN 吸回来（[`Protect`]）、以后的 detour 都只需要接在这一处。
//!
//! 这里只管"怎么连上"，不管"该连哪个 IP"：解析由调用方决定（见 direct 的 `resolve`）。

use std::cell::RefCell;
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use crate::dns::Late;
use crate::session::Address;
use crate::udp_stats::UdpCounters;

/// 双向字节流。出站返回它而不是 `TcpStream`：经过 TLS、代理协议或 detour 得到的连接都不是 `TcpStream`。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type Stream = Box<dyn AsyncStream>;

/// UDP 包最大 65535 字节（含 IP、UDP 头），收包缓冲按这个准备。
pub const MAX_PACKET: usize = 65535;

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

/// `limits.udp-buffer` 的字节预算，一个字节一个名额，全内核共用一份（见 [`Budget`]、[`Held`]）。
///
/// 只会试着拿、拿不到就丢包，从不排队等，所以不用 tokio 的 `Semaphore`：它每次归还都要拿等待队列的锁，
/// 而这里每个包都要拿一次、还一次，所有线程挤在同一把锁上。这里拿是一次 CAS，还是一次原子加。
/// 它只计数、不用来同步别的数据，所以都用 `Relaxed`。
pub struct ByteBudget {
    available: AtomicUsize,
    pub counters: Arc<UdpCounters>,
    rejected: Box<dyn Fn() + Send + Sync>,
}

impl ByteBudget {
    #[cfg(test)]
    pub fn new(bytes: usize) -> Self {
        Self::with_rejection(bytes, || {})
    }

    pub fn with_rejection(bytes: usize, rejected: impl Fn() + Send + Sync + 'static) -> Self {
        ByteBudget {
            rejected: Box::new(rejected),
            available: AtomicUsize::new(bytes),
            counters: Arc::default(),
        }
    }

    /// 还剩多少字节没被拿走。
    pub fn available(&self) -> usize {
        self.available.load(Ordering::Relaxed)
    }

    /// 给出站的包预留协议头。
    pub fn hold(self: &Arc<Self>, data: &[u8]) -> Option<Held> {
        Held::with_headroom(self, data, HEADROOM)
    }

    /// 复制入站的 UDP 或 Echo 请求，原包头能放进预留的空位时留给 ICMP 不可达引用。
    pub fn hold_quoted(self: &Arc<Self>, header: &[u8], data: &[u8]) -> Option<Held> {
        let mut held = self.hold(data)?;
        held.set_quote(header);
        Some(held)
    }

    /// 在这里统一记预算拒绝。CAS 重试不算，调用方也不用再记。
    pub fn try_take(self: &Arc<Self>, bytes: usize) -> Option<Permit> {
        let mut left = self.available.load(Ordering::Relaxed);
        loop {
            let Some(rest) = left.checked_sub(bytes) else {
                (self.rejected)();
                return None;
            };
            match self.available.compare_exchange_weak(
                left,
                rest,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(Permit {
                        budget: self.clone(),
                        bytes,
                    });
                }
                Err(now) => left = now,
            }
        }
    }
}

/// 从 [`ByteBudget`] 拿到的一份额度，丢掉时还回去。
pub struct Permit {
    budget: Arc<ByteBudget>,
    bytes: usize,
}

impl Permit {
    /// 这份额度有多少字节。
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// 从这份里分出 `bytes` 字节，成为单独的一份（比如截短的包把多出来的先还回去）。不够分时返回 None。
    pub fn split(&mut self, bytes: usize) -> Option<Permit> {
        self.bytes = self.bytes.checked_sub(bytes)?;
        Some(Permit {
            budget: self.budget.clone(),
            bytes,
        })
    }

    /// 把同一个预算的另一份并进来，之后一起还（比如分片拼成了整个包）。
    pub fn merge(&mut self, mut other: Permit) {
        assert!(
            Arc::ptr_eq(&self.budget, &other.budget),
            "不能合并两个预算的额度"
        );
        self.bytes += std::mem::take(&mut other.bytes);
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget
                .available
                .fetch_add(self.bytes, Ordering::Relaxed);
        }
    }
}

/// 各层共用的字节预算和包计数。
pub type Budget = Arc<ByteBudget>;

/// 发往出站的包前面预留多少字节给代理协议的包头。够放 IP 目标和 56 字节以内的域名目标
/// （trojan 的帧头是 地址 + 4 字节，socks5 是 3 字节 + 地址）；更长的域名加包头时挪一次数据。
/// 不预留到最长（263 字节）：空位不算预算，每个排队的包都带着它，队列满的时候加起来不少。
pub const HEADROOM: usize = 64;

/// 一个排队的 UDP 包最少按多少字节算预算（[`Held`]）：除了数据，每个包还占着前面的空位、`Vec` 和队列的槽位，
/// 只按数据算的话，空包、小包不占预算，加深的队列（每个映射 256 个、每个会话 1024 个）排满了也不受
/// `limits.udp-buffer` 约束。大包照实际长度算，`udp-buffer` 至少 64 KiB 的检查不受影响。
pub const MIN_PACKET_CHARGE: usize = 256;

/// 一个包按多少字节算预算。
fn charge(len: usize) -> usize {
    len.max(MIN_PACKET_CHARGE)
}

/// 排队中的一个 UDP 包，带着它占着的 `limits.udp-buffer` 预算（按数据算，最少 [`MIN_PACKET_CHARGE`]），丢掉时还回去。
/// 数据前面可以留出空位（[`HEADROOM`]），代理协议原地加上包头，不用再复制一遍数据。
pub struct Held {
    buf: Vec<u8>,
    /// 数据（含加上的包头）从这里开始，之前是空位。
    start: usize,
    /// 紧挨着数据前面存的原包包头有几个字节，见 [`set_quote`](Self::set_quote)。0 是没有。
    quote: u8,
    permit: Permit,
}

impl Held {
    /// 先拿预算再复制，预算不够时不复制、返回 None，这个包就丢了。
    pub fn new(budget: &Arc<ByteBudget>, data: &[u8]) -> Option<Self> {
        Self::with_headroom(budget, data, 0)
    }

    /// 同 [`new`](Self::new)，数据前面留出 `headroom` 字节的空位。
    pub fn with_headroom(budget: &Arc<ByteBudget>, data: &[u8], headroom: usize) -> Option<Self> {
        let permit = budget.try_take(charge(data.len()))?;
        let mut buf = Vec::with_capacity(headroom + data.len());
        buf.resize(headroom, 0);
        buf.extend_from_slice(data);
        Some(Held {
            buf,
            start: headroom,
            quote: 0,
            permit,
        })
    }

    pub fn counters(&self) -> &UdpCounters {
        &self.permit.budget.counters
    }

    pub fn data(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    /// 把收到这个包时的原始包头（TUN 的 IP 头到 UDP 或 ICMP 头末尾）存进数据前面的空位，拒绝时回 ICMP 引用它
    /// （docs/design/reject.md 第 5 节）。空位放不下就不存，返回 false。不算预算：空位本来就在。
    fn set_quote(&mut self, header: &[u8]) -> bool {
        let Ok(len) = u8::try_from(header.len()) else {
            return false;
        };
        if header.is_empty() || header.len() > self.start {
            return false;
        }
        self.buf[self.start - header.len()..self.start].copy_from_slice(header);
        self.quote = len;
        true
    }

    /// [`set_quote`](Self::set_quote) 存的原包包头。加过代理协议的包头（[`prepend`](Self::prepend)）后就没有了。
    pub fn quote(&self) -> Option<&[u8]> {
        let len = usize::from(self.quote);
        (len > 0).then(|| &self.buf[self.start - len..self.start])
    }

    /// 只留数据的前 `len` 字节，多出来的预算马上还回去（内存也缩小）。原包包头（[`quote`](Self::quote)）保留。
    pub fn truncate(&mut self, len: usize) {
        let data = self.buf.len() - self.start;
        if len >= data {
            return;
        }
        self.buf.truncate(self.start + len);
        self.buf.shrink_to_fit();
        // 按截短后的长度重新算（见 with_headroom），分出多余的部分丢掉就还回去了
        let keep = charge(len);
        let held = self.permit.bytes();
        if held > keep {
            drop(self.permit.split(held - keep));
        }
    }

    /// 数据已经复制到了别处、还没发出去：丢掉这份数据，只留着它的预算，发完再还。
    pub fn into_permit(self) -> Permit {
        self.permit
    }

    /// 在数据前面加上 `head`。空位不够时挪一次数据。会覆盖 [`set_quote`](Self::set_quote) 存的包头。
    pub fn prepend(&mut self, head: &[u8]) {
        self.quote = 0;
        if head.len() <= self.start {
            self.start -= head.len();
            self.buf[self.start..self.start + head.len()].copy_from_slice(head);
        } else {
            self.buf.splice(..self.start, head.iter().copied());
            self.start = 0;
        }
    }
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

/// `socket` 现在是不是可读（按 tokio 记着的就绪状态，不发系统调用）。用在循环里被别的事件唤醒时顺手看一眼：
/// 会把可读的唤醒登记成空的，所以调用方之后必须回到 `readable()` 上等（重新登记）。
pub fn recv_ready(socket: &UdpSocket) -> bool {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    socket.poll_recv_ready(&mut cx).is_ready()
}

/// socket 可读之后调用：不等待地收最多 `batch` 个包，每个交给 `f(数据, 发送方)`，数据在线程共用的缓冲上
/// （[`with_scratch`]），`f` 返回前要处理完。没有包了就提前返回。返回收了几次（包括被对方拒绝的错误，
/// 见 [`udp_reset`]），等于 `batch` 说明可能还有，调用方让出一次再收。
pub fn drain_udp(
    socket: &UdpSocket,
    batch: usize,
    mut f: impl FnMut(&[u8], SocketAddr),
) -> io::Result<usize> {
    for i in 0..batch {
        let received = with_scratch(|buf| match socket.try_recv_from(buf) {
            Ok((n, from)) => {
                f(&buf[..n], from);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(e) if udp_reset(&e) => Ok(true),
            Err(e) => Err(e),
        })?;
        if !received {
            return Ok(i);
        }
    }
    Ok(batch)
}

thread_local! {
    /// 每个线程一块收包缓冲，见 [`with_scratch`]。第一次用时才分配。
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// 借这个线程的收包缓冲（[`MAX_PACKET`] 字节）用一下。只能在同步代码里用，不能把缓冲带过 await：
/// 收到的包要在 `f` 里处理完（复制进排队的包、解析完）。tokio 的任务会在两次 poll 之间换线程，
/// 但一次同步调用不会，所以每个线程一块就够了，不用加锁。
/// `f` 里又借了一次（理论上不会发生，比如日志回调里收包）时，临时分配一块。
pub fn with_scratch<R>(f: impl FnOnce(&mut [u8]) -> R) -> R {
    SCRATCH.with(|scratch| match scratch.try_borrow_mut() {
        Ok(mut buf) => {
            if buf.is_empty() {
                buf.resize(MAX_PACKET, 0);
            }
            f(&mut buf)
        }
        Err(_) => f(&mut vec![0; MAX_PACKET]),
    })
}

/// TCP keepalive：空闲多久开始探测、探测间隔。
/// 对方断电、NAT 表过期这类没有 FIN 的断开，靠它在十几分钟内发现，连接名额不会一直被占着。
const KEEPALIVE_IDLE: Duration = Duration::from_secs(5 * 60);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(75);

/// 内核自己的 socket 在连接、发送之前要做的事：开了自动路由时，系统的默认路由指向 TUN，
/// 内核连出去的 socket 要绕开它，否则会被吸回 TUN 形成环路。桌面系统上是绑定物理网卡或者打标记，
/// 以后 Android 上是 VpnService 的 `protect(fd)`。
pub trait Protect: Send + Sync {
    /// `dst` 是要连的地址；无连接的 UDP 是主要发往的地址，发往哪里都行时是 None。
    /// UDP socket 调用时已经绑定了本地地址。socket 能发的每种 IP 都要保护（双栈 socket 两种都要），
    /// 返回错误时这个 socket 不能用：不能退回不保护的 socket，那样流量会绕回 TUN。
    fn protect(&self, socket: SockRef<'_>, dst: Option<SocketAddr>) -> io::Result<()>;

    /// 发往 `dst` 的 socket 会被保护到哪块网卡（只读，不碰 socket）。共用一个 socket 发往很多目标的调用方（ping）
    /// 先按它找已有的 socket：同一个 socket 只能绑一块网卡。不按目标挑网卡的平台（Linux 打标记）返回 None。
    fn interface_for(&self, _dst: IpAddr) -> io::Result<Option<u32>> {
        Ok(None)
    }

    /// 同 [`protect`](Self::protect)（`dst` 是主要发往的地址），返回实际绑的网卡：只选一次，
    /// 调用方按返回值记 socket，不会和 [`interface_for`](Self::interface_for) 两次读到的网卡不一样。
    fn protect_chosen(&self, socket: SockRef<'_>, dst: IpAddr) -> io::Result<Option<u32>> {
        self.protect(socket, Some(SocketAddr::new(dst, 0)))?;
        Ok(None)
    }
}

/// 建向外的 socket。由 [`Instance`](crate::Instance) 创建（决定要不要 [`Protect`]），
/// 交给 DNS 和出站；克隆很便宜。
#[derive(Clone, Default)]
pub struct Dialer {
    protect: Option<Arc<dyn Protect>>,
    /// 这个实例的入站监听的地址，见 [`own_listener`](Self::own_listener)。
    listens: Arc<Vec<SocketAddr>>,
}

impl std::fmt::Debug for Dialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dialer")
            .field("protected", &self.protect.is_some())
            .field("listens", &self.listens)
            .finish()
    }
}

impl Dialer {
    #[cfg_attr(not(desktop), allow(dead_code))]
    pub fn new(protect: Arc<dyn Protect>) -> Self {
        Dialer {
            protect: Some(protect),
            listens: Arc::default(),
        }
    }

    /// 记下这个实例的入站监听在哪些地址上（配置里写的；端口写 0 的事先不知道实际端口，不算）。
    /// 要在建出站之前记下：出站拿着的是它的克隆。
    pub fn listening(mut self, listens: impl IntoIterator<Item = SocketAddr>) -> Self {
        self.listens = Arc::new(listens.into_iter().filter(|a| a.port() != 0).collect());
        self
    }

    /// 连 `dst` 会不会连到这个实例自己的入站：端口相同，IP 相同；入站监听的是通配地址时，
    /// IP 是本机的就算（环回、未指定、本机网卡上的地址）。IPv4 映射的 IPv6 地址按 IPv4 比。
    ///
    /// direct 出站不连这样的地址：direct 入站的目标就是它自己的监听地址，路由最后走直连时会连回自己，
    /// 一圈一圈地占满连接、映射的名额（docs/design/mode.md 第 7 节）。
    pub fn own_listener(&self, dst: SocketAddr) -> bool {
        let ip = dst.ip().to_canonical();
        let mut wildcard = false;
        for listen in self.listens.iter().filter(|l| l.port() == dst.port()) {
            let at = listen.ip().to_canonical();
            if at == ip || ip.is_unspecified() {
                return true;
            }
            // 监听 IPv6 的通配地址时 IPv4 也收（双栈），反过来不行
            wildcard |= at.is_unspecified() && (at.is_ipv6() || ip.is_ipv4());
        }
        // 绑得上就是本机的地址。只在端口对上通配地址的监听时才试，平时不多花系统调用
        wildcard && (ip.is_loopback() || std::net::UdpSocket::bind((ip, 0)).is_ok())
    }

    /// 发往 `dst` 的 socket 会被保护到哪块网卡，见 [`Protect::interface_for`]。
    pub(crate) fn interface_for(&self, dst: IpAddr) -> io::Result<Option<u32>> {
        match &self.protect {
            Some(p) => p.interface_for(dst),
            None => Ok(None),
        }
    }

    /// 保护一个共用的 socket，返回实际绑的网卡，见 [`Protect::protect_chosen`]。
    pub(crate) fn protect_chosen(
        &self,
        socket: SockRef<'_>,
        dst: IpAddr,
    ) -> io::Result<Option<u32>> {
        match &self.protect {
            Some(p) => p.protect_chosen(socket, dst),
            None => Ok(None),
        }
    }

    /// 保护内核自己建的 socket（见 [`Protect`]）。ping 的 socket 不是 TCP/UDP，自己建好后调用它。
    pub(crate) fn protect(&self, socket: SockRef<'_>, dst: Option<SocketAddr>) -> io::Result<()> {
        match &self.protect {
            Some(p) => p.protect(socket, dst),
            None => Ok(()),
        }
    }

    /// 建一条 TCP 连接。
    pub async fn tcp(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let socket = match addr {
            SocketAddr::V4(_) => TcpSocket::new_v4()?,
            SocketAddr::V6(_) => TcpSocket::new_v6()?,
        };
        self.protect(SockRef::from(&socket), Some(addr))?;
        let stream = socket.connect(addr).await?;
        configure_tcp(&stream);
        Ok(stream)
    }

    /// 建一个不限定对方的 UDP socket，能和任何地址收发。本地端口由系统随机分配。
    /// `to` 是主要发往的地址，None 是发往哪里都行，[`Protect`] 按它挑网卡。
    ///
    /// 用双栈 socket：IPv4、IPv6 共用一个本地端口，发往哪种地址都不用再挑 socket。IPv4 地址收发时
    /// 是 `::ffff:a.b.c.d` 的形式。Windows 上 IPv6 socket 默认只收发 IPv6，所以要显式关掉 IPV6_V6ONLY。
    /// 本机不支持 IPv6、或者双栈 socket 保护不了（比如 Windows 上网卡关了 IPv6，绑不上）时，
    /// 退回只有 IPv4 的 socket；返回值说明是不是双栈。
    /// 不能 connect：Apple 上双栈 socket connect 过一种协议的地址后，再也收不到另一种协议的包（断开了也一样）。
    pub async fn udp_unconnected(&self, to: Option<SocketAddr>) -> io::Result<(UdpSocket, bool)> {
        match udp_dual_stack() {
            Ok(socket) => match self.protect(SockRef::from(&socket), to) {
                Ok(()) => return Ok((socket, true)),
                Err(e) => tracing::debug!("双栈 UDP socket 绑不了网卡，只用 IPv4: {e}"),
            },
            Err(e) => tracing::debug!("建不了双栈 UDP socket，只用 IPv4: {e}"),
        }
        let socket = udp_bind(false)?;
        self.protect(SockRef::from(&socket), to)?;
        Ok((socket, false))
    }

    /// 建一个发往 `to` 的 UDP socket：和 `to` 同一种协议，本地端口由系统随机分配，按 `to` 保护（[`Protect`]）。
    /// 不 connect：调用方要 connect 时自己 connect，connect 不上也还能用 sendto。不等待，可以在同步代码里调用
    /// （要在 tokio 运行时里）。
    pub fn udp_to(&self, to: SocketAddr) -> io::Result<UdpSocket> {
        let socket = udp_bind(to.is_ipv6())?;
        self.protect(SockRef::from(&socket), Some(to))?;
        Ok(socket)
    }

    /// 建一个只和 `server` 通信的 UDP socket。本地端口由系统随机分配。
    pub async fn udp(&self, server: SocketAddr) -> io::Result<UdpSocket> {
        let socket = self.udp_to(server)?;
        // connect 之后只会收到这个地址发来的包
        socket.connect(server).await?;
        Ok(socket)
    }

    /// 从多个候选 IP 里连上一个（Happy Eyeballs，RFC 8305 的简化版）。
    ///
    /// 先连第一个；ATTEMPT_DELAY 内没有结果就不再等它，同时开始连下一个，谁先连上用谁。
    /// 某个尝试失败时立刻开始下一个。IPv4 和 IPv6 交替排列，
    /// 这样一种协议不通时，另一种协议最多只晚 ATTEMPT_DELAY 开始。
    ///
    /// `late` 是解析时没等到的另一种记录（见 [`Dns::lookup`](crate::dns::Dns::lookup)）：查到了就和还没试的交替排进去；
    /// 手上的都失败了还没查到，就等它。
    pub async fn tcp_any(
        &self,
        ips: &[IpAddr],
        late: Option<Late>,
        port: u16,
    ) -> io::Result<TcpStream> {
        race(ips, late, port, |addr| self.tcp(addr)).await
    }
}

/// [`Dialer::tcp_any`] 的竞速：`connect` 连一个地址。单独拿出来，计时可以用假的连接测。
async fn race<'a, T, F>(
    ips: &[IpAddr],
    mut late: Option<Late>,
    port: u16,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T>
where
    F: Future<Output = io::Result<T>> + Send + 'a,
{
    let mut queue = VecDeque::from(interleave(ips));
    let mut attempts = Attempts(Vec::new());
    let mut error = None;
    // 下一个尝试最晚什么时候开始：上一个开始之后 ATTEMPT_DELAY（RFC 8305 第 5 节）。只在开始新的尝试时重新定：
    // 晚到的解析结果、别的尝试失败都不让它从头计时，否则一种协议不通的网络上下一个尝试会被一推再推
    let delay = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(delay);
    // 马上开始下一个：第一个，或者刚有一个尝试失败了
    let mut start = true;
    loop {
        if start || attempts.0.is_empty() {
            start = false;
            match queue.pop_front() {
                Some(ip) => {
                    attempts
                        .0
                        .push(Box::pin(connect(SocketAddr::new(ip, port))));
                    delay
                        .as_mut()
                        .reset(tokio::time::Instant::now() + ATTEMPT_DELAY);
                }
                // 全部失败，返回最后一个错误
                None if attempts.0.is_empty() && late.is_none() => {
                    return Err(error.unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::NotFound, "没有能连的 IP")
                    }));
                }
                None => {}
            }
        }
        tokio::select! {
            result = attempts.next(), if !attempts.0.is_empty() => match result {
                // 返回时其余还在进行的尝试跟着 attempts 一起丢掉
                Ok(stream) => return Ok(stream),
                // 不等计时，马上开始下一个
                Err(e) => {
                    error = Some(e);
                    start = true;
                }
            },
            () = &mut delay, if !queue.is_empty() => start = true,
            found = arrive(&mut late) => {
                late = None;
                // 晚到的是另一种协议，从它开始和剩下的交替
                let rest: Vec<_> = found.into_iter().chain(queue).collect();
                queue = interleave(&rest).into();
            }
        }
    }
}

/// 内核里每条 TCP 连接（连出去的、入站接受的）都这样设置：关掉 Nagle（代理转发的数据不该再攒），
/// 开 keepalive。设置失败不影响使用，只记一条日志。
pub fn configure_tcp(stream: &TcpStream) {
    let socket = SockRef::from(stream);
    let keepalive = TcpKeepalive::new()
        .with_time(KEEPALIVE_IDLE)
        .with_interval(KEEPALIVE_INTERVAL);
    if let Err(e) = stream
        .set_nodelay(true)
        .and_then(|()| socket.set_tcp_keepalive(&keepalive))
    {
        tracing::debug!("设置 TCP 选项失败: {e}");
    }
}

/// UDP socket 的发送缓冲至少多大：放得下最大的包（[`MAX_PACKET`]）。Apple 平台上发送缓冲同时是单个包的上限，
/// 默认只有 9216 字节（`net.inet.udp.maxdgram`），更大的包 `sendto` 直接报 EMSGSIZE。
const UDP_SEND_BUFFER: usize = MAX_PACKET;

/// 桌面上 UDP socket 的接收缓冲要调到多大：约是 2.5 Gbit/s 下 3 毫秒的包，收包的任务被调度耽搁一下也不丢。
/// macOS（默认 768 KiB）、Windows 上设得上。Linux 上内核不报错，只把它截到 `net.core.rmem_max`（默认 208 KiB）：
/// 内核把设的值翻倍，多出的一份留给每个包的记账开销，所以默认配置下读回来是 416 KiB，能放的数据约 208 KiB，
/// 只有要的五分之一；要更大得调大这个 sysctl。手机上用系统默认的，不多占内核内存。
#[cfg(desktop)]
const UDP_RECV_BUFFER: usize = 1 << 20;

/// 内核里每个 UDP socket（连出去的、入站监听的）建好后都这样设置：发送缓冲放得下最大的包，
/// 桌面上接收缓冲接得住一阵突发。只调大不调小（有的系统默认值本来就更大）。设置失败不影响使用，只记一条日志。
pub fn configure_udp(socket: &UdpSocket) {
    let socket = SockRef::from(socket);
    if let Err(e) = raise(socket.send_buffer_size(), UDP_SEND_BUFFER, |n| {
        socket.set_send_buffer_size(n)
    }) {
        tracing::debug!("调大 UDP 发送缓冲失败: {e}");
    }
    #[cfg(desktop)]
    if let Err(e) = raise(socket.recv_buffer_size(), UDP_RECV_BUFFER, |n| {
        socket.set_recv_buffer_size(n)
    }) {
        tracing::debug!("调大 UDP 接收缓冲失败: {e}");
    }
}

/// 缓冲现在的大小（`now`）不到 `at_least` 时才调成 `at_least`。
fn raise(
    now: io::Result<usize>,
    at_least: usize,
    set: impl FnOnce(usize) -> io::Result<()>,
) -> io::Result<()> {
    if now? < at_least {
        set(at_least)?;
    }
    Ok(())
}

/// UDP socket 收包时报的这个错可以忽略，socket 还能用：Windows 上，之前发出的包收到
/// "端口不可达"后，下一次收包会报 ConnectionReset。
pub fn udp_reset(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::ConnectionReset
}

/// connect 过的 UDP socket 收发时报的这个错，是之前发出的某个包引起的 ICMP 错误：对方端口没开、主机或网络不可达、
/// 包太大（路径 MTU 变小）、被禁止、参数错误……只说明那个包没送到，socket 还能用。错误挂在 socket 上，
/// 报在下一次收包或者发包上（发包时这次的包没发出去），报一次就清掉。没 connect 的 socket 只有 Windows 报
/// （[`udp_reset`]，也算在这里）。只认这些：别的错误可能一直报下去，当成可以忽略的话收包会空转。
pub fn udp_icmp_error(e: &io::Error) -> bool {
    use io::ErrorKind::{ConnectionRefused, ConnectionReset, HostUnreachable, NetworkUnreachable};
    matches!(
        e.kind(),
        ConnectionRefused | ConnectionReset | HostUnreachable | NetworkUnreachable
    ) || e.raw_os_error().is_some_and(icmp_errno)
}

/// [`udp_icmp_error`] 里 `ErrorKind` 分不出来的错误码。
fn icmp_errno(code: i32) -> bool {
    #[cfg(unix)]
    {
        // Linux：主机被隔离
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if code == libc::ENONET {
            return true;
        }
        // 主机不在、包太大、被禁止（Linux 的 IPv6；EPERM 不算，它可能是一直有的限制）、参数错误、协议不可达
        matches!(
            code,
            libc::EHOSTDOWN | libc::EMSGSIZE | libc::EACCES | libc::EPROTO | libc::ENOPROTOOPT
        )
    }
    // WSAENETRESET：TTL 过期
    #[cfg(windows)]
    {
        code == 10052
    }
}

/// 断开 connect 过的 UDP socket（`ipv6`：是 IPv6 的 socket），之后又能发往、收到这种协议的任何地址。
/// 写法是 connect 到地址族为 AF_UNSPEC 的地址（Apple 上这时会报错，但已经断开了，所以不看结果），
/// Windows 上是 connect 到全零的地址。Linux 上断开会放掉系统分配的本地端口（之后的包从新分配的端口发出），
/// 还会清掉 SO_BINDTODEVICE；保护 socket（[`Protect`]）在 Linux 上用的是 SO_MARK，不受影响。
pub fn udp_disconnect(socket: &UdpSocket, ipv6: bool) {
    #[cfg(unix)]
    let unspecified = {
        let _ = ipv6;
        let len = size_of::<libc::sockaddr>() as socket2::socklen_t;
        // SAFETY: 全零的存储就是地址族为 AF_UNSPEC 的地址，长度没超出存储
        unsafe { socket2::SockAddr::new(socket2::SockAddrStorage::zeroed(), len) }
    };
    #[cfg(windows)]
    let unspecified = socket2::SockAddr::from(match ipv6 {
        true => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        false => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
    });
    let _ = SockRef::from(socket).connect(&unspecified);
}

fn udp_dual_stack() -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    configure_udp(&socket);
    Ok(socket)
}

fn udp_bind(ipv6: bool) -> io::Result<UdpSocket> {
    let local: SocketAddr = if ipv6 {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let socket = std::net::UdpSocket::bind(local)?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;
    configure_udp(&socket);
    Ok(socket)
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

/// 两次尝试之间最多等多久（RFC 8305 建议 250ms）。
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// 等晚到的解析结果，没有就一直等（这个分支不会被选中）。
async fn arrive(late: &mut Option<Late>) -> Vec<IpAddr> {
    match late {
        Some(late) => late.await,
        None => std::future::pending().await,
    }
}

/// 同时进行的连接尝试。在调用方的 future 里轮询，不另开任务：连接被取消（比如停止内核）时它们一起结束。
struct Attempts<'a, T>(Vec<Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>>);

impl<T> Attempts<'_, T> {
    /// 等下一个结束的尝试。尝试最多几个，每次唤醒都挨个查一遍就行。
    async fn next(&mut self) -> io::Result<T> {
        poll_fn(|cx| {
            for i in 0..self.0.len() {
                if let Poll::Ready(result) = self.0[i].as_mut().poll(cx) {
                    drop(self.0.swap_remove(i));
                    return Poll::Ready(result);
                }
            }
            Poll::Pending
        })
        .await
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

    /// 一次最多收 READ_BATCH 个，剩下的下次收；没有包时马上返回。
    #[tokio::test]
    async fn drain_udp_is_bounded() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let extra = 8;
        for i in 0..READ_BATCH + extra {
            peer.send_to(&[i as u8], socket.local_addr().unwrap())
                .unwrap();
        }
        let mut got = Vec::new();
        socket.readable().await.unwrap();
        let first = drain_udp(&socket, READ_BATCH, |data, _| got.push(data[0])).unwrap();
        assert_eq!(first, READ_BATCH);
        let mut rest = 0;
        while got.len() < READ_BATCH + extra {
            socket.readable().await.unwrap();
            rest += drain_udp(&socket, READ_BATCH, |data, _| got.push(data[0])).unwrap();
        }
        assert_eq!(rest, extra);
        assert_eq!(got, (0..(READ_BATCH + extra) as u8).collect::<Vec<_>>());
        assert_eq!(
            drain_udp(&socket, READ_BATCH, |_, _| unreachable!()).unwrap(),
            0
        );
    }

    /// 内核建的 UDP socket（双栈的、连接的）都能发最大的包：Apple 上默认的发送缓冲只有 9216 字节，
    /// 更大的包 sendto 直接报 EMSGSIZE。
    #[tokio::test]
    async fn udp_sockets_send_large_packets() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = peer.local_addr().unwrap();
        let dialer = Dialer::default();
        let (unconnected, dual_stack) = dialer.udp_unconnected(None).await.unwrap();
        let to = match dual_stack {
            true => SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), addr.port()),
            false => addr,
        };
        let connected = dialer.udp(addr).await.unwrap();
        let mut buf = vec![0u8; MAX_PACKET];
        // IPv4 的 UDP 载荷最多 65507 字节
        for len in [20_000, 65_507] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            udp_send_now(&unconnected, &data, Some(to)).unwrap();
            udp_send_now(&connected, &data, None).unwrap();
            for _ in 0..2 {
                let (n, _) = peer.recv_from(&mut buf).await.unwrap();
                assert!(buf[..n] == data[..], "收到 {n} 字节");
            }
        }
    }

    /// 断开 connect 过的 UDP socket 之后，它又能发往、收到任何地址，也能再 connect。
    /// Linux 上断开会换本地端口，所以先发包，对方回到它看到的地址。
    #[tokio::test]
    async fn udp_disconnect_dissolves() {
        let (a, b) = (
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        );
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let socket = Dialer::default().udp(a_addr).await.unwrap();
        udp_disconnect(&socket, false);
        assert_eq!(
            socket.peer_addr().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        udp_send_now(&socket, b"x", Some(b_addr)).unwrap();
        let mut buf = [0u8; 4];
        let (_, seen) = b.recv_from(&mut buf).await.unwrap();
        b.send_to(b"y", seen).await.unwrap();
        let (_, from) = socket.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, b_addr);
        socket.connect(a_addr).await.unwrap();
        udp_send_now(&socket, b"z", None).unwrap();
        assert_eq!(a.recv(&mut buf).await.unwrap(), 1);
    }

    /// 认得出之前的包引起的 ICMP 错误；别的错误（可能一直报下去）不认。
    #[test]
    fn icmp_errors() {
        use io::ErrorKind::*;
        for kind in [
            ConnectionRefused,
            ConnectionReset,
            HostUnreachable,
            NetworkUnreachable,
        ] {
            assert!(udp_icmp_error(&kind.into()), "{kind:?}");
        }
        for kind in [WouldBlock, NotConnected, PermissionDenied, Other] {
            assert!(!udp_icmp_error(&kind.into()), "{kind:?}");
        }
        #[cfg(unix)]
        {
            let code = |c| io::Error::from_raw_os_error(c);
            for c in [libc::EMSGSIZE, libc::EHOSTDOWN, libc::EACCES, libc::EPROTO] {
                assert!(udp_icmp_error(&code(c)), "{c}");
            }
            for c in [libc::EPERM, libc::ENOBUFS, libc::EBADF, libc::ENOTCONN] {
                assert!(!udp_icmp_error(&code(c)), "{c}");
            }
        }
    }

    /// 认得出连过去就是连回自己入站的地址：具体 IP 要相同（IPv4 映射的 IPv6 也算），
    /// 通配地址的监听认本机的地址；端口不同、别人的地址、端口写 0 的监听都不算。
    #[test]
    fn own_listeners() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let dialer = Dialer::default().listening([
            a("127.0.0.1:1053"),
            a("0.0.0.0:2053"),
            a("[::]:3053"),
            a("0.0.0.0:0"),
        ]);
        assert!(dialer.own_listener(a("127.0.0.1:1053")));
        assert!(
            dialer.own_listener(a("[::ffff:127.0.0.1]:1053")),
            "IPv4 映射的地址"
        );
        assert!(
            dialer.own_listener(a("0.0.0.0:1053")),
            "未指定的地址就是本机"
        );
        assert!(
            !dialer.own_listener(a("127.0.0.2:1053")),
            "监听的是具体的 IP"
        );
        assert!(!dialer.own_listener(a("127.0.0.1:1054")), "端口不同");
        assert!(
            dialer.own_listener(a("127.0.0.1:2053")),
            "通配地址的监听，环回"
        );
        assert!(
            !dialer.own_listener(a("[::1]:2053")),
            "IPv4 的通配地址不收 IPv6"
        );
        assert!(!dialer.own_listener(a("192.0.2.1:2053")), "别人的地址");
        assert!(dialer.own_listener(a("[::1]:3053")));
        assert!(
            dialer.own_listener(a("127.0.0.1:3053")),
            "IPv6 的通配地址双栈，也收 IPv4"
        );
        assert!(
            !dialer.own_listener(a("127.0.0.1:0")),
            "端口写 0 的监听不知道实际端口"
        );
        // 本机网卡上的地址（有默认路由时才找得到）
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        if probe.connect("192.0.2.1:9").is_ok()
            && let Ok(local) = probe.local_addr()
            && !local.ip().is_unspecified()
        {
            assert!(
                dialer.own_listener(SocketAddr::new(local.ip(), 2053)),
                "{local}"
            );
            assert!(
                !dialer.own_listener(SocketAddr::new(local.ip(), 1053)),
                "{local}"
            );
        }
        assert!(!Dialer::default().own_listener(a("127.0.0.1:1053")));
    }

    /// 拿多少还多少：不够时拿不到也不扣；分出去、并回来的额度各自还对数；空的额度也能拿。
    #[test]
    fn byte_budget_accounting() {
        let rejected = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let count = rejected.clone();
        let budget = Arc::new(ByteBudget::with_rejection(100, move || {
            count.fetch_add(1, Ordering::Relaxed);
        }));
        let mut a = budget.try_take(60).unwrap();
        assert!(budget.try_take(41).is_none(), "不够");
        assert_eq!(budget.available(), 40);
        let empty = budget.try_take(0).unwrap();
        assert_eq!(empty.bytes(), 0);
        let b = budget.try_take(40).unwrap();
        assert_eq!(budget.available(), 0);

        let part = a.split(25).unwrap();
        assert!(a.split(36).is_none(), "不够分");
        assert_eq!((a.bytes(), part.bytes()), (35, 25));
        drop(part);
        assert_eq!(budget.available(), 25);
        a.merge(b);
        assert_eq!(a.bytes(), 75);
        drop((a, empty));
        assert_eq!(budget.available(), 100);
        assert_eq!(rejected.load(Ordering::Relaxed), 1);
        assert!(budget.hold(b"x").is_none());
        assert_eq!(rejected.load(Ordering::Relaxed), 2);
    }

    /// 很多线程同时拿、还，最后一个字节不多不少：拿不到的不扣，还的不丢。
    #[test]
    fn byte_budget_concurrent() {
        let total = 1000;
        let budget = Arc::new(ByteBudget::new(total));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let budget = budget.clone();
                std::thread::spawn(move || {
                    let mut held = Vec::new();
                    for n in 0..20_000 {
                        if let Some(permit) = budget.try_take(1 + (i + n) % 97) {
                            held.push(permit);
                        }
                        if held.len() > 4 {
                            held.swap_remove(n % held.len());
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(budget.available(), total);
    }

    /// 预算按数据算（小包最少 MIN_PACKET_CHARGE），空位不算；加包头不挪数据，空位不够时也对。
    #[test]
    fn held_prepend() {
        let budget = Arc::new(ByteBudget::new(MIN_PACKET_CHARGE + 6));
        let mut held = Held::with_headroom(&budget, b"data", 4).unwrap();
        assert_eq!(budget.available(), 6);
        held.prepend(b"hd");
        assert_eq!(held.data(), b"hddata");
        held.prepend(b"xyz");
        assert_eq!(held.data(), b"xyzhddata");
        assert!(Held::new(&budget, &[0; 7]).is_none(), "超出预算");
        drop(held);
        assert_eq!(budget.available(), MIN_PACKET_CHARGE + 6);
    }

    /// 原包包头存在空位里、不算预算；放不下就不存；加了代理协议的包头（原地或者挪数据）后就没有了，
    /// 数据只有包头和载荷。
    #[test]
    fn held_quote() {
        let budget = Arc::new(ByteBudget::new(MIN_PACKET_CHARGE + 96));
        let mut held = Held::with_headroom(&budget, b"data", 8).unwrap();
        assert_eq!(held.quote(), None);
        assert!(!held.set_quote(&[1; 9]), "空位放不下");
        assert!(held.set_quote(&[1, 2, 3]));
        assert_eq!(held.quote(), Some(&[1, 2, 3][..]));
        assert_eq!(held.data(), b"data");
        assert_eq!(budget.available(), 96, "包头不算预算");
        held.prepend(b"hd");
        assert_eq!(held.quote(), None, "原地加包头后就没有了");
        assert_eq!(held.data(), b"hddata");

        drop(held);
        let mut held = Held::with_headroom(&budget, b"data", 4).unwrap();
        assert!(held.set_quote(&[1; 4]));
        held.prepend(b"longhead");
        assert_eq!(held.quote(), None, "挪数据后也没有了");
        assert_eq!(held.data(), b"longheaddata");
        drop(held);
        assert_eq!(budget.available(), MIN_PACKET_CHARGE + 96);
    }

    #[test]
    fn interleave_families() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let input = vec![ip("::1"), ip("::2"), ip("::3"), ip("1.1.1.1")];
        let expected = vec![ip("::1"), ip("1.1.1.1"), ip("::2"), ip("::3")];
        assert_eq!(interleave(&input), expected);
        assert_eq!(interleave(&[]), Vec::<IpAddr>::new());
    }

    /// 假的连接：连 `ip` 时怎么样。Ok、Err 都在给定的毫秒后出结果，None 是一直连不上（黑洞）。
    fn fake(plan: &[(IpAddr, Option<Result<u64, u64>>)], addr: SocketAddr) -> FakeConnect {
        let outcome = plan.iter().find(|(ip, _)| *ip == addr.ip()).unwrap().1;
        Box::pin(async move {
            match outcome {
                None => std::future::pending().await,
                Some(Ok(ms)) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    Ok(addr)
                }
                Some(Err(ms)) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    Err(io::ErrorKind::ConnectionRefused.into())
                }
            }
        })
    }

    type FakeConnect = Pin<Box<dyn Future<Output = io::Result<SocketAddr>> + Send>>;

    /// RFC 8305：下一个尝试在上一个开始后 ATTEMPT_DELAY 开始，晚到的解析结果不让它重新计时；
    /// 某个尝试失败了，下一个马上开始，不管还有没有别的在连。
    #[tokio::test(start_paused = true)]
    async fn attempt_timing() {
        let v6 = |n| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, n]);
        let v4 = |n| IpAddr::from([192, 0, 2, n]);
        let ms = Duration::from_millis;

        // IPv6 是黑洞，A 记录 200ms 时才到：IPv4 在 250ms 开始，不是 450ms
        let plan = [(v6(1), None), (v4(1), Some(Ok(0)))];
        let late: Late = Box::pin(async move {
            tokio::time::sleep(ms(200)).await;
            vec![v4(1)]
        });
        let start = tokio::time::Instant::now();
        let got = race(&[v6(1)], Some(late), 443, |a| fake(&plan, a)).await;
        assert_eq!(got.unwrap().ip(), v4(1));
        assert_eq!(start.elapsed(), ms(250));

        // 第一个是黑洞；第二个 250ms 开始，100ms 后被拒绝：第三个在 350ms 马上开始，不是 600ms
        let plan = [(v6(1), None), (v4(1), Some(Err(100))), (v6(2), Some(Ok(0)))];
        let start = tokio::time::Instant::now();
        let got = race(&[v6(1), v6(2), v4(1)], None, 443, |a| fake(&plan, a)).await;
        assert_eq!(got.unwrap().ip(), v6(2));
        assert_eq!(start.elapsed(), ms(350));

        // 都失败：返回最后一个错误
        let plan = [(v4(1), Some(Err(10))), (v4(2), Some(Err(20)))];
        let got = race(&[v4(1), v4(2)], None, 443, |a| fake(&plan, a)).await;
        assert_eq!(got.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    }

    /// 手上的 IP 都连不上时，等晚到的解析结果，用它连上。
    #[tokio::test]
    async fn late_ips_join() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // 只监听了 IPv4，IPv6 的回环地址上这个端口连不上
        let refused: IpAddr = "::1".parse().unwrap();
        let late: Late = Box::pin(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            vec![IpAddr::from([127, 0, 0, 1])]
        });
        let dialer = Dialer::default();
        let stream = dialer.tcp_any(&[refused], Some(late), port).await.unwrap();
        assert_eq!(stream.peer_addr().unwrap().port(), port);

        // 没有晚到的：返回最后一个错误
        assert!(dialer.tcp_any(&[refused], None, port).await.is_err());
    }
}
