//! 拨号：内核里所有向外的 socket 都从这里创建。
//!
//! 出站连目标、代理出站连节点、DNS 发查询，都走这里（[`Dialer`]），不各自建 socket。
//! 防止内核自己的 socket 被 TUN 吸回来（[`Protect`]）、以后的 detour 都只需要接在这一处。
//!
//! 这里只管"怎么连上"，不管"该连哪个 IP"：解析由调用方决定（见 direct 的 `resolve`）。

mod packet;
mod race;

pub use self::packet::{
    OuterRecv, OuterSend, Packet, PacketFuture, PacketRecv, PacketSend, READ_BATCH, outer,
};
pub use self::race::Late;

use std::cell::RefCell;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

use self::race::race;

/// 双向字节流。出站返回它而不是 `TcpStream`：经过 TLS、代理协议或 detour 得到的连接都不是 `TcpStream`。
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub type Stream = Box<dyn AsyncStream>;

/// UDP 包最大 65535 字节（含 IP、UDP 头），收包缓冲按这个准备。
pub const MAX_PACKET: usize = 65535;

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

#[cfg(test)]
mod tests;
