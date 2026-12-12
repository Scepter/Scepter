use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::Poll;

use futures_util::task::AtomicWaker;
use socket2::SockRef;
use tokio::net::{TcpStream, UdpSocket};

use crate::config::{DirectResolveConfig, POLICY, Reuse};
use crate::dial::{self, Dialer, Held, Packet, PacketFuture, PacketRecv, PacketSend};
use crate::dns::{self, Dns, Late, Purpose, Query, Server};
use crate::outbound::EchoBackend;
#[cfg(unix)]
use crate::outbound::ping::Pinger;
use crate::session::{Address, Dial};

/// 直连：本机直接连目标。
pub struct Direct {
    /// 拨号时问哪个 DNS 服务器。None = 按分流表查。
    server: Option<Arc<Server>>,
    reuse: Reuse,
    dialer: Dialer,
    /// ping（docs/design/icmp.md 第 5 节），第一次用时才建 socket。Windows 上还没有。
    #[cfg(unix)]
    pinger: Arc<Pinger>,
}

impl Direct {
    pub fn new(config: &DirectResolveConfig, dns: &Dns, dialer: &Dialer) -> anyhow::Result<Self> {
        let server = match config.server.as_str() {
            POLICY => None,
            tag => Some(dns.server(tag)?),
        };
        Ok(Direct {
            server,
            reuse: config.reuse,
            dialer: dialer.clone(),
            #[cfg(unix)]
            pinger: Arc::new(Pinger::new(dialer)),
        })
    }

    /// `tag` 是这个出站自己的 tag，DNS 分流表用它判断"哪个出站在问"。
    /// 不连这个实例自己入站监听的地址（会连回自己，见 [`Dialer::own_listener`]）。
    pub async fn connect(&self, tag: &str, dial: Dial<'_>, dns: &Dns) -> io::Result<TcpStream> {
        match dial.dst {
            Address::Ip(addr) => {
                self.not_own(*addr)?;
                self.dialer.tcp(*addr).await
            }
            Address::Domain(domain, port) => {
                let (mut ips, late) = self.resolve(tag, dial, dns, domain).await?;
                let port = *port;
                self.drop_own(&mut ips, port);
                // 晚到的那种也一样去掉
                let late = late.map(|late| {
                    let dialer = self.dialer.clone();
                    Box::pin(async move {
                        let mut ips = late.await;
                        ips.retain(|ip| !dialer.own_listener(SocketAddr::new(*ip, port)));
                        ips
                    }) as Late
                });
                if ips.is_empty() && late.is_none() {
                    return Err(loops_back(&format!("{domain}:{port} 解析到的地址")));
                }
                // 所有 IP 一起竞速，不只连命中规则的那个：规则判断的是这个域名该走哪个出站
                self.dialer.tcp_any(&ips, late, port).await
            }
        }
    }

    /// `to` 是这个实例自己入站监听的地址时报错，见 [`Dialer::own_listener`]。
    fn not_own(&self, to: SocketAddr) -> io::Result<()> {
        match self.dialer.own_listener(to) {
            true => Err(loops_back(&to.to_string())),
            false => Ok(()),
        }
    }

    /// 去掉解析结果里这个实例自己入站监听的地址。
    fn drop_own(&self, ips: &mut Vec<IpAddr>, port: u16) {
        ips.retain(|ip| !self.dialer.own_listener(SocketAddr::new(*ip, port)));
    }

    /// 建一个 UDP 报文通道。一个通道可以发往很多目标，所以这里不解析，解析在 [`packet_targets`](Self::packet_targets)。
    ///
    /// `to` 是通道只发往的那个地址（独占的 flow、经 direct 的 socks5 中继和 DNS 上游），这时只收发往过的地址
    /// 发来的包，socket 尽量 connect 到目标（见 [`Pinned`]、[`PinnedSend`]）。否则知道或者猜到这个端口的任何主机
    /// 都能往里发包，独占通道上的回包还会被改写成客户端原来的目标交给客户端，等于让人冒充那个目标。
    /// 共用的通道（`to` 是 None）是一个不 connect 的双栈 socket，谁发来的都收（EIF，见 tunnel/udp/mapping.rs）。
    pub async fn connect_packet(&self, to: Option<SocketAddr>) -> io::Result<Packet> {
        let Some(to) = to else {
            let (socket, dual_stack) = self.dialer.udp_unconnected(None).await?;
            let socket = Arc::new(socket);
            let send = SharedSend {
                socket: socket.clone(),
                dual_stack,
            };
            return Ok((Box::new(send), Box::new(SharedRecv { socket })));
        };
        let to = unmapped(to);
        let (send, recv) = pinned(self.dialer.udp_to(to)?, to, self.dialer.clone());
        Ok((Box::new(send), Box::new(recv)))
    }

    /// UDP flow 可以发往哪些地址。目标是域名时解析一次，按解析结果的顺序（IPv4 在前）。
    /// flow 只用第一个：UDP 没法像 TCP 那样试连，发出去也不知道对方收没收到。
    /// 只有本机明确发不出去时（比如没有 IPv4 网络）才换另一种协议的 IP，见 tunnel/udp/mapping.rs。
    /// 和 TCP 一样不发往这个实例自己入站监听的地址：flow 建不起来，路由失败的原因里写着为什么。
    pub async fn packet_targets(
        &self,
        tag: &str,
        dial: Dial<'_>,
        dns: &Dns,
    ) -> io::Result<Vec<Address>> {
        match dial.dst {
            Address::Ip(addr) => {
                self.not_own(*addr)?;
                Ok(vec![dial.dst.clone()])
            }
            Address::Domain(domain, port) => {
                let (mut ips, late) = self.resolve(tag, dial, dns, domain).await?;
                // 另一种协议的 IP 只在发不出去时才换（见 tunnel/udp/mapping.rs），但要先有它才能换：
                // 没等到的那种再等一小会儿（和 Dns::lookup 一样），等不到就算了
                if let Some(late) = late
                    && let Ok(more) = tokio::time::timeout(dns::LATE_FAMILY_WAIT, late).await
                {
                    ips.extend(more);
                    // 和解析结果一样 IPv4 在前（补查的可能是 A）
                    ips.sort_by_key(|ip| ip.is_ipv6());
                }
                self.drop_own(&mut ips, *port);
                if ips.is_empty() {
                    return Err(loops_back(&format!("{domain}:{port} 解析到的地址")));
                }
                Ok(ips
                    .into_iter()
                    .map(|ip| Address::from_ip(ip, *port))
                    .collect())
            }
        }
    }

    /// ping 的后端。这个平台还不能 ping 时是原因。
    pub fn pinger(&self) -> Result<Arc<dyn EchoBackend>, &'static str> {
        #[cfg(unix)]
        return Ok(self.pinger.clone());
        #[cfg(not(unix))]
        Err("这个平台上 direct 还不能 ping")
    }

    /// ping 一个域名（fake-ip 换回的）时实际 ping 哪个 IP：和客户端 ping 的假 IP **同一种**（`v6`）。
    /// 解析设置和拨号一样（`resolve`）；需要的那种晚到时一直等它（受调用方的时限约束），
    /// 不像 UDP 那样只再等一小会儿：另一种先到不能拿来用（docs/design/icmp.md 第 4 节）。
    pub async fn echo_target(
        &self,
        tag: &str,
        dial: Dial<'_>,
        dns: &Dns,
        v6: bool,
    ) -> io::Result<IpAddr> {
        let domain = match dial.dst {
            Address::Ip(addr) => return Ok(addr.ip()),
            Address::Domain(domain, _) => domain,
        };
        let (ips, late) = self.resolve(tag, dial, dns, domain).await?;
        if let Some(ip) = ips.into_iter().find(|ip| ip.is_ipv6() == v6) {
            return Ok(ip);
        }
        if let Some(late) = late
            && let Some(ip) = late.await.into_iter().find(|ip| ip.is_ipv6() == v6)
        {
            return Ok(ip);
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{domain} 没有 {} 地址", if v6 { "IPv6" } else { "IPv4" }),
        ))
    }

    /// 拨号前拿到目标域名的 IP：能复用路由时的解析结果就复用，否则按 `resolve` 设置重新解析。
    /// 还会返回没等到的那种记录：重新解析时没等到的（见 [`Dns::lookup`]），或者复用时路由没查的那种
    /// （路由只查规则用得到的地址族，见 [`Resolved::missing`](crate::dns::Resolved::missing)）。
    async fn resolve(
        &self,
        tag: &str,
        dial: Dial<'_>,
        dns: &Dns,
        domain: &str,
    ) -> io::Result<(Vec<IpAddr>, Option<Late>)> {
        let query = Query {
            domain,
            inbound: dial.inbound,
            purpose: Purpose::Dial(tag),
            qtype: None,
        };
        // 先算出"这次该问谁"，再和路由时的 resolved_by 比较
        let server = match &self.server {
            Some(server) => server,
            None => dns.pick(&query),
        };
        if let Some(resolved) = dial.resolved {
            let reuse = match self.reuse {
                Reuse::Always => true,
                Reuse::Never => false,
                Reuse::SameUpstream => Arc::ptr_eq(&resolved.server, server),
            };
            if reuse {
                tracing::debug!("{domain} 复用路由时 @{} 的解析结果", resolved.server.tag);
                // 缺的那种问路由时的服务器，不在一份结果里混进两个服务器的回答
                let late = resolved
                    .missing
                    .map(|rtype| dns.late(resolved, domain, rtype));
                if !resolved.ips.is_empty() {
                    return Ok((resolved.ips.clone(), late));
                }
                // 路由查的那种没有记录：只能等补查的那种
                if let Some(late) = late {
                    let ips = late.await;
                    if !ips.is_empty() {
                        return Ok((ips, None));
                    }
                }
                // 路由时的服务器什么都没给，照常解析（Always 也一样：总不能拿空结果去连）
            }
        }
        let (resolved, late) = dns.lookup(server, domain).await?;
        Ok((resolved.ips, late))
    }
}

/// 目标是这个实例自己入站监听的地址：直连过去就是连回自己（direct 入站的目标就是它自己的监听地址），不连。
fn loops_back(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        format!(
            "{what} 是内核自己入站的监听地址，直连会连回自己，不连（direct 入站的流量要靠规则劫持或者 override 改写目标）"
        ),
    )
}

/// 目标要是 IP：域名在 [`packet_targets`](Direct::packet_targets) 里已经换成了 IP。
fn ip_target(to: &Address) -> io::Result<SocketAddr> {
    match to {
        Address::Ip(to) => Ok(*to),
        Address::Domain(..) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("直连的 UDP 只能发往 IP，{to} 应该先解析"),
        )),
    }
}

/// 比较地址用的写法：IPv4 映射的 IPv6 换回 IPv4，不带 IPv6 的流标签和作用域（和 [`Address::from_ip`] 一样）。
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// 发包用的写法：IPv4 映射的 IPv6 换回 IPv4（发往 IPv4 的 socket），IPv6 地址原样保留作用域
/// （链路本地地址要靠它选网卡）。
fn unmapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) if let Some(v4) = v6.ip().to_ipv4_mapped() => {
            SocketAddr::new(IpAddr::V4(v4), v6.port())
        }
        _ => addr,
    }
}

/// 收包时报的错：之前的包引起的 ICMP 错误只说明那个包没送到，接着收（[`dial::udp_icmp_error`]）；别的是通道坏了。
fn icmp_or_broken<T>(e: io::Error) -> io::Result<Option<T>> {
    match dial::udp_icmp_error(&e) {
        true => Ok(None),
        false => Err(e),
    }
}

/// 共用的报文通道（[`Direct::connect_packet`] 的 `to` 是 None）的发送端。两端共用一个没有 connect 的 UDP socket，
/// 能发往任何地址，也能收到任何地址发来的包。
struct SharedSend {
    socket: Arc<UdpSocket>,
    /// 是双栈 socket（见 [`dial::udp_unconnected`]），IPv4 地址要写成 `::ffff:a.b.c.d`。
    dual_stack: bool,
}

impl PacketSend for SharedSend {
    fn send_to(&mut self, packet: Held, to: &Address) -> io::Result<()> {
        let to = ip_target(to)?;
        let to = match to.ip() {
            IpAddr::V4(ip) if self.dual_stack => {
                SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), to.port())
            }
            IpAddr::V6(_) if !self.dual_stack => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("本机不支持 IPv6，发不了 {to}"),
                ));
            }
            _ => to,
        };
        // 不等 socket 可写：发送缓冲满了就丢这个包，见 PacketSend 的约定
        dial::udp_send_now(&self.socket, packet.data(), Some(to))
    }
}

struct SharedRecv {
    socket: Arc<UdpSocket>,
}

impl PacketRecv for SharedRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(self.socket.readable())
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        match self.socket.try_recv_from(buf) {
            // 双栈 socket 上的 ::ffff:a.b.c.d 换回 IPv4
            Ok((n, from)) => Ok(Some((0..n, Address::Ip(canonical(from))))),
            // Windows 上没 connect 的 socket 也报端口不可达
            Err(e) => icmp_or_broken(e),
        }
    }
}

/// 只发往一个地址的通道（[`Direct::connect_packet`] 的 `to` 是 Some）两端共用的部分：每种 IP 协议一个 socket，
/// 和发往过的地址。只有发送端改，而且很少改。
///
/// 收包端只收发往过的地址发来的包，IP 和端口都要对上（RFC 4787 的 address and port-dependent filtering）。
/// 这不靠 connect：发送端尽量把 socket connect 到那种协议现在的目标（见 [`PinnedSend`]），connect 不上的照样过滤。
/// connect 着的 socket 更严，只收它现在的目标发来的包。
struct Pinned {
    /// 下标 0 是 IPv4，1 是 IPv6。建通道时建目标那种；flow 换到另一种协议的地址时（见 tunnel/udp/mapping.rs）
    /// 发送端再建那种，建好就不再换。
    sockets: [OnceLock<Arc<UdpSocket>>; 2],
    /// 发送端新建了 socket 时叫醒收包端：它只在等已有的 socket 上的包。
    waker: AtomicWaker,
    /// `peers` 有几个地址。只增不减，收包端比一下就知道有没有新加的，平时不加锁。
    len: AtomicUsize,
    /// 发往过的地址（IPv4 映射的 IPv6 换回了 IPv4）。加地址时整个换掉，两端平时共用同一份。
    peers: Mutex<Arc<[SocketAddr]>>,
}

/// 地址那种协议的 socket 在 [`Pinned::sockets`] 里的下标。
fn family(addr: SocketAddr) -> usize {
    usize::from(addr.is_ipv6())
}

/// 用发往 `to`（见 [`unmapped`]）的 socket 组成只发往一个地址的通道。
fn pinned(socket: UdpSocket, to: SocketAddr, dialer: Dialer) -> (PinnedSend, PinnedRecv) {
    let peers: Arc<[SocketAddr]> = Arc::new([canonical(to)]);
    let mut sockets: [OnceLock<Arc<UdpSocket>>; 2] = Default::default();
    sockets[family(to)] = OnceLock::from(Arc::new(socket));
    let pinned = Arc::new(Pinned {
        sockets,
        waker: AtomicWaker::new(),
        len: AtomicUsize::new(peers.len()),
        peers: Mutex::new(peers.clone()),
    });
    let send = PinnedSend {
        pinned: pinned.clone(),
        dialer,
        aims: Default::default(),
        peers: peers.clone(),
    };
    let recv = PinnedRecv {
        pinned,
        sockets: Default::default(),
        next: 0,
        peers,
    };
    (send, recv)
}

/// 只发往一个地址的通道的发送端。
///
/// socket connect 到目标只是为了快：connect 过的 UDP socket 发包不用每次选路由和源地址，Apple 上发一个包的指令数
/// 约是 sendto 的三分之一，收一个包也少约四成；经 direct 入站转发、回显一个包，整个进程的指令数少约四分之一。
/// connect 带来的问题这样处理：
/// - Apple 上双栈 socket connect 过一种协议的地址后，就再也收不到另一种协议的包（断开了也一样），所以每种协议一个 socket；
/// - 之前的包引起的 ICMP 错误挂在 socket 上，报在下一次收发上（只报一次）：发包时报了就再发一次（那次的包没发出去），
///   收包端把它当成丢了一个包；
/// - 源地址在 connect 时定死：同一块网卡换了地址后发包报地址不可用、网络不可达，就重新 connect，让系统重新选；
/// - connect 不上（比如本机没有到那里的路由）就不 connect，用 sendto，目标换了再试。
struct PinnedSend {
    pinned: Arc<Pinned>,
    /// 建另一种协议的 socket 用。
    dialer: Dialer,
    /// 每种协议的 socket 现在发往哪里，下标同 [`Pinned::sockets`]。
    aims: [Aim; 2],
    /// 发往过的地址，和 [`Pinned::peers`] 一样（只有发送端改，自己留一份，读的时候不用加锁）。
    peers: Arc<[SocketAddr]>,
}

impl PinnedSend {
    /// 要发往 `to`：之前没发往过就加进 [`Pinned::peers`]。
    fn add_peer(&mut self, to: SocketAddr) {
        let to = canonical(to);
        if self.peers.contains(&to) {
            return;
        }
        let peers: Arc<[SocketAddr]> = self.peers.iter().copied().chain([to]).collect();
        *self
            .pinned
            .peers
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = peers.clone();
        self.pinned.len.store(peers.len(), Ordering::Release);
        self.peers = peers;
    }
}

/// 发往 `to` 的那种协议的 socket：还没有就建一个，叫醒收包端去收它上面的包。
fn family_socket<'a>(
    pinned: &'a Pinned,
    dialer: &Dialer,
    to: SocketAddr,
) -> io::Result<&'a Arc<UdpSocket>> {
    let slot = &pinned.sockets[family(to)];
    if slot.get().is_none() {
        let _ = slot.set(Arc::new(dialer.udp_to(to)?));
        pinned.waker.wake();
    }
    Ok(slot.get().expect("上面建好了"))
}

impl PacketSend for PinnedSend {
    fn send_to(&mut self, packet: Held, to: &Address) -> io::Result<()> {
        let to = unmapped(ip_target(to)?);
        // 发之前记下：回包可能在 sendto 返回之前就到了收包端
        self.add_peer(to);
        let socket = family_socket(&self.pinned, &self.dialer, to)?;
        self.aims[family(to)].send(socket, to, packet.data())
    }
}

/// [`PinnedSend`] 的一个 socket 现在发往哪里。
#[derive(Default)]
struct Aim {
    /// 还没发过包时是 None。
    target: Option<SocketAddr>,
    /// socket connect 着 `target`。
    connected: bool,
}

impl Aim {
    /// 把 `data` 发往 `to`，目标换了先改 connect 到它。不等 socket 可写：发送缓冲满了就丢这个包，见 PacketSend 的约定。
    fn send(&mut self, socket: &UdpSocket, to: SocketAddr, data: &[u8]) -> io::Result<()> {
        if self.target != Some(to) {
            self.connect(socket, to);
        }
        if !self.connected {
            return dial::udp_send_now(socket, data, Some(to));
        }
        let mut sent = dial::udp_send_now(socket, data, None);
        // 报的可能是之前的包引起的 ICMP 错误，这个包其实没发出去：再发一次（挂着的错误只报一次）
        if let Err(e) = &sent
            && dial::udp_icmp_error(e)
        {
            sent = dial::udp_send_now(socket, data, None);
        }
        // 还是不行，像是 connect 时选的源地址没了、路由变了：重新 connect，让系统重新选
        if let Err(e) = &sent
            && matches!(
                e.kind(),
                io::ErrorKind::AddrNotAvailable | io::ErrorKind::NetworkUnreachable
            )
        {
            self.connect(socket, to);
            sent = dial::udp_send_now(socket, data, (!self.connected).then_some(to));
        }
        sent
    }

    /// 改 connect 到 `to`。connect 不上就不 connect，用 sendto，目标再换时再试。
    fn connect(&mut self, socket: &UdpSocket, to: SocketAddr) {
        // 先断开：Linux 上不断开的话源地址还是 connect 原来的目标时选的，connect 失败时还连着原来的目标
        if self.connected {
            dial::udp_disconnect(socket, to.is_ipv6());
        }
        self.target = Some(to);
        self.connected = match SockRef::from(socket).connect(&to.into()) {
            Ok(()) => true,
            Err(e) => {
                tracing::debug!("UDP 通道 connect {to} 失败，改用 sendto: {e}");
                false
            }
        };
    }
}

/// 只发往一个地址的通道的收包端：轮流收各个 socket 上的包，只留发往过的地址发来的。
struct PinnedRecv {
    pinned: Arc<Pinned>,
    /// 已经在收的 socket，从 [`Pinned::sockets`] 取来，下标同它。
    sockets: [Option<Arc<UdpSocket>>; 2],
    /// 下一次先试哪个 socket：轮流，一个 socket 一直有包时另一个的包也收得到。
    next: usize,
    /// 发往过的地址，见 [`Pinned::peers`]。
    peers: Arc<[SocketAddr]>,
}

impl PinnedRecv {
    /// 发送端新建的 socket 也收上。
    fn add_sockets(&mut self) {
        for (mine, theirs) in self.sockets.iter_mut().zip(&self.pinned.sockets) {
            if mine.is_none() {
                *mine = theirs.get().cloned();
            }
        }
    }

    /// `from`（已经换回了 IPv4）是不是发往过的地址。发送端加过地址就先取来新的列表。
    fn sent_to(&mut self, from: SocketAddr) -> bool {
        if self.pinned.len.load(Ordering::Acquire) != self.peers.len() {
            self.peers = self
                .pinned
                .peers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
        }
        self.peers.contains(&from)
    }
}

impl PacketRecv for PinnedRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(poll_fn(|cx| {
            // 先登记再看有没有新 socket：这之后才建的，发送端会叫醒这里
            self.pinned.waker.register(cx.waker());
            self.add_sockets();
            for socket in self.sockets.iter().flatten() {
                if let Poll::Ready(ready) = socket.poll_recv_ready(cx) {
                    return Poll::Ready(ready);
                }
            }
            Poll::Pending
        }))
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        self.add_sockets();
        for i in 0..self.sockets.len() {
            let at = (self.next + i) % self.sockets.len();
            let Some(socket) = &self.sockets[at] else {
                continue;
            };
            let (n, from) = match socket.try_recv_from(buf) {
                Ok(received) => received,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                // connect 过的 socket 上之前的包引起的 ICMP 错误
                Err(e) => return icmp_or_broken(e),
            };
            self.next = at + 1;
            let from = canonical(from);
            if !self.sent_to(from) {
                tracing::debug!("丢掉 {from} 发来的包：这个通道没往那里发过");
                return Ok(None);
            }
            return Ok(Some((0..n, Address::Ip(from))));
        }
        Err(io::ErrorKind::WouldBlock.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 共用通道的接收端：没有包时 WouldBlock，空包也是包，发送方的地址原样给出。
    #[tokio::test]
    async fn packet_recv() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let local = socket.local_addr().unwrap();
        let mut recv = SharedRecv { socket };
        let mut buf = vec![0u8; dial::MAX_PACKET];
        assert_eq!(
            recv.try_recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let from = Address::Ip(peer.local_addr().unwrap());
        peer.send_to(b"", local).await.unwrap();
        peer.send_to(b"ping", local).await.unwrap();
        let mut got = Vec::new();
        while got.len() < 2 {
            recv.ready().await.unwrap();
            while let Ok(Some((range, from))) = recv.try_recv(&mut buf) {
                got.push((buf[range].to_vec(), from));
            }
        }
        assert_eq!(got, vec![(vec![], from.clone()), (b"ping".to_vec(), from)]);
    }

    /// 等通道收到下一个包。
    async fn next(recv: &mut dyn PacketRecv) -> (Vec<u8>, Address) {
        let mut buf = vec![0u8; dial::MAX_PACKET];
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match recv.try_recv(&mut buf) {
                    Ok(Some((range, from))) => return (buf[range].to_vec(), from),
                    Ok(None) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => recv.ready().await.unwrap(),
                    Err(e) => panic!("{e}"),
                }
            }
        })
        .await
        .expect("等包超时")
    }

    /// 测试用的 direct 出站（DNS 服务器不会被问到：目标都是 IP）。
    fn direct() -> Direct {
        let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
        let config = crate::config::Config::parse(text).unwrap();
        let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
        Direct::new(&DirectResolveConfig::default(), &dns, &Dialer::default()).unwrap()
    }

    fn budget() -> Arc<dial::ByteBudget> {
        Arc::new(dial::ByteBudget::new(1 << 20))
    }

    async fn bind(at: &str) -> UdpSocket {
        UdpSocket::bind(at).await.unwrap()
    }

    fn addr(socket: &UdpSocket) -> SocketAddr {
        socket.local_addr().unwrap()
    }

    /// 只发往一个地址的通道只收发往过的地址发来的包：陌生地址发来的收不到（不会被当成目标的回包）。
    /// 独占的 flow 换到另一种协议的地址后两种都收，换回来也照样能发（Apple 上双栈 socket connect 过
    /// 一种协议的地址后就收不到另一种协议的包，所以每种协议一个 socket）。
    #[tokio::test]
    async fn single_target_channel_filters_sources() {
        let (budget, direct) = (budget(), direct());
        let held = |data: &[u8]| Held::new(&budget, data).unwrap();
        let (target, stranger) = (bind("127.0.0.1:0").await, bind("127.0.0.1:0").await);

        let (mut send, mut recv) = direct.connect_packet(Some(addr(&target))).await.unwrap();
        send.send_to(held(b"hi"), &Address::Ip(addr(&target)))
            .unwrap();
        let mut buf = [0u8; 16];
        let (_, channel) = target.recv_from(&mut buf).await.unwrap();
        // 陌生地址先发，目标后发：只收到目标的
        stranger.send_to(b"spoof", channel).await.unwrap();
        target.send_to(b"reply", channel).await.unwrap();
        assert_eq!(
            next(recv.as_mut()).await,
            (b"reply".to_vec(), Address::Ip(addr(&target)))
        );

        // 本机没有 IPv6 时只测上面的
        let Ok(other) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let stranger6 = bind("[::1]:0").await;
        send.send_to(held(b"again"), &Address::Ip(addr(&other)))
            .unwrap();
        let (n, channel6) = other.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"again");
        stranger6.send_to(b"spoof", channel6).await.unwrap();
        other.send_to(b"back", channel6).await.unwrap();
        assert_eq!(
            next(recv.as_mut()).await,
            (b"back".to_vec(), Address::Ip(addr(&other)))
        );
        // 换之前发往的地址迟到的回包也收
        stranger.send_to(b"spoof", channel).await.unwrap();
        target.send_to(b"late", channel).await.unwrap();
        assert_eq!(
            next(recv.as_mut()).await,
            (b"late".to_vec(), Address::Ip(addr(&target)))
        );
        // 换回原来的地址
        send.send_to(held(b"home"), &Address::Ip(addr(&target)))
            .unwrap();
        let (n, _) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"home");
    }

    /// socket 没 connect 时（还没发过包，或者 connect 不上），收包端照样只收发往过的地址发来的包。
    #[tokio::test]
    async fn unconnected_channel_still_filters() {
        let (target, stranger) = (bind("127.0.0.1:0").await, bind("127.0.0.1:0").await);
        let socket = Dialer::default().udp_to(addr(&target)).unwrap();
        let channel = SocketAddr::from(([127, 0, 0, 1], addr(&socket).port()));
        let (_send, mut recv) = pinned(socket, addr(&target), Dialer::default());
        stranger.send_to(b"spoof", channel).await.unwrap();
        target.send_to(b"reply", channel).await.unwrap();
        assert_eq!(
            next(&mut recv).await,
            (b"reply".to_vec(), Address::Ip(addr(&target)))
        );
    }

    /// 发包走 connect 过的 socket：每种协议的 socket connect 着它现在的目标，同一种协议换了地址就改连；
    /// 换到另一种协议时原来那个 socket 不动。
    #[tokio::test]
    async fn single_target_channel_connects() {
        let budget = budget();
        let held = |data: &[u8]| Held::new(&budget, data).unwrap();
        let (a, b) = (bind("127.0.0.1:0").await, bind("127.0.0.1:0").await);
        let socket = Dialer::default().udp_to(addr(&a)).unwrap();
        let (mut send, _recv) = pinned(socket, addr(&a), Dialer::default());
        let peer = |send: &PinnedSend, family: usize| {
            send.pinned.sockets[family]
                .get()
                .map(|socket| socket.peer_addr().unwrap())
        };

        send.send_to(held(b"1"), &Address::Ip(addr(&a))).unwrap();
        assert_eq!(peer(&send, 0), Some(addr(&a)));
        send.send_to(held(b"2"), &Address::Ip(addr(&b))).unwrap();
        assert_eq!(peer(&send, 0), Some(addr(&b)));
        let mut buf = [0u8; 4];
        assert_eq!(a.recv(&mut buf).await.unwrap(), 1);
        assert_eq!(b.recv(&mut buf).await.unwrap(), 1);

        let Ok(c) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        send.send_to(held(b"3"), &Address::Ip(addr(&c))).unwrap();
        assert_eq!(peer(&send, 1), Some(addr(&c)));
        assert_eq!(peer(&send, 0), Some(addr(&b)), "IPv4 的 socket 不动");
        assert_eq!(c.recv(&mut buf).await.unwrap(), 1);
    }

    /// 之前的包引起的 ICMP 错误（这里是本机回的端口不可达）不影响只发往一个地址的通道。connect 过的 UDP socket
    /// 把这个错误报在下一次收发上（只报一次）：收包端碰到时当成丢了一个包，不是通道坏了；发包时碰到，那次的包
    /// 没发出去，要再发一次。
    #[tokio::test]
    async fn single_target_channel_ignores_icmp_errors() {
        let (budget, direct) = (budget(), direct());
        let held = |data: &[u8]| Held::new(&budget, data).unwrap();
        // 一个现在没人收的端口
        let to = addr(&bind("127.0.0.1:0").await);
        let (mut send, mut recv) = direct.connect_packet(Some(to)).await.unwrap();
        let mut buf = [0u8; 16];
        let wait = || tokio::time::sleep(std::time::Duration::from_millis(50));

        // 收包端先碰到
        send.send_to(held(b"one"), &Address::Ip(to)).unwrap();
        wait().await;
        match recv.try_recv(&mut buf) {
            Ok(None) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            other => panic!("{other:?}"),
        }
        // 发包时碰到
        send.send_to(held(b"two"), &Address::Ip(to)).unwrap();
        wait().await;
        let target = UdpSocket::bind(to).await.unwrap();
        send.send_to(held(b"three"), &Address::Ip(to)).unwrap();
        let (n, channel) = target.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"three");
        target.send_to(b"reply", channel).await.unwrap();
        assert_eq!(
            next(recv.as_mut()).await,
            (b"reply".to_vec(), Address::Ip(to))
        );
    }

    /// 链路本地的目标带着作用域（从哪块网卡发），发包时丢掉它系统就不知道往哪发。回包的发送方也带作用域，
    /// 比较来源时不看它。
    #[tokio::test]
    async fn link_local_target_keeps_scope() {
        // 环回网卡上有链路本地地址时才测（macOS 默认有 fe80::1%lo0）
        let found = getifaddrs::getifaddrs()
            .unwrap()
            .find_map(|i| match i.address {
                getifaddrs::Address::V6(a)
                    if i.flags.contains(getifaddrs::InterfaceFlags::LOOPBACK)
                        && a.address.is_unicast_link_local() =>
                {
                    Some((a.address, i.index?))
                }
                _ => None,
            });
        let Some((ip, index)) = found else {
            return;
        };
        let target = UdpSocket::bind(SocketAddr::V6(std::net::SocketAddrV6::new(ip, 0, 0, index)))
            .await
            .unwrap();
        let to = addr(&target);
        let (budget, direct) = (budget(), direct());
        let (mut send, mut recv) = direct.connect_packet(Some(to)).await.unwrap();
        send.send_to(Held::new(&budget, b"hi").unwrap(), &Address::Ip(to))
            .unwrap();
        let mut buf = [0u8; 4];
        let (_, channel) = target.recv_from(&mut buf).await.unwrap();
        target.send_to(b"back", channel).await.unwrap();
        assert_eq!(
            next(recv.as_mut()).await,
            (b"back".to_vec(), Address::Ip(canonical(to)))
        );
    }

    /// 收包端在等的时候，发送端为另一种协议新建了 socket：要叫醒它去收新 socket 上的包。
    /// 收包端这里不带计时器，没人叫醒就一直等下去。
    #[tokio::test]
    async fn receiver_picks_up_new_socket() {
        let budget = budget();
        let held = |data: &[u8]| Held::new(&budget, data).unwrap();
        let a = bind("127.0.0.1:0").await;
        let Ok(c) = UdpSocket::bind("[::1]:0").await else {
            return;
        };
        let socket = Dialer::default().udp_to(addr(&a)).unwrap();
        let (mut send, mut recv) = pinned(socket, addr(&a), Dialer::default());
        let waiting = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            loop {
                match recv.try_recv(&mut buf) {
                    Ok(Some((range, from))) => return (buf[range].to_vec(), from),
                    Ok(None) => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => recv.ready().await.unwrap(),
                    Err(e) => panic!("{e}"),
                }
            }
        });
        // 让收包端先等在 IPv4 的 socket 上
        for _ in 0..3 {
            tokio::task::yield_now().await;
        }
        send.send_to(held(b"v6"), &Address::Ip(addr(&c))).unwrap();
        let mut buf = [0u8; 4];
        let (_, channel6) = c.recv_from(&mut buf).await.unwrap();
        c.send_to(b"back", channel6).await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
            .await
            .expect("收包端没被叫醒")
            .unwrap();
        assert_eq!(got, (b"back".to_vec(), Address::Ip(addr(&c))));
    }
}
