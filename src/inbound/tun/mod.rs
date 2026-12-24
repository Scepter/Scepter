//! TUN 入站：从网卡收原始 IP 包，变成 TCP 连接和 UDP 包交给 Tunnel / UdpSession。
//! 原始包不进入 Tunnel（docs/architecture.md 第 1 节）。
//!
//! - TCP 交给系统自己的协议栈：在网卡地址上开一个 TCP 监听，
//!   客户端的包改写成"网卡的下一个地址:转换端口 → 监听"写回网卡，系统回的包再改回去（见 [`nat`]）。
//!   握手、重传、窗口都由系统处理。监听接受连接后按转换端口找回原来的目标，再去连目标，
//!   所以目标连不上时，客户端看到的是"连上后马上断开"。
//! - UDP 不需要协议栈：直接解析，整个网卡共用一个 UdpSession，同一来源发往不同目标的包进同一个映射（EIM）；
//!   回包以实际的发送方为源地址构造好写回网卡，没联系过的地址也照样写（EIF）。
//! - 发往 `system-dns` 地址的 UDP 查询不建映射、不路由，直接交给 DNS 模块（[`UdpSession::submit_dns`]），
//!   和 config::build 加在最前面的隐含 hijack-dns 规则效果一样；TCP 的查询照常经过那条规则。
//! - 收到的分片先重组（[`frag`]），超过 MTU 的 UDP 回包分片写回。ping（ICMP Echo）按路由规则处理
//!   （docs/design/icmp.md），别的 ICMP 丢掉。
//! - 写网卡就在收包的任务里写，不单独开写任务：网卡的写几乎不会等，单独的写任务要多一层队列、
//!   每个包多复制一次。写网卡真的卡住时，收包也跟着停，系统会在网卡队列满后丢包，和网卡本身的行为一样。
//!   收包循环按轮处理，一轮结束把写出的包一起交出去（[`TunDevice::flush`]，宿主的包流要整批交）。
//!
//! 分两层：网卡（[`TunDevice`]）只管收发 IP 包；TCP 怎么终结是这里的事，现在是系统协议栈加上网卡地址上的监听
//! （[`Iface`]、[`nat`]、交接表），以后换成用户态的实现不用动网卡那一层。
//!
//! 托管模式（iOS / macOS 的 Network Extension）下包经 App 的包流收发，见 [`adopt`]。
//!
//! 网卡上接管哪些 IP 由系统路由表决定。开了 `auto-route` 时内核改路由表，把默认路由指向网卡，
//! 退出时改回来（[`platform::Takeover`]，docs/design/tun.md 第 4 节）。

mod frag;
mod judge;
mod nat;
pub(crate) mod packet;
mod through;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use anyhow::{Context as _, bail};
use ipnet::IpNet;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::{JoinSet, coop};
use tokio::time::Instant;

use self::frag::{Push, Reassembler};
use self::judge::{Handoff, Judge};
use self::nat::{Flow, Nat, Segment};
use self::packet::Proto;
use crate::config::{TunConfig, tun_peer};
use crate::platform::{self, TunDevice};
use crate::session::Address;
use crate::tunnel::{EchoEvent, EchoRequest, EchoSession, Reply, ReplyKind, Tunnel, UdpSession};

/// 网卡刚建好时地址可能还没生效（比如还在做重复地址检测），监听会报"地址不可用"，最多再试几次。
const LISTEN_RETRIES: u32 = 3;
const LISTEN_RETRY_DELAY: Duration = Duration::from_secs(1);

/// 网卡上的一个地址，和在这个地址上接收转发来的 TCP 连接的监听。
pub struct Iface {
    side: Side,
    listener: TcpListener,
}

impl Iface {
    /// `net` 已由 config::build 检查过。
    fn new(net: IpNet, listener: TcpListener) -> io::Result<Self> {
        let side = Side {
            net,
            peer: tun_peer(&net).expect("config::build 检查过"),
            port: listener.local_addr()?.port(),
            nat: Arc::new(Nat::new()),
        };
        Ok(Iface { side, listener })
    }
}

/// 打开网卡、在网卡地址上监听，再按配置改系统设置（路由、DNS、防火墙）。和 `serve` 分开，
/// 是为了让"没有权限"这类错误在启动时就返回。中途失败时，已经做的修改随返回值撤销。
/// `config` 已由 config::build 检查过；开了 `auto-route` 时 `network` 一定有。
#[cfg(desktop)]
pub async fn open(
    config: &TunConfig,
    network: Option<&platform::Network>,
) -> anyhow::Result<(Arc<tun_rs::AsyncDevice>, Vec<Iface>, platform::Takeover)> {
    let tag = &config.tag;
    let address = &config.address;
    let device = platform::open_tun(address, config.mtu()).with_context(|| {
        format!("入站 {tag} 打开 TUN 网卡失败（需要管理员权限，Windows 还要 wintun.dll）")
    })?;
    let device = Arc::new(device);
    #[cfg(target_vendor = "apple")]
    let bind_to = device
        .if_index()
        .with_context(|| format!("入站 {tag} 读取 TUN 网卡序号失败"))?;
    #[cfg(not(target_vendor = "apple"))]
    let bind_to = ();
    let ifaces = listen_all(config, bind_to).await?;
    // 先监听再改路由：路由改好时，转进来的连接已经有地方接
    let takeover = platform::Takeover::new(&device, config, network)
        .with_context(|| format!("入站 {tag} 设置系统路由、DNS 失败"))?;
    let name = device.name().unwrap_or_default();
    tracing::info!(
        "入站 {tag} 打开 TUN 网卡 {name}，地址 {address:?}{}",
        if config.auto_route {
            "，已接管默认路由"
        } else {
            ""
        }
    );
    Ok((device, ifaces, takeover))
}

/// 托管模式：网卡由系统按 App 的设置建好（Network Extension），路由、DNS 也由 App 设置，包经 App 的包流收发
/// （`port`）。这里找到这块网卡，在网卡地址上监听转发来的 TCP。`config` 已由 config::build 按托管模式检查过。
#[cfg(target_vendor = "apple")]
pub async fn adopt(
    config: &TunConfig,
    port: Arc<platform::TunPort>,
) -> anyhow::Result<(platform::PortDevice, Vec<Iface>)> {
    let (name, index) = tunnel_interface(config).await?;
    let ifaces = listen_all(config, index).await?;
    tracing::info!(
        "入站 {} 接上 App 的包流，网卡 {name}，地址 {:?}",
        config.tag,
        config.address
    );
    Ok((platform::PortDevice::new(port), ifaces))
}

/// 系统按设置建好网卡、生效地址可能比 App 收到设置完成的回调晚一点：找不到时隔一会儿再找，最多这么多次。
#[cfg(target_vendor = "apple")]
const INTERFACE_RETRIES: u32 = 10;
#[cfg(target_vendor = "apple")]
const INTERFACE_RETRY_DELAY: Duration = Duration::from_millis(200);

/// 托管模式下隧道的网卡（名字、序号）：地址是配置的网卡地址的那块（[`platform::tunnel_interface`]）。
/// 找不到、不唯一时明确失败，不退回去绑所有网卡。
#[cfg(target_vendor = "apple")]
async fn tunnel_interface(config: &TunConfig) -> anyhow::Result<(String, u32)> {
    let addresses: Vec<IpAddr> = config.address.iter().map(IpNet::addr).collect();
    let mut retries = INTERFACE_RETRIES;
    loop {
        match platform::tunnel_interface(&addresses) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && retries > 0 => {
                retries -= 1;
                tokio::time::sleep(INTERFACE_RETRY_DELAY).await;
            }
            result => {
                return result.with_context(|| {
                    format!("入站 {} 找不到地址是 {addresses:?} 的网卡", config.tag)
                });
            }
        }
    }
}

/// 转发来的 TCP 连接的监听绑在哪块网卡上：Apple 系统上是 TUN 网卡的序号，其他系统不绑。
///
/// Apple 系统上要绑（`IP_BOUND_IF`）：
/// 不绑的话，iOS 的 Network Extension 里改写后写回网卡的 SYN 得不到回应（真机上只看到客户端不停重传 SYN）。
/// 托管模式下按配置的地址找网卡（[`tunnel_interface`]），找不到就启动失败，不悄悄绑所有网卡。
#[cfg(target_vendor = "apple")]
type BindTo = u32;
#[cfg(not(target_vendor = "apple"))]
type BindTo = ();

/// 在每个网卡地址上监听转发来的 TCP 连接。
async fn listen_all(config: &TunConfig, bind_to: BindTo) -> anyhow::Result<Vec<Iface>> {
    let mut ifaces = Vec::new();
    for &net in &config.address {
        let iface = match listen(net.addr(), bind_to).await {
            Ok(listener) => Iface::new(net, listener),
            Err(e) => Err(e),
        };
        ifaces.push(iface.with_context(|| {
            format!(
                "入站 {} 在网卡地址 {} 上监听 TCP 失败",
                config.tag,
                net.addr()
            )
        })?);
    }
    Ok(ifaces)
}

async fn listen(ip: IpAddr, bind_to: BindTo) -> io::Result<TcpListener> {
    let mut retries = LISTEN_RETRIES;
    loop {
        match bind_listener(ip, bind_to).await {
            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable && retries > 0 => {
                retries -= 1;
                tokio::time::sleep(LISTEN_RETRY_DELAY).await;
            }
            result => return result,
        }
    }
}

/// 在 `ip` 的随机端口上监听，绑在网卡 `if_index` 上。其他设置和 tokio 的 `TcpListener::bind` 一样。
#[cfg(target_vendor = "apple")]
async fn bind_listener(ip: IpAddr, if_index: BindTo) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let addr = SocketAddr::new(ip, 0);
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    let index = std::num::NonZeroU32::new(if_index);
    if ip.is_ipv4() {
        socket.bind_device_by_index_v4(index)?;
    } else {
        socket.bind_device_by_index_v6(index)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    TcpListener::from_std(socket.into())
}

#[cfg(not(target_vendor = "apple"))]
async fn bind_listener(ip: IpAddr, (): BindTo) -> io::Result<TcpListener> {
    TcpListener::bind((ip, 0)).await
}

/// `config` 只用来取 `system-dns` 和 `mtu`。
pub async fn serve<D: TunDevice>(
    config: &TunConfig,
    device: D,
    ifaces: Vec<Iface>,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    let tag: Arc<str> = config.tag.as_str().into();
    let mut sides = Vec::new();
    // 这几件事都一直运行，任何一个结束都说明出错了，整个入站随之结束。
    // 任务归 JoinSet 所有，入站被取消时一起中止
    let mut tasks = JoinSet::new();
    // SYN 上路由完的连接，监听 accept 后从这里取路由结果（judge.rs）
    let handoff = Arc::new(Handoff::default());
    for Iface { side, listener } in ifaces {
        let (peer, nat, v6) = (side.peer, side.nat.clone(), side.is_v6());
        sides.push(side);
        let (tunnel, handoff) = (tunnel.clone(), handoff.clone());
        let name = tag.clone();
        tasks.spawn(tunnel.shared().clone().track(async move {
            let limits = tunnel.shared().clone();
            super::serve_tcp(&name, listener, &limits, move |stream, from| {
                let accepted = Accepted {
                    peer_ip: peer,
                    nat: nat.clone(),
                    v6,
                    handoff: handoff.clone(),
                };
                handle_tcp(stream, from, accepted, tunnel.clone())
            })
            .await
        }));
    }
    let stack = Stack {
        sides,
        system_dns: config.system_dns,
        mtu: config.mtu().into(),
    };
    tasks.spawn(
        tunnel
            .shared()
            .track(forward(tag, device, stack, tunnel.clone(), handoff)),
    );
    tasks.join_next().await.expect("有任务")??;
    bail!("TUN 入站意外结束")
}

/// 网卡在一种 IP 上的设置。
struct Side {
    /// 网卡地址和网段，TCP 监听在网卡地址上。
    net: IpNet,
    /// 网卡地址的下一个，改写后 TCP 包的源地址。
    peer: IpAddr,
    /// TCP 监听的端口。
    port: u16,
    /// 这种 IP 的地址转换表。IPv4、IPv6 各一张，端口各用各的，监听各自按自己的表找回连接。
    nat: Arc<Nat>,
}

/// 决定网卡收到的包怎么处理。
struct Stack {
    sides: Vec<Side>,
    system_dns: bool,
    /// 网卡的 MTU，超过的 UDP 回包分片写回。
    mtu: usize,
}

impl Side {
    fn is_v6(&self) -> bool {
        self.net.addr().is_ipv6()
    }
}

impl Stack {
    /// 发往 `dst` 的包属于哪种 IP 的设置。
    fn side_for(&self, dst: SocketAddr) -> Option<&Side> {
        self.sides
            .iter()
            .find(|s| s.net.addr().is_ipv4() == dst.is_ipv4())
    }

    /// 系统协议栈回给客户端的包（从监听发往网卡地址的下一个地址）。
    fn is_stack_reply(&self, p: &packet::Packet) -> bool {
        self.side_for(p.dst).is_some_and(|side| {
            p.src == SocketAddr::new(side.net.addr(), side.port) && p.dst.ip() == side.peer
        })
    }

    /// `ip` 是不是网卡某个网段的定向广播地址。
    fn is_broadcast(&self, ip: IpAddr) -> bool {
        self.sides.iter().any(|side| match side.net {
            IpNet::V4(net) => net.prefix_len() < 31 && ip == IpAddr::V4(net.broadcast()),
            IpNet::V6(_) => false,
        })
    }

    /// 原地改写 TCP 包，返回 true 表示要写回网卡，false 表示丢掉。顺带让转换表记下收尾（FIN、RST）的进度。
    fn tcp(&self, buf: &mut [u8], p: &packet::Packet) -> bool {
        let Some(side) = self
            .sides
            .iter()
            .find(|s| s.net.addr().is_ipv4() == p.dst.is_ipv4())
        else {
            return false;
        };
        let listener = SocketAddr::new(side.net.addr(), side.port);
        let segment = Segment::of(p, buf);
        // 系统协议栈回给客户端的包：改回原来的目标 → 客户端
        if p.src == listener && p.dst.ip() == side.peer {
            let Some(flow) = side.nat.back(p.dst.port(), segment) else {
                return false;
            };
            p.rewrite_tcp(buf, flow.dst, flow.client);
            return true;
        }
        if !self.allowed(p.dst) {
            return false;
        }
        let flow = Flow {
            client: p.src,
            dst: p.dst,
        };
        // 只查已有的转换：新建只在判决通过的 SYN 上（judge.rs），带 RST 的 SYN 之类的包建不了
        let Some(port) = side.nat.forward(flow, segment) else {
            return false;
        };
        p.rewrite_tcp(buf, SocketAddr::new(side.peer, port), listener);
        true
    }

    /// `dst` 是不是 `system-dns` 的地址（网卡地址的下一个，53 端口）。发往那里的 UDP 一定是查询，
    /// 不建映射，直接交给 DNS 模块（[`UdpSession::submit_dns`]）。
    fn is_system_dns(&self, dst: SocketAddr) -> bool {
        self.system_dns && dst.port() == 53 && self.sides.iter().any(|s| s.peer == dst.ip())
    }

    /// 发往 `dst` 的包能不能转发。规则同 [`forwardable`]，另外放行发往 `system-dns` 地址 53 端口的包。
    ///
    /// 广播、组播、环回、链路本地地址不转发。IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）也不转发：
    /// 系统不会这样发 IPv6 包，它出现在网卡上多半是想绕过上面这些对 IPv4 地址的检查。网卡自己的网段里也没有别的主机：发往那里的包要么是给
    /// `system-dns` 的查询，要么是广播（比如 Windows 往 172.19.0.3 发的 NetBIOS 广播）或者误发的包，
    /// 后者转出去只会被路由回网卡，形成环路。
    fn allowed(&self, dst: SocketAddr) -> bool {
        self.is_system_dns(dst) || self.forwardable(dst.ip())
    }

    /// 发往 `ip` 的包能不能转发（不看端口），见 [`forwardable`]。
    fn forwardable(&self, ip: IpAddr) -> bool {
        forwardable(self.sides.iter().map(|s| &s.net), ip)
    }
}

/// 发往 `ip` 的包能不能转发（不看端口）：广播、组播、环回、链路本地、IPv4 映射的 IPv6 地址、
/// 网卡自己的网段都不转发，见 [`Stack::allowed`]。ping 的实际目标（fake-ip 解析出的地址）也用它检查。
fn forwardable<'a>(mut nets: impl Iterator<Item = &'a IpNet>, ip: IpAddr) -> bool {
    let special = match ip {
        IpAddr::V4(a) => {
            a.is_broadcast()
                || a.is_multicast()
                || a.is_unspecified()
                || a.is_loopback()
                || a.is_link_local()
        }
        IpAddr::V6(a) => {
            a.to_ipv4_mapped().is_some()
                || a.is_multicast()
                || a.is_unspecified()
                || a.is_loopback()
                || a.is_unicast_link_local()
        }
    };
    !special && nets.all(|net| !net.contains(&ip))
}

/// 一轮最多处理多少个事件（网卡收到的包、UDP 回包、判决交出的包、ping 的事件）、多少字节的包，处理完就把攒下的包
/// 交出去（[`TunDevice::flush`]），再回去等。限的是交出去之前攒多久：太小了交给宿主的批太碎，每批的固定开销摊不开；
/// 太大了先处理完的包要多等一会儿才发出去。各种事件轮流处理，一种一直有也饿不着别的。
const ROUND_EVENTS: usize = 32;
const ROUND_BYTES: usize = 64 << 10;
/// 收包遇到暂时的错误（内存、缓冲不够）后先停这么久再收，连着出错时每次翻倍，最多停 [`READ_BACKOFF_MAX`]。
/// 这期间别的事件照常处理。
const READ_BACKOFF_MIN: Duration = Duration::from_millis(10);
const READ_BACKOFF_MAX: Duration = Duration::from_secs(1);
/// 网卡上丢包、出错的汇总至少隔多久报一次（第一次马上报）。
const DROPS_REPORT: Duration = Duration::from_secs(10);

/// 收发网卡上的包：TCP 包改写后写回，UDP 包交给 UdpSession，ping 交给 EchoSession，它们的回包构造好写回。
async fn forward<D: TunDevice>(
    tag: Arc<str>,
    device: D,
    stack: Stack,
    tunnel: Arc<Tunnel>,
    handoff: Arc<Handoff>,
) -> anyhow::Result<()> {
    let session = tunnel.udp_session(tag.clone());
    let judge = Judge::new(tunnel.clone(), tag.clone(), handoff);
    // UDP 的拒绝和 ping 的不可达共用一个总限频；实际 ping 的地址（fake-ip 解析出的）也要过网卡的转发检查
    let nets: Vec<IpNet> = stack.sides.iter().map(|s| s.net).collect();
    let forwardable = Arc::new(move |ip: IpAddr| forwardable(nets.iter(), ip));
    let echo = tunnel.echo_session(tag.clone(), session.unreachable_limit(), forwardable);
    Engine {
        tag,
        device: &device,
        stack,
        session,
        judge,
        echo,
        fragments: Reassembler::default(),
        fragment_id: 0,
        resets: tunnel.shared().reset_receiver(),
        buf: vec![0u8; u16::MAX.into()],
        drops: Drops::default(),
        read_resume: None,
        read_backoff: READ_BACKOFF_MIN,
    }
    .run()
    .await
}

/// 收包循环等到的第一个事件。
enum Event {
    /// 网卡可能有包了：这一轮里接着收。
    Readable,
    Reply(Reply),
    /// 判决交出来要写回网卡的包。
    Out(Vec<u8>),
    Echo(EchoEvent),
    /// 定的时间到了（收包退避结束、没收齐的分片到期）。
    Timer,
}

/// 收包循环的状态，归 forward 任务独占。
struct Engine<'a, D> {
    tag: Arc<str>,
    device: &'a D,
    stack: Stack,
    session: UdpSession,
    judge: Judge,
    echo: EchoSession,
    fragments: Reassembler,
    /// 回包分片用的标识，依次加一。
    fragment_id: u32,
    /// 换网的通知：没收齐的分片属于作废的连接和映射，丢掉。
    resets: watch::Receiver<()>,
    /// 收包缓冲，放得下最大的 IP 包。
    buf: Vec<u8>,
    drops: Drops,
    /// 收包遇到暂时的错误后，退避到这个时候再收；这期间不收也不等网卡可读。
    read_resume: Option<Instant>,
    /// 下一次退避多久。
    read_backoff: Duration,
}

impl<D: TunDevice> Engine<'_, D> {
    /// 等到至少一个事件 → 这一轮里轮流处理现在就有的事件（有上限）→ 把这一轮写出的包一起交出去 → 再等。
    /// 交出去在每一轮的最后无条件做：哪个分支提前结束都不会把攒着的包留到下一个事件。小包也不为凑批等待。
    ///
    /// 网卡取到 WouldBlock 才等可读（[`TunDevice`]）：上一轮因为额度停下、网卡还没收空时，这一轮不等，直接接着收。
    /// 让出在轮与轮之间：协作额度用完时一轮提前结束（[`Budget`]），回到 `select!` 时让出，它在额度用完时返回 Pending。
    async fn run(&mut self) -> anyhow::Result<()> {
        let device = self.device;
        // 等网卡可读的 future 一直挂着，处理别的事件时不取消再重来（取消可能有代价，见 TunDevice::readable）
        let mut readable = pin!(device.readable());
        let mut timer = pin!(tokio::time::sleep(Duration::ZERO));
        // 计时器现在定在哪（None：没定）
        let mut armed = None;
        // 上一轮停下时网卡还没收空
        let mut undrained = false;
        loop {
            // 收包退避结束、最早的没收齐的分片到期，取早的；都没有时不定时
            let deadline = match (self.read_resume, self.fragments.next_deadline()) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if deadline != armed {
                if let Some(at) = deadline {
                    timer.as_mut().reset(at);
                }
                armed = deadline;
            }
            let reading = self.read_resume.is_none();
            let first = tokio::select! {
                // 没收空：不等可读，接着收
                () = std::future::ready(()), if undrained => Event::Readable,
                ready = &mut readable, if reading && !undrained => {
                    readable.set(device.readable());
                    ready.context("等 TUN 网卡可读失败")?;
                    Event::Readable
                }
                reply = self.session.recv() => Event::Reply(reply),
                packet = self.judge.recv(&self.stack) => Event::Out(packet),
                event = self.echo.recv() => Event::Echo(event),
                () = &mut timer, if armed.is_some() => {
                    armed = None;
                    Event::Timer
                }
            };
            undrained = self.round(first).await?;
            let failed = device.flush();
            if failed > 0 {
                self.drops.failed += failed as u64;
            }
            self.drops.report(&self.tag);
        }
    }

    /// 处理一轮：先是等到的那个事件，再轮流从各处取现在就有的，取空了的这一轮不再问，到上限为止。
    /// 返回 true：停下时还在收网卡（额度用完了，没取到 WouldBlock），网卡可能还有包。
    async fn round(&mut self, first: Event) -> anyhow::Result<bool> {
        if self.resets.has_changed().unwrap_or(false) {
            self.resets.mark_unchanged();
            self.fragments.clear();
        }
        let mut budget = Budget::new();
        match first {
            Event::Readable => {}
            Event::Reply(reply) => self.reply(reply, &mut budget).await,
            Event::Out(packet) => self.write_out(packet, &mut budget).await,
            Event::Echo(event) => self.echo_event(event, &mut budget).await,
            Event::Timer => {
                let now = Instant::now();
                if self.read_resume.is_some_and(|at| at <= now) {
                    self.read_resume = None;
                }
                self.fragments.expire(now);
            }
        }
        let mut device = self.read_resume.is_none();
        let (mut replies, mut judged, mut echoes) = (true, true, true);
        while budget.left() && (device || replies || judged || echoes) {
            if device {
                device = self.receive(&mut budget).await?;
            }
            if replies && budget.left() {
                let mut reply = None;
                self.session.drain_replies(1, |r| reply = Some(r));
                match reply {
                    Some(reply) => self.reply(reply, &mut budget).await,
                    None => replies = false,
                }
            }
            if judged && budget.left() {
                match ready_now(self.judge.recv(&self.stack)) {
                    Some(packet) => self.write_out(packet, &mut budget).await,
                    None => judged = false,
                }
            }
            if echoes && budget.left() {
                match ready_now(self.echo.recv()) {
                    Some(event) => self.echo_event(event, &mut budget).await,
                    None => echoes = false,
                }
            }
        }
        Ok(device)
    }

    /// 从网卡收一个包处理掉。返回 false：这一轮不再收（收空了，或者要退避）。
    async fn receive(&mut self, budget: &mut Budget) -> anyhow::Result<bool> {
        let n = match self.device.try_recv(&mut self.buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            // 暂时的错误不让整个入站结束（那样 VPN 就断了）：被信号打断的马上再收（网卡没收空，不能去等可读；
            // 算一个事件，一直被打断也会按额度停下），内存、缓冲不够的退避一会儿，连着出错时退避翻倍
            Err(e) if transient(&e) => {
                self.drops.read_errors += 1;
                if e.kind() == io::ErrorKind::Interrupted {
                    budget.spend(0);
                    return Ok(true);
                }
                self.read_resume = Some(Instant::now() + self.read_backoff);
                self.read_backoff = (self.read_backoff * 2).min(READ_BACKOFF_MAX);
                return Ok(false);
            }
            Err(e) => return Err(e).context("从 TUN 网卡收包失败"),
        };
        self.read_backoff = READ_BACKOFF_MIN;
        budget.spend(n);
        self.inbound(n).await;
        Ok(true)
    }

    /// 处理网卡收到的一个包（在 `buf[..n]`）。
    async fn inbound(&mut self, n: usize) {
        let mut whole;
        // 重组出来的包没有原来的首片，拒绝时没法照实引用，不回 ICMP
        let (buf, reassembled) = match self.fragments.push(&self.buf[..n]) {
            Push::Whole => (&mut self.buf[..n], false),
            Push::Pending => return,
            Push::Done(packet) => {
                whole = packet;
                (&mut whole[..], true)
            }
        };
        let Some(p) = packet::parse(buf) else {
            tracing::trace!("丢掉一个不支持的包（{} 字节）", buf.len());
            return;
        };
        let stack = &self.stack;
        match p.proto {
            // 重组出来的 TCP 包可能超过 MTU，系统协议栈照样收
            // 系统栈的回包照旧改写；客户端发的交给 judge：新连接的 SYN 先路由（judge.rs）
            Proto::Tcp if stack.is_stack_reply(&p) => {
                if stack.tcp(&mut buf[..p.len], &p) {
                    write(self.device, &buf[..p.len], &mut self.drops).await;
                }
            }
            Proto::Tcp => match self.judge.client_packet(stack, &mut buf[..p.len], &p) {
                judge::Out::Drop => {}
                judge::Out::Write => {
                    write(self.device, &buf[..p.len], &mut self.drops).await;
                }
                judge::Out::Packet(packet) => {
                    write(self.device, &packet, &mut self.drops).await;
                }
            },
            // ping 按路由规则处理（docs/design/icmp.md）；不转发的目标（环回、组播、网卡网段）直接丢
            Proto::Echo { id, seq } => {
                // 源地址也要能回应（不是组播、广播、环回……），否则会替一个回不去的地址发真实的探测
                if !stack.allowed(p.dst)
                    || !crate::tunnel::unreachable_allowed(p.src.ip(), p.src.ip())
                    || stack.is_broadcast(p.src.ip())
                {
                    return;
                }
                self.echo.submit(EchoRequest {
                    client: p.src.ip(),
                    dst: p.dst.ip(),
                    id,
                    seq,
                    header: if reassembled { &[] } else { p.echo_header(buf) },
                    data: p.payload(buf),
                });
            }
            Proto::Udp => {
                self.session.counters().tun_received.inc();
                // 同 Stack::allowed，只是 system-dns 的判断不做两遍
                if stack.is_system_dns(p.dst) {
                    self.session.submit_dns(p.src, p.dst, p.payload(buf));
                } else if stack.forwardable(p.dst.ip()) {
                    let dst = Address::from_ip(p.dst.ip(), p.dst.port());
                    let header = if reassembled {
                        &[][..]
                    } else {
                        p.udp_header(buf)
                    };
                    self.session
                        .submit_quoted(p.src, dst, header, p.payload(buf));
                } else {
                    self.session.counters().tun_filtered.inc();
                }
            }
        }
    }

    /// UdpSession 交回来的一个回包：构造好写回网卡。
    async fn reply(&mut self, reply: Reply, budget: &mut Budget) {
        budget.spend(reply.data().len());
        if reply.kind == ReplyKind::Unreachable {
            // 网卡网段的定向广播地址发出的包不回（内核不知道网段，这里才查得到）
            if let (Address::Ip(from), Some(quote)) = (&reply.from, reply.quote())
                && !self.stack.is_broadcast(reply.client.ip())
                && let Some(packet) = packet::unreachable(
                    packet::Unreachable::Port,
                    from.ip(),
                    reply.client.ip(),
                    quote,
                    reply.data(),
                )
            {
                write(self.device, &packet, &mut self.drops).await;
            }
            return;
        }
        // 写回网卡的包要有源 IP。上游 socks5 回包的地址是域名，或者和客户端不是同一种 IP 时，
        // 构造不出这个包，只能丢
        let packet = match &reply.from {
            Address::Ip(from) => packet::udp(*from, reply.client, reply.data()),
            Address::Domain(..) => None,
        };
        let Some(packet) = packet else {
            self.session.counters().client_send_failures.inc();
            tracing::debug!(
                "回包的发送方 {} 没法写回 {}，丢掉",
                reply.from,
                reply.client
            );
            return;
        };
        let sent = self.write_split(&packet).await;
        self.session.counters().client_send(sent);
    }

    /// 判决交出来的包（暂存的 SYN 改写好了、RST、直通的回包）。
    async fn write_out(&mut self, packet: Vec<u8>, budget: &mut Budget) {
        budget.spend(packet.len());
        write(self.device, &packet, &mut self.drops).await;
    }

    /// ping 的回复、不可达。
    async fn echo_event(&mut self, event: EchoEvent, budget: &mut Budget) {
        let packet = match &event {
            EchoEvent::Reply {
                client,
                from,
                id,
                seq,
                data,
            } => packet::echo_reply(*from, *client, *id, *seq, data.data()),
            EchoEvent::Unreachable { client, from, data } => match data.quote() {
                Some(quote) if !self.stack.is_broadcast(*client) => packet::unreachable(
                    packet::Unreachable::Host,
                    *from,
                    *client,
                    quote,
                    data.data(),
                ),
                _ => None,
            },
        };
        budget.spend(packet.as_ref().map_or(0, Vec::len));
        if let Some(packet) = packet {
            self.write_split(&packet).await;
        }
    }

    /// 写回一个构造好的包，超过 MTU 就分片写（回包的大小跟着客户端发的包，可能超过）。
    async fn write_split(&mut self, packet: &[u8]) -> bool {
        if packet.len() <= self.stack.mtu {
            return write(self.device, packet, &mut self.drops).await;
        }
        self.fragment_id = self.fragment_id.wrapping_add(1);
        // 继续交出其余分片，原报文只记一次成败。
        let mut sent = true;
        for fragment in frag::split(packet, self.stack.mtu, self.fragment_id) {
            sent &= write(self.device, &fragment, &mut self.drops).await;
        }
        sent
    }
}

/// 一轮还剩多少额度，见 [`ROUND_EVENTS`]。
///
/// 每个事件同时记 tokio 的一个协作额度（[`coop`]）。网卡收包、取宿主交来的包都不经过 tokio 的 I/O，不记的话网卡一直
/// 有包时收包循环从不让出，被它唤醒的任务一直跑不了：比如刚收到包的 UDP 映射，多线程运行时里它在这个线程的 LIFO 槽里，
/// 别的线程偷不走，映射的队列满了之后的包全丢。协作额度用完时这一轮提前结束，攒着的包照常交出去，回到 `select!`
/// 时在那里让出，不在一轮中间停下。
struct Budget {
    events: usize,
    bytes: usize,
    /// tokio 的协作额度还有没有。
    coop: bool,
}

impl Budget {
    fn new() -> Self {
        Budget {
            events: 0,
            bytes: 0,
            coop: coop::has_budget_remaining(),
        }
    }

    fn left(&self) -> bool {
        self.coop && self.events < ROUND_EVENTS && self.bytes < ROUND_BYTES
    }

    fn spend(&mut self, bytes: usize) {
        self.events += 1;
        self.bytes += bytes;
        if self.coop {
            // 用完了也不在这里等（见上），什么都不做的 waker 就够了
            self.coop = match coop::poll_proceed(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(progress) => {
                    progress.made_progress();
                    coop::has_budget_remaining()
                }
                Poll::Pending => false,
            };
        }
    }
}

/// 现在就能完成的话返回结果，不等待。用什么都不唤醒的 waker poll 一次：它会顶掉这个 future 在等的资源里登记的
/// waker，所以之后还要用真的 waker 再等一次——收包循环每一轮最后都回到 `select!`，不会漏掉唤醒。
/// 用在可以中途取消的 future 上。
fn ready_now<F: Future>(future: F) -> Option<F::Output> {
    let future = pin!(future);
    match future.poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// 写一个包。写失败只丢这一个包，和发 UDP 包失败一样，记进 `drops`，不逐包记日志。
/// 短写（只写了一部分）也按出错算：剩下的不是一个完整的 IP 包，不能当成新包再写。
async fn write<D: TunDevice>(device: &D, packet: &[u8], drops: &mut Drops) -> bool {
    match device.send(packet).await {
        Ok(n) if n == packet.len() => return true,
        Ok(_) => drops.short += 1,
        Err(e) if congested(&e) => drops.congested += 1,
        Err(e) => {
            drops.failed += 1;
            drops.error = Some(e.to_string());
        }
    }
    false
}

/// 收包时暂时的错误：被信号打断，内存、缓冲暂时不够（内存紧张的手机上会有）。
fn transient(e: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::ENOMEM)) {
        return true;
    }
    matches!(
        e.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::OutOfMemory
    )
}

/// 写回时系统收包的队列满了（utun 是 ENOSPC，别的网卡多是 ENOBUFS）：当成拥塞丢包，TCP 会自己重传、退让。
fn congested(e: &io::Error) -> bool {
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::ENOBUFS)) {
        return true;
    }
    #[cfg(not(unix))]
    let _ = e;
    false
}

/// 网卡上丢掉的包和暂时的错误：计数，限频报一次汇总（第一次马上报，之后至少隔 [`DROPS_REPORT`]），
/// 拥塞丢包在大流量下每秒可能有成千上万个，不能逐包记日志。
#[derive(Default)]
struct Drops {
    /// 写回时系统的队列满了，丢掉的包。
    congested: u64,
    /// 写失败丢掉的包（包括宿主没写成的一批），和最近一次的错误。
    failed: u64,
    error: Option<String>,
    /// 网卡只写了包的一部分的次数。
    short: u64,
    /// 收包遇到暂时错误的次数。
    read_errors: u64,
    /// 上次报的时候。
    reported: Option<Instant>,
}

impl Drops {
    fn report(&mut self, tag: &str) {
        if self.congested + self.failed + self.short + self.read_errors == 0 {
            return;
        }
        let now = Instant::now();
        if self
            .reported
            .is_some_and(|at| now.duration_since(at) < DROPS_REPORT)
        {
            return;
        }
        let mut parts = Vec::new();
        if self.congested > 0 {
            parts.push(format!(
                "写回时系统的队列满了，丢掉 {} 个包",
                self.congested
            ));
        }
        if self.failed > 0 {
            let error = self.error.as_deref().unwrap_or("宿主没写成");
            parts.push(format!("写失败丢掉 {} 个包（{error}）", self.failed));
        }
        if self.short > 0 {
            parts.push(format!("只写了一部分 {} 次", self.short));
        }
        if self.read_errors > 0 {
            parts.push(format!("收包暂时出错 {} 次", self.read_errors));
        }
        let since = match self.reported {
            Some(at) => format!("（过去 {} 秒）", now.duration_since(at).as_secs()),
            None => String::new(),
        };
        tracing::warn!("入站 {tag} 的网卡：{}{since}", parts.join("，"));
        *self = Drops {
            reported: Some(now),
            ..Drops::default()
        };
    }
}

/// 监听接受连接时要的：网卡地址的下一个地址（改写后的源地址）、这种 IP 的转换表、交接表。
struct Accepted {
    peer_ip: IpAddr,
    nat: Arc<Nat>,
    v6: bool,
    handoff: Arc<Handoff>,
}

/// 监听接受的连接都是改写过的：来自网卡地址的下一个地址，端口是转换端口。路由在 SYN 上已经做完了
/// （judge.rs），这里按交接表里的结果拨号；没有结果（等太久过期了）就 RST，客户端重连时重新判。
async fn handle_tcp(
    mut stream: TcpStream,
    peer: SocketAddr,
    accepted: Accepted,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    if peer.ip() != accepted.peer_ip {
        bail!("不是从网卡转发来的连接");
    }
    // `_open` 活到连接结束，这期间转换端口不会换给别的连接
    let Some((flow, _open)) = accepted.nat.open(peer.port()) else {
        bail!("找不到转换端口 {} 对应的连接", peer.port());
    };
    let Some(mut routed) = accepted.handoff.take(accepted.v6, peer.port()) else {
        let _ = stream.set_zero_linger();
        bail!("{} → {} 握手完成时路由结果已经过期", flow.client, flow.dst);
    };
    let connected = tunnel
        .connect_routed(&routed.meta, routed.conn, routed.target, routed.deadline)
        .await?;
    let served = tunnel.serve(&mut routed.meta, connected, &mut stream).await;
    super::reset_if_needed(&stream, served)?;
    Ok(())
}

#[cfg(test)]
mod tests;
