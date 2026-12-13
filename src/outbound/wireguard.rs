//! WireGuard 端点（docs/design/endpoint.md）。
//!
//! 只用 boringtun 的 Noise（`Tunn`：握手、加解密、计时器），socket、包的转发、对端的选择自己做：
//! - 外层是一个受保护的 UDP socket（和 direct 一样从物理网卡出去），第一次用时才建（`build` 不起任务）：
//!   收包任务解密、把内层 IP 包分给它的去处；计时器任务每 250 毫秒推一次每个对端的计时器（重新握手、保活）。
//! - 发出去的内层包按目标 IP 在所有对端的 `allowed-ips` 里做最长前缀匹配选对端；没有匹配的对端就是没有路由，
//!   不退到 direct。收到的内层包，源地址按同样的规则匹配到的对端必须就是认证了这个包的对端。
//! - UDP、ping 不需要用户态协议栈：节点自己构造内层的 IP/UDP、IP/ICMP 包（本端地址 + 自己分的端口 / Echo ID），
//!   回包按端口 / ID 分回去。TUN 的 TCP 走包级直通（inbound/tun/judge.rs）；别的来源的 TCP 用用户态栈（wgstack.rs）。
//!
//! 运行状态（socket、对端的会话）在换网（[`EchoBackend::reset`]）时整个丢掉，下一次用时重新握手。
//!
//! 写了 `detour` 时外层不是本机 socket，而是经 detour 的一个报文通道（发往所有对端，每个包带地址），
//! 见 docs/design/layers.md 第 8 节。detour 路径一次运行选一次（[`WireGuard::detour_path`]），整次运行都走它。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use anyhow::{Context, bail};
use base64::Engine;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet as Noise, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use etherparse::{
    IcmpEchoHeader, Icmpv4Type, Icmpv6Type, NetSlice, PacketBuilder, SlicedPacket, TransportSlice,
};
use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::ping::{EchoBackend, EchoReplyTo, would_block};
use super::server::{DnsDep, Server, Via, outer_path, packet_picked};
use super::wgstack::{Stack, WgStream};
use super::{Picked, WeakOutbound};
use crate::config::{LimitsConfig, WireGuardConfig};
use crate::dial::{
    self, Budget, Dialer, Held, OuterRecv, OuterSend, Packet, PacketFuture, PacketRecv, PacketSend,
};
use crate::dns::{Dns, Purpose, Query};
use crate::session::{Address, Dial};
use crate::udp_stats::UdpCounters;

/// 不写 `mtu` 时内层包最大多大。
const DEFAULT_MTU: u16 = 1420;
/// 计时器多久推一次（boringtun 建议 100-250 毫秒）。
const TIMER_TICK: Duration = Duration::from_millis(250);
/// 外层 WireGuard 包比内层多多少字节（头 16 + 认证标签 16，再留点余量给握手包）。
const OVERHEAD: usize = 32;
/// 每个 UDP 通道最多排几个还没取走的回包，满了丢。排着的包还占 `udp-buffer` 预算（[`Shared::deliver_udp`]），
/// 所有通道加起来有界；不排得更深：预算是所有通道共用的，一个卡住的通道排得越多，别的通道越容易拿不到预算。
const CHANNEL_QUEUE: usize = 64;
/// 内层 UDP 用的本地端口范围。
const PORTS: Range<u16> = 32768..61000;
/// 同时在途的 ping 最多几个（整个端点）。
const MAX_ECHO: usize = 4096;
/// 每秒处理多少个握手包后开始要求 cookie（同 boringtun device）。
const HANDSHAKE_RATE_LIMIT: u64 = 100;
/// 用户态 TCP 的收发缓冲最大是 `limits.relay-buffer` 的几倍。relay-buffer 是一条 TCP 转发每个方向的缓冲上限，
/// 按机器的内存定（桌面 64 KiB，受限环境 16 KiB）；用户态 TCP 的收发缓冲是同一条连接在隧道这一侧的缓冲，
/// 相当于系统 TCP 的 socket 缓冲，就是它的窗口：单条连接的吞吐不超过 窗口 / RTT，要比转发缓冲大得多。
const TCP_BUFFER_PER_RELAY: usize = 16;
/// 用户态 TCP 的收发缓冲最大多大（relay-buffer 写到 1 MiB 时也不再往上）。
const MAX_TCP_BUFFER: usize = 4 << 20;
/// 用户态 TCP 在关的连接最多几条，至少这么多（`tcp-connections` 写得很小时）。
const MIN_TCP_CLOSING: usize = 16;
/// 外层 socket 的收、发缓冲（内核里的）。所有内层流共用这一个 socket：对端一次能发出所有内层 TCP 窗口加起来那么多，
/// 收包任务一时没跟上（被别的任务占着、机器忙）时由内核先接住，不在内核里整批丢掉（丢了要等内层 TCP 重传，
/// 超时重传最少 1 秒）。系统默认太小：macOS 收约 768 KiB、发 9 KiB，Linux 约 208 KiB（Linux 上还受 `rmem_max`、
/// `wmem_max` 限制，设不到这么大就是系统的上限）。桌面按 2.5 Gbit/s 留十几毫秒；手机上内核缓冲不算进扩展进程的内存，
/// 按 1 Gbit/s 留十几毫秒的收包、发包少一些（发出的包由自己的驱动、拥塞控制控制节奏）。
const OUTER_RECV_BUFFER: usize = if cfg!(desktop) { 4 << 20 } else { 2 << 20 };
const OUTER_SEND_BUFFER: usize = if cfg!(desktop) { 4 << 20 } else { 1 << 20 };

/// 一个 WireGuard 端点，见模块说明。出站节点 `Kind::WireGuard` 持有它。
pub struct WireGuard {
    tag: String,
    dialer: Dialer,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    mtu: usize,
    private: StaticSecret,
    peers: Vec<PeerSpec>,
    /// 正在运行的（socket、会话、任务），没有就是还没用过或者换网后丢掉了。
    running: Mutex<Option<Arc<Running>>>,
    /// 同时只有一个调用方在启动。
    starting: tokio::sync::Mutex<()>,
    /// 每次 stop 加一：启动期间被 stop 了（换网），启动的结果属于旧网络，不能装上。
    generation: AtomicU64,
    /// 停止了（内核停止）：不再启动。
    closed: AtomicBool,
    /// 内层包的去处，跨运行保留。UDP 通道在 stop 时关掉（映射跟着结束，下一个包重新建、重新准备）。
    shared: Arc<Shared>,
    /// 进程里唯一的编号：多个端点共用一个 TUN 时区分直通的回包。
    id: u64,
    /// 外层监听的端口（对端能主动握手）。
    listen_port: Option<u16>,
    /// 允许对端主动新建的 flow（wgaccept.rs）。
    accept: Vec<crate::config::AcceptConfig>,
    /// 配置里的 `detour`，和它绑定的出站（同 [`Node`](super::Node) 的，建完所有出站后绑定）。
    detour: Option<String>,
    detour_target: OnceLock<WeakOutbound>,
    /// 这次运行（正在跑的，或者下一次要启动的）走的 detour 路径：第一次选路时定下，运行结束（换网、停止、外层断了）、
    /// 启动失败时清掉；定下了却一直没启动的过 [`PLAN_TTL`] 作废。业务的 `pick`、启动、连接表、回环检查看到的都是它。
    plan: Mutex<Option<Plan>>,
    next_plan: AtomicU64,
    /// `limits.udp-buffer`：经 detour 时外层的每个包按它复制。
    budget: Budget,
    /// 用户态 TCP 每条连接的收发缓冲最大多大，见 [`tcp_buffer`](Self::tcp_buffer)。
    tcp_buffer: usize,
    /// 用户态 TCP 在关的连接最多几条，见 [`tcp_closing`](Self::tcp_closing)。
    tcp_closing: usize,
}

/// 端点编号的计数。
static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct PeerSpec {
    /// 不写时只等对端连过来（要 `listen-port`）。
    server: Option<Server>,
    public: PublicKey,
    psk: Option<[u8; 32]>,
    keepalive: Option<u16>,
    allowed: Vec<IpNet>,
}

/// 一次运行：外层 socket、各对端的会话、收包和计时器任务。
struct Running {
    outer: Outer,
    counters: Arc<UdpCounters>,
    /// 外层经过的 detour 路径（[`Picked::path`]），没写 detour 是空的。业务按它核对自己选出的路径。
    path: Vec<String>,
    peers: Vec<Peer>,
    /// 对端公钥 → 下标：对端主动握手时认人（不挨个试）。
    by_key: HashMap<[u8; 32], usize>,
    /// 本端密钥（认对端主动握手里的公钥用）。
    private: StaticSecret,
    public: PublicKey,
    /// 所有握手包先过它（MAC1；负载高时验 MAC2、回 cookie），整个运行共用一个，计时器每秒清零。
    /// 各对端的 `Tunn` 共用另一个永不算负载的，只为让它内部的第二次校验只验 MAC1、不再计数。
    limiter: Arc<RateLimiter>,
    /// 内层包最大多大（补齐长度时不超过它）。
    mtu: usize,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// 收包出了致命错误：下一次用时重新启动。
    dead: AtomicBool,
    /// 非 TUN 来源的 TCP 用的用户态协议栈（wgstack.rs），第一次用时才建，随这次运行一起结束。
    stack: Mutex<Option<Arc<Stack>>>,
}

/// 一次运行（[`WireGuard::prepare_for`] 核对过路径的那一次）。已经选定在这次运行上的数据路径（TUN 直通的连接、
/// 用户态协议栈、UDP 通道）都经它发包：运行结束（换网、停止、外层断了）以后发不出去，不会悄悄发进之后新启动的运行
/// （那次运行的 detour 路径可能不一样，连接表、回环检查都没按它判断过）。只拿弱引用，不让结束的运行一直占着 socket。
#[derive(Clone)]
pub struct Run(Weak<Running>);

impl Run {
    /// 经这次运行发一个内层 IP 包（已经是本端地址发出的）。运行已经结束时返回错误。
    pub fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        self.running()?.send_ip(packet)
    }

    /// 这次运行还在。
    pub fn is_alive(&self) -> bool {
        self.running().is_ok()
    }

    /// 一次已经结束的运行（测试里不起端点用协议栈）。
    #[cfg(test)]
    pub(crate) fn ended() -> Run {
        Run(Weak::new())
    }

    fn running(&self) -> io::Result<Arc<Running>> {
        self.0
            .upgrade()
            .filter(|r| !r.dead.load(Ordering::Relaxed))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "WireGuard 的这次运行已经结束（换网、停止或者外层断了）",
                )
            })
    }
}

/// 定下的 detour 路径（[`WireGuard::detour_path`]）。
struct Plan {
    /// 清掉时核对：启动失败只清自己用的那份，不清换网后别人新定的。
    id: u64,
    picked: Box<Picked>,
    at: Instant,
}

/// 定下了路径却一直没启动（比如那次操作被回环检查拒绝、被取消）：过了这么久重新选，不一直钉在一条路径上。
/// 比启动的时限长：启动期间定下的路径不会过期。
const PLAN_TTL: Duration = Duration::from_secs(15);
/// 启动一次运行（解析对端、经 detour 建外层）的时限：卡住时不能一直占着启动锁。
const START_TIMEOUT: Duration = Duration::from_secs(10);

/// 外层的发送端：本机 socket，或者经 detour 的报文通道。
enum Outer {
    /// `dual_stack`：IPv6 的双栈 socket，发往 IPv4 要写成映射地址。
    Udp {
        socket: Arc<UdpSocket>,
        dual_stack: bool,
    },
    Channel(Mutex<OuterSend>),
}

/// 外层的接收端，归收包任务。
enum Inbox {
    Udp(Arc<UdpSocket>),
    Channel(OuterRecv),
}

struct Peer {
    /// 会话。只在加解密、推计时器时拿着，发包（系统调用）的时候不拿：加密进线程自己的缓冲（[`SEAL`]）再发。
    session: Mutex<Tunn>,
    /// 对端的外层地址：启动时解析好的，认证通过的包从别的地址来时跟过去（对端换了网络）。
    /// 没写 `server` 的对端连过来之前是 None。
    addr: Mutex<Option<SocketAddr>>,
    allowed: Vec<IpNet>,
}

impl Peer {
    fn addr(&self) -> io::Result<SocketAddr> {
        self.addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "对端还没连过来"))
    }

    fn set_addr(&self, addr: SocketAddr) {
        *self.addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(addr);
    }
}

thread_local! {
    /// 加密用的缓冲，每个线程一份：在对端会话的锁里补零、加密进来，放了锁再发。用时整个取出来、用完放回去：
    /// 外层经另一个 WireGuard 端点 detour 时发送会嵌套，嵌套的那一层拿到的是空的，自己分配。
    static SEAL: std::cell::RefCell<Seal> = std::cell::RefCell::default();
}

/// 见 [`SEAL`]。
#[derive(Default)]
struct Seal {
    /// 补零后的明文（短包补到 16 字节的倍数）。
    pad: Vec<u8>,
    /// 加密后的外层包。
    out: Vec<u8>,
}

/// TUN 直通的 TCP 回包交给谁（inbound/tun/through.rs）：TUN 的收包循环。消息是（端点编号，本地端口，内层包）。
pub type TcpReturn = mpsc::Sender<(u64, u16, Vec<u8>)>;

/// UDP 通道收包的一端。
type UdpInbox = mpsc::Sender<Inbound>;

/// UDP 通道里排着的一个回包，带着它占的 `udp-buffer` 预算，取走时还回去。
struct Inbound {
    from: SocketAddr,
    data: Vec<u8>,
    _budget: dial::Permit,
}

/// 内层包的去处。
struct Shared {
    /// 端点编号，见 [`TcpReturn`]。
    id: u64,
    /// `limits.udp-buffer`：UDP 通道里排着的回包按它占预算。
    budget: Budget,
    /// UDP：本地端口 → 通道。
    udp: Mutex<HashMap<u16, UdpInbox>>,
    next_port: Mutex<u16>,
    /// TCP（TUN 的包级直通、用户态栈）：本地端口 →（交给谁，远端）。不是这个远端发来的不交；
    /// 远端是 None 的是在监听的端口（对端主动连过来，wgaccept.rs），谁发来的都交。
    tcp: Mutex<HashMap<u16, (TcpReturn, Option<SocketAddr>)>>,
    /// 发给本端、没有去处的包（对端主动新建的 flow）交给这里（wgaccept.rs），没有就丢。
    inbound: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    next_tcp_port: Mutex<u16>,
    echo: Mutex<EchoTable>,
}

/// 在途的 ping：线上的 Echo ID 由这里分（端点里唯一），占到期限。
#[derive(Default)]
struct EchoTable {
    by_id: HashMap<u16, EchoSlot>,
    order: VecDeque<(u16, Instant, u64)>,
    next_id: u16,
    next_epoch: u64,
}

struct EchoSlot {
    epoch: u64,
    dst: IpAddr,
    reply: Option<EchoReplyTo>,
}

impl WireGuard {
    pub fn new(
        config: &WireGuardConfig,
        dns: &Dns,
        dialer: &Dialer,
        limits: &LimitsConfig,
        budget: &Budget,
    ) -> anyhow::Result<Self> {
        if config.detour.is_some() && config.listen_port.is_some() {
            // 经 detour 时外层是下一跳的报文通道，本机没有可以让对端连过来的端口
            bail!("detour 和 listen-port 不能同时写");
        }
        let mut local_v4 = None;
        let mut local_v6 = None;
        for net in &config.address {
            match net.addr() {
                IpAddr::V4(ip) if local_v4.is_none() => local_v4 = Some(ip),
                IpAddr::V6(ip) if local_v6.is_none() => local_v6 = Some(ip),
                _ => bail!("address 里 IPv4、IPv6 各最多一个"),
            }
        }
        if local_v4.is_none() && local_v6.is_none() {
            bail!("address 至少要有一个");
        }
        let mtu = config.mtu.unwrap_or(DEFAULT_MTU);
        if mtu < 1280 {
            bail!("mtu 最小 1280");
        }
        // 加密后要放进一个 UDP 报文（IPv4 的 UDP 载荷最多 65507 字节）
        if usize::from(mtu) > 65507 - OVERHEAD {
            bail!("mtu 最大 {}", 65507 - OVERHEAD);
        }
        let private = StaticSecret::from(key(config.private_key.expose()).context("private-key")?);
        if config.peers.is_empty() {
            bail!("peers 至少要有一个");
        }
        let mut peers = Vec::new();
        let mut prefixes: HashMap<IpNet, usize> = HashMap::new();
        for (i, p) in config.peers.iter().enumerate() {
            if p.allowed_ips.is_empty() {
                bail!("peers[{i}] 的 allowed-ips 至少要有一个");
            }
            for net in &p.allowed_ips {
                if let Some(other) = prefixes.insert(net.trunc(), i) {
                    bail!("peers[{other}] 和 peers[{i}] 的 allowed-ips 都有 {net}");
                }
            }
            if let Some(other) = config.peers[..i]
                .iter()
                .position(|o| o.public_key.trim() == p.public_key.trim())
            {
                // 对端主动握手时按公钥认人：两个一样的，第二个的流量会被当成第一个的、按它的 allowed-ips 丢掉
                bail!("peers[{other}] 和 peers[{i}] 的 public-key 一样");
            }
            let keepalive = p
                .keepalive
                .map(|d| u16::try_from(d.as_secs()).context("keepalive 太长"))
                .transpose()?;
            if p.server.is_none() && config.listen_port.is_none() {
                bail!("peers[{i}] 没写 server：只等对端连过来时端点要写 listen-port");
            }
            peers.push(PeerSpec {
                server: p
                    .server
                    .as_deref()
                    .map(|server| {
                        Server::new(
                            server,
                            config.server_resolver.as_deref(),
                            &config.tag,
                            dns,
                            dialer,
                        )
                    })
                    .transpose()
                    .with_context(|| format!("peers[{i}]"))?,
                public: PublicKey::from(
                    key(&p.public_key).with_context(|| format!("peers[{i}] 的 public-key"))?,
                ),
                psk: p
                    .pre_shared_key
                    .as_ref()
                    .map(|k| key(k.expose()))
                    .transpose()
                    .with_context(|| format!("peers[{i}] 的 pre-shared-key"))?,
                keepalive,
                allowed: p.allowed_ips.iter().map(IpNet::trunc).collect(),
            });
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        Ok(WireGuard {
            tag: config.tag.clone(),
            dialer: dialer.clone(),
            local_v4,
            local_v6,
            mtu: mtu.into(),
            private,
            peers,
            running: Mutex::new(None),
            starting: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            shared: Arc::new(Shared {
                id,
                budget: budget.clone(),
                udp: Mutex::default(),
                next_port: Mutex::default(),
                tcp: Mutex::default(),
                inbound: Mutex::default(),
                next_tcp_port: Mutex::default(),
                echo: Mutex::default(),
            }),
            id,
            listen_port: config.listen_port,
            accept: config
                .accept
                .iter()
                .map(|a| crate::config::AcceptConfig {
                    network: a.network.clone(),
                    port: a.port.clone(),
                    source: a.source.clone(),
                })
                .collect(),
            detour: config.detour.clone(),
            detour_target: OnceLock::new(),
            plan: Mutex::new(None),
            next_plan: AtomicU64::new(1),
            budget: budget.clone(),
            tcp_buffer: (limits.relay_buffer * TCP_BUFFER_PER_RELAY).min(MAX_TCP_BUFFER),
            tcp_closing: (limits.tcp_connections / 4).max(MIN_TCP_CLOSING),
        })
    }

    /// 绑定 detour 指向的出站（同 [`Node::bind_detour`](super::Node::bind_detour)）。
    pub fn bind_detour(&self, target: &super::Outbound) {
        let _ = self.detour_target.set(target.downgrade());
    }

    /// 外层经过的 detour 路径（`Node::detour_path` 对端点调用它）：这次运行已经定下的就是它；还没定时现在选，
    /// `peek` 只读地选、不定下（健康检查不替业务做决定，真的启动时再选）。没写 detour 是 None。
    /// 定下的路径在运行结束时清掉（[`stop`](Self::stop)、外层断了），下一次运行重新选：detour 是分组时，
    /// 切换只影响下一次运行，不打断这次运行上所有的流。
    pub fn detour_path(&self, peek: bool) -> io::Result<Option<Box<Picked>>> {
        Ok(self.plan(peek)?.map(|(_, picked)| picked))
    }

    /// 同 [`detour_path`](Self::detour_path)，带上定下的编号（只读地选的是 0）。
    fn plan(&self, peek: bool) -> io::Result<Option<(u64, Box<Picked>)>> {
        let Some(tag) = &self.detour else {
            return Ok(None);
        };
        // 先看有没有在跑（不和 plan 的锁嵌套：invalidate 是先 running 后 plan）
        let running = self.current().is_some();
        let mut plan = self.plan.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = &*plan
            && (running || p.at.elapsed() < PLAN_TTL)
        {
            return Ok(Some((p.id, p.picked.clone())));
        }
        let target = self
            .detour_target
            .get()
            .and_then(WeakOutbound::upgrade)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    format!("端点 {} 的 detour `{tag}` 不可用", self.tag),
                )
            })?;
        let picked = Box::new(if peek { target.peek()? } else { target.pick()? });
        if peek {
            return Ok(Some((0, picked)));
        }
        let id = self.next_plan.fetch_add(1, Ordering::Relaxed);
        *plan = Some(Plan {
            id,
            picked: picked.clone(),
            at: Instant::now(),
        });
        Ok(Some((id, picked)))
    }

    /// 准备好收发，并核对这次运行走的就是 `via`（业务操作选出的路径，连接表、回环检查按它判断过）：
    /// 选路之后运行可能作废、重新选了别的路径（外层断了、换网），这时放弃这次操作，不走一条没检查过的路径。
    /// 返回核对过的这次运行：这次操作的包都经它发（[`Run`]）。
    pub async fn prepare_for(self: &Arc<Self>, via: Via<'_>, dns: &Dns) -> io::Result<Run> {
        self.prepare(dns).await?;
        let want = match via {
            Via::Local => Vec::new(),
            Via::Detour(picked) => picked.path(),
        };
        match self.current() {
            Some(running) if running.path == want => Ok(Run(Arc::downgrade(&running))),
            Some(_) => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("WireGuard {} 的 detour 刚换了路径，放弃这次连接", self.tag),
            )),
            None => Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("WireGuard {} 刚停止运行", self.tag),
            )),
        }
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// 内层包最大多大。
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// 用户态 TCP（wgstack.rs）每条连接的收发缓冲最大多大：`limits.relay-buffer` 的 [`TCP_BUFFER_PER_RELAY`] 倍，
    /// 不超过 [`MAX_TCP_BUFFER`]（桌面 1 MiB，受限环境 256 KiB）。实际给多大还看栈里有多少连接。
    pub fn tcp_buffer(&self) -> usize {
        self.tcp_buffer
    }

    /// 用户态 TCP 在关的连接（已经 drop、还在等对端关完）最多几条：`limits.tcp-connections` 的四分之一，
    /// 至少 [`MIN_TCP_CLOSING`]（桌面 256，受限环境 48）。它们不再占 TCP 名额，但还占着收发缓冲，
    /// 要另有硬上限，满了最早的那条直接删掉。每个用户态栈（每次运行一个）各算一份，几个端点不共用
    /// （docs/design/endpoint.md 第 5 节的「最坏内存」）。
    pub fn tcp_closing(&self) -> usize {
        self.tcp_closing
    }

    /// 本端发往 `dst` 那种 IP 时用的内层源地址。没有这种地址时是 None（发不了）。
    pub fn local_for(&self, dst: IpAddr) -> Option<IpAddr> {
        match dst {
            IpAddr::V4(_) => self.local_v4.map(IpAddr::V4),
            IpAddr::V6(_) => self.local_v6.map(IpAddr::V6),
        }
    }

    /// 解析对端域名时要问的 DNS 服务器（检查 DNS 拨号依赖成环用）。
    pub fn dns_deps(&self) -> Vec<DnsDep> {
        self.peers
            .iter()
            .filter_map(|p| p.server.as_ref()?.dns_dep())
            .collect()
    }

    /// 准备好收发：还没启动（或者换网后丢掉了、出错了）就启动——建 socket、解析对端地址、起任务。
    pub async fn prepare(self: &Arc<Self>, dns: &Dns) -> io::Result<()> {
        if self.current().is_some() {
            return Ok(());
        }
        let _starting = self.starting.lock().await;
        if self.current().is_some() {
            return Ok(());
        }
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "内核在停止"));
        }
        // 坏了的那次运行（外层断了、收包出错）：和换网一样整个作废（增代、关掉 UDP 通道），收包任务可能还没来得及做
        let old = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(old) = old {
            drop(self.invalidate(Some(&old)));
        }
        let generation = self.generation.load(Ordering::Relaxed);
        // 超时被取消时不知道定下的是哪份路径：按 0（不清）；它没启动起来，过 PLAN_TTL 自然作废
        let started = tokio::time::timeout(START_TIMEOUT, self.start(dns))
            .await
            .unwrap_or_else(|_| {
                Err((
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("WireGuard {} 启动超时", self.tag),
                    ),
                    None,
                ))
            });
        let running = match started {
            Ok((running, _)) => running,
            Err((e, plan)) => {
                // 没启动起来：这次选的 detour 路径不留着（比如它连不上，分组下一次可以选别的）。只清自己用的那份
                let mut slot = self.plan.lock().unwrap_or_else(|e| e.into_inner());
                if plan.is_some() && slot.as_ref().map(|p| p.id) == plan {
                    *slot = None;
                }
                return Err(e);
            }
        };
        let mut slot = self.running.lock().unwrap_or_else(|e| e.into_inner());
        // 启动期间换网 / 停止了：这次运行属于旧网络，不要。外层在发布之前就断了（收包任务的作废找不到它）：也不要
        if self.generation.load(Ordering::Relaxed) != generation
            || self.closed.load(Ordering::Relaxed)
            || running.dead.load(Ordering::Relaxed)
        {
            drop(slot);
            running.abort();
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "启动期间网络变了，或者外层断了",
            ));
        }
        *slot = Some(running);
        Ok(())
    }

    /// 正在运行的，没坏的。
    fn current(&self) -> Option<Arc<Running>> {
        let running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        running
            .as_ref()
            .filter(|r| !r.dead.load(Ordering::Relaxed))
            .cloned()
    }

    /// 启动一次运行。返回（或者失败时带上）用的 detour 路径定下的编号，见 [`Plan`]。
    #[allow(clippy::type_complexity)]
    async fn start(
        self: &Arc<Self>,
        dns: &Dns,
    ) -> Result<(Arc<Running>, Option<u64>), (io::Error, Option<u64>)> {
        let plan = self.plan(false).map_err(|e| (e, None))?;
        let id = plan.as_ref().map(|(id, _)| *id);
        let path = plan.map(|(_, picked)| picked);
        self.start_on(path, dns)
            .await
            .map(|running| (running, id))
            .map_err(|e| (e, id))
    }

    async fn start_on(
        self: &Arc<Self>,
        path: Option<Box<Picked>>,
        dns: &Dns,
    ) -> io::Result<Arc<Running>> {
        // 对端的地址先解析好：经 detour 时建通道要第一个对端的地址
        let mut addrs = Vec::with_capacity(self.peers.len());
        for spec in &self.peers {
            addrs.push(match &spec.server {
                Some(server) => Some(server.resolve(dns).await?),
                None => None,
            });
        }
        let (outer, inbox) = match path.as_deref().and_then(|p| outer_path(Via::Detour(p))) {
            Some(picked) => {
                // 构造时检查过：写了 detour 时没有 listen-port，每个对端都有 server
                let first = addrs.iter().flatten().next().copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "没有写了 server 的对端")
                })?;
                let packet = packet_picked(picked, None, first, dns, &self.budget)
                    .await
                    .map_err(|e| {
                        io::Error::new(e.kind(), format!("WireGuard {} 经 {picked}: {e}", self.tag))
                    })?;
                let (send, recv) = dial::outer(packet, self.budget.clone());
                (Outer::Channel(Mutex::new(send)), Inbox::Channel(recv))
            }
            None => {
                let (socket, dual_stack) = match self.listen_port {
                    Some(port) => {
                        // 刚停掉的上一次运行：被取消的收包任务可能还没退出、还拿着这个端口，等一下再试
                        let mut tries = 0;
                        loop {
                            match listen(&self.dialer, port) {
                                Err(e) if e.kind() == io::ErrorKind::AddrInUse && tries < 10 => {
                                    tries += 1;
                                    tokio::time::sleep(Duration::from_millis(50)).await;
                                }
                                other => break other?,
                            }
                        }
                    }
                    None => self.dialer.udp_unconnected(None).await?,
                };
                size_outer_buffers(&socket);
                let socket = Arc::new(socket);
                let inbox = Inbox::Udp(socket.clone());
                (Outer::Udp { socket, dual_stack }, inbox)
            }
        };
        let public = PublicKey::from(&self.private);
        let limiter = Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT));
        let inner_limiter = Arc::new(RateLimiter::new(&public, u64::MAX));
        let mut peers = Vec::with_capacity(self.peers.len());
        let mut by_key = HashMap::new();
        for ((index, spec), addr) in self.peers.iter().enumerate().zip(addrs) {
            let tunn = Tunn::new(
                self.private.clone(),
                spec.public,
                spec.psk,
                spec.keepalive,
                index as u32,
                Some(inner_limiter.clone()),
            );
            by_key.insert(*spec.public.as_bytes(), index);
            peers.push(Peer {
                session: Mutex::new(tunn),
                addr: Mutex::new(addr),
                allowed: spec.allowed.clone(),
            });
        }
        let running = Arc::new(Running {
            outer,
            counters: self.budget.counters.clone(),
            path: path.as_deref().map(Picked::path).unwrap_or_default(),
            peers,
            by_key,
            private: self.private.clone(),
            public,
            limiter,
            mtu: self.mtu,
            tasks: Mutex::default(),
            dead: AtomicBool::new(false),
            stack: Mutex::new(None),
        });
        let receive = tokio::spawn(receive(
            running.clone(),
            inbox,
            Arc::downgrade(self),
            self.shared.clone(),
            self.local_v4,
            self.local_v6,
            self.mtu,
        ));
        let timers = tokio::spawn(timers(running.clone()));
        *running.tasks.lock().unwrap() = vec![receive, timers];
        tracing::info!(
            "WireGuard {} 启动，{} 个对端{}",
            self.tag,
            running.peers.len(),
            match &path {
                Some(picked) => format!("，外层经 {picked}"),
                None => String::new(),
            }
        );
        Ok(running)
    }

    /// 发一个内层 IP 包（已经是本端地址发出的）。没在运行时返回错误（调用方之前应当 [`prepare`](Self::prepare) 过）。
    pub fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        let running = self.current().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                format!("WireGuard {} 没在运行", self.tag),
            )
        })?;
        running.send_ip(packet)
    }

    /// 端点能不能发往 `ip`：本端有这种 IP 的地址，而且有对端承载它。
    fn routable(&self, ip: IpAddr) -> bool {
        self.local_for(ip).is_some()
            && self
                .peers
                .iter()
                .any(|p| p.allowed.iter().any(|net| net.contains(&ip)))
    }

    /// 发往 `dst`（IP 或者域名）要发往哪个 IP：域名按分流表解析（purpose=dial，"哪个出站在问"是这个端点）。
    /// 只要端点发得出去的（[`routable`](Self::routable)）；`v6` 是 Some 时只要那一种。
    pub async fn resolve_target(
        &self,
        dial: Dial<'_>,
        dns: &Dns,
        v6: Option<bool>,
    ) -> io::Result<IpAddr> {
        let usable = |ip: &IpAddr| v6.is_none_or(|v6| ip.is_ipv6() == v6) && self.routable(*ip);
        let no_route = |what: &dyn std::fmt::Display| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                format!(
                    "WireGuard {} 发不了 {what}（没有这种地址或者没有对端承载）",
                    self.tag
                ),
            )
        };
        let domain = match dial.dst {
            Address::Ip(addr) if usable(&addr.ip()) => return Ok(addr.ip()),
            Address::Ip(addr) => return Err(no_route(&addr.ip())),
            Address::Domain(domain, _) => domain,
        };
        let query = Query {
            domain,
            inbound: dial.inbound,
            purpose: Purpose::Dial(&self.tag),
            qtype: None,
        };
        let server = dns.pick(&query).clone();
        let (resolved, late) = dns.lookup(&server, domain).await?;
        if let Some(ip) = resolved.ips.iter().copied().find(usable) {
            return Ok(ip);
        }
        if let Some(late) = late
            && let Some(ip) = late.await.into_iter().find(usable)
        {
            return Ok(ip);
        }
        Err(no_route(domain))
    }

    /// 同 [`resolve_target`](Self::resolve_target)，只要 `v6` 那种（ping、TCP 直通的目标要和客户端连的同一种）。
    pub async fn echo_target(&self, dial: Dial<'_>, dns: &Dns, v6: bool) -> io::Result<IpAddr> {
        self.resolve_target(dial, dns, Some(v6)).await
    }

    /// 在隧道里建一条 TCP 连接（非 TUN 来源：socks、direct 入站、DNS、健康检查），用用户态协议栈。
    pub async fn connect_tcp(
        self: &Arc<Self>,
        via: Via<'_>,
        dial: Dial<'_>,
        dns: &Dns,
    ) -> io::Result<WgStream> {
        let ip = self.resolve_target(dial, dns, None).await?;
        let run = self.prepare_for(via, dns).await?;
        let stack = self.stack_of(&run.running()?)?;
        // 隧道已经准备好，这时连不上（被拒、超时）是目标的问题：经它 detour 时可以换下一个地址
        stack
            .connect(self, SocketAddr::new(ip, dial.dst.port()))
            .await
            .map_err(super::server::mark_target)
    }

    /// 现在这次运行的用户态协议栈，没有就建一个（驱动任务随这次运行结束）。
    pub fn stack(self: &Arc<Self>) -> io::Result<Arc<Stack>> {
        let running = self.current().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                format!("WireGuard {} 没在运行", self.tag),
            )
        })?;
        self.stack_of(&running)
    }

    /// `running` 这次运行的用户态协议栈，没有就建一个：协议栈的包只经这次运行发。
    fn stack_of(self: &Arc<Self>, running: &Arc<Running>) -> io::Result<Arc<Stack>> {
        let mut slot = running.stack.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stack) = &*slot {
            return Ok(stack.clone());
        }
        let (stack, driver) = Stack::start(self, Run(Arc::downgrade(running)));
        running
            .tasks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(driver);
        // 刚才这次运行被停掉了（abort 已经取走了任务）：驱动没人取消，自己取消
        if running.dead.load(Ordering::Relaxed) {
            for task in running.abort() {
                task.abort();
            }
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("WireGuard {} 停了", self.tag),
            ));
        }
        *slot = Some(stack.clone());
        Ok(stack)
    }

    /// 正在运行（没坏）。
    pub fn is_running(&self) -> bool {
        self.current().is_some()
    }

    /// 建一个 UDP 报文通道：分一个本地端口，内层包自己构造。
    pub async fn connect_packet(self: &Arc<Self>, via: Via<'_>, dns: &Dns) -> io::Result<Packet> {
        let run = self.prepare_for(via, dns).await?;
        let (tx, rx) = mpsc::channel(CHANNEL_QUEUE);
        let weak = tx.downgrade();
        let port = {
            let mut udp = self.shared.udp.lock().unwrap_or_else(|e| e.into_inner());
            // 准备好之后又停了（换网）：停止清表、标记运行结束都在这把锁下，这里登记的就没人清了，通道永远不会关
            if !run.is_alive() {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "准备期间网络变了",
                ));
            }
            let mut next = self
                .shared
                .next_port
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut port = None;
            for _ in 0..PORTS.len() {
                let candidate = if PORTS.contains(&*next) {
                    *next
                } else {
                    PORTS.start
                };
                *next = candidate + 1;
                if !udp.contains_key(&candidate) {
                    port = Some(candidate);
                    break;
                }
            }
            let port = port.ok_or_else(|| would_block("WireGuard 的本地 UDP 端口用完了"))?;
            udp.insert(port, tx);
            port
        };
        let owner = Arc::new(PortOwner {
            wg: self.clone(),
            port,
            tx: weak,
        });
        Ok((
            Box::new(UdpSend {
                wg: self.clone(),
                port,
                run,
                _owner: owner.clone(),
            }),
            Box::new(UdpRecv {
                rx,
                next: None,
                _owner: owner,
            }),
        ))
    }

    /// 端点编号，见 [`TcpReturn`]。
    pub fn id(&self) -> u64 {
        self.id
    }

    /// TUN 直通一条到 `remote` 的 TCP 连接：分一个本地端口，`remote` 发来的回包（整个内层 IP 包）交给 `back`。
    pub fn open_tcp(&self, back: TcpReturn, remote: SocketAddr) -> io::Result<u16> {
        let mut tcp = self.shared.tcp.lock().unwrap_or_else(|e| e.into_inner());
        let mut next = self
            .shared
            .next_tcp_port
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for _ in 0..PORTS.len() {
            let candidate = if PORTS.contains(&*next) {
                *next
            } else {
                PORTS.start
            };
            *next = candidate + 1;
            // 接收端已经没了的（旧的协议栈、TUN 入站留下的）当空位
            if tcp.get(&candidate).is_none_or(|(old, _)| old.is_closed()) {
                tcp.insert(candidate, (back, Some(remote)));
                return Ok(candidate);
            }
        }
        Err(would_block("WireGuard 的本地 TCP 端口用完了"))
    }

    /// 监听一个本地 TCP 端口（对端主动连过来，wgaccept.rs）：谁发来的包都交给 `back`。端口被占着时返回 false。
    pub fn listen_tcp(&self, port: u16, back: TcpReturn) -> bool {
        let mut tcp = self.shared.tcp.lock().unwrap_or_else(|e| e.into_inner());
        match tcp.entry(port) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert((back, None));
                true
            }
            // 旧的协议栈（换网前）留下的：接收端已经没了，当空位
            std::collections::hash_map::Entry::Occupied(mut slot) if slot.get().0.is_closed() => {
                slot.insert((back, None));
                true
            }
            std::collections::hash_map::Entry::Occupied(_) => false,
        }
    }

    /// 本地端口 `port` 还登记着 TCP 的去处。
    #[cfg(test)]
    pub(crate) fn tcp_registered(&self, port: u16) -> bool {
        self.shared
            .tcp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&port)
    }

    /// 对端主动新建的 flow 交给 `inbound`。
    pub fn set_inbound(&self, inbound: mpsc::Sender<Vec<u8>>) {
        *self
            .shared
            .inbound
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(inbound);
    }

    /// 准入规则。
    pub fn accept_rules(&self) -> &[crate::config::AcceptConfig] {
        &self.accept
    }

    /// 写了外层监听端口或准入规则：要一开始就运行（不等出站用到它）。
    pub fn wants_inbound(&self) -> bool {
        self.listen_port.is_some() || !self.accept.is_empty()
    }

    /// 直通的连接结束了，还回端口。`back` 是登记时给的：端口已经被别人重新登记了（旧的接收端没了之后）就不动。
    pub fn close_tcp(&self, port: u16, back: &TcpReturn) {
        let mut tcp = self.shared.tcp.lock().unwrap_or_else(|e| e.into_inner());
        if tcp
            .get(&port)
            .is_some_and(|(owner, _)| owner.same_channel(back))
        {
            tcp.remove(&port);
        }
    }

    /// 网络变了 / 停止：丢掉这次运行（socket、会话、任务），返回被取消的任务。UDP 通道一起关掉：
    /// 用它们的映射结束，客户端的下一个包重新建通道、重新准备（按新网络握手）。
    fn stop(&self) -> Vec<JoinHandle<()>> {
        self.invalidate(None)
    }

    /// 丢掉这次运行（`only`：只在现在的运行还是它时）。增代、清 UDP 表、摘下运行、清掉定下的 detour 路径在同一个临界区
    /// （先 udp 表再 running，和登记、发送的加锁顺序一致）：登记通道的看到旧代次就不会登记进清过的表，
    /// 发送的看不到摘下了一半的状态。
    fn invalidate(&self, only: Option<&Arc<Running>>) -> Vec<JoinHandle<()>> {
        let running = {
            let mut udp = self.shared.udp.lock().unwrap_or_else(|e| e.into_inner());
            let mut slot = self.running.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(only) = only
                && !slot.as_ref().is_some_and(|r| Arc::ptr_eq(r, only))
            {
                return Vec::new();
            }
            self.generation.fetch_add(1, Ordering::Relaxed);
            udp.clear();
            *self.plan.lock().unwrap_or_else(|e| e.into_inner()) = None;
            let running = slot.take();
            if let Some(running) = &running {
                running.dead.store(true, Ordering::Relaxed);
            }
            running
        };
        running.map(|r| r.abort()).unwrap_or_default()
    }
}

impl Drop for WireGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

impl EchoBackend for WireGuard {
    fn send(&self, dst: IpAddr, data: &[u8], reply: EchoReplyTo) -> io::Result<()> {
        let src = self.local_for(dst).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("WireGuard {} 没有这种 IP 的地址", self.tag),
            )
        })?;
        let deadline = reply.deadline;
        let (id, epoch) = {
            let mut table = self.shared.echo.lock().unwrap_or_else(|e| e.into_inner());
            table.expire(Instant::now());
            if table.by_id.len() >= MAX_ECHO {
                return Err(would_block("在途的 ping 太多"));
            }
            let mut id = table.next_id;
            while table.by_id.contains_key(&id) {
                id = id.wrapping_add(1);
            }
            table.next_id = id.wrapping_add(1);
            let epoch = table.next_epoch;
            table.next_epoch += 1;
            table.by_id.insert(
                id,
                EchoSlot {
                    epoch,
                    dst,
                    reply: Some(reply),
                },
            );
            table.order.push_back((id, deadline, epoch));
            (id, epoch)
        };
        let echo = IcmpEchoHeader { id, seq: 0 };
        let mut packet = Vec::new();
        let built = match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => PacketBuilder::ipv4(s.octets(), d.octets(), 64)
                .icmpv4(Icmpv4Type::EchoRequest(echo))
                .write(&mut packet, data),
            (IpAddr::V6(s), IpAddr::V6(d)) => PacketBuilder::ipv6(s.octets(), d.octets(), 64)
                .icmpv6(Icmpv6Type::EchoRequest(echo))
                .write(&mut packet, data),
            _ => unreachable!("local_for 按 dst 的种类选的"),
        };
        let sent = built
            .map_err(|e| io::Error::other(e.to_string()))
            .and_then(|()| {
                if packet.len() > self.mtu {
                    return Err(would_block("ping 太大，超过 WireGuard 的 MTU"));
                }
                self.send_ip(&packet)
            });
        if sent.is_err() {
            let mut table = self.shared.echo.lock().unwrap_or_else(|e| e.into_inner());
            if table.by_id.get(&id).is_some_and(|s| s.epoch == epoch) {
                table.by_id.remove(&id);
            }
            if table
                .order
                .back()
                .is_some_and(|&(i, _, e)| i == id && e == epoch)
            {
                table.order.pop_back();
            }
        }
        sent
    }

    fn reset(&self) {
        self.stop();
    }

    fn shutdown(&self) -> Vec<JoinHandle<()>> {
        self.closed.store(true, Ordering::Relaxed);
        self.stop()
    }
}

impl EchoTable {
    fn expire(&mut self, now: Instant) {
        while let Some(&(id, deadline, epoch)) = self.order.front() {
            if deadline > now {
                break;
            }
            self.order.pop_front();
            if self.by_id.get(&id).is_some_and(|s| s.epoch == epoch) {
                self.by_id.remove(&id);
            }
        }
    }
}

impl Running {
    /// 停掉收包、计时器任务，返回它们。
    fn abort(&self) -> Vec<JoinHandle<()>> {
        self.dead.store(true, Ordering::Relaxed);
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for task in &tasks {
            task.abort();
        }
        tasks
    }

    /// 选对端（目标 IP 最长前缀），加密，发出去。
    fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        let dst = destination(packet)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "不是 IP 包"))?;
        let peer = self.owner(dst).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                format!("没有对端承载 {dst}"),
            )
        })?;
        let peer = &self.peers[peer];
        // 先看有没有地址：没写 server、还没连过来的对端，包不要排进会话（发不出去还报成功）
        let to = peer.addr()?;
        let mut seal = SEAL.take();
        let sent = self.seal_and_send(peer, packet, to, &mut seal);
        SEAL.set(seal);
        sent
    }

    /// 补零、加密进 `seal`，放了会话的锁再发出去。
    fn seal_and_send(
        &self,
        peer: &Peer,
        packet: &[u8],
        to: SocketAddr,
        seal: &mut Seal,
    ) -> io::Result<()> {
        let Seal { pad, out } = seal;
        // 明文补零到 16 字节的倍数（WireGuard 白皮书 5.4.6），不暴露内层包长。
        // 不超过 MTU；接收方按 IP 头里的长度截掉。超过 MTU 的（调用方该拦住的）原样发
        let n = packet.len();
        let padded = if n < self.mtu {
            n.div_ceil(16).saturating_mul(16).min(self.mtu)
        } else {
            n
        };
        let input: &[u8] = if padded > n {
            pad.clear();
            pad.extend_from_slice(packet);
            pad.resize(padded, 0);
            pad
        } else {
            packet
        };
        if out.len() < input.len() + OVERHEAD + 128 {
            out.resize(input.len() + OVERHEAD + 128, 0);
        }
        // 只在加密时拿着会话的锁（结果借用的是 out）：发出去的时候收包任务能接着解这个对端的包
        let sealed = peer
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .encapsulate(input, out);
        match sealed {
            TunnResult::WriteToNetwork(data) => self.send_outer(data, to),
            // 还在握手：包已经排进 Tunn 自己的队列，握手完成后发
            TunnResult::Done => Ok(()),
            TunnResult::Err(e) => Err(io::Error::other(format!("WireGuard 加密失败: {e:?}"))),
            TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => Ok(()),
        }
    }

    /// 在所有对端的 allowed-ips 里按最长前缀找 `ip` 的对端。
    fn owner(&self, ip: IpAddr) -> Option<usize> {
        self.peers
            .iter()
            .enumerate()
            .flat_map(|(i, p)| p.allowed.iter().map(move |net| (i, net)))
            .filter(|(_, net)| net.contains(&ip))
            .max_by_key(|(_, net)| net.prefix_len())
            .map(|(i, _)| i)
    }

    fn send_outer(&self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        let sent = self.try_send_outer(data, to);
        self.counters.outer_send(sent.is_ok());
        sent
    }

    fn try_send_outer(&self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        let (socket, dual_stack) = match &self.outer {
            Outer::Udp { socket, dual_stack } => (socket, *dual_stack),
            Outer::Channel(send) => {
                let sent = send
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .send(data, to);
                return match sent {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(would_block(
                        "WireGuard 的外层经 detour 发不出去（队列或缓冲满了）",
                    )),
                    other => other,
                };
            }
        };
        let to = match to.ip() {
            IpAddr::V4(ip) if dual_stack => {
                SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), to.port())
            }
            _ => to,
        };
        match dial::udp_send_now(socket, data, Some(to)) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                Err(would_block("WireGuard 的 socket 发送缓冲满了"))
            }
            other => other,
        }
    }
}

/// 收包任务：解密，把内层包分给它的去处。
async fn receive(
    running: Arc<Running>,
    mut inbox: Inbox,
    wg: Weak<WireGuard>,
    shared: Arc<Shared>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    mtu: usize,
) {
    let mut datagram = vec![0u8; dial::MAX_PACKET];
    let mut out = vec![0u8; dial::MAX_PACKET];
    let mut batch = 0;
    loop {
        // 报文通道一直有包时 recv 不会让出：收满一批让出一次，别的任务也有机会跑
        batch += 1;
        if batch == dial::READ_BATCH {
            batch = 0;
            tokio::task::yield_now().await;
        }
        let received = match &mut inbox {
            Inbox::Udp(socket) => match socket.recv_from(&mut datagram).await {
                Ok((n, from)) => Ok((0..n, from)),
                Err(e) if dial::udp_reset(&e) => continue,
                Err(e) => Err(e),
            },
            Inbox::Channel(recv) => recv.recv(&mut datagram).await,
        };
        let (range, from) = match received {
            Ok(received) => received,
            Err(e) => {
                // 外层坏了（detour 断开、socket 出错）：整次运行作废，UDP 通道一起关掉，下一次用时重新选路、重新握手
                tracing::debug!("WireGuard 收包失败: {e}");
                running.dead.store(true, Ordering::Relaxed);
                if let Some(wg) = wg.upgrade() {
                    // 会取消这个任务自己：放到最后，之后马上返回
                    drop(wg.invalidate(Some(&running)));
                }
                return;
            }
        };
        running.counters.outer_received.inc();
        // 双栈 socket 收到的 IPv4 是映射地址，换回来；原生 IPv6 保留整个地址（链路本地的 scope_id）
        let from = match from {
            SocketAddr::V6(v6) if let Some(v4) = v6.ip().to_ipv4_mapped() => {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            }
            other => other,
        };
        let datagram = &datagram[range];
        // 所有包先过共用的限速器：握手包验 MAC1，负载高时验 MAC2、没有就要求 cookie（回给完整的来源地址）
        let parsed = match running
            .limiter
            .verify_packet(Some(from.ip()), datagram, &mut out)
        {
            Ok(parsed) => parsed,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                let _ = running.send_outer(cookie, from);
                continue;
            }
            Err(_) => {
                running.counters.wg_decrypt_failures.inc();
                continue;
            }
        };
        let is_data = matches!(parsed, Noise::PacketData(_));
        // 握手回应、cookie、数据包里有接收方的编号：boringtun 用（对端下标 << 8）当基数，直接找到对端；
        // 对端主动的握手没有，解出它的静态公钥认人（不挨个对端试：每个对端会各自回 cookie）
        let index = match parsed {
            Noise::HandshakeInit(init) => {
                parse_handshake_anon(&running.private, &running.public, &init)
                    .ok()
                    .and_then(|half| running.by_key.get(&half.peer_static_public).copied())
            }
            Noise::HandshakeResponse(p) => Some((p.receiver_idx >> 8) as usize),
            Noise::PacketCookieReply(p) => Some((p.receiver_idx >> 8) as usize),
            Noise::PacketData(p) => Some((p.receiver_idx >> 8) as usize),
        };
        let Some((i, peer)) = index.and_then(|i| Some((i, running.peers.get(i)?))) else {
            running.counters.wg_decrypt_failures.inc();
            continue;
        };
        // 只在解密时拿着会话的锁（结果借用的是 out）：回包、分派的时候不拿
        let opened = peer
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decapsulate(Some(from.ip()), datagram, &mut out);
        let (packet, local) = match opened {
            TunnResult::Err(_) => {
                running.counters.wg_decrypt_failures.inc();
                continue;
            }
            TunnResult::Done => {
                // 认证过的空包（保活）：对端换了地址也跟过去
                if is_data {
                    peer.set_addr(from);
                }
                continue;
            }
            TunnResult::WriteToNetwork(reply) => {
                // 回的是 cookie（各对端共用的内层限速器永不算负载，理论上不会）：只回它，不改地址、不发排着的包
                let cookie = matches!(
                    Tunn::parse_incoming_packet(reply),
                    Ok(Noise::PacketCookieReply(_))
                );
                let _ = running.send_outer(reply, from);
                if cookie {
                    continue;
                }
                // 握手完成后排着的包要接着发：一次取一个，取的时候拿锁，发的时候不拿
                loop {
                    let queued = peer
                        .session
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .decapsulate(None, &[], &mut out);
                    let TunnResult::WriteToNetwork(queued) = queued else {
                        break;
                    };
                    let _ = running.send_outer(queued, from);
                }
                peer.set_addr(from);
                continue;
            }
            TunnResult::WriteToTunnelV4(packet, src) => {
                (packet, (IpAddr::V4(src), local_v4.map(IpAddr::V4)))
            }
            TunnResult::WriteToTunnelV6(packet, src) => {
                (packet, (IpAddr::V6(src), local_v6.map(IpAddr::V6)))
            }
        };
        // 认证通过：对端换了地址就跟过去
        peer.set_addr(from);
        let (src, local) = local;
        // 内层源地址要属于认证了这个包的对端；超过 MTU 的不收
        if running.owner(src) == Some(i) && packet.len() <= mtu {
            shared.dispatch(packet, local);
        } else {
            running.counters.wg_filtered.inc();
        }
    }
}

/// 计时器任务：重新握手、保活。运行坏了（收包出错、被停掉）就退出。
async fn timers(running: Arc<Running>) {
    let mut out = vec![0u8; 256];
    let mut tick = tokio::time::interval(TIMER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if running.dead.load(Ordering::Relaxed) {
            return;
        }
        // 共用的限速器不归哪个 Tunn 管，自己清零（满 1 秒才真清）
        running.limiter.reset_count();
        for peer in &running.peers {
            // 会话过期（很久没有新的密钥交换）不用管：下一个包会重新握手。发的时候不拿着会话的锁
            let due = peer
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_timers(&mut out);
            if let TunnResult::WriteToNetwork(packet) = due
                && let Ok(addr) = peer.addr()
            {
                let _ = running.send_outer(packet, addr);
            }
        }
    }
}

impl Shared {
    /// 一个解密出的内层包：发给本端地址（`local`）的 UDP 交给对应端口的通道，Echo Reply 交给在途的 ping。
    /// 别的（主动发来的新连接、TCP 等）这一版丢掉。
    fn dispatch(&self, packet: &[u8], local: Option<IpAddr>) {
        let Ok(sliced) = SlicedPacket::from_ip(packet) else {
            return;
        };
        let (src, dst) = match &sliced.net {
            Some(NetSlice::Ipv4(ip)) => (
                IpAddr::V4(ip.header().source_addr()),
                IpAddr::V4(ip.header().destination_addr()),
            ),
            Some(NetSlice::Ipv6(ip)) => (
                IpAddr::V6(ip.header().source_addr()),
                IpAddr::V6(ip.header().destination_addr()),
            ),
            _ => return,
        };
        if Some(dst) != local {
            return;
        }
        match &sliced.transport {
            Some(TransportSlice::Udp(udp)) => {
                let sender = self
                    .udp
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&udp.destination_port())
                    .cloned();
                match sender {
                    Some(sender) => {
                        self.deliver_udp(
                            &sender,
                            SocketAddr::new(src, udp.source_port()),
                            udp.payload(),
                        );
                    }
                    None => self.inbound(packet),
                }
            }
            Some(TransportSlice::Tcp(tcp)) => {
                let port = tcp.destination_port();
                let back = self
                    .tcp
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&port)
                    .cloned();
                // 先比对远端再拷贝：不是这条连接的远端发来的不收
                let new_connection = tcp.syn() && !tcp.ack() && !tcp.rst();
                match back {
                    // 在监听的端口上的新连接：也要过准入（wgaccept.rs 给它开监听的 socket 再交给协议栈）
                    Some((_, None)) if new_connection => self.inbound(packet),
                    Some((back, remote))
                        if remote.is_none_or(|r| r == SocketAddr::new(src, tcp.source_port())) =>
                    {
                        let _ = back.try_send((self.id, port, packet.to_vec()));
                    }
                    // 没有去处的新连接（对端主动连过来）
                    None if new_connection => self.inbound(packet),
                    _ => {}
                }
            }
            Some(TransportSlice::Icmpv4(icmp)) => match icmp.icmp_type() {
                Icmpv4Type::EchoReply(echo) => self.echo_reply(src, echo.id, icmp.payload()),
                Icmpv4Type::EchoRequest(_) => self.inbound(packet),
                _ => self.path_mtu(packet, dst),
            },
            Some(TransportSlice::Icmpv6(icmp)) => match icmp.icmp_type() {
                Icmpv6Type::EchoReply(echo) => self.echo_reply(src, echo.id, icmp.payload()),
                Icmpv6Type::EchoRequest(_) => self.inbound(packet),
                _ => self.path_mtu(packet, dst),
            },
            _ => {}
        }
    }

    /// 路径 MTU 错误（隧道后面的路由器发来的 Fragmentation Needed / Packet Too Big）：按引用的原包找到发它的
    /// TCP 连接，交给它的去处（TUN 直通换回客户端的样子写回网卡；用户态栈的 smoltcp 不认，忽略）。
    /// 引用的源必须是本端地址、登记的远端必须就是引用的目标（在监听的端口不收）。
    fn path_mtu(&self, packet: &[u8], local: IpAddr) {
        use crate::inbound::tun::packet as ip;
        let Some((_, quote)) = ip::path_mtu_error(packet) else {
            return;
        };
        let Some(quoted) = ip::quoted_tcp(&packet[quote]) else {
            return;
        };
        if quoted.src.ip() != local {
            return;
        }
        let port = quoted.src.port();
        let back = self
            .tcp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&port)
            .cloned();
        if let Some((back, Some(remote))) = back
            && remote == quoted.dst
        {
            let _ = back.try_send((self.id, port, packet.to_vec()));
        }
    }

    /// UDP 回包交给通道：先占队列里的位置、再拿 `udp-buffer` 预算（按载荷算，最少
    /// [`dial::MIN_PACKET_CHARGE`]），都有了才复制载荷。队列满了丢；预算不够也丢，记一次拒绝（`udp_buffer_rejects`）。
    fn deliver_udp(&self, sender: &UdpInbox, from: SocketAddr, payload: &[u8]) {
        let slot = match sender.try_reserve() {
            Ok(slot) => slot,
            Err(mpsc::error::TrySendError::Full(())) => {
                self.budget.counters.wg_queue_rejects.inc();
                return;
            }
            Err(mpsc::error::TrySendError::Closed(())) => return,
        };
        let Some(budget) = self
            .budget
            .try_take(payload.len().max(dial::MIN_PACKET_CHARGE))
        else {
            return;
        };
        slot.send(Inbound {
            from,
            data: payload.to_vec(),
            _budget: budget,
        });
    }

    /// 交给对端主动新建 flow 的处理（没开就丢）。
    fn inbound(&self, packet: &[u8]) {
        let inbound = self
            .inbound
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(inbound) = inbound {
            let _ = inbound.try_send(packet.to_vec());
        }
    }

    fn echo_reply(&self, from: IpAddr, id: u16, data: &[u8]) {
        let reply = {
            let mut table = self.echo.lock().unwrap_or_else(|e| e.into_inner());
            match table.by_id.get_mut(&id) {
                Some(slot) if slot.dst == from => slot.reply.take(),
                _ => None,
            }
        };
        if let Some(reply) = reply.filter(|r| Instant::now() < r.deadline) {
            reply.deliver(data);
        }
    }
}

/// 绑在固定端口上的外层 socket（`listen-port`）：双栈（不行就只有 IPv4），受保护。
fn listen(dialer: &Dialer, port: u16) -> io::Result<(UdpSocket, bool)> {
    use socket2::{Domain, Protocol, SockRef, Socket, Type};
    let open = |v6: bool| -> io::Result<Socket> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        let addr: SocketAddr = if v6 {
            socket.set_only_v6(false)?;
            (Ipv6Addr::UNSPECIFIED, port).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, port).into()
        };
        socket.bind(&addr.into())?;
        dialer.protect(SockRef::from(&socket), None)?;
        Ok(socket)
    };
    let (socket, dual_stack) = match open(true) {
        Ok(socket) => (socket, true),
        Err(_) => (open(false)?, false),
    };
    socket.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(socket.into())?, dual_stack))
}

/// 调大外层 socket 的收发缓冲（[`OUTER_RECV_BUFFER`]、[`OUTER_SEND_BUFFER`]）。超过系统上限的
/// （macOS 上大于 `kern.ipc.maxsockbuf` 会报错）减半再试；都设不上就用系统默认的，不影响收发。
fn size_outer_buffers(socket: &UdpSocket) {
    use socket2::SockRef;
    let socket = SockRef::from(socket);
    let mut recv = OUTER_RECV_BUFFER;
    while socket.set_recv_buffer_size(recv).is_err() && recv > 256 << 10 {
        recv /= 2;
    }
    let mut send = OUTER_SEND_BUFFER;
    while socket.set_send_buffer_size(send).is_err() && send > 256 << 10 {
        send /= 2;
    }
}

/// 内层包的目标 IP。
/// IP 头里写的长度超过实际长度的（截断了的）不算：补零后长度检查会被骗过去。
fn destination(packet: &[u8]) -> Option<IpAddr> {
    let declared = |at: usize, base: usize| {
        base + usize::from(u16::from_be_bytes([packet[at], packet[at + 1]]))
    };
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 && declared(2, 0) <= packet.len() => {
            Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?))
        }
        6 if packet.len() >= 40 && declared(4, 40) <= packet.len() => {
            Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?))
        }
        _ => None,
    }
}

/// base64 的 32 字节密钥。
fn key(text: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .context("不是 base64")?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("要 32 字节，是 {} 字节", bytes.len()))
}

/// 一个 UDP 通道占着的本地端口，两端都没了才还。
struct PortOwner {
    wg: Arc<WireGuard>,
    port: u16,
    /// 登记的通道（弱引用，不让它一直开着）：换网清表后端口可能分给了别人，不是自己的不删。
    tx: mpsc::WeakSender<Inbound>,
}

impl Drop for PortOwner {
    fn drop(&mut self) {
        let mut udp = self.wg.shared.udp.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(tx) = self.tx.upgrade()
            && udp.get(&self.port).is_some_and(|t| t.same_channel(&tx))
        {
            udp.remove(&self.port);
        }
    }
}

struct UdpSend {
    wg: Arc<WireGuard>,
    port: u16,
    /// 登记时的那次运行：换网、外层断了以后这个端口不再归它（回包不会交回来），不再发，也不借之后新的运行发。
    run: Run,
    _owner: Arc<PortOwner>,
}

impl PacketSend for UdpSend {
    fn send_to(&mut self, packet: Held, to: &Address) -> io::Result<()> {
        // 域名在 packet_targets 里已经换成了 IP
        let Address::Ip(to) = to else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("WireGuard 的 UDP 只能发往 IP，{to} 应该先解析"),
            ));
        };
        let src = self.wg.local_for(to.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("WireGuard {} 没有这种 IP 的地址", self.wg.tag),
            )
        })?;
        let builder = match (src, to.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => PacketBuilder::ipv4(s.octets(), d.octets(), 64),
            (IpAddr::V6(s), IpAddr::V6(d)) => PacketBuilder::ipv6(s.octets(), d.octets(), 64),
            _ => unreachable!("local_for 按目标的种类选的"),
        }
        .udp(self.port, to.port());
        let size = builder.size(packet.data().len());
        // 内层包不分片：超过 MTU 的丢掉（QUIC、DNS 都会自己控制大小）
        if size > self.wg.mtu {
            return Err(would_block("UDP 包超过 WireGuard 的 MTU"));
        }
        let mut inner = Vec::with_capacity(size);
        builder
            .write(&mut inner, packet.data())
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.run.send_ip(&inner)
    }
}

struct UdpRecv {
    rx: mpsc::Receiver<Inbound>,
    /// `ready` 取出来、还没被 `try_recv` 拿走的包。
    next: Option<Inbound>,
    _owner: Arc<PortOwner>,
}

impl PacketRecv for UdpRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(async move {
            if self.next.is_none() {
                self.next = Some(self.rx.recv().await.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "WireGuard 通道关了")
                })?);
            }
            Ok(())
        })
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        let Inbound { from, data, .. } = match self.next.take() {
            Some(next) => next,
            None => match self.rx.try_recv() {
                Ok(next) => next,
                Err(mpsc::error::TryRecvError::Empty) => {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "WireGuard 通道关了",
                    ));
                }
            },
        };
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(Some((0..n, Address::from_ip(from.ip(), from.port()))))
    }
}

/// 测试用的 WireGuard 对端：用 boringtun 从另一头解密、加密，收发内层 IP 包。
#[cfg(test)]
pub(crate) mod fake {
    use super::*;

    /// 两边的密钥（固定的，测试用）。
    pub const OURS: [u8; 32] = [1; 32];
    pub const THEIRS: [u8; 32] = [2; 32];

    pub fn public_b64(private: [u8; 32]) -> String {
        let public = PublicKey::from(&StaticSecret::from(private));
        base64::engine::general_purpose::STANDARD.encode(public.as_bytes())
    }

    pub fn private_b64(private: [u8; 32]) -> String {
        base64::engine::general_purpose::STANDARD.encode(private)
    }

    pub struct Peer {
        pub socket: UdpSocket,
        tunn: Tunn,
        /// 最后一次收到包的来源（scepter 的外层地址）。
        scepter: Option<SocketAddr>,
    }

    impl Peer {
        pub async fn new() -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let tunn = Tunn::new(
                StaticSecret::from(THEIRS),
                PublicKey::from(&StaticSecret::from(OURS)),
                None,
                None,
                7,
                None,
            );
            Peer {
                socket,
                tunn,
                scepter: None,
            }
        }

        pub fn addr(&self) -> SocketAddr {
            self.socket.local_addr().unwrap()
        }

        /// 等下一个内层包（握手自己处理）。
        pub async fn recv(&mut self) -> Vec<u8> {
            let mut datagram = vec![0u8; 65535];
            let mut out = vec![0u8; 65535];
            loop {
                let (n, from) = self.socket.recv_from(&mut datagram).await.unwrap();
                self.scepter = Some(from);
                let mut first = true;
                loop {
                    let input: &[u8] = if first { &datagram[..n] } else { &[] };
                    first = false;
                    match self.tunn.decapsulate(Some(from.ip()), input, &mut out) {
                        TunnResult::WriteToNetwork(packet) => {
                            self.socket.send_to(packet, from).await.unwrap();
                        }
                        TunnResult::WriteToTunnelV4(packet, _)
                        | TunnResult::WriteToTunnelV6(packet, _) => return packet.to_vec(),
                        _ => break,
                    }
                }
            }
        }

        /// 主动连 scepter（它在 `addr` 监听）：之后 [`send`](Self::send) 的包先触发握手。
        pub fn connect_to(&mut self, addr: SocketAddr) {
            self.scepter = Some(addr);
        }

        /// 改掉认证标签的最后一位，外层包头和会话编号仍然有效。
        pub async fn send_corrupted(&mut self, packet: &[u8]) {
            let mut out = vec![0; packet.len() + 148];
            let TunnResult::WriteToNetwork(data) = self.tunn.encapsulate(packet, &mut out) else {
                panic!("还没握手");
            };
            *data.last_mut().unwrap() ^= 1;
            self.socket
                .send_to(data, self.scepter.unwrap())
                .await
                .unwrap();
        }

        /// 发一个内层包给 scepter（之前要收到过它的包）。
        pub async fn send(&mut self, packet: &[u8]) {
            // 握手发起包 148 字节：小包触发握手时缓冲也要放得下
            let mut out = vec![0u8; packet.len().max(148) + 64];
            if let TunnResult::WriteToNetwork(data) = self.tunn.encapsulate(packet, &mut out) {
                self.socket
                    .send_to(data, self.scepter.expect("先收到过包"))
                    .await
                    .unwrap();
            }
        }
    }

    /// 端点的配置：本端 10.77.0.2 / fd77::2，对端承载 10.77.0.0/24、fd77::/64。
    pub fn endpoint(peer: SocketAddr) -> String {
        format!(
            "endpoints:
  - tag: wg
    type: wireguard
    address: [10.77.0.2/32, 'fd77::2/128']
    private-key: '{}'
    peers:
      - server: '{peer}'
        public-key: '{}'
        allowed-ips: [10.77.0.0/24, 'fd77::/64']
",
            private_b64(OURS),
            public_b64(THEIRS)
        )
    }
}

#[cfg(test)]
mod tests {
    use etherparse::PacketHeaders;

    use super::*;
    use crate::config::Config;

    async fn endpoint(peer: SocketAddr) -> (Arc<WireGuard>, Arc<crate::tunnel::Tunnel>) {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{}route: {{ final: wg }}",
            fake::endpoint(peer)
        );
        let config = Config::parse(&text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let wg = tunnel.endpoints().pop().unwrap();
        (wg, tunnel)
    }

    /// UDP 通道：内层包从本端地址 + 分到的端口发出，对端的回包交回通道，发送方是对端的地址。
    /// 握手由第一个包触发，包在握手完成后发出。
    #[tokio::test]
    async fn udp_through_tunnel() {
        let mut peer = fake::Peer::new().await;
        let (wg, tunnel) = endpoint(peer.addr()).await;
        let (mut send, mut recv) = wg.connect_packet(Via::Local, tunnel.dns()).await.unwrap();
        let budget = Arc::new(crate::dial::ByteBudget::new(1 << 20));
        let to = Address::parse("10.77.0.9:53").unwrap();
        send.send_to(Held::new(&budget, b"question").unwrap(), &to)
            .unwrap();
        let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        let headers = PacketHeaders::from_ip_slice(&inner).unwrap();
        let Some(etherparse::NetHeaders::Ipv4(ip, _)) = &headers.net else {
            panic!()
        };
        assert_eq!(
            (ip.source, ip.destination),
            ([10, 77, 0, 2], [10, 77, 0, 9])
        );
        let Some(etherparse::TransportHeader::Udp(udp)) = &headers.transport else {
            panic!()
        };
        assert_eq!(udp.destination_port, 53);
        assert_eq!(headers.payload.slice(), b"question");
        let before = tunnel.stats();
        assert!(before.udp_outer_sent >= 2);
        assert_eq!(before.udp_wg_decrypt_failures, 0);
        // 回包
        let mut reply = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
            .udp(53, udp.source_port)
            .write(&mut reply, b"answer")
            .unwrap();
        peer.send_corrupted(&reply).await;
        peer.send(&reply).await;
        tokio::time::timeout(Duration::from_secs(5), recv.ready())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 64];
        let (range, from) = recv.try_recv(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[range], b"answer");
        assert_eq!(from, to);
        let after = tunnel.stats();
        assert_eq!(after.udp_outer_received, before.udp_outer_received + 2);
        assert_eq!(after.udp_wg_decrypt_failures, 1);
        assert_eq!(after.udp_outer_send_failures, 0);
        let run = wg.current().unwrap();
        assert!(run.send_outer(&vec![0; 65535], peer.addr()).is_err());
        assert_eq!(tunnel.stats().udp_outer_send_failures, 1);
        // 对端拿别的源地址（不在它的 allowed-ips 里）发来的包不收
        let mut spoofed = Vec::new();
        PacketBuilder::ipv4([10, 99, 0, 9], [10, 77, 0, 2], 64)
            .udp(53, udp.source_port)
            .write(&mut spoofed, b"spoofed")
            .unwrap();
        peer.send(&spoofed).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(200), recv.ready())
                .await
                .is_err()
        );
        assert_eq!(tunnel.stats().udp_wg_filtered, 1);
        assert_eq!(tunnel.stats().udp_wg_decrypt_failures, 1);
        // 没有对端承载的目标：没有路由
        let nowhere = Address::parse("192.0.2.1:53").unwrap();
        assert!(
            send.send_to(Held::new(&budget, b"x").unwrap(), &nowhere)
                .is_err()
        );
        drop((send, recv));
        assert!(wg.shared.udp.lock().unwrap().is_empty(), "端口还回去了");
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }

    #[tokio::test]
    async fn udp_queue_full_is_not_closed_or_out_of_budget() {
        let addr = "127.0.0.1:9".parse().unwrap();
        let (wg, tunnel) = endpoint(addr).await;
        let (tx, rx) = mpsc::channel(1);
        wg.shared.deliver_udp(&tx, addr, b"first");
        wg.shared.deliver_udp(&tx, addr, b"full");
        assert_eq!(tunnel.stats().udp_wg_queue_rejects, 1);
        assert_eq!(tunnel.stats().udp_buffer_rejects, 0);
        drop(rx);
        wg.shared.deliver_udp(&tx, addr, b"closed");
        assert_eq!(tunnel.stats().udp_wg_queue_rejects, 1);
        assert_eq!(tunnel.stats().udp_buffer, 0);
    }

    /// UDP 通道里排着的回包占 `udp-buffer` 预算：接收方不取时，预算用完后来的丢掉、记拒绝，不再排；
    /// 取走一个还一个，通道关掉时排着的包占的也都还回来。
    #[tokio::test]
    async fn udp_queue_holds_budget() {
        const BUDGET: usize = 2048;
        let mut peer = fake::Peer::new().await;
        let (wg, tunnel) = endpoint(peer.addr()).await;
        let bytes = &wg.budget;
        let _used = bytes.try_take(bytes.available() - BUDGET).unwrap();
        let (mut send, mut recv) = wg.connect_packet(Via::Local, tunnel.dns()).await.unwrap();
        let to = Address::parse("10.77.0.9:53").unwrap();
        let outgoing = Arc::new(crate::dial::ByteBudget::new(1 << 20));
        send.send_to(Held::new(&outgoing, b"question").unwrap(), &to)
            .unwrap();
        let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        let headers = PacketHeaders::from_ip_slice(&inner).unwrap();
        let Some(etherparse::TransportHeader::Udp(udp)) = &headers.transport else {
            panic!()
        };
        // 每个回包 500 字节：预算只够排 4 个
        for i in 0..10u8 {
            let mut reply = Vec::new();
            PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
                .udp(53, udp.source_port)
                .write(&mut reply, &[i; 500])
                .unwrap();
            peer.send(&reply).await;
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while tunnel.stats().udp_buffer_rejects < 6 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("预算用完后的回包要记拒绝");
        assert_eq!(tunnel.stats().udp_buffer_rejects, 6);
        assert_eq!(tunnel.stats().udp_wg_queue_rejects, 0);
        assert_eq!(bytes.available(), BUDGET - 4 * 500);
        let mut buf = [0u8; 600];
        for i in 0..4u8 {
            tokio::time::timeout(Duration::from_secs(5), recv.ready())
                .await
                .unwrap()
                .unwrap();
            let (range, _) = recv.try_recv(&mut buf).unwrap().unwrap();
            assert_eq!(&buf[range], &[i; 500][..], "排进去的是前 4 个");
        }
        assert_eq!(bytes.available(), BUDGET, "取走了就还");
        assert_eq!(
            recv.try_recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        // 排着包的通道关掉：预算都还回来
        for _ in 0..2 {
            let mut reply = Vec::new();
            PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
                .udp(53, udp.source_port)
                .write(&mut reply, &[9; 500])
                .unwrap();
            peer.send(&reply).await;
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while bytes.available() > BUDGET - 2 * 500 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        drop((send, recv));
        assert_eq!(bytes.available(), BUDGET);
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }

    /// 换网（reset）：UDP 通道关掉（映射跟着结束），运行停掉；之后重新准备、重新握手照常收发。
    /// 解析目标只要端点发得出去的：没有对端承载、不是要的那种 IP 的都不行。
    #[tokio::test]
    async fn reset_and_resolve() {
        let mut peer = fake::Peer::new().await;
        let (wg, tunnel) = endpoint(peer.addr()).await;
        let (mut old_send, mut recv) = wg.connect_packet(Via::Local, tunnel.dns()).await.unwrap();
        wg.reset();
        let closed = tokio::time::timeout(Duration::from_secs(1), recv.ready())
            .await
            .unwrap();
        assert!(closed.is_err(), "通道关了");
        assert!(wg.send_ip(&[0x45; 20]).is_err(), "运行停了");
        let (mut send, _recv) = wg.connect_packet(Via::Local, tunnel.dns()).await.unwrap();
        let budget = Arc::new(crate::dial::ByteBudget::new(1 << 20));
        let to = Address::parse("10.77.0.9:53").unwrap();
        send.send_to(Held::new(&budget, b"again").unwrap(), &to)
            .unwrap();
        let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        assert!(inner.ends_with(b"again"), "重新握手后照常发");
        // 换网前的通道不借新的运行发
        assert!(
            old_send
                .send_to(Held::new(&budget, b"stale").unwrap(), &to)
                .is_err()
        );

        let dial = |dst: &'static str| {
            let dst = Box::leak(Box::new(Address::parse(dst).unwrap()));
            Dial {
                dst,
                inbound: None,
                resolved: None,
            }
        };
        assert!(
            wg.resolve_target(dial("10.77.0.9:1"), tunnel.dns(), None)
                .await
                .is_ok()
        );
        assert!(
            wg.resolve_target(dial("192.0.2.1:1"), tunnel.dns(), None)
                .await
                .is_err(),
            "没有对端承载"
        );
        assert!(
            wg.resolve_target(dial("10.77.0.9:1"), tunnel.dns(), Some(true))
                .await
                .is_err(),
            "不是要的那种"
        );
        assert!(
            wg.resolve_target(dial("[fd77::9]:1"), tunnel.dns(), Some(true))
                .await
                .is_ok()
        );
        for task in wg.shutdown() {
            let _ = task.await;
        }
        assert!(wg.prepare(tunnel.dns()).await.is_err(), "停止后不再启动");
    }

    /// 用户态 TCP：SYN 从本端地址发进隧道；对端回 RST 时连接马上失败（回包分给协议栈、唤醒等连接的一方）。
    #[tokio::test]
    async fn tcp_refused_through_stack() {
        let mut peer = fake::Peer::new().await;
        let (wg, tunnel) = endpoint(peer.addr()).await;
        let wg2 = wg.clone();
        let dns = tunnel.dns_arc().clone();
        let connecting = tokio::spawn(async move {
            let dst = Address::parse("10.77.0.9:80").unwrap();
            let dial = Dial {
                dst: &dst,
                inbound: None,
                resolved: None,
            };
            wg2.connect_tcp(Via::Local, dial, &dns).await.map(drop)
        });
        let syn = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        let headers = PacketHeaders::from_ip_slice(&syn).unwrap();
        let Some(etherparse::NetHeaders::Ipv4(ip, _)) = &headers.net else {
            panic!()
        };
        assert_eq!(
            (ip.source, ip.destination),
            ([10, 77, 0, 2], [10, 77, 0, 9])
        );
        let Some(etherparse::TransportHeader::Tcp(tcp)) = &headers.transport else {
            panic!()
        };
        assert!(tcp.syn && !tcp.ack);
        let mut rst = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
            .tcp(80, tcp.source_port, 0, 0)
            .rst()
            .ack(tcp.sequence_number.wrapping_add(1))
            .write(&mut rst, &[])
            .unwrap();
        peer.send(&rst).await;
        let result = tokio::time::timeout(Duration::from_secs(5), connecting)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }

    /// 外层经 detour（docs/design/layers.md 第 8 节）：密文经 socks5 的 UDP 中继发给对端、收回来；
    /// 路径按运行定下；socks 停了，外层断开，整次运行作废（UDP 通道报错、表清空），下一次用时重新选路。
    #[tokio::test]
    async fn outer_via_socks() {
        let socks_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let upstream = crate::Instance::start(
            crate::Prepared::new(
                Config::parse(&format!(
                    "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{socks_port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
                ))
                .unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let mut peer = fake::Peer::new().await;
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: up, type: socks, server: '127.0.0.1:{socks_port}' }}]
{}    detour: up
route: {{ final: wg }}",
            fake::endpoint(peer.addr())
        );
        let config = Config::parse(&text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let wg = tunnel.endpoints().pop().unwrap();
        // 还没运行：只读地看一眼不定下
        assert_eq!(wg.detour_path(true).unwrap().unwrap().path(), vec!["up"]);
        assert!(wg.plan.lock().unwrap().is_none());

        // 业务先选路（定下），再按这条路径建通道
        let picked = wg.detour_path(false).unwrap().unwrap();
        assert!(wg.plan.lock().unwrap().is_some(), "选路时定下了路径");
        // 和定下的不一样的路径：放弃，不走没检查过的路径
        assert!(wg.connect_packet(Via::Local, tunnel.dns()).await.is_err());
        let (mut send, mut recv) = wg
            .connect_packet(Via::Detour(&picked), tunnel.dns())
            .await
            .unwrap();
        let budget = Arc::new(crate::dial::ByteBudget::new(1 << 20));
        let to = Address::parse("10.77.0.9:53").unwrap();
        send.send_to(Held::new(&budget, b"question").unwrap(), &to)
            .unwrap();
        let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        let headers = etherparse::PacketHeaders::from_ip_slice(&inner).unwrap();
        assert_eq!(headers.payload.slice(), b"question");
        let Some(etherparse::TransportHeader::Udp(udp)) = &headers.transport else {
            panic!()
        };
        let mut reply = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
            .udp(53, udp.source_port)
            .write(&mut reply, b"answer")
            .unwrap();
        peer.send(&reply).await;
        tokio::time::timeout(Duration::from_secs(5), recv.ready())
            .await
            .unwrap()
            .unwrap();
        let mut buf = [0u8; 64];
        let (range, _) = recv.try_recv(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[range], b"answer");

        // 停掉 socks：控制连接断了，外层的通道报错，这次运行作废
        upstream.stop().await;
        let broken = tokio::time::timeout(Duration::from_secs(5), recv.ready())
            .await
            .expect("通道要报错，不能一直等");
        assert!(broken.is_err());
        assert!(wg.current().is_none());
        assert!(wg.plan.lock().unwrap().is_none(), "定下的路径清掉了");
        assert!(wg.shared.udp.lock().unwrap().is_empty());
        // 下一次用时经 detour 重新启动：socks 停了，起不来，也不会退回本机直接发
        let picked = wg.detour_path(false).unwrap().unwrap();
        assert!(
            wg.connect_packet(Via::Detour(&picked), tunnel.dns())
                .await
                .is_err()
        );
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }

    /// 用户态 TCP 每条连接的缓冲上限跟着 relay-buffer 走：桌面 1 MiB，受限环境 256 KiB，最多 4 MiB。
    #[test]
    fn tcp_buffer_follows_relay_buffer() {
        let config = Config::parse(&format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{}route: {{ final: wg }}",
            fake::endpoint("127.0.0.1:51820".parse().unwrap())
        ))
        .unwrap();
        let crate::config::EndpointConfig::Wireguard(c) = &config.endpoints[0];
        let tunnel = crate::config::build::build(&config, &Default::default()).unwrap();
        let budget = Arc::new(crate::dial::ByteBudget::new(1 << 20));
        let with = |limits: &LimitsConfig| {
            WireGuard::new(c, tunnel.dns(), &Dialer::default(), limits, &budget)
                .unwrap()
                .tcp_buffer()
        };
        assert_eq!(with(&LimitsConfig::default()), 1 << 20);
        assert_eq!(with(&LimitsConfig::constrained()), 256 << 10);
        let big = LimitsConfig {
            relay_buffer: 1 << 20,
            ..LimitsConfig::default()
        };
        assert_eq!(with(&big), MAX_TCP_BUFFER);
    }

    /// 外层 socket 的内核缓冲调大了（macOS 上正好是要的大小；Linux 上受系统上限，至少不比默认的小）。
    #[tokio::test]
    async fn outer_socket_buffers() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = socket2::SockRef::from(&socket);
        let (recv, send) = (
            sock.recv_buffer_size().unwrap(),
            sock.send_buffer_size().unwrap(),
        );
        size_outer_buffers(&socket);
        assert!(sock.recv_buffer_size().unwrap() >= recv);
        assert!(sock.send_buffer_size().unwrap() >= send);
        #[cfg(target_os = "macos")]
        assert_eq!(
            (
                sock.recv_buffer_size().unwrap(),
                sock.send_buffer_size().unwrap()
            ),
            (OUTER_RECV_BUFFER, OUTER_SEND_BUFFER)
        );
    }

    /// 经 detour 时本机没有监听端口：detour 和 listen-port 不能同时写。
    #[test]
    fn detour_excludes_listen_port() {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{}    detour: direct
    listen-port: 51820
route: {{ final: wg }}",
            fake::endpoint("127.0.0.1:51821".parse().unwrap())
        );
        let config = Config::parse(&text).unwrap();
        let e = crate::config::build::build(&config, &Default::default())
            .err()
            .expect("应该报错");
        assert!(format!("{e:#}").contains("listen-port"), "{e:#}");
    }

    /// 对端主动访问（B2）：对端握手进来，准入里的端口上先后两条连接都能拿到 SYN-ACK（每条新连接各开一个监听），
    /// 不在准入里的端口没有任何回应。
    #[tokio::test]
    async fn accept_from_peer() {
        let port = {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
endpoints:
  - tag: wg
    type: wireguard
    address: [10.77.0.2/32]
    private-key: '{}'
    listen-port: {port}
    peers:
      - public-key: '{}'
        allowed-ips: [10.77.0.10/32]
      - public-key: '{}'
        allowed-ips: [10.77.0.9/32]
    accept:
      - {{ network: tcp, port: 8443 }}
route: {{ final: direct }}",
            fake::private_b64(fake::OURS),
            // 排在前面的另一个对端：对端主动握手按公钥认人，不是挨个试
            fake::public_b64([3; 32]),
            fake::public_b64(fake::THEIRS)
        );
        let config = Config::parse(&text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let wg = tunnel.endpoints().pop().unwrap();
        let serving = tokio::spawn(super::super::wgaccept::serve(wg.clone(), tunnel.clone()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut peer = fake::Peer::new().await;
        peer.connect_to(SocketAddr::from(([127, 0, 0, 1], port)));
        let syn = |sport: u16, dport: u16| {
            let mut packet = Vec::new();
            PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
                .tcp(sport, dport, 1000, 65535)
                .syn()
                .write(&mut packet, &[])
                .unwrap();
            packet
        };
        for sport in [40000, 40001] {
            peer.send(&syn(sport, 8443)).await;
            let reply = tokio::time::timeout(Duration::from_secs(5), peer.recv())
                .await
                .unwrap();
            let headers = PacketHeaders::from_ip_slice(&reply).unwrap();
            let Some(etherparse::TransportHeader::Tcp(tcp)) = &headers.transport else {
                panic!()
            };
            assert!(tcp.syn && tcp.ack, "第 {sport} 条连接拿到 SYN-ACK");
            assert_eq!((tcp.source_port, tcp.destination_port), (8443, sport));
        }
        peer.send(&syn(40002, 22)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(300), peer.recv())
                .await
                .is_err(),
            "不在准入里的端口没有回应"
        );
        serving.abort();
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }

    /// 对端主动连过 TCP 之后换网：旧的协议栈（连同它的缓冲）随旧运行释放，接受任务不拿着它等对端下一个 TCP 包。
    #[tokio::test]
    async fn accept_releases_stopped_stack() {
        let port = {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
endpoints:
  - tag: wg
    type: wireguard
    address: [10.77.0.2/32]
    private-key: '{}'
    listen-port: {port}
    peers:
      - public-key: '{}'
        allowed-ips: [10.77.0.9/32]
    accept:
      - {{ network: tcp, port: 8443 }}
route: {{ final: direct }}",
            fake::private_b64(fake::OURS),
            fake::public_b64(fake::THEIRS)
        );
        let config = Config::parse(&text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let wg = tunnel.endpoints().pop().unwrap();
        let serving = tokio::spawn(super::super::wgaccept::serve(wg.clone(), tunnel.clone()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut peer = fake::Peer::new().await;
        peer.connect_to(SocketAddr::from(([127, 0, 0, 1], port)));
        let mut syn = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
            .tcp(40000, 8443, 1000, 65535)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        peer.send(&syn).await;
        tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .expect("SYN-ACK");
        let stack = Arc::downgrade(&wg.stack().unwrap());
        wg.reset();
        let released = tokio::time::timeout(Duration::from_secs(2), async {
            while stack.strong_count() > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(released.is_ok(), "换网后旧的协议栈没有释放");
        serving.abort();
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }

    /// 对端主动的 TCP 嗅探后才被拒绝（`default`）：发 RST，不是 FIN（docs/design/sniff.md 4.1）。
    #[tokio::test]
    async fn accept_reset_after_sniff() {
        let port = {
            let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            probe.local_addr().unwrap().port()
        };
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
endpoints:
  - tag: wg
    type: wireguard
    address: [10.77.0.2/32]
    private-key: '{}'
    listen-port: {port}
    peers:
      - public-key: '{}'
        allowed-ips: [10.77.0.9/32]
    accept:
      - {{ network: tcp, port: 8080 }}
route:
  rules:
    - {{ match: {{ network: tcp }}, action: {{ type: sniff, protocol: http }} }}
    - {{ match: {{ domain: blocked.test }}, action: {{ type: reject }} }}
  final: direct",
            fake::private_b64(fake::OURS),
            fake::public_b64(fake::THEIRS)
        );
        let config = Config::parse(&text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let wg = tunnel.endpoints().pop().unwrap();
        let serving = tokio::spawn(super::super::wgaccept::serve(wg.clone(), tunnel.clone()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut peer = fake::Peer::new().await;
        peer.connect_to(SocketAddr::from(([127, 0, 0, 1], port)));
        let tcp_of = |packet: &[u8]| {
            let headers = PacketHeaders::from_ip_slice(packet).unwrap();
            match headers.transport {
                Some(etherparse::TransportHeader::Tcp(tcp)) => tcp,
                _ => panic!("不是 TCP"),
            }
        };

        let mut syn = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
            .tcp(40000, 8080, 1000, 65535)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        peer.send(&syn).await;
        let reply = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        let syn_ack = tcp_of(&reply);
        assert!(syn_ack.syn && syn_ack.ack);

        let request = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
        let mut data = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
            .tcp(40000, 8080, 1001, 65535)
            .ack(syn_ack.sequence_number.wrapping_add(1))
            .psh()
            .write(&mut data, request)
            .unwrap();
        peer.send(&data).await;
        let reset = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let tcp = tcp_of(&peer.recv().await);
                assert!(!tcp.fin, "应该是 RST，不是 FIN");
                if tcp.rst {
                    break;
                }
            }
        })
        .await;
        assert!(reset.is_ok(), "收到 RST");
        assert_eq!(tunnel.stats().route_rejects, 1);
        serving.abort();
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }

    /// ping：Echo Request 从本端地址发出，ID 由端点分；对端的 Echo Reply 交回去。
    #[tokio::test]
    async fn echo_through_tunnel() {
        let mut peer = fake::Peer::new().await;
        let (wg, tunnel) = endpoint(peer.addr()).await;
        wg.prepare(tunnel.dns()).await.unwrap();
        let (tx, mut rx) = mpsc::channel(4);
        let budget = Arc::new(crate::dial::ByteBudget::new(1 << 20));
        let reply = EchoReplyTo {
            tx,
            flow: 1,
            request: 2,
            deadline: Instant::now() + Duration::from_secs(10),
            budget,
        };
        let dst: IpAddr = "fd77::9".parse().unwrap();
        wg.send(dst, b"ping", reply).unwrap();
        let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        let sliced = SlicedPacket::from_ip(&inner).unwrap();
        let Some(TransportSlice::Icmpv6(icmp)) = sliced.transport else {
            panic!()
        };
        let Icmpv6Type::EchoRequest(echo) = icmp.icmp_type() else {
            panic!()
        };
        let mut answer = Vec::new();
        PacketBuilder::ipv6(
            dst.to_string().parse::<Ipv6Addr>().unwrap().octets(),
            "fd77::2".parse::<Ipv6Addr>().unwrap().octets(),
            64,
        )
        .icmpv6(Icmpv6Type::EchoReply(echo))
        .write(&mut answer, icmp.payload())
        .unwrap();
        peer.send(&answer).await;
        let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (got.flow, got.request, got.data.data()),
            (1, 2, &b"ping"[..])
        );
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }
}
