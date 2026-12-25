//! WireGuard 端点（docs/design/endpoint.md）。
//!
//! 只用 boringtun 的 Noise（`Tunn`：握手、加解密、计时器），socket、包的转发、对端的选择自己做：
//! - 外层是一个受保护的 UDP socket（和 direct 一样从物理网卡出去），第一次用时才建（`build` 不起任务）：
//!   收包任务解密、把内层 IP 包分给它的去处；计时器任务每 250 毫秒推一次每个对端的计时器（重新握手、保活）。
//! - 发出去的内层包按目标 IP 在所有对端的 `allowed-ips` 里做最长前缀匹配选对端；没有匹配的对端就是没有路由，
//!   不退到 direct。收到的内层包，源地址按同样的规则匹配到的对端必须就是认证了这个包的对端。
//! - UDP、ping 不需要用户态协议栈：节点自己构造内层的 IP/UDP、IP/ICMP 包（本端地址 + 自己分的端口 / Echo ID），
//!   回包按端口 / ID 分回去。TUN 的 TCP 走包级直通（inbound/tun/judge.rs）；别的来源的 TCP 用用户态栈（wireguard/stack.rs）。
//!
//! 运行状态（socket、对端的会话）在换网（[`EchoBackend::reset`]）时整个丢掉，下一次用时重新握手。
//!
//! 写了 `detour` 时外层不是本机 socket，而是经 detour 的一个报文通道（发往所有对端，每个包带地址），
//! 见 docs/design/layers.md 第 8 节。detour 路径一次运行选一次（[`WireGuard::detour_path`]），整次运行都走它。

mod dispatch;
mod running;
pub mod stack;
mod udp;

pub use self::dispatch::TcpReturn;
pub use self::running::Run;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, bail};
use base64::Engine;
use boringtun::noise::Tunn;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::x25519::{PublicKey, StaticSecret};
use etherparse::{IcmpEchoHeader, Icmpv4Type, Icmpv6Type, PacketBuilder};
use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use self::dispatch::{EchoSlot, Inbox, Shared};
use self::running::{OVERHEAD, Outer, Peer, Running, receive, timers};
use self::stack::{Stack, WgStream};
use self::udp::{CHANNEL_QUEUE, PortOwner, UdpRecv, UdpSend};
use super::ping::{EchoBackend, EchoReplyTo, would_block};
use super::server::{DnsDep, Server, Via, outer_path, packet_picked};
use super::{Picked, WeakOutbound};
use crate::budget::Budget;
use crate::config::{LimitsConfig, WireGuardConfig};
use crate::dial::{self, Dialer, Packet};
use crate::dns::{Dns, Purpose, Query};
use crate::session::{Address, Dial};

/// 不写 `mtu` 时内层包最大多大。
const DEFAULT_MTU: u16 = 1420;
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
    /// 取消了、可能还没退出的任务（换网、外层断了退下来的），停止时一起等。
    retired: Mutex<Vec<JoinHandle<()>>>,
    /// 内层包的去处，跨运行保留。UDP 通道在 stop 时关掉（映射跟着结束，下一个包重新建、重新准备）。
    shared: Arc<Shared>,
    /// 进程里唯一的编号：多个端点共用一个 TUN 时区分直通的回包。
    id: u64,
    /// 外层监听的端口（对端能主动握手）。
    listen_port: Option<u16>,
    /// 允许对端主动新建的 flow（inbound/endpoint.rs）。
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
            retired: Mutex::default(),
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

    /// 用户态 TCP（wireguard/stack.rs）每条连接的收发缓冲最大多大：`limits.relay-buffer` 的 [`TCP_BUFFER_PER_RELAY`] 倍，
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
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("WireGuard {} 已经停用", self.tag),
            ));
        }
        // 坏了的那次运行（外层断了、收包出错）：和换网一样整个作废（增代、关掉 UDP 通道），收包任务可能还没来得及做
        let old = self
            .running
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(old) = old {
            self.invalidate(Some(&old));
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
        let (running, inbox) = match started {
            Ok((ready, _)) => ready,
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
        // 启动期间换网 / 停止了：这次运行属于旧网络，不要
        if self.generation.load(Ordering::Relaxed) != generation
            || self.closed.load(Ordering::Relaxed)
        {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "启动期间网络变了，或者内核在停止",
            ));
        }
        // 起任务和发布在同一把锁里：停止时要么还没起，要么作废时找得到、会等它们
        *running.tasks.lock().unwrap_or_else(|e| e.into_inner()) = vec![
            tokio::spawn(receive(
                running.clone(),
                inbox,
                Arc::downgrade(self),
                self.shared.clone(),
                self.local_v4,
                self.local_v6,
                self.mtu,
            )),
            tokio::spawn(timers(running.clone())),
        ];
        let path = match running.path.as_slice() {
            [] => String::new(),
            path => format!("，外层经 {}", path.join("/")),
        };
        tracing::info!(
            "WireGuard {} 启动，{} 个对端{path}",
            self.tag,
            running.peers.len()
        );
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

    /// 准备一次运行（外层、对端的会话），任务由调用方起。返回（或者失败时带上）用的 detour 路径定下的编号，见 [`Plan`]。
    #[allow(clippy::type_complexity)]
    async fn start(
        self: &Arc<Self>,
        dns: &Dns,
    ) -> Result<((Arc<Running>, Inbox), Option<u64>), (io::Error, Option<u64>)> {
        let plan = self.plan(false).map_err(|e| (e, None))?;
        let id = plan.as_ref().map(|(id, _)| *id);
        let path = plan.map(|(_, picked)| picked);
        self.start_on(path, dns)
            .await
            .map(|ready| (ready, id))
            .map_err(|e| (e, id))
    }

    async fn start_on(
        self: &Arc<Self>,
        path: Option<Box<Picked>>,
        dns: &Dns,
    ) -> io::Result<(Arc<Running>, Inbox)> {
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
        Ok((running, inbox))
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
        // 停掉这次运行时先标记 dead、再取走任务：持着任务表的锁看，没 dead 的话之后登记的驱动一定会被取消、等到
        let mut tasks = running.tasks.lock().unwrap_or_else(|e| e.into_inner());
        if running.dead.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!("WireGuard {} 停了", self.tag),
            ));
        }
        let (stack, driver) = Stack::start(self, Run(Arc::downgrade(running)));
        tasks.push(driver);
        drop(tasks);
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

    /// 监听一个本地 TCP 端口（对端主动连过来，inbound/endpoint.rs）：谁发来的包都交给 `back`。端口被占着时返回 false。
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

    /// 网络变了 / 停止：丢掉这次运行（socket、会话、任务）。UDP 通道一起关掉：
    /// 用它们的映射结束，客户端的下一个包重新建通道、重新准备（按新网络握手）。
    fn stop(&self) {
        self.invalidate(None);
    }

    fn retire(&self, tasks: Vec<JoinHandle<()>>) {
        let mut retired = self.retired.lock().unwrap_or_else(|e| e.into_inner());
        retired.retain(|t| !t.is_finished());
        retired.extend(tasks);
    }

    /// 丢掉这次运行（`only`：只在现在的运行还是它时）。增代、清 UDP 表、摘下运行、清掉定下的 detour 路径在同一个临界区
    /// （先 udp 表再 running，和登记、发送的加锁顺序一致）：登记通道的看到旧代次就不会登记进清过的表，
    /// 发送的看不到摘下了一半的状态。取消的任务也在里面记下（[`retire`](Self::retire)）：并发的 shutdown
    /// 要么自己来摘，要么看得到它们，不会漏等。
    fn invalidate(&self, only: Option<&Arc<Running>>) {
        let mut udp = self.shared.udp.lock().unwrap_or_else(|e| e.into_inner());
        let mut slot = self.running.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(only) = only
            && !slot.as_ref().is_some_and(|r| Arc::ptr_eq(r, only))
        {
            return;
        }
        self.generation.fetch_add(1, Ordering::Relaxed);
        udp.clear();
        *self.plan.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(running) = slot.take() {
            self.retire(running.abort());
        }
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
}

impl super::Runtime for WireGuard {
    fn reset(&self) {
        self.stop();
    }

    fn stop_now(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.stop();
    }

    fn shutdown(&self) -> Vec<JoinHandle<()>> {
        self.stop_now();
        std::mem::take(&mut *self.retired.lock().unwrap_or_else(|e| e.into_inner()))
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

/// base64 的 32 字节密钥。
fn key(text: &str) -> anyhow::Result<[u8; 32]> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .context("不是 base64")?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("要 32 字节，是 {} 字节", bytes.len()))
}

#[cfg(test)]
pub(crate) mod fake;

#[cfg(test)]
mod tests;
