//! Tunnel：执行路由的结果。入站只和它打交道，分两步：
//!
//! 1. [`Tunnel::connect`]：路由，并准备好对端（连上出站，或者确定由 DNS 模块回答）
//! 2. 入站向客户端回复成功（socks5 要等连上之后才能回复，所以要分成两步）
//! 3. [`Tunnel::serve`]：在客户端和对端之间转发，直到连接结束
//!
//! 连接统计、连接表（[`connections`]）、"关闭所有连接"（[`Tunnel::reset`]）也放在这里，入站不用各自实现。
//!
//! UDP 没有连接，按 flow 处理，见 [`udp`]。
//!
//! 内核起的任务都经过 [`Tunnel::track`] 登记，[`Instance::stop`](crate::Instance::stop) 靠它等所有任务真正结束。

mod connections;
mod echo;
mod history;
mod rejects;
mod relay;
mod udp;

pub use self::connections::{ConnectionInfo, ConnectionPage, Reason};
pub(crate) use self::connections::{Handle, Registration};

pub use self::echo::{EchoEvent, EchoRequest, EchoSession};
pub use self::udp::{Reply, ReplyKind, UdpSession, unreachable_allowed};

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TrackedFuture;

use self::connections::{Connections, Counted, DomainSource, Route};
pub use self::rejects::Reject;
use self::rejects::Rejects;
use crate::config::LimitsConfig;
use crate::dial::{Budget, ByteBudget, Stream};
use crate::dns::{Dns, Reversed, Via};
use crate::health::{Checker, Key};
use crate::outbound::{Group, Outbound, Picked};
use crate::route::{Action, RejectMethod, Resume, Router, Verdict};
use crate::session::{Address, Metadata};
use crate::sniff::{Found, Protocols, Sniffed};

/// 从开始路由到连接建立，最多花多久。
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// `method: drop` 的 TCP 连接最多挂多久（从判决起，收到数据不续期），docs/design/reject.md 第 4 节。
pub const DROP_WAIT: Duration = Duration::from_secs(30);
/// 劫持的 DNS 连接上，多久没有收到一个完整的新查询就关闭（RFC 7766 建议几秒到几十秒）。
/// 写应答也用这个限时。
const DNS_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

/// 所有分组，两种顺序。
pub struct Groups {
    /// 依赖顺序（内层在前）：健康检查的调度器按它重新计算选择，下标就是 `Group` 的 id。
    pub ordered: Vec<Arc<Group>>,
    /// 配置里的书写顺序：[`Control`](crate::Control) 按它列给界面。
    pub listing: Vec<Arc<Group>>,
}

pub struct Tunnel {
    router: Router,
    dns: Arc<Dns>,
    /// DNS 服务器的 detour 指向的出站。DNS 只弱引用它们（出站强引用着 DNS 服务器，反过来会成环），由这里持有：
    /// 只被 detour 引用的节点也要活着（docs/design/dns-detour.md 第 3 节）。
    #[allow(dead_code)]
    detours: Vec<Outbound>,
    groups: Groups,
    /// 健康表，和分组交给调度器的请求。
    checker: Arc<Checker>,
    /// 同时最多几个健康检查（`limits.probes`）。
    probe_limit: usize,
    /// UDP NAT 映射的名额，每个映射拿一个，结束时还回来。
    udp_mappings: Arc<Semaphore>,
    /// UDP flow 的名额（所有映射一起），每个 flow 拿一个，删掉时还回来。
    udp_flows: Arc<Semaphore>,
    /// flow 名额不够、拒绝过新 flow 的次数。映射看到它变了，就在处理下一个包时清掉自己超时的 flow，
    /// 把名额还出来：每个映射平时只在自己满了时才清，别的映射的过期 flow 会一直占着全局名额。
    udp_flow_pressure: AtomicU64,
    /// UDP 排队缓冲的预算，一个字节一个名额。
    udp_buffer: Arc<ByteBudget>,
    /// UDP 通道的名额（所有映射一起），每个通道拿一个，删掉时还回来。
    udp_channels: Arc<Semaphore>,
    udp_timeout: Duration,
    /// 每个 UDP 会话最多同时回答多少个 system-dns 查询（见 `UdpSession::submit_dns`）：`dns-inflight` 的两倍。
    /// 等上游的查询最多 `dns-inflight` 个在问，比它多一些，排队的不至于马上被丢；fake-ip 和缓存命中马上答完，
    /// 不怎么占这些位置（但没有为它们单独留位置）。
    system_dns_concurrency: usize,
    /// TCP 连接的名额，每条连接拿一个，结束时还回来。
    tcp_connections: Arc<Semaphore>,
    /// TCP 转发每个方向的缓冲最大多少（`limits.relay-buffer`，relay.rs）。
    relay_buffer: usize,
    /// 同时在等的 `method: drop` TCP 连接（它们还各占着一个 `tcp_connections` 名额），满了改成立即拒绝。
    drop_waits: Arc<Semaphore>,
    /// 被规则拒绝的次数（TCP 按连接，UDP 按判决）和其中 `drop` 的次数，见 [`Stats`](crate::Stats)。
    route_rejects: AtomicU64,
    route_drops: AtomicU64,
    tasks: TaskTracker,
    /// 名额满了被拒绝的次数，限频告警。
    rejects: Arc<Rejects>,
    /// 各项名额的上限，算统计里的"用了多少"。
    limits: Limits,
    /// [`reset`](Self::reset) 时发一次，正在转发的连接、UDP 映射收到后结束。
    resets: watch::Sender<()>,
    /// 宿主看得到的策略状态变了（出站模式、分组的选择、成员的健康状态）时发一次，见 [`touch`](Self::touch)。
    changes: watch::Sender<()>,
    /// 换过几次网（[`reset`](Self::reset) 一次加一）。TCP 连接登记时记下（[`open_record`](Self::open_record)），
    /// 开始转发时对不上就是登记之后换过网，见 [`reset_since`](Self::reset_since)。
    epoch: AtomicU64,
    connections: Arc<Connections>,
    /// 用过的 ping 出口（tunnel/echo.rs）：换网时统一 reset 一次（多块 TUN 共用一个出口，不能各 reset 各的），
    /// 停止时取消它们的收包任务并等退出。
    echo_backends: std::sync::Mutex<Vec<Arc<dyn crate::outbound::EchoBackend>>>,
    /// 别的有运行状态的出站（hysteria2 的 QUIC 连接）：随换网 reset、随停止回收。
    runtimes: std::sync::Mutex<Vec<Arc<dyn crate::outbound::Runtime>>>,
    /// 所有 WireGuard 端点（要接受对端主动访问的，实例启动时起它们的接受任务）。
    endpoints: std::sync::Mutex<Vec<Arc<crate::outbound::WireGuard>>>,
    /// 远程规则集的下载绑定（`build` 时定好出站），运行中的刷新用（docs/design/rule-set.md 7.4）。
    remotes: Option<crate::resource::Remotes>,
    /// 测试用：能 ping 的节点都换成这个后端（tunnel/echo.rs）。
    #[cfg(test)]
    echo_override: std::sync::Mutex<Option<Arc<dyn crate::outbound::EchoBackend>>>,
}

struct Limits {
    udp_mappings: usize,
    udp_flows: usize,
    udp_buffer: usize,
    udp_channels: usize,
    tcp_connections: usize,
}

/// 路由并选到节点的结果。
pub(crate) enum Target {
    /// 交给这个节点（已经从分组里选出来了，`Picked` 里还有经过的分组）。
    Forward(Picked),
    /// 被劫持的 DNS 查询，由 DNS 模块回答。
    Dns,
    /// 被规则拒绝。
    Reject(RejectMethod),
    /// 走到了嗅探规则，还没裁定：读到首包后 [`Tunnel::resume_until`]（docs/design/sniff.md 第 4 节）。
    Sniff(Box<Paused>),
}

/// 停在嗅探规则的路由。
pub struct Paused {
    resume: Resume,
    trail: Trail,
}

impl Paused {
    /// 要嗅的协议（已经按连接的网络筛过）。
    pub fn protocols(&self) -> Protocols {
        self.resume.protocols
    }

    /// 首包最多等多久。
    pub fn timeout(&self) -> Duration {
        self.resume.rule.timeout
    }
}

/// 路由过程中给连接表和日志记下的：客户端原来的目标，反查、嗅出的域名，规则改写之前的目标。
struct Trail {
    original: Address,
    restored: Address,
    domain: Option<(Arc<str>, DomainSource)>,
}

/// 客户端将要和谁通信。
pub enum Peer {
    /// 出站连好的流。
    Remote(Stream),
    /// 被劫持的 DNS 查询，由 DNS 模块回答。
    Dns,
    /// 被规则拒绝。`drop` 时带着等待（[`DropWait`]）；等待名额满了的已经改成 `default`。
    Reject(RejectMethod, Option<DropWait>),
    /// 路由停在嗅探规则，还没拨号：[`Tunnel::serve`] 读首包、续判、拨号（docs/design/sniff.md 4.1）。
    /// 带着路由开始时定的期限。
    Sniff(Box<Paused>, tokio::time::Instant),
}

/// 一条 `method: drop` 的 TCP 连接的等待，判决时就定下：名额、截止时间、换网通知都从判决起算，
/// 不会因为入站在 connect 和 serve 之间耽搁了而晚开始、错过这期间的换网。
pub struct DropWait {
    _permit: OwnedSemaphorePermit,
    deadline: tokio::time::Instant,
    reset: Pin<Box<dyn Future<Output = ()> + Send>>,
}

/// [`Tunnel::connect`] 的结果：对端，和这条连接在连接表里的登记（交给 [`Tunnel::serve`]，转发结束时关账）。
pub struct Connected {
    peer: Peer,
    conn: Registration,
}

impl Connected {
    /// 被规则拒绝时是实际的方法（`drop` 等待名额满了的已经是 `default`）。入站据此回复：
    /// socks5 在 `default` 时回复 `0x02`、`drop` 时不回复；裸 TCP 在 `default` 时零 linger 关闭（RST）。
    /// 之后都照常交给 [`Tunnel::serve`]：`drop` 在那里等。
    pub fn rejected(&self) -> Option<RejectMethod> {
        match self.peer {
            Peer::Reject(method, _) => Some(method),
            _ => None,
        }
    }
}

/// `limits.udp-buffer` 的预算和拒绝计数。在出站之前建好：hysteria2、WireGuard 的外层经 detour 时，
/// 发出的每个包都按它复制（docs/design/layers.md 第 8 节），之后交给 [`Tunnel::new`] 共用同一份。
pub struct UdpBuffer {
    bytes: Arc<ByteBudget>,
    rejects: Arc<Rejects>,
}

impl UdpBuffer {
    pub fn new(limits: &LimitsConfig) -> Self {
        let rejects = Arc::new(Rejects::default());
        let counts = rejects.clone();
        let bytes =
            ByteBudget::with_rejection(limits.udp_buffer, move || counts.note(Reject::UdpBuffer));
        UdpBuffer {
            bytes: Arc::new(bytes),
            rejects,
        }
    }

    /// 出站拿着的预算：申请不到时记进 `udp_buffer_rejects`。回调只拿着计数器，不拿着 Tunnel。
    pub fn budget(&self) -> Budget {
        self.bytes.clone()
    }
}

impl Tunnel {
    /// 组装和校验在 config::build 里做。
    pub fn new(
        router: Router,
        dns: Arc<Dns>,
        detours: Vec<Outbound>,
        groups: Groups,
        checker: Arc<Checker>,
        limits: &LimitsConfig,
        buffer: UdpBuffer,
    ) -> Self {
        // DNS 经 detour 用报文通道问上游时，发的包也用 udp-buffer 的预算（docs/design/dns-detour.md 第 5 节）
        dns.bind_budget(buffer.budget());
        let UdpBuffer {
            bytes: udp_buffer,
            rejects,
        } = buffer;
        Tunnel {
            router,
            dns,
            detours,
            groups,
            checker,
            probe_limit: limits.probes,
            udp_mappings: Arc::new(Semaphore::new(limits.udp_mappings)),
            udp_flows: Arc::new(Semaphore::new(limits.udp_flows)),
            udp_flow_pressure: AtomicU64::new(0),
            udp_buffer,
            udp_channels: Arc::new(Semaphore::new(limits.udp_channels)),
            udp_timeout: limits.udp_timeout,
            system_dns_concurrency: limits.dns_inflight.saturating_mul(2),
            tcp_connections: Arc::new(Semaphore::new(limits.tcp_connections)),
            relay_buffer: limits.relay_buffer,
            drop_waits: Arc::new(Semaphore::new(drop_wait_limit(limits.tcp_connections))),
            route_rejects: AtomicU64::new(0),
            route_drops: AtomicU64::new(0),
            tasks: TaskTracker::new(),
            rejects,
            limits: Limits {
                udp_mappings: limits.udp_mappings,
                udp_flows: limits.udp_flows,
                udp_buffer: limits.udp_buffer,
                udp_channels: limits.udp_channels,
                tcp_connections: limits.tcp_connections,
            },
            resets: watch::Sender::new(()),
            changes: watch::Sender::new(()),
            epoch: AtomicU64::new(0),
            connections: Arc::new(Connections::new(limits.connection_history)),
            echo_backends: Default::default(),
            runtimes: Default::default(),
            endpoints: Default::default(),
            remotes: None,
            #[cfg(test)]
            echo_override: Default::default(),
        }
    }

    /// 默认网卡换了：通知所有正在转发的连接和 UDP 映射结束，换网前发出、之后才回来的
    /// DNS 应答不再写进缓存（已有的缓存照旧按 TTL 用）。它们的 socket 绑的还是旧网卡、用的还是旧地址，
    /// 留着只会一直卡到超时。客户端会重连，UDP 的下一个包重新建映射。还在建立中的 TCP 连接不打断（它们有自己的时限），
    /// 连上之后一开始转发就结束：登记时记下的网络代数对不上（[`reset_since`](Self::reset_since)）。
    /// 桌面上由 `Network::watch` 调用，托管模式下由宿主通过 [`Control::network_changed`](crate::Control::network_changed) 调用。
    pub fn reset(&self) {
        self.dns.network_changed();
        for backend in self.echo_backends.lock().unwrap().iter() {
            backend.reset();
        }
        for runtime in self.runtimes.lock().unwrap().iter() {
            runtime.reset();
        }
        // 先加代数再通知：开始转发的连接先订阅再比代数，两步之间的换网也不会漏（reset_since）
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.resets.send_replace(());
    }

    /// 登记一个 WireGuard 端点：随换网 reset、随停止回收；要接受对端主动访问的，实例启动时起接受任务。
    pub(crate) fn register_endpoint(&self, wg: Arc<crate::outbound::WireGuard>) {
        self.register_runtime(wg.clone());
        self.endpoints.lock().unwrap().push(wg);
    }

    /// 所有 WireGuard 端点。
    pub(crate) fn endpoints(&self) -> Vec<Arc<crate::outbound::WireGuard>> {
        self.endpoints.lock().unwrap().clone()
    }

    /// 登记一个有运行状态的出口（WireGuard 端点）：换网时 reset，停止时回收（见 [`shutdown`](Self::shutdown)）。
    pub(crate) fn register_runtime(&self, runtime: Arc<dyn crate::outbound::EchoBackend>) {
        let mut runtimes = self.echo_backends.lock().unwrap();
        if !runtimes.iter().any(|r| Arc::ptr_eq(r, &runtime)) {
            runtimes.push(runtime);
        }
    }

    /// 实例被直接 drop（没有 stop）时：关掉有运行状态的出站的连接。宿主可能还拿着 `Control`（它持有 Tunnel），
    /// 不关的话 hysteria2 的连接会一直保活、跳端口。
    pub(crate) fn close_runtimes(&self) {
        // 当作停止：之后（入站任务还没完全结束时）也不再建新连接。可能不在运行时里：只做同步的关闭
        for runtime in self.runtimes.lock().unwrap().iter() {
            runtime.stop_now();
        }
    }

    /// 登记一个有运行状态的出站（hysteria2）。
    pub(crate) fn register_outbound_runtime(&self, runtime: Arc<dyn crate::outbound::Runtime>) {
        self.runtimes.lock().unwrap().push(runtime);
    }

    /// `build` 里设置远程规则集的绑定。
    pub(crate) fn set_remotes(&mut self, remotes: crate::resource::Remotes) {
        self.remotes = Some(remotes);
    }

    pub(crate) fn remotes(&self) -> Option<&crate::resource::Remotes> {
        self.remotes.as_ref()
    }

    pub(crate) fn remote_sets(&self) -> &[crate::resource::RemoteSet] {
        self.remotes.as_ref().map_or(&[], |r| &r.sets)
    }

    /// 订阅 [`reset`](Self::reset)：收包循环里的会话用它同步检查是不是换了网。
    pub(crate) fn reset_receiver(&self) -> watch::Receiver<()> {
        self.resets.subscribe()
    }

    /// 等下一次 [`reset`](Self::reset)。之前的不算。
    fn reset_signal(&self) -> impl Future<Output = ()> + use<> {
        let mut resets = self.resets.subscribe();
        async move {
            // 发送端归 Tunnel，Tunnel 活着就不会出错
            let _ = resets.changed().await;
        }
    }

    /// 等第 `epoch` 代网络之后的下一次 [`reset`](Self::reset)：那之后已经换过网的话马上返回。
    /// 连接在登记时记下代数，从登记起就不会漏掉换网，不管拨号花了多久。
    fn reset_since(&self, epoch: u64) -> impl Future<Output = ()> + use<> {
        let mut resets = self.resets.subscribe();
        // 先订阅再看代数：两步之间换的网，代数已经变了（reset 里先加代数再通知）
        let missed = self.epoch.load(Ordering::SeqCst) != epoch;
        async move {
            if !missed {
                let _ = resets.changed().await;
            }
        }
    }

    /// 登记一个要放进任务里跑的 future。任务归谁所有、谁来取消还是照旧（JoinSet），
    /// 这里只负责让 [`shutdown`](Self::shutdown) 能等到它真正结束（被取消的任务也要等它被 drop）。
    pub fn track<F: Future>(&self, future: F) -> TrackedFuture<F> {
        self.tasks.track_future(future)
    }

    /// 等所有登记过的任务结束。调用前要先取消它们（停掉入站），否则会一直等下去。
    pub async fn shutdown(&self) {
        self.tasks.close();
        self.tasks.wait().await;
        let backends = std::mem::take(&mut *self.echo_backends.lock().unwrap());
        // 先全部停掉、收齐句柄再等：等的途中被取消时，后面的后端也已经停了（端口还回去了）
        let runtimes = std::mem::take(&mut *self.runtimes.lock().unwrap());
        let readers: Vec<_> = backends
            .iter()
            .flat_map(|backend| backend.shutdown())
            .chain(runtimes.iter().flat_map(|runtime| runtime.shutdown()))
            .collect();
        for reader in readers {
            let _ = reader.await;
        }
        self.dns.close();
    }

    pub(crate) fn udp_counters(&self) -> &crate::udp_stats::UdpCounters {
        &self.udp_buffer.counters
    }

    /// 现在各项资源用了多少，见 [`Stats`](crate::Stats)。只读计数，很快。
    pub fn stats(&self) -> crate::Stats {
        let used = |limit: usize, s: &Semaphore| limit - s.available_permits();
        let (upload, download) = self.connections.totals();
        let udp = self.udp_counters();
        let mut stats = crate::Stats {
            upload,
            download,
            uptime_ms: self.connections.uptime_ms(),
            tasks: self.tasks.len(),
            tcp_connections: used(self.limits.tcp_connections, &self.tcp_connections),
            udp_mappings: used(self.limits.udp_mappings, &self.udp_mappings),
            udp_flows: used(self.limits.udp_flows, &self.udp_flows),
            udp_channels: used(self.limits.udp_channels, &self.udp_channels),
            udp_buffer: self.limits.udp_buffer - self.udp_buffer.available(),
            udp_mapping_rejects: self.rejects.count(Reject::UdpMapping),
            udp_flow_rejects: self.rejects.count(Reject::UdpFlow),
            udp_channel_rejects: self.rejects.count(Reject::UdpChannel),
            tcp_connection_rejects: self.rejects.count(Reject::TcpConnection),
            system_dns_rejects: self.rejects.count(Reject::SystemDns),
            udp_buffer_rejects: self.rejects.count(Reject::UdpBuffer),
            udp_reply_queue_rejects: self.rejects.count(Reject::UdpReplyQueue),
            tcp_drop_wait_rejects: self.rejects.count(Reject::TcpDropWait),
            route_rejects: self.route_rejects.load(Ordering::Relaxed),
            route_drops: self.route_drops.load(Ordering::Relaxed),
            udp_socks_received: udp.socks_received.get(),
            udp_socks_invalid: udp.socks_invalid.get(),
            udp_direct_received: udp.direct_received.get(),
            udp_tproxy_received: udp.tproxy_received.get(),
            udp_tproxy_invalid: udp.tproxy_invalid.get(),
            udp_tun_received: udp.tun_received.get(),
            udp_tun_filtered: udp.tun_filtered.get(),
            udp_mapping_queue_rejects: udp.mapping_queue_rejects.get(),
            udp_pending_rejects: udp.pending_rejects.get(),
            udp_mapping_limit_rejects: udp.mapping_limit_rejects.get(),
            udp_route_denied: udp.route_denied.get(),
            udp_setup_drops: udp.setup_drops.get(),
            udp_channel_sent: udp.channel_sent.get(),
            udp_channel_send_failures: udp.channel_send_failures.get(),
            udp_channel_queue_rejects: udp.channel_queue_rejects.get(),
            udp_channel_received: udp.channel_received.get(),
            udp_channel_discarded: udp.channel_discarded.get(),
            udp_outer_sent: udp.outer_sent.get(),
            udp_outer_send_failures: udp.outer_send_failures.get(),
            udp_outer_received: udp.outer_received.get(),
            udp_wg_decrypt_failures: udp.wg_decrypt_failures.get(),
            udp_wg_filtered: udp.wg_filtered.get(),
            udp_wg_queue_rejects: udp.wg_queue_rejects.get(),
            udp_hy2_session_queue_rejects: udp.hy2_session_queue_rejects.get(),
            udp_hy2_datagram_queue_rejects: udp.hy2_datagram_queue_rejects.get(),
            udp_hy2_datagram_pressure_rejects: udp.hy2_datagram_pressure_rejects.get(),
            udp_hy2_datagram_evictions: udp.hy2_datagram_evictions.get(),
            udp_hy2_datagrams_submitted: udp.hy2_datagrams_submitted.get(),
            udp_hy2_datagram_send_failures: udp.hy2_datagram_send_failures.get(),
            udp_hy2_datagrams_received: udp.hy2_datagrams_received.get(),
            udp_client_sent: udp.client_sent.get(),
            udp_client_send_failures: udp.client_send_failures.get(),
            ..Default::default()
        };
        self.dns.fill_stats(&mut stats);
        stats
    }

    /// 流量图的数据：按秒的流水账里 `since` 之后已经结束的秒，加上现在的累计，见 [`TrafficPage`](crate::TrafficPage)。
    pub fn traffic(&self, since: Option<u64>) -> crate::TrafficPage {
        let used = |limit: usize, s: &Semaphore| limit - s.available_permits();
        let window = self.connections.history(since);
        let (upload, download) = self.connections.totals();
        crate::TrafficPage {
            from: window.from,
            to: window.to,
            buckets: window.buckets,
            sampled_ms: window.sampled_ms,
            upload,
            download,
            connections: used(self.limits.tcp_connections, &self.tcp_connections)
                + used(self.limits.udp_flows, &self.udp_flows),
        }
    }

    /// 出站模式、分组的选择或成员的健康状态变了：叫醒在等的宿主（[`Control::changes`](crate::Control::changes)）。
    /// 只在手动切换、调度器发布结果时调用，不在转发路径上。没人在等时只是换一次值。
    pub fn touch(&self) {
        self.changes.send_replace(());
    }

    /// 等 [`touch`](Self::touch) 的一端。
    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// 所有分组，依赖顺序（内层在前）。
    pub fn groups(&self) -> &[Arc<Group>] {
        &self.groups.ordered
    }

    /// 所有分组，按配置里的书写顺序。
    pub fn listing(&self) -> &[Arc<Group>] {
        &self.groups.listing
    }

    pub fn router(&self) -> &Router {
        &self.router
    }

    pub fn checker(&self) -> &Arc<Checker> {
        &self.checker
    }

    pub fn dns(&self) -> &Dns {
        &self.dns
    }

    /// 这次运行从现在开始：连接表、流量历史、运行时长从这里算起。建好以后可能放了一阵才启动
    /// （托管模式下要等 App 设置网卡），那段时间不算运行。
    pub fn begin(&mut self) {
        self.connections = Arc::new(self.connections.fresh());
    }

    /// 连接表，见 [`connections`]。
    pub fn connections(&self) -> &Connections {
        &self.connections
    }

    #[cfg(test)]
    pub(crate) fn dns_arc(&self) -> &Arc<Dns> {
        &self.dns
    }

    pub fn probe_limit(&self) -> usize {
        self.probe_limit
    }

    /// UDP 映射多久没有客户端发出的包就结束，见 [`LimitsConfig::udp_timeout`]。
    pub fn udp_timeout(&self) -> Duration {
        self.udp_timeout
    }

    /// 给一条新的 TCP 连接拿名额，连接结束时 drop。名额用完时记一次拒绝、返回 None，入站应当关闭这条连接。
    pub fn tcp_permit(&self) -> Option<OwnedSemaphorePermit> {
        let permit = self.tcp_connections.clone().try_acquire_owned().ok();
        if permit.is_none() {
            self.reject(Reject::TcpConnection);
        }
        permit
    }

    /// 执行了一次规则拒绝：TCP 每条连接一次，UDP 每次映射接受的判决一次（见 [`Stats::route_rejects`](crate::Stats)）。
    pub(crate) fn count_reject(&self, method: RejectMethod) {
        self.route_rejects.fetch_add(1, Ordering::Relaxed);
        if method == RejectMethod::Drop {
            self.route_drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 在连接表里登记一条 TCP 连接（TUN 在 SYN 上路由前登记，inbound/tun/judge.rs）。记下现在是第几代网络：
    /// 登记之后（路由、拨号期间）换了网，开始转发时就结束它（[`serve`](Self::serve)）。
    pub(crate) fn open_record(&self, meta: &Metadata) -> Registration {
        let epoch = self.epoch.load(Ordering::SeqCst);
        self.connections
            .open(meta, Arc::new(Notify::new()))
            .at_epoch(epoch)
    }

    /// TCP 连接还剩几个名额（新连接 accept 时各拿一个，没有了会被马上关掉）。TUN 在 SYN 上就按它决定还交不交。
    pub(crate) fn tcp_available(&self) -> usize {
        self.tcp_connections.available_permits()
    }

    /// 名额满了，拒绝了一次（计数，限频告警）。
    pub fn reject(&self, kind: Reject) {
        self.rejects.note(kind);
    }

    /// 登记进连接表，路由并连上对端。整个过程（路由时的解析、出站的解析、TCP 连接、代理握手）共用一个时限。
    /// 期间被请求关闭（[`Control::close_connection`](crate::Control::close_connection)）就停下。
    pub async fn connect(&self, meta: &mut Metadata) -> io::Result<Connected> {
        let mut conn = self.open_record(meta);
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        let handle = conn.handle().clone();
        let mode = self.router.current_mode();
        let target = tokio::select! {
            target = self.route_until(meta, &handle, mode, deadline) => target,
            () = handle.closed() => Err(closed()),
        };
        match target {
            Ok(target) => self.connect_routed(meta, conn, target, deadline).await,
            Err(e) => {
                conn.fail(&e);
                Err(e)
            }
        }
    }

    /// 路由已经做完（TUN 在 SYN 上做的，inbound/tun/judge.rs）：按结果连上对端。`conn` 是路由时登记的记录，
    /// `deadline` 是路由开始时定下的期限（路由和拨号共用一个时限）。
    pub(crate) async fn connect_routed(
        &self,
        meta: &Metadata,
        mut conn: Registration,
        target: Target,
        deadline: tokio::time::Instant,
    ) -> io::Result<Connected> {
        let handle = conn.handle().clone();
        let result = tokio::select! {
            result = self.dial(meta, target, deadline) => result,
            () = handle.closed() => Err(closed()),
        };
        match result {
            // 拒绝不算连上：留在 connecting，直接记成 rejected（没走到 serve 也是）
            Ok(peer @ Peer::Reject(..)) => {
                handle.rejected();
                conn.end(Reason::Rejected);
                Ok(Connected { peer, conn })
            }
            // 还在连接中：serve 读首包、续判、拨号
            Ok(peer @ Peer::Sniff(..)) => {
                conn.fail(&"还没读到首包就结束了");
                Ok(Connected { peer, conn })
            }
            Ok(peer) => {
                handle.established(true);
                // 没走到 serve 就结束（比如 socks5 回复成功时客户端断了）算出错；serve 会改成实际的结果
                conn.fail(&"还没开始转发就结束了");
                Ok(Connected { peer, conn })
            }
            Err(e) => {
                conn.fail(&e);
                Err(e)
            }
        }
    }

    /// 在 `deadline` 之前路由完（按模式 `mode`），超时算出错。
    pub(crate) async fn route_until(
        &self,
        meta: &mut Metadata,
        conn: &Handle,
        mode: crate::mode::Mode,
        deadline: tokio::time::Instant,
    ) -> io::Result<Target> {
        match tokio::time::timeout_at(deadline, self.route_in(meta, conn, mode)).await {
            Ok(target) => target,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("连接 {} 超时", meta.dst),
            )),
        }
    }

    /// 按路由结果准备对端：拨号，或者劫持、拒绝。
    async fn dial(
        &self,
        meta: &Metadata,
        target: Target,
        deadline: tokio::time::Instant,
    ) -> io::Result<Peer> {
        let picked = match target {
            Target::Forward(picked) => picked,
            Target::Dns => return Ok(Peer::Dns),
            Target::Sniff(paused) => return Ok(Peer::Sniff(paused, deadline)),
            Target::Reject(method) => {
                self.count_reject(method);
                if method == RejectMethod::Default {
                    return Ok(Peer::Reject(method, None));
                }
                // 等待的名额满了就立即拒绝，否则高频的 drop 会把 TCP 名额长期占满（docs/design/reject.md 第 4 节）
                return Ok(match self.drop_waits.clone().try_acquire_owned() {
                    Ok(permit) => Peer::Reject(
                        method,
                        Some(DropWait {
                            _permit: permit,
                            deadline: tokio::time::Instant::now() + DROP_WAIT,
                            reset: Box::pin(self.reset_signal()),
                        }),
                    ),
                    Err(_) => {
                        self.reject(Reject::TcpDropWait);
                        Peer::Reject(RejectMethod::Default, None)
                    }
                });
            }
        };
        // 拨号超时也要知道是哪个节点，见下面
        let result =
            match tokio::time::timeout_at(deadline, picked.connect(meta.dial(), &self.dns)).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("连接 {} 超时", meta.dst),
                )),
            };
        if result.is_err() {
            // 节点可能坏了：经过的自动分组按自己的条件测它一次（有频率限制）。
            // 不直接标记不通，一个目标连不上不代表节点坏了
            // detour 路径上每一跳经过的自动分组也一样（docs/design/layers.md 第 3 节）：测的是那一跳的节点
            let mut hop = Some(&picked);
            while let Some(p) = hop {
                for group in p.groups.iter().filter(|g| g.is_auto()) {
                    self.checker.passive(Key {
                        node: p.node.clone(),
                        condition: group.condition().clone(),
                    });
                }
                hop = p.via.as_deref();
            }
        }
        result.map(Peer::Remote)
    }

    /// 路由，是分组的话选到节点，结果记进连接表（`conn`）和日志。TCP 连接和 UDP flow 共用。
    /// 只在这里选一次：之后拨号、建 UDP 通道、解析目标都用选出来的节点，期间切换选择也不影响它
    /// （docs/design/groups.md 3.1）。
    ///
    /// 路由前先反查一次目标 IP（[`Dns::reverse`]）：假 IP 换回域名，之后和客户端直接给出域名一样处理
    /// （UDP 的 flow 仍按假 IP 记，回包换回假 IP，见 udp/mapping.rs）；查不到映射的假 IP 不能猜，拒绝。
    /// 真实 IP 的反查结果只记成提示。
    async fn route(&self, meta: &mut Metadata, conn: &Handle) -> io::Result<Target> {
        self.route_in(meta, conn, self.router.current_mode()).await
    }

    /// 同 [`route`](Self::route)，按调用方取好的模式。
    async fn route_in(
        &self,
        meta: &mut Metadata,
        conn: &Handle,
        mode: crate::mode::Mode,
    ) -> io::Result<Target> {
        // 反查、规则（override）都可能改写目标，连接表和日志都要原来的
        let original = meta.dst.clone();
        let mut domain = None;
        if let Address::Ip(addr) = meta.dst {
            match self.dns.reverse(addr.ip()) {
                Reversed::None => {}
                Reversed::Fake(Some((name, lease))) => {
                    meta.dst = Address::Domain(name.to_string(), addr.port());
                    meta.fake = Some(lease);
                    domain = Some((name, DomainSource::FakeIp));
                }
                Reversed::Fake(None) => {
                    tracing::info!(
                        "[{}] {} {} => {addr} 是没有映射的假 IP（已经回收，或者内核重启过），拒绝",
                        meta.inbound,
                        meta.network,
                        meta.source
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("假 IP {} 没有对应的域名", addr.ip()),
                    ));
                }
                Reversed::Hint(name) => {
                    meta.domain_hint = Some(name.clone());
                    domain = Some((name, DomainSource::Hint));
                }
            }
        }
        // 规则 override 时会换掉目标，记下换之前的
        let trail = Trail {
            original,
            restored: meta.dst.clone(),
            domain,
        };
        let verdict = self.router.route_in(meta, &self.dns, mode).await;
        self.conclude(meta, conn, verdict, trail)
    }

    /// 嗅完了（`found` 是嗅出的域名，没嗅出是 None），从停下的地方接着路由，在 `deadline` 之前路由完。
    /// 嗅出的域名记成提示（覆盖反查的），命中规则的 `skip-domain` 的不要（docs/design/sniff.md 第 3 节）。
    pub(crate) async fn resume_until(
        &self,
        meta: &mut Metadata,
        conn: &Handle,
        paused: Box<Paused>,
        found: Option<Found>,
        deadline: tokio::time::Instant,
    ) -> io::Result<Target> {
        let timed_out =
            |dst: &Address| io::Error::new(io::ErrorKind::TimedOut, format!("连接 {dst} 超时"));
        // 等首包时已经到了整个连接的期限：直接结束，不再选节点、记拒绝
        if tokio::time::Instant::now() >= deadline {
            return Err(timed_out(&meta.dst));
        }
        let Paused { resume, mut trail } = *paused;
        if let Some(found) = found.filter(|f| resume.rule.accepts(f)) {
            let name: Arc<str> = found.domain.into();
            meta.domain_hint = Some(name.clone());
            trail.domain = Some((name, DomainSource::sniffed(found.protocol)));
        }
        let resumed = async {
            let verdict = self.router.resume(meta, &self.dns, resume).await;
            // 续判可能等了 DNS：期间被关闭、到期的不再选节点、记日志
            if conn.close_requested() {
                return Err(closed());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(timed_out(&meta.dst));
            }
            self.conclude(meta, conn, verdict, trail)
        };
        tokio::time::timeout_at(deadline, resumed)
            .await
            .unwrap_or_else(|_| Err(timed_out(&meta.dst)))
    }

    /// 路由走完了一段：停在嗅探规则的原样交回去；裁定了的选节点，结果记进连接表和日志。
    fn conclude(
        &self,
        meta: &Metadata,
        conn: &Handle,
        verdict: Verdict<'_>,
        trail: Trail,
    ) -> io::Result<Target> {
        let (action, rule) = match verdict {
            Verdict::Done(action, rule) => (action, rule),
            Verdict::Sniff(resume) => {
                return Ok(Target::Sniff(Box::new(Paused { resume, trail })));
            }
        };
        let target = match action {
            Action::Forward(outbound) => outbound.pick().and_then(|picked| {
                // 从端点进来的又交回同一个端点：对端发给本端的包又发回隧道，绕圈。经过的 detour 路径上也不行。
                // 只看端点：普通入站和出站是两个名字空间，同名（入站 direct、出站 direct）是正常的
                let mut hop = Some(&picked);
                while let Some(p) = hop {
                    if p.node.wireguard().is_some() && *p.node.tag == *meta.inbound {
                        return Err(io::Error::other(format!(
                            "从 {} 进来的连接又交回 {}（回环）",
                            meta.inbound, picked
                        )));
                    }
                    hop = p.via.as_deref();
                }
                Ok(Target::Forward(picked))
            }),
            Action::HijackDns => Ok(Target::Dns),
            // 拒绝真正执行时才计数（`count_reject`）：UDP 的判决回到映射时，flow 可能已经被关掉、重建了
            Action::Reject(method) => Ok(Target::Reject(*method)),
        };
        let route = Route {
            domain: trail.domain,
            override_dst: (meta.dst != trail.restored).then(|| meta.dst.clone()),
            resolved: meta
                .resolved
                .as_ref()
                .map(|r| Route::resolved(&r.ips, &r.server.tag)),
            rule: rule.clone(),
            chain: match &target {
                Ok(Target::Forward(picked)) => picked
                    .groups
                    .iter()
                    .map(|g| g.tag().to_string())
                    .chain([picked.node.tag.clone()])
                    .collect(),
                Ok(_) => vec![action.to_string()],
                Err(_) => Vec::new(),
            },
            via: match &target {
                Ok(Target::Forward(picked)) => picked.via_hops(),
                _ => Vec::new(),
            },
        };
        if tracing::enabled!(tracing::Level::INFO) {
            log_route(meta, &trail.original, &route, action, &target);
        }
        conn.routed(route);
        target
    }

    /// 在客户端和对端之间转发，直到连接结束（或者被请求关闭），按结束的方式关账。
    /// 字节数按客户端这一侧算（[`Counted`]）。
    pub async fn serve<S>(
        &self,
        meta: &mut Metadata,
        connected: Connected,
        client: &mut S,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let Connected { peer, mut conn } = connected;
        // 停在嗅探的：读首包、续判、拨号。读出的字节之后回放给对端（或 DNS 劫持）
        let mut first = Vec::new();
        let peer = match peer {
            Peer::Sniff(paused, deadline) => {
                let handle = conn.handle().clone();
                // 关闭请求放在前面：已经受理的关闭不再续判、记拒绝、拨号
                let resolved = tokio::select! {
                    biased;
                    () = handle.closed() => Err(closed()),
                    peer = self.sniff_and_dial(meta, &handle, paused, deadline, client, &mut first) => peer,
                };
                match resolved {
                    Ok(peer @ Peer::Reject(..)) => {
                        handle.rejected();
                        conn.end(Reason::Rejected);
                        // `default`：交给入站零 linger 关闭（RST），见 [`RejectedAfterSniff`]
                        if let Peer::Reject(RejectMethod::Default, _) = peer {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                RejectedAfterSniff,
                            ));
                        }
                        peer
                    }
                    Ok(peer) => {
                        handle.established(true);
                        peer
                    }
                    Err(e) => {
                        conn.fail(&e);
                        return Err(e);
                    }
                }
            }
            peer => peer,
        };
        if let Peer::Reject(_, wait) = peer {
            // 已经记成 rejected，被打断时改成相应的原因
            if let Some(wait) = wait {
                drop(first);
                let handle = conn.handle().clone();
                tokio::select! {
                    // 客户端发的数据读出来丢掉，不算流量
                    () = drain(client) => {}
                    () = tokio::time::sleep_until(wait.deadline) => {}
                    () = wait.reset => conn.end(Reason::NetworkChanged),
                    () = handle.closed() => conn.end(Reason::Closed),
                }
            }
            return Ok(());
        }
        // 开始转发了：connect 预设的"还没开始转发"不再适用。被 abort（内核停止）时就按 done / stopped 记
        conn.end(Reason::Done);
        let handle = conn.handle().clone();
        let mut client = Rewind::new(first, client);
        let mut client = Counted::new(&mut client, &handle);
        let result = match peer {
            // 一边关闭写方向后，另一个方向继续转发，直到两边都结束。换网从登记时算：路由、拨号期间换了网，
            // socket 绑的可能是旧网卡，一开始转发就结束
            Peer::Remote(mut remote) => tokio::select! {
                copied = relay::copy_bidirectional(&mut client, &mut remote, self.relay_buffer) => match copied {
                    // 半关闭以后太久没有数据（relay.rs 的 HALF_CLOSE_IDLE）：空闲结束，记成 idle，不算出错。
                    // 发给客户端的都交完了就正常关；客户端还在等数据时把错误交给入站，让它用 RST 关（needs_reset），
                    // 免得客户端读到 EOF、把截断的回复当成完整的
                    Err(e) if let Some(to_client_done) = relay::HalfClosedIdle::of(&e).map(|idle| idle.to_a_done) => {
                        conn.end(Reason::Idle);
                        return if to_client_done { Ok(()) } else { Err(e) };
                    }
                    copied => copied.map(drop),
                },
                () = self.reset_since(conn.epoch()) => {
                    conn.end(Reason::NetworkChanged);
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "网络变了，关闭连接"));
                }
                () = handle.closed() => Err(closed()),
            },
            Peer::Dns => tokio::select! {
                result = self.serve_dns(meta, &mut client) => result,
                () = handle.closed() => Err(closed()),
            },
            Peer::Reject(..) | Peer::Sniff(..) => unreachable!("上面处理过了"),
        };
        if let Err(e) = &result {
            conn.fail(e);
        }
        result
    }

    /// 读首包、嗅探，从停下的地方接着路由，再按结果拨号（docs/design/sniff.md 4.1）。读出的字节留在 `first` 里。
    async fn sniff_and_dial<S: AsyncRead + Unpin>(
        &self,
        meta: &mut Metadata,
        handle: &Handle,
        paused: Box<Paused>,
        deadline: tokio::time::Instant,
        client: &mut S,
        first: &mut Vec<u8>,
    ) -> io::Result<Peer> {
        let wait = (tokio::time::Instant::now() + paused.timeout()).min(deadline);
        let found = read_first(client, paused.protocols(), wait, first).await?;
        let target = self
            .resume_until(meta, handle, paused, found, deadline)
            .await?;
        self.dial(meta, target, deadline).await
    }

    /// 在 TCP 上回答 DNS 查询（RFC 1035 4.2.2）：每个报文前面有 2 字节的长度。
    /// 一条连接上可以连续问多次，一次回答一个。
    async fn serve_dns<S>(&self, meta: &Metadata, client: &mut S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            // 整个查询（长度和内容）都要在限时内收到，只发了一半就不动的客户端也会被关掉
            let read = async {
                let len = client.read_u16().await?;
                let mut request = vec![0u8; len.into()];
                client.read_exact(&mut request).await?;
                io::Result::Ok(request)
            };
            let request = match tokio::time::timeout(DNS_IDLE_TIMEOUT, read).await {
                Ok(Ok(request)) => request,
                // 客户端问完了，正常关闭
                Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(()),
            };

            let response = self.dns.exchange(&request, &meta.inbound, Via::Tcp).await?;
            let len = u16::try_from(response.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "DNS 应答太长"))?;
            let mut framed = Vec::with_capacity(2 + response.len());
            framed.extend_from_slice(&len.to_be_bytes());
            framed.extend_from_slice(&response);
            // 客户端不读、缓冲区满了时，也不能一直挂着
            tokio::time::timeout(DNS_IDLE_TIMEOUT, client.write_all(&framed))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS 应答写不出去"))??;
        }
    }
}

/// [`Tunnel::serve`] 返回的这个错误要入站用 RST 结束客户端（零 linger 关闭），不能正常关：
/// - 嗅探后才被规则拒绝（`default`，[`RejectedAfterSniff`]）：已经回复过客户端，RST 才表示拒绝；
/// - 半关闭以后空闲被切断时客户端还在等数据（relay.rs 的 `HalfClosedIdle`）：正常关的话客户端读到 EOF，
///   会把截断的回复当成完整的。
pub fn needs_reset(e: &io::Error) -> bool {
    RejectedAfterSniff::is(e) || relay::HalfClosedIdle::of(e).is_some_and(|idle| !idle.to_a_done)
}

/// 嗅探后才被拒绝（`default`）时 [`Tunnel::serve`] 返回的错误（包在 `ConnectionRefused` 里）：这时已经回复过客户端
/// （socks5 的成功、TUN 的握手），入站零 linger 关闭，客户端看到 RST（[`needs_reset`]）。
#[derive(Debug)]
pub struct RejectedAfterSniff;

impl RejectedAfterSniff {
    pub fn is(e: &io::Error) -> bool {
        e.get_ref()
            .is_some_and(|inner| inner.is::<RejectedAfterSniff>())
    }
}

impl fmt::Display for RejectedAfterSniff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("嗅探后被规则拒绝")
    }
}

impl std::error::Error for RejectedAfterSniff {}

/// TCP 首包最多读这么多（docs/design/sniff.md 4.2）：一个最大的 TLS 记录连记录头。尽力而为，
/// 拆成多个记录的超大 ClientHello 可能读不全，就当没嗅出。
const SNIFF_LIMIT: usize = 5 + 16 * 1024;
/// 首包缓冲一开始的大小：常见的 ClientHello、HTTP 请求头都放得下。
const SNIFF_INITIAL: usize = 4 * 1024;

/// 读客户端的首段数据，边读边嗅：嗅出、确定不是、读满、到 `wait`、读到 EOF 就停（后三种算没嗅出，
/// 到 `wait` 才读到的也算）。
/// 读出的字节都留在 `first` 里。读到 EOF 也不算出错：客户端可能只是关了写方向，还在等回应，
/// 读出的字节照样转发，之后的 EOF 由转发处理。
async fn read_first<S: AsyncRead + Unpin>(
    client: &mut S,
    protocols: Protocols,
    wait: tokio::time::Instant,
    first: &mut Vec<u8>,
) -> io::Result<Option<Found>> {
    use bytes::BufMut;
    first.reserve(SNIFF_INITIAL);
    while first.len() < SNIFF_LIMIT {
        let room = SNIFF_LIMIT - first.len();
        let mut limited = (&mut *first).limit(room);
        match tokio::time::timeout_at(wait, client.read_buf(&mut limited)).await {
            Err(_) | Ok(Ok(0)) => break,
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return Err(e),
        }
        // 已经就绪的读会赶在时限之前返回：过了时限才到的字节照样转发，但不拿来嗅探，
        // 结果不随调度先后变
        if tokio::time::Instant::now() >= wait {
            break;
        }
        match crate::sniff::stream(first, protocols) {
            Sniffed::Found(found) => return Ok(Some(found)),
            Sniffed::No => break,
            Sniffed::More => {}
        }
    }
    Ok(None)
}

/// 客户端那一端包一层：先读出嗅探时读走的字节，再读客户端。写原样交给客户端。
struct Rewind<'a, S> {
    first: Vec<u8>,
    read: usize,
    inner: &'a mut S,
}

impl<'a, S> Rewind<'a, S> {
    fn new(first: Vec<u8>, inner: &'a mut S) -> Self {
        Rewind {
            // 什么也没读到时（服务器先说话）不留着预留的缓冲
            first: if first.is_empty() { Vec::new() } else { first },
            read: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Rewind<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read < this.first.len() {
            let rest = &this.first[this.read..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.read += n;
            if this.read == this.first.len() {
                this.first = Vec::new();
                this.read = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        Pin::new(&mut *this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Rewind<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 同时最多几条 `method: drop` 的 TCP 连接在等：`tcp-connections` 的八分之一，1 到 32 条。
fn drop_wait_limit(tcp_connections: usize) -> usize {
    (tcp_connections / 8).clamp(1, 32)
}

/// `drop` 的连接在等的时候最多读客户端多少字节，见 [`drain`]。
const DRAIN_LIMIT: usize = 64 * 1024;

/// `drop` 的连接在等的时候读客户端，只为发现它走了：读到 EOF（包括只关了写方向）或出错就返回。
/// 读出的数据丢掉。读满 [`DRAIN_LIMIT`] 后不再读、一直等下去（交给上限和关闭），
/// 不一直打开接收窗口让客户端白白发数据（docs/design/reject.md 第 4 节）。
async fn drain<S: AsyncRead + Unpin>(client: &mut S) {
    let mut buf = [0u8; 2048];
    let mut read = 0;
    while read < DRAIN_LIMIT {
        let want = buf.len().min(DRAIN_LIMIT - read);
        match client.read(&mut buf[..want]).await {
            Ok(0) | Err(_) => return,
            Ok(n) => read += n,
        }
    }
    std::future::pending().await
}

/// 连接被宿主关闭时返回的错误。
fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "连接被关闭")
}

/// 记一条路由日志：原目标，反查（fake-ip 换回的域名、real-ip 提示）、override 之后的目标，解析结果，选到的出站。
fn log_route(
    m: &Metadata,
    original: &Address,
    route: &Route,
    action: &Action,
    target: &io::Result<Target>,
) {
    let mut dst = original.to_string();
    if let Some((name, source)) = &route.domain {
        dst.push_str(&format!(" ({} {name})", source.name()));
    }
    if let Some(to) = &route.override_dst {
        dst.push_str(&format!(" (override {to})"));
    }
    if let Some((ips, server)) = &route.resolved {
        dst.push_str(&format!(" ({ips:?} @{server})"));
    }
    let action = match (action, target) {
        (_, Ok(Target::Forward(picked))) => picked.to_string(),
        (Action::Forward(outbound), Err(e)) => format!("{} ({e})", outbound.tag()),
        _ => action.to_string(),
    };
    tracing::info!(
        "[{}] {} {} => {dst} -> {action} [{}]",
        m.inbound,
        m.network,
        m.source,
        route.rule
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::Mode;
    use crate::session::Network;

    /// reset 关掉正在转发的连接，之后的连接不受之前的 reset 影响。
    #[tokio::test]
    async fn reset_closes_connections() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let serve = |tunnel: Arc<Tunnel>| {
            let addr = "127.0.0.1:1".parse().unwrap();
            let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
            let (mut client, client_end) = tokio::io::duplex(64);
            let (remote, remote_end) = tokio::io::duplex(64);
            tokio::spawn(async move {
                // 两头都开着、不发东西，连接自己不会结束
                let _ends = (client_end, remote_end);
                let connected = Connected {
                    peer: Peer::Remote(Box::new(remote)),
                    conn: tunnel.open_record(&meta),
                };
                tunnel.serve(&mut meta, connected, &mut client).await
            })
        };
        let first = serve(tunnel.clone());
        tokio::task::yield_now().await;
        tunnel.reset();
        let e = first.await.unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);

        let second = serve(tunnel.clone());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!second.is_finished(), "之前的 reset 不算");
        second.abort();
    }

    /// 登记之后、开始转发之前（拨号期间）换了网：一开始转发就以 network-changed 结束，不会漏掉。
    #[tokio::test]
    async fn reset_before_serve_closes() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(dns, "[]");
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
        let (mut client, _client_end) = tokio::io::duplex(64);
        let (remote, _remote_end) = tokio::io::duplex(64);
        let connected = Connected {
            peer: Peer::Remote(Box::new(remote)),
            conn: tunnel.open_record(&meta),
        };
        tunnel.reset();
        let served = tokio::time::timeout(
            Duration::from_secs(5),
            tunnel.serve(&mut meta, connected, &mut client),
        )
        .await
        .expect("登记之后的换网漏掉了");
        assert_eq!(served.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
        let page = tunnel.connections.read(0, 16, false);
        assert_eq!(
            page.connections.last().unwrap().reason,
            Some(Reason::NetworkChanged)
        );
    }

    /// 远端关了写方向、本地客户端不关也不写：半关闭空闲到点后结束，名额还回来，记成 idle（不算出错）。
    #[tokio::test(start_paused = true)]
    async fn half_closed_connection_ends_idle() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(dns, "[]");
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
        let (mut client, mut user) = tokio::io::duplex(64);
        let (remote, mut far) = tokio::io::duplex(64);
        let connected = Connected {
            peer: Peer::Remote(Box::new(remote)),
            conn: tunnel.open_record(&meta),
        };
        let serving = {
            let tunnel = tunnel.clone();
            tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
        };
        far.shutdown().await.unwrap();
        let mut got = Vec::new();
        user.read_to_end(&mut got).await.unwrap();
        serving.await.unwrap().unwrap();
        let page = tunnel.connections.read(0, 16, false);
        let info = page.connections.last().unwrap();
        assert_eq!(
            (info.reason, info.error.as_deref()),
            (Some(Reason::Idle), None)
        );
    }

    /// 反过来：客户端发完请求关了写方向、远端一直不回。到点同样记成 idle，但客户端还在等回复：serve 返回
    /// 要入站发 RST 的错误（needs_reset），客户端不会把空的回复当成完整的。
    #[tokio::test(start_paused = true)]
    async fn half_closed_cut_resets_waiting_client() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(dns, "[]");
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
        let (mut client, mut user) = tokio::io::duplex(64);
        let (remote, mut far) = tokio::io::duplex(64);
        let connected = Connected {
            peer: Peer::Remote(Box::new(remote)),
            conn: tunnel.open_record(&meta),
        };
        let serving = {
            let tunnel = tunnel.clone();
            tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
        };
        user.write_all(b"req").await.unwrap();
        user.shutdown().await.unwrap();
        let mut got = Vec::new();
        far.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"req");
        let e = serving.await.unwrap().unwrap_err();
        assert!(needs_reset(&e), "{e}");
        let page = tunnel.connections.read(0, 16, false);
        let info = page.connections.last().unwrap();
        assert_eq!(
            (info.reason, info.error.as_deref()),
            (Some(Reason::Idle), None)
        );
    }

    /// 假上游：A 回答 `v4`，AAAA 回答 `v6`（None 是没有记录），记下问过的记录类型。
    async fn recording_dns(
        v4: Option<[u8; 4]>,
        v6: Option<std::net::Ipv6Addr>,
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<u16>>>) {
        recording_dns_with(v4, v6, Duration::ZERO, false).await
    }

    /// 同 [`recording_dns`]，A 的应答晚 `a_delay` 才发；`aaaa_fails` 时 AAAA 回答 SERVFAIL。
    async fn recording_dns_with(
        v4: Option<[u8; 4]>,
        v6: Option<std::net::Ipv6Addr>,
        a_delay: Duration,
        aaaa_fails: bool,
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<u16>>>) {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let record = asked.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                let query = buf[..n].to_vec();
                let query = &query[..];
                let qtype = u16::from_be_bytes([query[n - 4], query[n - 3]]);
                record.lock().unwrap().push(qtype);
                let mut answer = query.to_vec();
                answer[2] |= 0x80;
                if qtype == 28 && aaaa_fails {
                    answer[3] = (answer[3] & 0xf0) | 2;
                }
                let rdata: Option<Vec<u8>> = match qtype {
                    1 => v4.map(|ip| ip.to_vec()),
                    28 => v6.map(|ip| ip.octets().to_vec()),
                    _ => None,
                };
                if let Some(rdata) = rdata {
                    answer[7] = 1;
                    answer.extend_from_slice(&[0xc0, 0x0c]);
                    answer.extend_from_slice(&qtype.to_be_bytes());
                    answer.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
                    answer.extend_from_slice(&rdata);
                }
                let (socket, delay) = (
                    socket.clone(),
                    if qtype == 1 { a_delay } else { Duration::ZERO },
                );
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    socket.send_to(&answer, from).await.unwrap();
                });
            }
        });
        (addr, asked)
    }

    fn tunnel_with(dns: std::net::SocketAddr, rules: &str) -> Arc<Tunnel> {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: []
outbounds: [{{ tag: a, type: direct }}, {{ tag: b, type: direct }}, {{ tag: c, type: direct }}]
route:
  rules: {rules}
  final: c"
        );
        let config = crate::config::Config::parse(&text).unwrap();
        Arc::new(crate::config::build::build(&config, &Default::default()).unwrap())
    }

    /// `host` 和入站收到的一样经过 [`Address::from_host`]（规范化大小写、末尾的点）。
    async fn route_to(tunnel: &Tunnel, host: &str) -> (String, Metadata) {
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new(
            "in".into(),
            Network::Tcp,
            addr,
            Address::from_host(host, 443),
        );
        let conn = tunnel.connections.open(&meta, Arc::new(Notify::new()));
        let Ok(Target::Forward(picked)) = tunnel.route(&mut meta, conn.handle()).await else {
            panic!("应该转发")
        };
        (picked.node.tag.to_string(), meta)
    }

    /// 四个域名字段：之间是"或"；只看域名的规则不解析；域名条件没过时，同一条规则的 ip-cidr 也不会去解析。
    #[tokio::test]
    async fn route_domain_fields() {
        let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
        let tunnel = tunnel_with(
            dns,
            r"[{ match: { domain-keyword: cdn, ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: a } },
               { match: { domain-wildcard: '*.w.test' }, action: { type: route, outbound: b } },
               { match: { domain: exact.test, domain-regex: '^r[0-9]+\.test$' }, action: { type: route, outbound: a } },
               { match: { domain-keyword: kw }, action: { type: route, outbound: b } }]",
        );
        for (domain, outbound) in [
            ("x.y.w.test", "b"),
            ("X.Y.W.Test.", "b"),
            ("KW.example.", "b"),
            ("Exact.Test.", "a"),
            ("10.9.9.9", "c"),
            ("w.test", "c"),
            ("R12.test", "a"),
            ("r12.test.cn", "c"),
            ("exact.test", "a"),
            ("other.test", "c"),
        ] {
            assert_eq!(route_to(&tunnel, domain).await.0, outbound, "{domain}");
        }
        assert!(asked.lock().unwrap().is_empty(), "只看域名，没有解析");
        let (outbound, meta) = route_to(&tunnel, "mycdn.test").await;
        assert_eq!(outbound, "a", "关键字命中后才为 ip-cidr 解析");
        assert_eq!(*asked.lock().unwrap(), vec![1]);
        assert!(meta.resolved.is_some());

        // 目标是 IP、没有反查到的域名时，域名条件不命中：连 `*` 也不命中（不能把 IP 的文字交给域名匹配）
        let any = tunnel_with(
            dns,
            "[{ match: { domain-wildcard: '*' }, action: { type: route, outbound: b } }]",
        );
        assert_eq!(route_to(&any, "10.9.9.9").await.0, "c");
        assert_eq!(route_to(&any, "a.test").await.0, "b");
    }

    /// 规则里只有 IPv4 网段：路由只查 A，AAAA 留给拨号补查（Resolved::missing）。
    #[tokio::test]
    async fn route_queries_only_needed_family() {
        let (dns, asked) =
            recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: a } }]",
        );
        let (outbound, meta) = route_to(&tunnel, "x.test").await;
        assert_eq!(outbound, "a");
        assert_eq!(*asked.lock().unwrap(), vec![1], "只问了 A");
        let resolved = meta.resolved.unwrap();
        assert_eq!(resolved.missing, Some(crate::dns::RecordType::Aaaa));
    }

    /// 一条规则里两种网段都有：A、AAAA 同时查，两个都等。
    #[tokio::test]
    async fn route_queries_both_families_in_one_rule() {
        let (dns, asked) =
            recording_dns(Some([1, 1, 1, 1]), Some("fd00::1".parse().unwrap())).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { ip-cidr: [10.0.0.0/8, 'fd00::/8'] }, action: { type: route, outbound: a } }]",
        );
        let (outbound, meta) = route_to(&tunnel, "y.test").await;
        assert_eq!(outbound, "a", "AAAA 的地址命中");
        let mut asked = asked.lock().unwrap().clone();
        asked.sort();
        assert_eq!(asked, vec![1, 28]);
        let resolved = meta.resolved.unwrap();
        assert_eq!(resolved.missing, None);
        assert_eq!(
            resolved.ips[0],
            "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
            "A 的在前"
        );
    }

    /// 前面的规则只有 IPv6 网段、没命中，后面的规则要 IPv4：这时才补查 A，和先查到的合在一起。
    #[tokio::test]
    async fn route_adds_family_for_later_rule() {
        let (dns, asked) =
            recording_dns(Some([10, 1, 2, 3]), Some("2001:db8::1".parse().unwrap())).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { ip-cidr: 'fd00::/8' }, action: { type: route, outbound: a } }, { match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: b } }]",
        );
        let (outbound, meta) = route_to(&tunnel, "w.test").await;
        assert_eq!(outbound, "b");
        assert_eq!(*asked.lock().unwrap(), vec![28, 1], "先 AAAA，再补 A");
        let resolved = meta.resolved.unwrap();
        assert_eq!(resolved.missing, None);
        let ips: Vec<std::net::IpAddr> =
            vec!["10.1.2.3".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        assert_eq!(resolved.ips, ips, "合在一起，A 的在前");
    }

    /// 规则集：`ips` 只有 IPv4 网段，`names` 只有域名，`both` 两种 IPv6 网段加域名。
    const SETS: &str = r#"rule-sets:
  - { tag: ips, inline: { ip-cidr: 10.0.0.0/8 } }
  - { tag: names, inline: { domain: +.n.test, domain-wildcard: 'w?.test' } }
  - { tag: v6, inline: { ip-cidr: fd00::/8, domain: v6.test } }
  - { tag: dual, inline: { ip-cidr: [10.0.0.0/8, fd00::/8] } }
  - { tag: eleven, inline: { ip-cidr: 11.0.0.0/8 } }
"#;

    fn tunnel_with_sets(dns: std::net::SocketAddr, rules: &str) -> Arc<Tunnel> {
        let text = format!(
            "{SETS}dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: []
outbounds: [{{ tag: a, type: direct }}, {{ tag: b, type: direct }}, {{ tag: c, type: direct }}]
route:
  rules: {rules}
  final: c"
        );
        let config = crate::config::Config::parse(&text).unwrap();
        Arc::new(crate::config::build::build(&config, &Default::default()).unwrap())
    }

    /// 集合的域名条目先判：有一个集合命中就不解析（不管集合的顺序）；都没命中时才只为集合里有的地址族解析。
    #[tokio::test]
    async fn rule_set_domains_before_ips() {
        let (dns, asked) =
            recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
        for rules in [
            "[{ match: { rule-set: [ips, names] }, action: { type: route, outbound: a } }]",
            "[{ match: { rule-set: [names, ips] }, action: { type: route, outbound: a } }]",
        ] {
            let tunnel = tunnel_with_sets(dns, rules);
            assert_eq!(route_to(&tunnel, "x.N.test.").await.0, "a");
            assert_eq!(route_to(&tunnel, "w7.test").await.0, "a");
            assert!(asked.lock().unwrap().is_empty(), "域名命中，没有解析");
        }
        let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { rule-set: [ips, names] }, action: { type: route, outbound: a } }]",
        );
        let (outbound, meta) = route_to(&tunnel, "other.test").await;
        assert_eq!(outbound, "a", "A 记录落在 ips 里");
        assert_eq!(
            *asked.lock().unwrap(),
            vec![1],
            "集合只有 IPv4 网段，只查 A"
        );
        assert_eq!(
            meta.resolved.unwrap().missing,
            Some(crate::dns::RecordType::Aaaa)
        );
        assert_eq!(
            route_to(&tunnel, "10.9.9.9").await.0,
            "a",
            "目标本来就是 IP"
        );
        assert_eq!(route_to(&tunnel, "11.0.0.1").await.0, "c");

        // 只有域名的集合没命中：不解析，不命中
        asked.lock().unwrap().clear();
        let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { rule-set: names }, action: { type: route, outbound: a } }]",
        );
        assert_eq!(route_to(&tunnel, "other.test").await.0, "c");
        assert!(asked.lock().unwrap().is_empty());
    }

    /// rule-set 是独立的条件，和其他字段"且"；和 ip-cidr 各自判断，可以由不同的 IP 满足。
    #[tokio::test]
    async fn rule_set_and_other_fields() {
        let (dns, asked) =
            recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
        let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { domain: a.n.test, rule-set: v6 }, action: { type: route, outbound: a } },
              { match: { port: 80, rule-set: names }, action: { type: route, outbound: a } },
              { match: { ip-cidr: 10.0.0.0/8, rule-set: v6 }, action: { type: route, outbound: b } }]",
        );
        // 第一条：domain 命中但 v6 集合的域名没命中，要看网段；第三条：A 命中 ip-cidr、AAAA 命中集合
        let (outbound, meta) = route_to(&tunnel, "a.n.test").await;
        assert_eq!(outbound, "a", "domain 命中，AAAA 落在 v6 里");
        assert_eq!(*asked.lock().unwrap(), vec![28]);
        assert_eq!(
            meta.resolved.unwrap().missing,
            Some(crate::dns::RecordType::A)
        );
        asked.lock().unwrap().clear();
        let (outbound, _) = route_to(&tunnel, "x.test").await;
        assert_eq!(outbound, "b", "ip-cidr 和集合由不同的 IP 满足");
        let sorted = |asked: &std::sync::Mutex<Vec<u16>>| {
            let mut v = asked.lock().unwrap().clone();
            v.sort();
            v
        };
        assert_eq!(sorted(&asked), vec![1, 28], "两个条件要的地址族一次查");
    }

    /// ip-cidr 要 IPv6、集合要 IPv4：A、AAAA 同时发（A 的应答还没回来时两个都已经问了）。
    #[tokio::test]
    async fn rule_set_queries_families_concurrently() {
        let (dns, asked) = recording_dns_with(
            Some([10, 1, 2, 3]),
            Some("fd00::1".parse().unwrap()),
            Duration::from_millis(500),
            false,
        )
        .await;
        let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { ip-cidr: 'fd00::/8', rule-set: ips }, action: { type: route, outbound: a } }]",
        );
        let route = tokio::spawn({
            let tunnel = tunnel.clone();
            async move { route_to(&tunnel, "x.test").await.0 }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut early = asked.lock().unwrap().clone();
        early.sort();
        assert_eq!(early, vec![1, 28], "A 还没回答时 AAAA 已经发出");
        assert_eq!(route.await.unwrap(), "a");
    }

    /// 集合的 IPv4 已经查过、确定不命中：整条不命中，不为 ip-cidr 再补查 AAAA。
    #[tokio::test]
    async fn rule_set_known_miss_skips_query() {
        let (dns, asked) =
            recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
        let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { ip-cidr: 12.0.0.0/8 }, action: { type: route, outbound: a } },
              { match: { ip-cidr: 'fd00::/8', rule-set: eleven }, action: { type: route, outbound: b } }]",
        );
        assert_eq!(route_to(&tunnel, "x.test").await.0, "c");
        assert_eq!(*asked.lock().unwrap(), vec![1], "没有为第二条补查 AAAA");
    }

    /// 端口不符时含网段的集合不触发解析；已有的地址够判断时不再补查另一种。
    #[tokio::test]
    async fn rule_set_resolves_only_when_needed() {
        let (dns, asked) =
            recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
        let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { port: 80, rule-set: ips }, action: { type: route, outbound: a } },
              { match: { ip-cidr: 11.0.0.0/8 }, action: { type: route, outbound: a } },
              { match: { rule-set: dual }, action: { type: route, outbound: b } }]",
        );
        let (outbound, meta) = route_to(&tunnel, "x.test").await;
        assert_eq!(outbound, "b");
        assert_eq!(
            *asked.lock().unwrap(),
            vec![1],
            "第一条端口不符不解析；第二条查了 A，第三条用已有的 A 命中，不补查 AAAA"
        );
        assert_eq!(
            meta.resolved.unwrap().missing,
            Some(crate::dns::RecordType::Aaaa)
        );

        // 端口不符、没有别的规则要 IP：一次都不查
        asked.lock().unwrap().clear();
        let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { port: 80, rule-set: [ips, dual] }, action: { type: route, outbound: a } }]",
        );
        assert_eq!(route_to(&tunnel, "x.test").await.0, "c");
        assert!(asked.lock().unwrap().is_empty());

        // 强制模式下只是交给出站的集合规则不看，不解析（forced_scan）
        let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { rule-set: dual }, action: { type: route, outbound: a } }]",
        );
        let (_, rule, _) = decide(&tunnel, Mode::Global, "x.test:443").await;
        assert_eq!(rule, "mode=global");
        assert!(asked.lock().unwrap().is_empty());
    }

    /// AAAA 里的 IPv4 映射地址不算：不能拿它命中 IPv4 网段，也不能命中包含它的 IPv6 网段（也不会拿它去连）。
    #[tokio::test]
    async fn mapped_aaaa_is_ignored() {
        let (dns, _) = recording_dns(None, Some("::ffff:10.1.2.3".parse().unwrap())).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { ip-cidr: ['::/0', 10.0.0.0/8] }, action: { type: route, outbound: a } }]",
        );
        let (outbound, meta) = route_to(&tunnel, "z.test").await;
        assert_eq!(outbound, "c");
        let resolved = meta.resolved.expect("上游回答了，记着是谁回答的");
        assert!(resolved.ips.is_empty(), "两种都没有可用的地址");
        assert_eq!(resolved.missing, None);
    }

    /// 按 `mode` 路由到 `dst`，返回动作、规则名和路由后的目标。
    async fn decide(tunnel: &Tunnel, mode: Mode, dst: &str) -> (String, String, Address) {
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new(
            "in".into(),
            Network::Tcp,
            addr,
            Address::parse(dst).unwrap(),
        );
        tunnel.router.set_mode(mode);
        let (action, rule) = tunnel.router.route(&mut meta, &tunnel.dns).await;
        (action.to_string(), rule.to_string(), meta.dst)
    }

    /// 嗅探规则（docs/design/sniff.md）：目标是 IP、网络对得上才停；续判时嗅出的提示参与后面的域名规则
    /// （覆盖反查的），`skip-domain` 命中的不要；之后的嗅探规则不再停；目标是域名的不停。
    /// 强制模式下嗅探规则不延长扫描范围。
    #[tokio::test]
    async fn route_stops_at_sniff() {
        use crate::sniff::{Found, Protocol};
        let tunnel = tunnel_with(
            "127.0.0.1:1".parse().unwrap(),
            "[{ match: { network: udp }, action: { type: sniff, protocol: quic } },
              { match: { network: tcp }, action: { type: sniff, protocol: [tls, quic], skip-domain: +.cdn.test } },
              { match: { domain: x.test }, action: { type: route, outbound: a } },
              { match: { network: tcp }, action: { type: sniff, protocol: http } },
              { match: { network: tcp, port: 1 }, action: { type: route, outbound: b } }]",
        );
        let conn = tunnel.connections.open(
            &Metadata::new(
                "in".into(),
                Network::Tcp,
                "127.0.0.1:1".parse().unwrap(),
                Address::parse("1.1.1.1:443").unwrap(),
            ),
            Arc::new(Notify::new()),
        );
        let handle = conn.handle().clone();
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        let paused = |dst: &str| {
            Metadata::new(
                "in".into(),
                Network::Tcp,
                "127.0.0.1:1".parse().unwrap(),
                Address::parse(dst).unwrap(),
            )
        };
        let found = |domain: &str| Found {
            protocol: Protocol::Tls,
            domain: domain.into(),
        };
        let chain = |target: &io::Result<Target>| match target {
            Ok(Target::Forward(picked)) => picked.node.tag.clone(),
            _ => panic!("应该交给出站"),
        };

        // 第一条只对 UDP：停在第二条，只嗅 TCP 上的 tls
        let mut meta = paused("1.1.1.1:443");
        let Ok(Target::Sniff(p)) = tunnel.route(&mut meta, &handle).await else {
            panic!("应该停在嗅探")
        };
        assert_eq!(p.protocols(), [Protocol::Tls].into_iter().collect());
        let target = tunnel
            .resume_until(&mut meta, &handle, p, Some(found("x.test")), deadline)
            .await;
        assert_eq!(chain(&target), "a");
        assert_eq!(meta.domain_hint.as_deref(), Some("x.test"));

        // 没嗅出：后面的嗅探规则不再停，落到 final
        let mut meta = paused("1.1.1.1:443");
        let Ok(Target::Sniff(p)) = tunnel.route(&mut meta, &handle).await else {
            panic!()
        };
        let target = tunnel
            .resume_until(&mut meta, &handle, p, None, deadline)
            .await;
        assert_eq!(chain(&target), "c");

        // skip-domain 命中：当没嗅出
        let mut meta = paused("1.1.1.1:443");
        let Ok(Target::Sniff(p)) = tunnel.route(&mut meta, &handle).await else {
            panic!()
        };
        let target = tunnel
            .resume_until(&mut meta, &handle, p, Some(found("a.cdn.test")), deadline)
            .await;
        assert_eq!(chain(&target), "c");
        assert_eq!(meta.domain_hint, None);

        // 目标是域名：不停
        let mut meta = paused("x.test:443");
        assert_eq!(chain(&tunnel.route(&mut meta, &handle).await), "a");

        // 强制模式：嗅探规则不延长扫描范围，直接是模式的出站
        tunnel.router.set_mode(Mode::Global);
        let mut meta = paused("1.1.1.1:443");
        assert_eq!(chain(&tunnel.route(&mut meta, &handle).await), "c");
        tunnel.router.set_mode(Mode::Rule);
        drop(conn);
    }

    /// 强制模式：终点规则交给出站时换成模式的出站（global 默认 = final，direct 默认 = 第一个 direct 节点），
    /// 劫持照常；最后一条劫持之后的规则不看，不会为 ip-cidr 解析域名。
    #[tokio::test]
    async fn forced_modes_replace_forward_only() {
        let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { port: 53 }, action: { type: hijack-dns } },
              { match: { domain: x.test }, action: { type: route, outbound: b } },
              { match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: b } }]",
        );
        let label = |mode, dst| {
            let tunnel = &tunnel;
            async move {
                let (action, rule, _) = decide(tunnel, mode, dst).await;
                (action, rule)
            }
        };
        let pair = |a: &str, r: &str| (a.to_string(), r.to_string());
        assert_eq!(
            label(Mode::Rule, "x.test:443").await,
            pair("b", "#2 domain=x.test")
        );
        assert_eq!(
            label(Mode::Global, "x.test:443").await,
            pair("c", "mode=global")
        );
        assert_eq!(
            label(Mode::Direct, "x.test:443").await,
            pair("a", "mode=direct")
        );
        assert_eq!(
            label(Mode::Global, "y.test:443").await,
            pair("c", "mode=global")
        );
        assert!(
            asked.lock().unwrap().is_empty(),
            "强制模式不看 ip-cidr 规则"
        );
        assert_eq!(
            label(Mode::Global, "y.test:53").await,
            pair("hijack-dns", "#1 port=53")
        );
        assert_eq!(
            label(Mode::Rule, "y.test:443").await,
            pair("b", "#3 ip-cidr=10.0.0.0/8")
        );
        assert_eq!(*asked.lock().unwrap(), vec![1]);
    }

    /// 第一条终点规则获胜：交给出站的规则写在同条件的劫持前面时，强制模式下也是它结束匹配（换成模式的出站），
    /// 被遮住的劫持不会因为换了模式而生效。
    #[tokio::test]
    async fn forced_mode_keeps_rule_order() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { port: 53 }, action: { type: route, outbound: b } }, { match: { port: 53 }, action: { type: hijack-dns } }]",
        );
        let (action, rule, _) = decide(&tunnel, Mode::Global, "x.test:53").await;
        assert_eq!((action.as_str(), rule.as_str()), ("c", "mode=global"));
    }

    /// 强制模式下改写照常：`override + outbound` 先改写目标，再交给模式的出站。
    #[tokio::test]
    async fn forced_mode_keeps_override() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { port: 80 }, action: { type: route, outbound: b, override: 'z.test:81' } }]",
        );
        let (action, rule, dst) = decide(&tunnel, Mode::Global, "x.test:80").await;
        assert_eq!((action.as_str(), rule.as_str()), ("c", "mode=global"));
        assert_eq!(dst, Address::parse("z.test:81").unwrap());
    }

    /// ICMP：写了 port、override、hijack-dns 的规则整条跳过（不改写、不结束）；network 条件区分 TCP、UDP、ICMP；
    /// 强制模式下直接是模式的出站，不为前缀里的 ip-cidr 解析。
    #[tokio::test]
    async fn icmp_routing() {
        let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { domain: p.test }, action: { type: override, target: 'q.test:80' } },
              { match: { domain: [p.test, q.test] }, action: { type: hijack-dns } },
              { match: { port: 0 }, action: { type: route, outbound: a } },
              { match: { network: tcp, domain: p.test }, action: { type: route, outbound: a } },
              { match: { ip-cidr: 10.0.0.0/8, network: [udp, icmp] }, action: { type: route, outbound: b } }]",
        );
        let route = |mode, network, dst: &str| {
            let tunnel = &tunnel;
            let dst = Address::parse(dst).unwrap();
            async move {
                let addr = "127.0.0.1:1".parse().unwrap();
                let mut meta = Metadata::new("in".into(), network, addr, dst);
                tunnel.router.set_mode(mode);
                let (action, rule) = tunnel.router.route(&mut meta, &tunnel.dns).await;
                (action.to_string(), rule.to_string(), meta.dst)
            }
        };
        let (action, rule, dst) = route(Mode::Rule, Network::Icmp, "p.test:0").await;
        assert_eq!(
            (action.as_str(), rule.as_str()),
            ("b", "#5 network=udp,icmp ip-cidr=10.0.0.0/8")
        );
        assert_eq!(dst, Address::parse("p.test:0").unwrap(), "ICMP 不改写");
        // TCP 照常改写、劫持
        let (action, _, dst) = route(Mode::Rule, Network::Tcp, "p.test:80").await;
        assert_eq!(action, "hijack-dns");
        assert_eq!(dst, Address::parse("q.test:80").unwrap());
        assert_eq!(*asked.lock().unwrap(), vec![1]);
        // 强制模式：不看规则，不解析
        let (action, rule, _) = route(Mode::Global, Network::Icmp, "r.test:0").await;
        assert_eq!((action.as_str(), rule.as_str()), ("c", "mode=global"));
        assert_eq!(*asked.lock().unwrap(), vec![1]);
    }

    /// ping 域名（fake-ip 换回的）时取同一种 IP：另一种先到也要等需要的那种，不能当成没有地址。
    #[tokio::test]
    async fn echo_target_waits_for_family() {
        let (dns, _) = recording_dns_with(
            Some([10, 9, 8, 7]),
            Some("2001:db8::7".parse().unwrap()),
            Duration::from_millis(300),
            false,
        )
        .await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { domain: v.test }, action: { type: route, outbound: a } }]",
        );
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new(
            "in".into(),
            Network::Icmp,
            addr,
            Address::parse("v.test:0").unwrap(),
        );
        let conn = tunnel.connections.open(&meta, Arc::new(Notify::new()));
        let Ok(Target::Forward(picked)) = tunnel.route(&mut meta, conn.handle()).await else {
            panic!("应该交给 a");
        };
        assert_eq!(
            picked.node.echo().is_ok(),
            cfg!(unix),
            "Unix 上 direct 能 ping"
        );
        let v4 = picked
            .node
            .echo_target(meta.dial(), &tunnel.dns, false)
            .await
            .unwrap();
        assert_eq!(v4, "10.9.8.7".parse::<std::net::IpAddr>().unwrap());
        let v6 = picked
            .node
            .echo_target(meta.dial(), &tunnel.dns, true)
            .await
            .unwrap();
        assert_eq!(v6, "2001:db8::7".parse::<std::net::IpAddr>().unwrap());
    }

    /// 回环保护只对端点：普通入站和出站同名（入站叫 a、出站也叫 a）照常能连。
    #[tokio::test]
    async fn same_name_inbound_outbound_is_not_a_loop() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(dns, "[]");
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new(
            "c".into(),
            Network::Tcp,
            addr,
            Address::parse("192.0.2.1:80").unwrap(),
        );
        let conn = tunnel.connections.open(&meta, Arc::new(Notify::new()));
        assert!(matches!(
            tunnel.route(&mut meta, conn.handle()).await,
            Ok(Target::Forward(_))
        ));
    }

    /// reject 在规则模式下拒绝；全局、直连模式下和交给出站一样换成模式的出站，不会掉进后面被它遮住的劫持
    /// （docs/design/reject.md 第 3 节）。
    #[tokio::test]
    async fn forced_modes_replace_reject() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { domain: x.test }, action: { type: reject } },
              { match: { domain: y.test }, action: { type: reject, method: drop } },
              { match: { port: 53 }, action: { type: hijack-dns } }]",
        );
        let label = |mode, dst| {
            let tunnel = &tunnel;
            async move {
                let (action, rule, _) = decide(tunnel, mode, dst).await;
                (action, rule)
            }
        };
        let pair = |a: &str, r: &str| (a.to_string(), r.to_string());
        assert_eq!(
            label(Mode::Rule, "x.test:53").await,
            pair("reject", "#1 domain=x.test")
        );
        assert_eq!(
            label(Mode::Rule, "y.test:443").await,
            pair("reject(drop)", "#2 domain=y.test")
        );
        assert_eq!(
            label(Mode::Global, "x.test:53").await,
            pair("c", "mode=global")
        );
        assert_eq!(
            label(Mode::Direct, "y.test:443").await,
            pair("a", "mode=direct")
        );
        // 没被拒绝的照常劫持
        assert_eq!(
            label(Mode::Global, "z.test:53").await,
            pair("hijack-dns", "#3 port=53")
        );
    }

    /// reject 不延长强制模式扫描的前缀：后面的 ip-cidr 规则、reject 规则都不看，不在本地解析。
    #[tokio::test]
    async fn reject_does_not_extend_forced_scan() {
        let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { port: 53 }, action: { type: hijack-dns } },
              { match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: b } },
              { match: { domain: ads.test }, action: { type: reject } }]",
        );
        let (action, rule, _) = decide(&tunnel, Mode::Global, "ads.test:443").await;
        assert_eq!((action.as_str(), rule.as_str()), ("c", "mode=global"));
        assert!(
            asked.lock().unwrap().is_empty(),
            "强制模式不看 ip-cidr 规则"
        );
    }

    fn connect_meta(dst: &str) -> Metadata {
        let addr = "127.0.0.1:1".parse().unwrap();
        Metadata::new(
            "in".into(),
            Network::Tcp,
            addr,
            Address::parse(dst).unwrap(),
        )
    }

    /// 被拒绝的 TCP 连接：不拨号，connect 返回拒绝；连接表记 `rejected`、`chain` 是动作名、字节 0/0（下行已知），
    /// 统计记下策略拒绝的次数。
    #[tokio::test]
    async fn connect_rejected() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { domain: x.test }, action: { type: reject } },
              { match: { domain: y.test }, action: { type: reject, method: drop } }]",
        );
        let mut meta = connect_meta("x.test:443");
        let connected = tunnel.connect(&mut meta).await.unwrap();
        assert_eq!(connected.rejected(), Some(RejectMethod::Default));
        let (mut client, _peer) = tokio::io::duplex(64);
        tunnel
            .serve(&mut meta, connected, &mut client)
            .await
            .unwrap();

        let page = tunnel.connections.read(0, 16, false);
        let info = page.connections.last().unwrap();
        assert_eq!(info.reason, Some(Reason::Rejected));
        assert_eq!(info.chain, ["reject"]);
        assert_eq!((info.upload, info.download), (0, Some(0)));
        assert_eq!(info.error, None);

        let mut meta = connect_meta("y.test:443");
        let connected = tunnel.connect(&mut meta).await.unwrap();
        assert_eq!(connected.rejected(), Some(RejectMethod::Drop));
        // 没走到 serve 就结束的也是 rejected
        drop(connected);
        let page = tunnel.connections.read(0, 16, false);
        let info = page.connections.last().unwrap();
        assert_eq!(info.reason, Some(Reason::Rejected));
        assert_eq!(info.chain, ["reject(drop)"]);

        let stats = tunnel.stats();
        assert_eq!((stats.route_rejects, stats.route_drops), (2, 1));
        assert_eq!(stats.tcp_drop_wait_rejects, 0);
    }

    /// 同时在等的 drop 连接满了（tcp-connections / 8，至少 1），新的改成立即拒绝；等的结束后名额还回来。
    #[tokio::test]
    async fn drop_waits_are_limited() {
        assert_eq!(super::drop_wait_limit(1), 1);
        assert_eq!(super::drop_wait_limit(192), 24);
        assert_eq!(super::drop_wait_limit(1024), 32);
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { port: 1 }, action: { type: reject, method: drop } }]",
        );
        let first = tunnel.connect(&mut connect_meta("x.test:1")).await.unwrap();
        assert_eq!(first.rejected(), Some(RejectMethod::Drop));
        // 桌面默认 1024 个名额，最多 32 个在等
        let mut waiting = vec![first];
        for _ in 1..32 {
            waiting.push(tunnel.connect(&mut connect_meta("x.test:1")).await.unwrap());
        }
        let over = tunnel.connect(&mut connect_meta("x.test:1")).await.unwrap();
        assert_eq!(over.rejected(), Some(RejectMethod::Default));
        let stats = tunnel.stats();
        assert_eq!((stats.route_drops, stats.tcp_drop_wait_rejects), (33, 1));
        waiting.pop();
        let again = tunnel.connect(&mut connect_meta("x.test:1")).await.unwrap();
        assert_eq!(again.rejected(), Some(RejectMethod::Drop));
    }

    /// drop 的连接挂到上限才结束，收到数据不续期；客户端关闭时提前结束；被宿主关闭时记 `closed`。
    #[tokio::test(start_paused = true)]
    async fn drop_waits_until_limit() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { port: 1 }, action: { type: reject, method: drop } }]",
        );
        let serve = |tunnel: Arc<Tunnel>| {
            let (client, mut peer) = tokio::io::duplex(64);
            let task = tokio::spawn(async move {
                let mut client = client;
                let mut meta = connect_meta("x.test:1");
                let connected = tunnel.connect(&mut meta).await.unwrap();
                tunnel.serve(&mut meta, connected, &mut client).await
            });
            let writer = tokio::spawn(async move {
                // 一直发数据也不续期
                for _ in 0..40 {
                    if peer.write_all(b"ping").await.is_err() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                peer
            });
            (task, writer)
        };
        let start = tokio::time::Instant::now();
        let (task, _writer) = serve(tunnel.clone());
        task.await.unwrap().unwrap();
        assert_eq!(start.elapsed(), DROP_WAIT);
        assert_eq!(tunnel.stats().upload, 0, "读出的数据不算流量");

        // 客户端关闭：马上结束
        let start = tokio::time::Instant::now();
        let (client, peer) = tokio::io::duplex(64);
        drop(peer);
        let mut meta = connect_meta("x.test:1");
        let connected = tunnel.connect(&mut meta).await.unwrap();
        let mut client = client;
        tunnel
            .serve(&mut meta, connected, &mut client)
            .await
            .unwrap();
        assert!(start.elapsed() < Duration::from_secs(1));

        // 被宿主关闭
        let (task, _writer) = serve(tunnel.clone());
        tokio::time::sleep(Duration::from_secs(1)).await;
        let id = tunnel
            .connections
            .read(0, 64, false)
            .connections
            .last()
            .unwrap()
            .id;
        tunnel.connections.close(id);
        task.await.unwrap().unwrap();
        let page = tunnel.connections.read(0, 64, false);
        let info = page.connections.iter().rev().find(|c| c.id == id).unwrap();
        assert_eq!(info.reason, Some(Reason::Closed));
    }

    /// drop 的等待从判决起算：connect 之后、serve 之前换了网，serve 马上以 `network-changed` 结束，名额还回来。
    #[tokio::test(start_paused = true)]
    async fn drop_wait_starts_at_verdict() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { port: 1 }, action: { type: reject, method: drop } }]",
        );
        let free = tunnel.drop_waits.available_permits();
        let mut meta = connect_meta("x.test:1");
        let connected = tunnel.connect(&mut meta).await.unwrap();
        assert_eq!(tunnel.drop_waits.available_permits(), free - 1);
        tunnel.reset();
        let (mut client, _peer) = tokio::io::duplex(64);
        let start = tokio::time::Instant::now();
        tunnel
            .serve(&mut meta, connected, &mut client)
            .await
            .unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
        let page = tunnel.connections.read(0, 16, false);
        assert_eq!(
            page.connections.last().unwrap().reason,
            Some(Reason::NetworkChanged)
        );
        assert_eq!(tunnel.drop_waits.available_permits(), free);

        // 截止时间也从判决起算：connect 之后过了 20 秒才 serve，只再等 10 秒
        let mut meta = connect_meta("x.test:1");
        let connected = tunnel.connect(&mut meta).await.unwrap();
        tokio::time::sleep(Duration::from_secs(20)).await;
        let start = tokio::time::Instant::now();
        tunnel
            .serve(&mut meta, connected, &mut client)
            .await
            .unwrap();
        assert_eq!(start.elapsed(), DROP_WAIT - Duration::from_secs(20));
    }

    /// 直连复用路由的结果时，补查路由没查的 AAAA（问同一个服务器）：IPv4 连不上时靠它连上。
    /// IPv4 先连上时用不着它（可能根本不发 AAAA），所以这里让 IPv4 连不上。
    #[tokio::test]
    async fn dial_adds_missing_family() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return; // 没有 IPv6 环回的机器上跳过
        };
        let port = listener.local_addr().unwrap().port();
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return; // 碰巧 IPv4 的同一个端口上有服务
        }
        let (dns, asked) = recording_dns(Some([127, 0, 0, 1]), Some("::1".parse().unwrap())).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { ip-cidr: 127.0.0.0/8 }, action: { type: route, outbound: a } }]",
        );
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new(
            "in".into(),
            Network::Tcp,
            addr,
            Address::Domain("v.test".into(), port),
        );
        let peer = tunnel.connect(&mut meta).await.expect("靠补查的 AAAA 连上");
        assert!(matches!(peer.peer, Peer::Remote(_)));
        listener.accept().await.unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            vec![1, 28],
            "路由只问 A，拨号补问 AAAA"
        );
    }

    /// 很多连接同时访问同一个新域名：上游只收到一个查询（合并），大家拿到同一个结果。
    #[tokio::test]
    async fn concurrent_routes_share_query() {
        let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
        let tunnel = tunnel_with(
            dns,
            "[{ match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: a } }]",
        );
        let routes = (0..10).map(|_| route_to(&tunnel, "same.test"));
        for (outbound, _) in futures_util::future::join_all(routes).await {
            assert_eq!(outbound, "a");
        }
        assert_eq!(*asked.lock().unwrap(), vec![1]);
    }

    /// 拨号时 AAAA 先回来、里面只有 IPv4 映射地址，有效的 A 晚到：照样连上（不能把"有映射地址"当成已经有地址）。
    #[tokio::test]
    async fn mapped_aaaa_first_does_not_drop_slow_a() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (dns, _) = recording_dns_with(
            Some([127, 0, 0, 1]),
            Some("::ffff:127.0.0.1".parse().unwrap()),
            Duration::from_millis(200),
            false,
        )
        .await;
        let tunnel = tunnel_with(dns, "[]");
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new(
            "in".into(),
            Network::Tcp,
            addr,
            Address::Domain("m.test".into(), port),
        );
        tunnel.connect(&mut meta).await.expect("等到 A 连上");
        listener.accept().await.unwrap();
    }

    /// 路由时的服务器对 AAAA 回答"没有"或者 SERVFAIL：结果空着也记着是它，Always 复用时向它补查 A，
    /// 不去问拨号的服务器。
    #[tokio::test]
    async fn reuse_always_asks_route_server() {
        for aaaa_fails in [false, true] {
            reuse_always_case(aaaa_fails).await;
        }
    }

    async fn reuse_always_case(aaaa_fails: bool) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (route_dns, route_asked) =
            recording_dns_with(Some([127, 0, 0, 1]), None, Duration::ZERO, aaaa_fails).await;
        let (dial_dns, dial_asked) = recording_dns(None, None).await;
        let text = format!(
            "dns:
  servers: [{{ tag: r, address: 'udp://{route_dns}' }}, {{ tag: d, address: 'udp://{dial_dns}' }}]
  rules: [{{ match: {{ purpose: dial }}, server: d }}]
  final: r
inbounds: []
outbounds: [{{ tag: a, type: direct, resolve: {{ reuse: always }} }}, {{ tag: b, type: direct }}]
route:
  rules: [{{ match: {{ ip-cidr: 'fd00::/8' }}, action: {{ type: route, outbound: b }} }}]
  final: a"
        );
        let config = crate::config::Config::parse(&text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new(
            "in".into(),
            Network::Tcp,
            addr,
            Address::Domain("r.test".into(), port),
        );
        tunnel
            .connect(&mut meta)
            .await
            .expect("向路由时的服务器补查 A 连上");
        listener.accept().await.unwrap();
        assert_eq!(*route_asked.lock().unwrap(), vec![28, 1]);
        assert!(dial_asked.lock().unwrap().is_empty(), "不问拨号的服务器");
    }

    /// TCP 连接进连接表：命中的规则、出站链、两个方向的字节；请求关闭让转发结束，记成 closed。
    #[tokio::test]
    async fn tcp_connection_is_tracked_and_closable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            while let Ok(n @ 1..) = stream.read(&mut buf).await {
                stream.write_all(&buf[..n]).await.unwrap();
            }
        });
        let (dns, _) = recording_dns(None, None).await;
        let rules = format!(
            "[{{ match: {{ port: {} }}, action: {{ type: route, outbound: a }} }}]",
            addr.port()
        );
        let tunnel = tunnel_with(dns, &rules);
        let source = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new("in".into(), Network::Tcp, source, Address::Ip(addr));
        let connected = tunnel.connect(&mut meta).await.unwrap();
        let (mut client, mut user) = tokio::io::duplex(64);
        let serving = {
            let tunnel = tunnel.clone();
            tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
        };
        user.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        user.read_exact(&mut echo).await.unwrap();

        let page = tunnel.connections().read(0, 10, true);
        let c = &page.connections[0];
        assert_eq!(c.phase, "active");
        assert_eq!(
            c.rule.as_deref(),
            Some(format!("#1 port={}", addr.port()).as_str())
        );
        assert_eq!(c.chain, ["a"]);
        assert_eq!((c.upload, c.download), (5, Some(5)));
        let stats = tunnel.stats();
        assert_eq!((stats.upload, stats.download), (5, 5), "总量和这条连接一样");
        let traffic = tunnel.traffic(None);
        assert_eq!((traffic.upload, traffic.download), (5, 5));
        assert_eq!(traffic.connections, stats.tcp_connections + stats.udp_flows);
        // 流水账和总量同一个口径：这一秒还在记，读到的已经结束的秒加上它不会超过总量
        let listed: u64 = traffic.buckets.iter().map(|b| b[1] + b[2]).sum();
        assert!(listed <= 10);

        assert!(tunnel.connections().close(c.id));
        let e = tokio::time::timeout(Duration::from_secs(1), serving)
            .await
            .expect("关闭请求让转发结束")
            .unwrap()
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
        let page = tunnel.connections().read(page.next, 10, true);
        assert_eq!(page.connections[0].reason, Some(Reason::Closed));
        assert_eq!(page.connections[0].error, None, "关闭不带错误文本");
        assert!(page.active.unwrap().is_empty());
    }

    /// 转发中的连接被 abort（内核停止）：记成 stopped，不是"还没开始转发"。
    #[tokio::test]
    async fn aborted_relay_is_stopped() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
            drop(stream);
        });
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(dns, "[]");
        let source = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new("in".into(), Network::Tcp, source, Address::Ip(addr));
        let connected = tunnel.connect(&mut meta).await.unwrap();
        let (mut client, _user) = tokio::io::duplex(64);
        let serving = {
            let tunnel = tunnel.clone();
            tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        tunnel.connections().stopping();
        serving.abort();
        let _ = serving.await;
        let c = &tunnel.connections().read(0, 10, true).connections[0];
        assert_eq!(
            (c.reason, c.error.as_deref()),
            (Some(Reason::Stopped), None)
        );
    }

    /// 路由失败（假 IP 没有映射这类）也留一条关闭记录，带着错误。
    #[tokio::test]
    async fn failed_connect_is_recorded() {
        let (dns, _) = recording_dns(None, None).await;
        let tunnel = tunnel_with(dns, "[]");
        // 端口 1 上没有服务
        let dst = Address::Ip("127.0.0.1:1".parse().unwrap());
        let mut meta = Metadata::new(
            "in".into(),
            Network::Tcp,
            "127.0.0.1:2".parse().unwrap(),
            dst,
        );
        assert!(tunnel.connect(&mut meta).await.is_err());
        let c = &tunnel.connections().read(0, 10, true).connections[0];
        assert_eq!((c.phase, c.reason), ("closed", Some(Reason::Error)));
        assert_eq!(c.chain, ["c"], "路由成功了，拨号失败");
        assert!(c.error.is_some());
    }
}
