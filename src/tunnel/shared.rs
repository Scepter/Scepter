//! 一次运行里只有一份的状态：名额、连接表、网络代数、任务登记、计数。
//!
//! 和按配置建出来的那部分（[`Tunnel`](super::Tunnel) 的路由、DNS、出站）分开，是因为寿命不同：以后换一代配置时
//! 旧连接还在用旧的路由和出站，但名额、连接表、换网和停止都要管到所有代，只能有一份。
//! 所以这里不能拿着任何按配置建的对象。

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TrackedFuture;

use super::connections::{Connections, Registration};
use super::rejects::{Reject, Rejects};
use crate::budget::{Budget, ByteBudget};
use crate::config::LimitsConfig;
use crate::route::RejectMethod;
use crate::session::Metadata;
use crate::udp_stats::UdpCounters;

/// 见模块注释。在出站之前建好：hysteria2、WireGuard 的外层经 detour 时，发出的每个包都按
/// [`budget`](Self::budget) 复制（docs/design/layers.md 第 8 节）。
pub struct Shared {
    /// TCP 连接的名额，每条连接拿一个，结束时还回来。
    pub(super) tcp_connections: Quota,
    /// 同时在等的 `method: drop` TCP 连接（它们还各占着一个 `tcp_connections` 名额），满了改成立即拒绝。
    pub(super) drop_waits: Quota,
    /// UDP NAT 映射的名额，每个映射拿一个，结束时还回来。
    pub(super) udp_mappings: Quota,
    /// UDP flow 的名额（所有映射一起），每个 flow 拿一个，删掉时还回来。
    pub(super) udp_flows: Quota,
    /// flow 名额不够、拒绝过新 flow 的次数。映射看到它变了，就在处理下一个包时清掉自己超时的 flow，
    /// 把名额还出来：每个映射平时只在自己满了时才清，别的映射的过期 flow 会一直占着全局名额。
    pub(super) udp_flow_pressure: AtomicU64,
    /// UDP 通道的名额（所有映射一起），每个通道拿一个，删掉时还回来。
    pub(super) udp_channels: Quota,
    /// UDP 排队缓冲的预算（`limits.udp-buffer`），一个字节一个名额；包的计数也在里面。
    pub(super) udp_buffer: Budget,
    udp_buffer_limit: usize,
    /// 名额满了被拒绝的次数，限频告警。
    rejects: Arc<Rejects>,
    /// 被规则拒绝的次数（TCP 按连接，UDP 按判决）和其中 `drop` 的次数，见 [`Stats`](crate::Stats)。
    route_rejects: AtomicU64,
    route_drops: AtomicU64,
    connections: Arc<Connections>,
    tasks: TaskTracker,
    pub(super) network: NetworkEpoch,
    /// 宿主报告的出口，见 [`Tunnel::path_updated`](super::Tunnel::path_updated)。
    #[cfg(target_vendor = "apple")]
    pub(super) exits: std::sync::Mutex<crate::platform::Exits>,
    /// 宿主看得到的策略状态变了（出站模式、分组的选择、成员的健康状态）时发一次，见 [`touch`](Self::touch)。
    changes: watch::Sender<()>,
}

/// 一种名额：上限，和现在还剩几个。
pub(super) struct Quota {
    permits: Arc<Semaphore>,
    limit: usize,
}

impl Quota {
    fn new(limit: usize) -> Self {
        Quota {
            permits: Arc::new(Semaphore::new(limit)),
            limit,
        }
    }

    /// 不等待地拿一个，丢掉时还回来。满了是 None，记不记拒绝由调用方定。
    pub fn take(&self) -> Option<OwnedSemaphorePermit> {
        self.permits.clone().try_acquire_owned().ok()
    }

    pub fn available(&self) -> usize {
        self.permits.available_permits()
    }

    fn used(&self) -> usize {
        self.limit - self.available()
    }
}

/// 现在是第几代网络：换一次网（[`Tunnel::reset`](super::Tunnel::reset)）加一。
pub(super) struct NetworkEpoch {
    /// 正在转发的连接、UDP 映射收到后结束。
    resets: watch::Sender<()>,
    /// TCP 连接登记时记下（[`Shared::open_record`]），开始转发时对不上就是登记之后换过网，见 [`since`](Self::since)。
    epoch: AtomicU64,
}

impl NetworkEpoch {
    fn new() -> Self {
        NetworkEpoch {
            resets: watch::Sender::new(()),
            epoch: AtomicU64::new(0),
        }
    }

    /// 换网了。先加代数再通知：开始转发的连接先订阅再比代数，两步之间的换网也不会漏（[`since`](Self::since)）。
    pub fn advance(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.resets.send_replace(());
    }

    /// 等下一次换网。之前的不算。
    pub fn next(&self) -> impl Future<Output = ()> + use<> {
        let mut resets = self.resets.subscribe();
        async move {
            // 发送端归 Shared，运行期间不会出错
            let _ = resets.changed().await;
        }
    }

    /// 等第 `epoch` 代网络之后的下一次换网：那之后已经换过的话马上返回。
    /// 连接在登记时记下代数，从登记起就不会漏掉换网，不管拨号花了多久。
    pub fn since(&self, epoch: u64) -> impl Future<Output = ()> + use<> {
        let mut resets = self.resets.subscribe();
        // 先订阅再看代数：两步之间换的网，代数已经变了（advance 里先加代数再通知）
        let missed = self.epoch.load(Ordering::SeqCst) != epoch;
        async move {
            if !missed {
                let _ = resets.changed().await;
            }
        }
    }
}

impl Shared {
    pub fn new(limits: &LimitsConfig) -> Self {
        let rejects = Arc::new(Rejects::default());
        // 回调只拿着计数器：出站也拿着这份预算，不能让它们反过来拿着 Shared
        let counts = rejects.clone();
        let buffer =
            ByteBudget::with_rejection(limits.udp_buffer, move || counts.note(Reject::UdpBuffer));
        Shared {
            tcp_connections: Quota::new(limits.tcp_connections),
            drop_waits: Quota::new(drop_wait_limit(limits.tcp_connections)),
            udp_mappings: Quota::new(limits.udp_mappings),
            udp_flows: Quota::new(limits.udp_flows),
            udp_flow_pressure: AtomicU64::new(0),
            udp_channels: Quota::new(limits.udp_channels),
            udp_buffer: Arc::new(buffer),
            udp_buffer_limit: limits.udp_buffer,
            rejects,
            route_rejects: AtomicU64::new(0),
            route_drops: AtomicU64::new(0),
            connections: Arc::new(Connections::new(limits.connection_history)),
            tasks: TaskTracker::new(),
            network: NetworkEpoch::new(),
            #[cfg(target_vendor = "apple")]
            exits: Default::default(),
            changes: watch::Sender::new(()),
        }
    }

    /// 这次运行从现在开始：换一张空的连接表，流量历史、运行时长都从这里算起。
    pub(super) fn begin(&mut self) {
        self.connections = Arc::new(self.connections.fresh());
    }

    /// 出站、DNS 拿着的 `udp-buffer` 预算。申请不到时记进 `udp_buffer_rejects`。
    pub fn budget(&self) -> &Budget {
        &self.udp_buffer
    }

    pub fn udp_counters(&self) -> &UdpCounters {
        &self.udp_buffer.counters
    }

    /// 连接表，见 [`connections`](super::connections)。
    pub fn connections(&self) -> &Arc<Connections> {
        &self.connections
    }

    /// 登记一个要放进任务里跑的 future。任务归谁所有、谁来取消还是照旧（JoinSet），
    /// 这里只负责让 [`Tunnel::shutdown`](super::Tunnel::shutdown) 能等到它真正结束（被取消的任务也要等它被 drop）。
    pub fn track<F: Future>(&self, future: F) -> TrackedFuture<F> {
        self.tasks.track_future(future)
    }

    /// 等所有登记过的任务结束。调用前要先取消它们，否则会一直等下去。
    pub(super) async fn finished(&self) {
        self.tasks.close();
        self.tasks.wait().await;
    }

    /// 订阅换网：收包循环里的会话用它同步检查是不是换了网。
    pub fn reset_receiver(&self) -> watch::Receiver<()> {
        self.network.resets.subscribe()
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

    /// 给一条新的 TCP 连接拿名额，连接结束时 drop。名额用完时记一次拒绝、返回 None，入站应当关闭这条连接。
    pub fn tcp_permit(&self) -> Option<OwnedSemaphorePermit> {
        let permit = self.tcp_connections.take();
        if permit.is_none() {
            self.reject(Reject::TcpConnection);
        }
        permit
    }

    /// TCP 连接还剩几个名额（新连接 accept 时各拿一个，没有了会被马上关掉）。TUN 在 SYN 上就按它决定还交不交。
    pub fn tcp_available(&self) -> usize {
        self.tcp_connections.available()
    }

    /// 在连接表里登记一条 TCP 连接（TUN 在 SYN 上路由前登记，inbound/tun/judge.rs）。记下现在是第几代网络：
    /// 登记之后（路由、拨号期间）换了网，开始转发时就结束它（[`Tunnel::serve`](super::Tunnel::serve)）。
    pub fn open_record(&self, meta: &Metadata) -> Registration {
        let epoch = self.network.epoch.load(Ordering::SeqCst);
        self.connections
            .open(meta, Arc::new(Notify::new()))
            .at_epoch(epoch)
    }

    /// 名额满了，拒绝了一次（计数，限频告警）。
    pub fn reject(&self, kind: Reject) {
        self.rejects.note(kind);
    }

    /// 执行了一次规则拒绝：TCP 每条连接一次，UDP 每次映射接受的判决一次（见 [`Stats::route_rejects`](crate::Stats)）。
    pub fn count_reject(&self, method: RejectMethod) {
        self.route_rejects.fetch_add(1, Ordering::Relaxed);
        if method == RejectMethod::Drop {
            self.route_drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// 名额、流量和 UDP 的计数。DNS 的几项由 [`Tunnel::stats`](super::Tunnel::stats) 补上。
    pub(super) fn stats(&self) -> crate::stats::Stats {
        let (upload, download) = self.connections.totals();
        let udp = self.udp_counters();
        crate::stats::Stats {
            upload,
            download,
            uptime_ms: self.connections.uptime_ms(),
            tasks: self.tasks.len(),
            tcp_connections: self.tcp_connections.used(),
            udp_mappings: self.udp_mappings.used(),
            udp_flows: self.udp_flows.used(),
            udp_channels: self.udp_channels.used(),
            udp_buffer: self.udp_buffer_limit - self.udp_buffer.available(),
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
        }
    }

    /// 流量图的数据：按秒的流水账里 `since` 之后已经结束的秒，加上现在的累计，见 [`TrafficPage`](crate::TrafficPage)。
    pub fn traffic(&self, since: Option<u64>) -> crate::stats::TrafficPage {
        let window = self.connections.history(since);
        let (upload, download) = self.connections.totals();
        crate::stats::TrafficPage {
            from: window.from,
            to: window.to,
            buckets: window.buckets,
            sampled_ms: window.sampled_ms,
            upload,
            download,
            connections: self.tcp_connections.used() + self.udp_flows.used(),
        }
    }
}

/// 同时最多几条 `method: drop` 的 TCP 连接在等：`tcp-connections` 的八分之一，1 到 32 条。
pub(super) fn drop_wait_limit(tcp_connections: usize) -> usize {
    (tcp_connections / 8).clamp(1, 32)
}
