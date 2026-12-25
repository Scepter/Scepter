//! Tunnel：执行路由的结果。入站只和它打交道，分两步：
//!
//! 1. [`Tunnel::connect`]（[`tcp`]）：路由，并准备好对端（连上出站，或者确定由 DNS 模块回答）
//! 2. 入站向客户端回复成功（socks5 要等连上之后才能回复，所以要分成两步）
//! 3. [`Tunnel::serve`]：在客户端和对端之间转发，直到连接结束
//!
//! 状态按寿命分成两份：[`Tunnel`] 是按一份配置建出来的对象图（路由、DNS、出站、分组），
//! [`Shared`] 是整次运行只有一份的（名额、连接表、换网、任务登记），见 docs/architecture.md 第 3 节。
//!
//! UDP 没有连接，按 flow 处理，见 [`udp`]。
//!
//! 连接、映射、入站的任务都经过 [`Shared::track`] 登记，[`Instance::stop`](crate::Instance::stop) 靠它等它们真正结束；
//! 出站自己的后台任务由 [`Runtime::shutdown`] 交出来等，DNS 的由 [`Dns::close`] 取消。

mod connections;
mod dispatch;
mod echo;
mod history;
mod rejects;
mod relay;
mod shared;
mod tcp;
mod udp;

pub use self::connections::{ConnectionInfo, ConnectionPage, Reason};
pub(crate) use self::connections::{Handle, Registration};
pub(crate) use self::dispatch::{Paused, Target};
pub use self::echo::{EchoEvent, EchoRequest, EchoSession};
pub use self::rejects::Reject;
pub use self::shared::Shared;
#[cfg(test)]
pub use self::tcp::DROP_WAIT;
pub use self::tcp::needs_reset;
pub use self::udp::{Reply, ReplyKind, UdpSession};

use std::sync::Arc;
use std::time::Duration;

use crate::config::LimitsConfig;
use crate::dns::Dns;
use crate::health::Checker;
use crate::outbound::{Group, Outbound, Runtime, WireGuard};
use crate::resource::{RemoteSet, Remotes};
use crate::route::Router;

/// 从开始路由到连接建立，最多花多久。
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// 所有分组，两种顺序。
pub struct Groups {
    /// 依赖顺序（内层在前）：健康检查的调度器按它重新计算选择，下标就是 `Group` 的 id。
    pub ordered: Vec<Arc<Group>>,
    /// 配置里的书写顺序：[`Control`](crate::Control) 按它列给界面。
    pub listing: Vec<Arc<Group>>,
}

/// 按一份配置建好的对象，由 build 组装和校验，交给 [`Tunnel::new`]。
pub struct Parts {
    pub router: Router,
    pub dns: Arc<Dns>,
    /// 被 detour（DNS 服务器的、节点的）指向的出站。指向它们的都只弱引用（出站强引用着 DNS 服务器，反过来会成环），
    /// 由 Tunnel 持有：只被 detour 引用的节点也要活着（docs/design/dns-detour.md 第 3 节）。
    pub detours: Vec<Outbound>,
    pub groups: Groups,
    /// 健康表，和分组交给调度器的请求。
    pub checker: Arc<Checker>,
    /// 有运行状态的出站，各一次：随换网 reset、随停止回收。
    pub runtimes: Vec<Arc<dyn Runtime>>,
    /// 所有 WireGuard 端点（要接受对端主动访问的，实例启动时起它们的接受任务）。
    pub endpoints: Vec<Arc<WireGuard>>,
    /// 远程规则集的下载绑定，运行中的刷新用（docs/design/rule-set.md 7.4）。
    pub remotes: Option<Arc<Remotes>>,
}

pub struct Tunnel {
    shared: Arc<Shared>,
    router: Router,
    dns: Arc<Dns>,
    /// 只为持有，见 [`Parts::detours`]。
    _detours: Vec<Outbound>,
    groups: Groups,
    checker: Arc<Checker>,
    runtimes: Vec<Arc<dyn Runtime>>,
    endpoints: Vec<Arc<WireGuard>>,
    remotes: Option<Arc<Remotes>>,
    /// 同时最多几个健康检查（`limits.probes`）。
    probe_limit: usize,
    udp_timeout: Duration,
    /// 每个 UDP 会话最多同时回答多少个 system-dns 查询（见 `UdpSession::submit_dns`）：`dns-inflight` 的两倍。
    /// 等上游的查询最多 `dns-inflight` 个在问，比它多一些，排队的不至于马上被丢；fake-ip 和缓存命中马上答完，
    /// 不怎么占这些位置（但没有为它们单独留位置）。
    system_dns_concurrency: usize,
    /// TCP 转发每个方向的缓冲最大多少（`limits.relay-buffer`，relay.rs）。
    relay_buffer: usize,
    /// 测试用：能 ping 的节点都换成这个后端（tunnel/echo.rs）。
    #[cfg(test)]
    echo_override: std::sync::Mutex<Option<Arc<dyn crate::outbound::EchoBackend>>>,
}

impl Tunnel {
    pub fn new(parts: Parts, limits: &LimitsConfig, shared: Arc<Shared>) -> Self {
        let Parts {
            router,
            dns,
            detours,
            groups,
            checker,
            runtimes,
            endpoints,
            remotes,
        } = parts;
        // DNS 经 detour 用报文通道问上游时，发的包也用 udp-buffer 的预算（docs/design/dns-detour.md 第 5 节）
        dns.bind_budget(shared.budget().clone());
        Tunnel {
            shared,
            router,
            dns,
            _detours: detours,
            groups,
            checker,
            runtimes,
            endpoints,
            remotes,
            probe_limit: limits.probes,
            udp_timeout: limits.udp_timeout,
            system_dns_concurrency: limits.dns_inflight.saturating_mul(2),
            relay_buffer: limits.relay_buffer,
            #[cfg(test)]
            echo_override: Default::default(),
        }
    }

    /// 这次运行从现在开始：连接表、流量历史、运行时长从这里算起。建好以后可能放了一阵才启动
    /// （托管模式下要等 App 设置网卡），那段时间不算运行。
    pub fn begin(&mut self) {
        Arc::get_mut(&mut self.shared)
            .expect("还没启动，没有别人拿着")
            .begin();
    }

    /// 整次运行共用的状态。
    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// 宿主报告现在的默认网卡（None 是没有网）：换了网就 [`reset`](Self::reset)。
    #[cfg(target_vendor = "apple")]
    pub fn path_updated(&self, index: Option<u32>) {
        // 系统只给一个默认网卡，不分 IPv4、IPv6
        let now = crate::platform::Snapshot::read([index; 2]);
        let mut exits = self.shared.exits.lock().unwrap_or_else(|e| e.into_inner());
        if exits.changed(now) {
            self.reset();
        }
    }

    /// 换了网（docs/design/network-change.md）：通知所有正在转发的连接和 UDP 映射结束，换网前发出、之后才回来的
    /// DNS 应答不再写进缓存（已有的缓存照旧按 TTL 用）。它们的 socket 绑的还是旧网卡、用的还是旧地址，
    /// 留着只会一直卡到超时。客户端会重连，UDP 的下一个包重新建映射。还在建立中的 TCP 连接不打断（它们有自己的时限），
    /// 连上之后一开始转发就结束：登记时记下的网络代数对不上（`NetworkEpoch::since`）。
    /// 桌面上由 `Network::watch` 调用，托管模式下由宿主通过 [`Control::network_changed`](crate::Control::network_changed) 调用。
    pub fn reset(&self) {
        self.dns.network_changed();
        for runtime in &self.runtimes {
            runtime.reset();
        }
        #[cfg(test)]
        if let Some(backend) = &*self.echo_override.lock().unwrap() {
            backend.reset();
        }
        self.shared.network.advance();
    }

    /// 实例被直接 drop（没有 stop）时：关掉有运行状态的出站的连接。宿主可能还拿着 `Control`（它持有 Tunnel），
    /// 不关的话 hysteria2 的连接会一直保活、跳端口。之后（入站任务还没完全结束时）也不再建新连接。
    /// 可能不在运行时里：只做同步的关闭。
    pub(crate) fn close_runtimes(&self) {
        for runtime in &self.runtimes {
            runtime.stop_now();
        }
    }

    /// 等所有登记过的任务结束，再收掉有运行状态的出站。调用前要先取消任务（停掉入站），否则会一直等下去。
    pub async fn shutdown(&self) {
        self.shared.finished().await;
        // 先全部停掉、收齐句柄再等：等的途中被取消时，后面的也已经停了（端口还回去了）
        let tasks: Vec<_> = self.runtimes.iter().flat_map(|r| r.shutdown()).collect();
        for task in tasks {
            let _ = task.await;
        }
        self.dns.close();
    }

    /// 现在各项资源用了多少，见 [`Stats`](crate::Stats)。只读计数，很快。
    pub fn stats(&self) -> crate::stats::Stats {
        let mut stats = self.shared.stats();
        self.dns.fill_stats(&mut stats);
        stats
    }

    /// 所有 WireGuard 端点。
    pub(crate) fn endpoints(&self) -> &[Arc<WireGuard>] {
        &self.endpoints
    }

    pub(crate) fn remotes(&self) -> Option<&Arc<Remotes>> {
        self.remotes.as_ref()
    }

    pub(crate) fn remote_sets(&self) -> &[RemoteSet] {
        self.remotes.as_ref().map_or(&[], |r| &r.sets)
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
}

#[cfg(test)]
mod tests;
