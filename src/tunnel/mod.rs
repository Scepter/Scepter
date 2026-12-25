//! Tunnel：执行路由的结果。入站只和它打交道，分两步：
//!
//! 1. [`Tunnel::connect`]（[`tcp`]）：路由，并准备好对端（连上出站，或者确定由 DNS 模块回答）
//! 2. 入站向客户端回复成功（socks5 要等连上之后才能回复，所以要分成两步）
//! 3. [`Tunnel::serve`]：在客户端和对端之间转发，直到连接结束
//!
//! 状态按寿命分成两份：[`Tunnel`] 是按一份配置建出来的对象图（路由、DNS、出站、分组），
//! [`Shared`] 是整次运行只有一份的（名额、连接表、换网、任务登记），见 docs/architecture.md 第 3 节。
//! 正在用哪一份配置由 [`Live`] 记着，重载时换。
//!
//! UDP 没有连接，按 flow 处理，见 [`udp`]。
//!
//! 连接、映射、入站的任务都经过 [`Shared::track`] 登记，[`Instance::stop`](crate::Instance::stop) 靠它等它们真正结束；
//! 出站自己的后台任务由 [`Runtime::shutdown`] 交出来等，DNS 的由 [`Dns::close`] 取消。

mod connections;
mod dispatch;
mod echo;
mod history;
mod live;
mod network;
mod rejects;
mod relay;
mod shared;
mod tcp;
mod udp;

pub use self::connections::{ConnectionInfo, ConnectionPage, Reason};
pub(crate) use self::connections::{Handle, Registration};
pub(crate) use self::dispatch::{Paused, Target};
pub use self::echo::{EchoEvent, EchoRequest, EchoSession};
pub use self::live::{Carry, Live, Retiree};
pub use self::rejects::Reject;
pub use self::shared::Shared;
#[cfg(test)]
pub use self::tcp::DROP_WAIT;
pub use self::tcp::needs_reset;
pub use self::udp::{Reply, ReplyKind, UdpSession};

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;

use crate::config::LimitsConfig;
use crate::dns::Dns;
use crate::health::Checker;
use crate::outbound::{Group, Outbound, Runtime, WireGuard};
use crate::resource::{RemoteSet, Remotes};
use crate::route::Router;
use crate::ssid::Ssids;
use crate::storage::Choice;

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
    /// 两张规则表里的 `ssid` 条件。
    pub ssids: Ssids,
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

/// 一份配置。重载时另建一份换上，见 [`live`]。
pub struct Tunnel {
    lifetime: live::Lifetime,
    shared: Arc<Shared>,
    router: Router,
    dns: Arc<Dns>,
    ssids: Ssids,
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
            ssids,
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
            lifetime: live::Lifetime::new(),
            shared,
            router,
            dns,
            ssids,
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

    /// 同步地关掉有运行状态的出站和 DNS，之后不再建新连接，见 [`Live::close_runtimes`]。
    fn close_runtimes(&self) {
        for runtime in &self.runtimes {
            runtime.stop_now();
        }
        self.dns.close();
    }

    /// 等所有登记过的任务结束，再收掉有运行状态的出站。调用前要先取消任务（停掉入站），否则会一直等下去。
    pub async fn shutdown(&self) {
        self.shared.finished().await;
        shut_down(&self.runtimes, &self.dns).await;
    }

    /// 执行一次显式的切换。之后路由的连接用新的，已有的不受影响。目标不对时什么都不变。
    pub fn apply(&self, choice: &Choice) -> anyhow::Result<()> {
        match choice {
            Choice::Member { group, member } => self.group(group)?.select(member),
            Choice::Mode(mode) => {
                self.router.set_mode(*mode);
                Ok(())
            }
        }
    }

    /// 自动分组接着用 `old` 里同名的分组选中的成员（还在的话），不会一重载就先落到第一个成员上，它可能是坏的。
    /// 测试结果不带过来：同名的节点可能已经是另一台服务器。`old` 里还在用的分组马上重测一轮。
    pub fn inherit_choices(&self, old: &Tunnel) {
        for group in self.groups() {
            if let Ok(before) = old.group(group.tag()) {
                group.inherit(before);
            }
        }
    }

    pub fn group(&self, tag: &str) -> anyhow::Result<&Arc<Group>> {
        self.groups()
            .iter()
            .find(|g| g.tag() == tag)
            .with_context(|| format!("分组 `{tag}` 不存在"))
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

/// 停掉一份配置的后台任务，等它们退出。先全部停掉、收齐句柄再等：等的途中被取消时，后面的也已经停了（端口还回去了）。
async fn shut_down(runtimes: &[Arc<dyn Runtime>], dns: &Dns) {
    let tasks: Vec<_> = runtimes.iter().flat_map(|r| r.shutdown()).collect();
    for task in tasks {
        let _ = task.await;
    }
    dns.close();
}

#[cfg(test)]
mod tests;
