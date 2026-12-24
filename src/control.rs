//! 运行中的内核的控制接口：查看分组、手动切换，切换出站模式，查看、关闭连接。给 App（经 FFI）和嵌入内核的程序用。
//!
//! [`Control`] 可以 clone，和 [`Instance`](crate::Instance) 分开持有：FFI 把 `Instance`
//! 移进等待它结束的任务里，App 仍然要能切换分组。所有调用都不等网络；除了 [`select`](Control::select)、
//! [`set_mode`](Control::set_mode) 要写盘，都只读写内存，很快。

use std::sync::Arc;

use anyhow::Context;

use crate::mode::{Mode, ModeInfo};
pub use crate::outbound::{GroupInfo, MemberInfo};
use crate::storage::{Choice, Persistence, PolicyWriter};
use crate::tunnel::Tunnel;
pub use crate::tunnel::{ConnectionInfo, ConnectionPage};

/// 首页流量图的一次读数，见 [`Control::traffic`]。
///
/// 时间是这次运行开始后的秒号（含设备睡眠的单调时钟），第 `n` 秒是 `[n, n+1)` 秒里计的字节，口径同 [`Stats`] 的总量。
#[derive(Debug, Clone, serde::Serialize)]
pub struct TrafficPage {
    /// 覆盖的秒是 `[from, to)`，都已经结束、不会再变。`to` 是读的时候正在记的这一秒，下一次把它当 `since` 传回来。
    /// `from` 等于传的 `since` 时是接着上一次的增量，不等于时是时间窗（最近 120 秒）的全量，宿主整个替换，
    /// `from` 之前的不知道，不能当成 0。
    pub from: u64,
    pub to: u64,
    /// 范围里有流量的秒，`[秒号, 上行字节, 下行字节]`，从小到大。范围里没列出来的秒是 0。
    pub buckets: Vec<[u64; 3]>,
    /// 读的时候这次运行开始了多少毫秒，和 `to` 是同一次取的时间（`sampled_ms / 1000 == to`）。宿主拿它把内核的秒
    /// 换算到自己的时钟上（对准下一个整秒去读、让图平滑地滚动）。这次没取到时间时不出现。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sampled_ms: Option<u64>,
    /// 这次运行一共的上行、下行字节，同 [`Stats`]，可以包含正在记的这一秒。
    pub upload: u64,
    pub download: u64,
    /// 现在的 TCP 连接数加 UDP flow 数。
    pub connections: usize,
}

/// 运行中各项资源用了多少（对照 `limits` 里的上限），和一共传了多少字节。
/// 流量、拒绝和 UDP 分环节计数从启动起累计。各项分别读取，不是同一瞬间的快照。
#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct Stats {
    /// 这次运行一共的上行、下行字节（累计值），按客户端这一侧算，包括已经关闭的连接和不属于哪条连接的流量
    /// （共用通道的 UDP 回包、TUN 的 system-dns），见 docs/design/connections.md 第 3 节。
    /// 宿主隔一段时间读一次，两次相减就是速度。
    pub upload: u64,
    pub download: u64,
    /// 读的时候这次运行开始多久了（单调时钟，毫秒）。算速度用它的差，不用宿主收到的时间。
    pub uptime_ms: u64,
    /// 内核登记过、还没结束的任务（连接、UDP 映射和它的子任务、DNS 查询……）。
    pub tasks: usize,
    pub tcp_connections: usize,
    pub udp_mappings: usize,
    pub udp_flows: usize,
    pub udp_channels: usize,
    /// 排队中的 UDP 包占的字节数。
    pub udp_buffer: usize,
    /// 发给上游、还在等应答的 DNS 查询。
    pub dns_inflight: usize,
    /// DNS 缓存的条数。
    pub dns_cache: usize,
    /// fake-ip 用上的槽数。
    pub fake_ip: usize,
    /// real-ip 反查记着的 IP 数。
    pub reverse_mapping: usize,
    /// 下面是启动以来名额满了被拒绝的累计次数（见 tunnel/rejects.rs）：
    /// 新来源的 UDP 包（每包一次）。
    pub udp_mapping_rejects: u64,
    /// 发往新目标的 UDP 包（每包一次）。
    pub udp_flow_rejects: u64,
    /// 建 UDP 通道的请求。
    pub udp_channel_rejects: u64,
    /// 新 TCP 连接。
    pub tcp_connection_rejects: u64,
    /// 系统 DNS 查询（同时在回答的太多）。
    pub system_dns_rejects: u64,
    /// UDP 包（缓冲预算不够，两个方向都算，含 DNS 查询和应答）。
    pub udp_buffer_rejects: u64,
    /// 发回客户端的 UDP 包（回包队列满）。
    pub udp_reply_queue_rejects: u64,
    /// `method: drop` 的拒绝动作的 TCP 连接（同时在等的太多，改成立即拒绝）。
    pub tcp_drop_wait_rejects: u64,
    /// 被路由规则拒绝的次数（累计）：TCP 按连接，UDP 按判决（记着的目标再来的包不算），
    /// docs/design/reject.md 第 7 节。和上面这些名额满了的拒绝不是一回事。
    pub route_rejects: u64,
    /// 其中 `method: drop` 的次数（等待名额满、改成立即拒绝的也算）。
    pub route_drops: u64,

    /// socks 入站从 socket 读到的包，含校验没通过的。
    pub udp_socks_received: u64,
    /// socks 来源不符或包头错误。
    pub udp_socks_invalid: u64,
    /// direct 入站从 socket 读到的包。
    pub udp_direct_received: u64,
    /// tproxy 入站从 socket 读到的包。
    pub udp_tproxy_received: u64,
    /// tproxy 入站丢掉的包：没有原目标、被截断、直接发到监听端口，或者回包的源地址不能伪造（本机、组播……）。
    pub udp_tproxy_invalid: u64,
    /// TUN 解析出的 UDP 包，分片重组后算一个，含 system-dns。
    pub udp_tun_received: u64,
    /// TUN 目标地址不可转发。
    pub udp_tun_filtered: u64,
    /// 已有映射的收包队列满。
    pub udp_mapping_queue_rejects: u64,
    /// 路由、嗅探或建通道时，flow 暂存的包已满。
    pub udp_pending_rejects: u64,
    /// 单个映射里的路由、flow、独占通道或 DNS 名额满时丢的包。
    pub udp_mapping_limit_rejects: u64,
    /// 路由拒绝的包，含命中已记住的判决。
    pub udp_route_denied: u64,
    /// 路由或建通道失败时丢掉的暂存包，含全局通道名额满。
    pub udp_setup_drops: u64,
    /// 映射交给通道的包，含进入发送队列的。
    pub udp_channel_sent: u64,
    /// 映射交给通道失败，含通道当场报告的队列满和发包错误。
    pub udp_channel_send_failures: u64,
    /// 流上报文通道的发送队列满。
    pub udp_channel_queue_rejects: u64,
    /// 映射从通道收到的完整回包。
    pub udp_channel_received: u64,
    /// 通道丢掉的无效包或可忽略的错误，以及过期地址的回包。
    pub udp_channel_discarded: u64,
    /// WireGuard 和 QUIC 交给外层 socket 或下一跳的包，含控制包。
    pub udp_outer_sent: u64,
    /// 外层发送失败，等待可写后会重试的不算。
    pub udp_outer_send_failures: u64,
    /// WireGuard 和 QUIC 从外层收到的包，含控制包。
    pub udp_outer_received: u64,
    /// WireGuard 验证或解密失败。
    pub udp_wg_decrypt_failures: u64,
    /// 解密后源地址不在对端允许的范围内，或内层包超过 MTU。
    pub udp_wg_filtered: u64,
    /// WireGuard UDP 通道的回包队列满。
    pub udp_wg_queue_rejects: u64,
    /// hysteria2 会话的回包队列满。
    pub udp_hy2_session_queue_rejects: u64,
    /// QUIC 驱动的 datagram 发送队列满，拒绝的新报文。
    pub udp_hy2_datagram_queue_rejects: u64,
    /// 双向过载时临时缩短发送队列，拒绝的 datagram 数。
    pub udp_hy2_datagram_pressure_rejects: u64,
    /// QUIC 发送缓冲满时挤掉的旧 datagram。
    pub udp_hy2_datagram_evictions: u64,
    /// 驱动提交给 QUIC 的 datagram 数，分片分别算。
    pub udp_hy2_datagrams_submitted: u64,
    /// 驱动提交时 QUIC 拒收的报文（如路径 MTU 变小）。
    pub udp_hy2_datagram_send_failures: u64,
    /// QUIC 交给 hysteria2 的 datagram 数，重组前计。
    pub udp_hy2_datagrams_received: u64,
    /// 成功交给客户端 socket 或网卡的 UDP 回包。
    pub udp_client_sent: u64,
    /// UDP 回包组包或发回客户端失败。
    pub udp_client_send_failures: u64,
}

#[derive(Clone)]
pub struct Control {
    tunnel: Arc<Tunnel>,
    policy: Arc<PolicyWriter>,
}

impl Control {
    pub(crate) fn new(tunnel: Arc<Tunnel>, policy: Arc<PolicyWriter>) -> Self {
        Control { tunnel, policy }
    }

    /// 默认网络换了，见 docs/design/platform.md「宿主接口」。托管模式下宿主检测到默认网卡变了时调用
    /// （第一次读到不算，同一个网卡不重复调用）；桌面上内核自己监控，不用调用。
    /// 关掉正在转发的连接和 UDP 映射，换网前发出的 DNS 查询回来时不再写缓存（[`Tunnel::reset`]）。
    pub fn network_changed(&self) {
        self.tunnel.reset();
    }

    /// 现在各项资源用了多少。只读计数，很快。
    pub fn stats(&self) -> Stats {
        self.tunnel.stats()
    }

    /// 首页流量图的数据：按秒的流水账里 `since`（上一次的 [`to`](TrafficPage::to)）之后已经结束的秒，
    /// 和现在的累计。第一次传 None；游标掉出时间窗时给全量。契约见 docs/design/connections.md 第 7 节。只读内存。
    pub fn traffic(&self, since: Option<u64>) -> TrafficPage {
        self.tunnel.shared().traffic(since)
    }

    /// 所有分组的状态，按配置里的书写顺序。只读，不改变任何状态。
    pub fn groups(&self) -> Vec<GroupInfo> {
        self.tunnel.listing().iter().map(|g| g.info()).collect()
    }

    /// 立即测一个分组：按它的测试条件（selector 用默认的）测它每个直接成员现在的叶节点。
    /// 放进队列就返回；这个分组正在测时合并进这一轮。
    ///
    /// 受理后 `done` 正好调一次（可能在这个函数返回之前，在调度器的线程上）：`true` 是这一轮测完、
    /// 选择已经按新结果算过，之后从 [`groups`](Self::groups) 读；`false` 是中断（调度器停了）。
    /// 返回错误时一次也不调。
    pub fn probe(
        &self,
        group: &str,
        done: impl FnOnce(bool) + Send + 'static,
    ) -> anyhow::Result<()> {
        let id = self.find(group)?.id();
        if !self.tunnel.checker().probe(id, Box::new(done)) {
            anyhow::bail!("健康检查没有在运行（内核已经停止）");
        }
        Ok(())
    }

    fn find(&self, group: &str) -> anyhow::Result<&crate::outbound::Group> {
        self.tunnel
            .groups()
            .iter()
            .find(|g| g.tag() == group)
            .map(|g| &**g)
            .with_context(|| format!("分组 `{group}` 不存在"))
    }

    /// 把 selector 分组 `group` 切换到它的直接成员 `member`。之后的连接用新选择，已有的不受影响。
    /// 切换生效后记下来，下次启动时恢复（docs/design/storage.md 第 4 节）。
    ///
    /// 返回错误是没有切换（目标不对；实例已经在停，见 [`Stopped`](crate::Stopped)）；切换了但没能保存是
    /// [`Persistence::Failed`]。**会阻塞**（等跨进程锁最多 2 秒，写盘）：在异步任务里要放进 `spawn_blocking`。
    pub fn select(&self, group: &str, member: &str) -> anyhow::Result<Persistence> {
        let choice = Choice::Member {
            group: group.into(),
            member: member.into(),
        };
        self.policy.change(&choice, || {
            self.find(group)?.select(member)?;
            self.tunnel.shared().touch();
            Ok(())
        })
    }

    /// 现在的出站模式和两个强制模式的目标。只读内存。
    pub fn mode(&self) -> ModeInfo {
        self.tunnel.router().mode()
    }

    /// 切换出站模式（docs/design/mode.md）。之后路由的连接用新模式；已有的连接不关，也不清 DNS 缓存。
    /// 保存、返回值和阻塞同 [`select`](Self::select)。
    pub fn set_mode(&self, mode: Mode) -> anyhow::Result<Persistence> {
        self.policy.change(&Choice::Mode(mode), || {
            self.tunnel.router().set_mode(mode);
            self.tunnel.shared().touch();
            tracing::info!("出站模式切换为 {mode}");
            Ok(())
        })
    }

    /// 出站模式、分组的选择或成员的健康状态变了时收到一次通知（`changed().await`），之后自己重新读
    /// [`mode`](Self::mode)、[`groups`](Self::groups)。通知会合并，不带内容；成员的状态还会随时间过期
    /// （过了测试间隔没有新结果变成 `unknown`），那不通知，要看的宿主隔一阵自己再读。
    pub fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.tunnel.shared().changes()
    }

    /// 这些连接现在的 `(上行, 下行)` 字节，按 `ids` 的顺序；已经不活跃的是 None，下行为 None 是没法按这条算。
    /// 连同读的时候这次运行开始多久了（毫秒，口径同 [`ConnectionPage::sampled`]）。
    /// 连接多的时候宿主只问看得见的那几条，不用 [`connections`](Self::connections) 的 `with_active` 拿全部。
    #[allow(clippy::type_complexity)]
    pub fn connection_counters(&self, ids: &[u64]) -> (u64, Vec<Option<(u64, Option<u64>)>>) {
        let connections = self.tunnel.shared().connections();
        let counters = connections.counters(ids);
        (
            connections.uptime_ms(),
            counters
                .into_iter()
                .map(|c| c.map(|t| (t.1, t.2)))
                .collect(),
        )
    }

    /// 连接表里 `since` 之后的变化，最多 `limit` 条；`with_active` 时附上所有活跃连接的计数。
    /// 第一次传 0，之后传上一次的 `next`。契约见 docs/design/connections.md 第 4 节。只读内存。
    pub fn connections(&self, since: u64, limit: usize, with_active: bool) -> ConnectionPage {
        self.tunnel
            .shared()
            .connections()
            .read(since, limit, with_active)
    }

    /// 请求关闭一条连接（TCP 连接或者 UDP flow）。还活跃就受理，返回 true；受理不等于已经关闭，
    /// 连接结束后出现在 [`connections`](Self::connections) 的关闭记录里。
    pub fn close_connection(&self, id: u64) -> bool {
        self.tunnel.shared().connections().close(id)
    }

    /// 请求关闭现在所有的连接，返回受理了几条。之后新来的连接不受影响。
    pub fn close_all_connections(&self) -> usize {
        self.tunnel.shared().connections().close_all()
    }
}
