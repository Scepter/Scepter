//! 运行中的内核的控制接口：查看分组、手动切换，切换出站模式，查看、关闭连接。给 App（经 FFI）和嵌入内核的程序用。
//!
//! [`Control`] 可以 clone，和 [`Instance`](crate::Instance) 分开持有：FFI 把 `Instance`
//! 移进等待它结束的任务里，App 仍然要能切换分组。所有调用都不等网络；除了 [`select`](Control::select)、
//! [`set_mode`](Control::set_mode) 要写盘，都只读写内存，很快。

use std::sync::Arc;

use crate::health::Target;
use crate::mode::{Mode, ModeInfo};
pub use crate::outbound::{GroupInfo, MemberInfo};
use crate::reload::Core;
pub use crate::reload::{Reloaded, RestartRequired};
use crate::resource::{RuleSetStatus, Wanted};
pub use crate::stats::{Stats, TrafficPage};
use crate::storage::{Choice, Persistence};
pub use crate::tunnel::{ConnectionInfo, ConnectionPage};
use crate::tunnel::{Shared, Tunnel};

#[derive(Clone)]
pub struct Control {
    core: Arc<Core>,
}

impl Control {
    pub(crate) fn new(core: Arc<Core>) -> Self {
        Control { core }
    }

    /// 现在的配置。一次操作只取一次：重载可能随时换掉它，分组的下标只在一份里有意义。
    fn tunnel(&self) -> Arc<Tunnel> {
        self.core.live.current()
    }

    fn shared(&self) -> &Shared {
        self.core.live.shared()
    }

    /// 重载配置（docs/design/reload.md）：重读启动时的那份配置文件，全部检查、建好以后一次换上。
    ///
    /// 返回错误时什么都没变。改动里有不能在运行中换的（入站、`limits`、`control-api`）是 [`RestartRequired`]
    /// （用 `downcast_ref` 取）；实例已经在停是 [`Stopped`](crate::Stopped)；只有配置文本的实例不能重载。
    /// 已经受理的重载不会因为丢掉这个 future 而取消。可能要等下载新加的远程规则集。
    ///
    /// 已经在转发的 TCP 连接接着用原来的配置，到结束，或者到再下一次重载。其余的（UDP、ping、劫持的 DNS、
    /// 经过 WireGuard 的）马上改用新的，已有的断开。换上时 [`changes`](Self::changes) 通知一次，
    /// [`generation`](Self::generation) 加一。
    pub async fn reload(&self) -> anyhow::Result<Reloaded> {
        self.core.reload().await
    }

    /// 这次运行里换过几次配置。变了的话分组、成员都可能不一样了。
    pub fn generation(&self) -> u64 {
        self.core.live.generation()
    }

    /// 网络路径有更新，`index` 是现在的默认物理网卡，0 是没有网。托管模式下由宿主调用，系统每通知一次就调一次，
    /// 不用去重：是不是换了网由内核判断（docs/design/network-change.md）。桌面上内核自己监控，不用调用。
    pub fn path_updated(&self, index: u32) {
        // 宿主只给一个默认网卡，不分 IPv4、IPv6
        self.core
            .live
            .path_updated([(index != 0).then_some(index); 2]);
    }

    /// 配置里有没有 `ssid` 条件：没有的话宿主不用读 Wi-Fi 的名字。
    pub fn uses_ssid(&self) -> bool {
        self.tunnel().uses_ssid()
    }

    /// 现在的 Wi-Fi 叫 `ssid`。None：没连 Wi-Fi，默认网卡不是 Wi-Fi，或者读不到。名字没变也可以调。
    pub fn set_ssid(&self, ssid: Option<&str>) {
        self.core.live.set_ssid(ssid);
    }

    /// 换了网，见 docs/design/network-change.md。
    /// 关掉正在转发的连接和 UDP 映射，换网前发出的 DNS 查询回来时不再写缓存（[`Live::reset`](crate::tunnel::Live::reset)）。
    pub fn network_changed(&self) {
        self.core.live.reset();
    }

    /// 现在各项资源用了多少。只读计数，很快。
    pub fn stats(&self) -> Stats {
        self.tunnel().stats()
    }

    /// 首页流量图的数据：按秒的流水账里 `since`（上一次的 [`to`](TrafficPage::to)）之后已经结束的秒，
    /// 和现在的累计。第一次传 None；游标掉出时间窗时给全量。契约见 docs/design/connections.md 第 7 节。只读内存。
    pub fn traffic(&self, since: Option<u64>) -> TrafficPage {
        self.shared().traffic(since)
    }

    /// 所有分组的状态，按配置里的书写顺序。只读，不改变任何状态。
    pub fn groups(&self) -> Vec<GroupInfo> {
        self.tunnel().listing().iter().map(|g| g.info()).collect()
    }

    /// 立即测一个分组：按它的测试条件（selector 用默认的）测它每个直接成员现在的叶节点。
    /// 给了 `member` 就只测这一个直接成员。放进队列就返回；这个分组正在测时，整组的合并进这一轮。
    ///
    /// 受理后 `done` 正好调一次（可能在这个函数返回之前，在调度器的线程上）：`true` 是测完了，
    /// 之后从 [`groups`](Self::groups) 读结果；`false` 是中断（调度器停了）。返回错误时一次也不调。
    /// 整组测完时选择已经按新结果算过；测一个成员时，这个分组要是还有一轮没测完，选择等那一轮测完再算。
    pub fn probe(
        &self,
        group: &str,
        member: Option<&str>,
        done: impl FnOnce(bool) + Send + 'static,
    ) -> anyhow::Result<()> {
        let tunnel = self.tunnel();
        let group = tunnel.group(group)?;
        let target = Target {
            group: group.id(),
            member: member.map(|m| group.index_of(m)).transpose()?,
        };
        if !tunnel.checker().probe(target, Box::new(done)) {
            anyhow::bail!("健康检查没有在运行（内核已经停止）");
        }
        Ok(())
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
        self.change(&choice)
    }

    /// 现在的出站模式和两个强制模式的目标。只读内存。
    pub fn mode(&self) -> ModeInfo {
        self.tunnel().router().mode()
    }

    /// 切换出站模式（docs/design/mode.md）。之后路由的连接用新模式；已有的连接不关，也不清 DNS 缓存。
    /// 保存、返回值和阻塞同 [`select`](Self::select)。
    pub fn set_mode(&self, mode: Mode) -> anyhow::Result<Persistence> {
        let done = self.change(&Choice::Mode(mode))?;
        tracing::info!("出站模式切换为 {mode}");
        Ok(done)
    }

    /// 远程规则集现在的状态，按配置里的书写顺序。只读内存。
    pub fn rule_sets(&self) -> Vec<RuleSetStatus> {
        self.tunnel()
            .updater()
            .map(|updater| updater.status())
            .unwrap_or_default()
    }

    /// 更新一份远程规则集，`tag` 是 None 时更新全部（docs/design/rule-set.md 7.3）。受理就返回，
    /// 正在更新的不重复做；进度和结果看 [`rule_sets`](Self::rule_sets)，变了有 [`changes`](Self::changes)。
    /// 更新好的马上生效，只影响之后路由的连接。没有这一份时报错；
    /// 实例已经在停是 [`Stopped`](crate::Stopped)。
    pub fn update_rule_sets(&self, tag: Option<&str>) -> anyhow::Result<()> {
        let wanted = tag.map_or(Wanted::All, Wanted::One);
        self.core.update_rule_sets(None, wanted).map(drop)
    }

    /// 同 [`update_rule_sets`](Self::update_rule_sets)，只在还是第 `generation` 份配置时做，返回受理之后的状态；
    /// 已经换了返回 None。
    pub(crate) fn update_rule_sets_in(
        &self,
        generation: u64,
        tag: Option<&str>,
    ) -> anyhow::Result<Option<Vec<RuleSetStatus>>> {
        let wanted = tag.map_or(Wanted::All, Wanted::One);
        self.core.update_rule_sets(Some(generation), wanted)
    }

    fn change(&self, choice: &Choice) -> anyhow::Result<Persistence> {
        self.core.policy.change(choice, || {
            self.tunnel().apply(choice)?;
            self.shared().touch();
            Ok(())
        })
    }

    /// 出站模式、分组的选择、成员的健康状态或规则集变了时收到一次通知（`changed().await`），之后自己重新读
    /// [`mode`](Self::mode)、[`groups`](Self::groups)、[`rule_sets`](Self::rule_sets)。通知会合并，不带内容；成员的状态还会随时间过期
    /// （过了测试间隔没有新结果变成 `unknown`），那不通知，要看的宿主隔一阵自己再读。
    pub fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.shared().changes()
    }

    /// 这些连接现在的 `(上行, 下行)` 字节，按 `ids` 的顺序；已经不活跃的是 None，下行为 None 是没法按这条算。
    /// 连同读的时候这次运行开始多久了（毫秒，口径同 [`ConnectionPage::sampled`]）。
    /// 连接多的时候宿主只问看得见的那几条，不用 [`connections`](Self::connections) 的 `with_active` 拿全部。
    #[allow(clippy::type_complexity)]
    pub fn connection_counters(&self, ids: &[u64]) -> (u64, Vec<Option<(u64, Option<u64>)>>) {
        let connections = self.shared().connections();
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
        self.shared().connections().read(since, limit, with_active)
    }

    /// 请求关闭一条连接（TCP 连接或者 UDP flow）。还活跃就受理，返回 true；受理不等于已经关闭，
    /// 连接结束后出现在 [`connections`](Self::connections) 的关闭记录里。
    pub fn close_connection(&self, id: u64) -> bool {
        self.shared().connections().close(id)
    }

    /// 请求关闭现在所有的连接，返回受理了几条。之后新来的连接不受影响。
    pub fn close_all_connections(&self) -> usize {
        self.shared().connections().close_all()
    }
}
