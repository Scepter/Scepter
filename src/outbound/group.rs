//! 分组：从成员里挑一个，自己不拨号。见 docs/design/groups.md。
//!
//! 成员在 build 里展开好，运行时只做"从列表里选一个"。选中状态按下标记，
//! 下标只在这一份 `Tunnel` 里有意义；对外（FFI、保存的选择）一律用 tag。
//!
//! `pick` 只读一个原子下标。自动分组（url-test、fallback）的下标由调度器在健康表更新后
//! 重新算（[`Group::recompute`]），不在连接的路径上算。

use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::time::Instant;

use super::{Node, Outbound};
use crate::config::GroupUi;
use crate::health::{Checker, Condition, Key, Record, State};

pub struct Group {
    tag: String,
    /// 在 `Tunnel::groups` 里的下标（依赖顺序，内层在前）。调度器用它记请求。
    id: usize,
    /// 不为空，顺序就是书写顺序。
    members: Box<[Outbound]>,
    /// 现在用的成员的下标。selector 由用户切换，自动分组由 [`recompute`](Self::recompute) 改。
    selected: AtomicUsize,
    policy: Policy,
    /// 测试条件。自动分组是配置里的；selector 手动测试时用默认的。
    condition: Arc<Condition>,
    /// 结果多久算过期（见 [`Record::state`](crate::health::Record::state)）。selector 用默认的。
    interval: Duration,
    checker: Arc<Checker>,
    /// 给快照看的成员测试结果，和 `members` 一一对应（docs/design/policy-ui.md 2.4）。调度器在这个分组的一轮测完时
    /// （它和它经过的子组都不忙，见 [`publish`](Self::publish)）整份换掉，快照只读它：测到一半时看到的还是上一轮，
    /// 不会一半新一半旧。只有用户点名测的成员单独换（[`publish_member`](Self::publish_member)）。路由、自动选择仍按健康表实时算。
    published: RwLock<Arc<[Option<Record>]>>,
    /// 给界面用的设置，只进快照。
    ui: Option<GroupUi>,
}

/// 分组的种类和它的参数。
pub enum Kind {
    Selector,
    UrlTest { idle: Duration, tolerance: Duration },
    Fallback { idle: Duration },
    LoadBalance { idle: Duration },
}

impl Kind {
    /// 配置里的 `type`。
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Selector => "selector",
            Kind::UrlTest { .. } => "url-test",
            Kind::Fallback { .. } => "fallback",
            Kind::LoadBalance { .. } => "load-balance",
        }
    }
}

enum Policy {
    Selector,
    UrlTest {
        auto: Auto,
        tolerance: Duration,
    },
    Fallback {
        auto: Auto,
    },
    /// `selected` 不用：轮流的范围是 `available`，`next` 是下一个的位置。
    LoadBalance {
        auto: Auto,
        /// 通的和未知的成员的下标（都不通时是所有成员），由 recompute 更新，不为空。
        available: RwLock<Arc<[usize]>>,
        next: AtomicUsize,
    },
}

/// 自动分组共有的：空闲多久停止定时测试，最近一次被用到的时间。
struct Auto {
    idle: Duration,
    /// 最近一次 `pick` 经过它的时间（[`Checker::now_ms`]），0 = 从没被用过。
    last_pick: AtomicU64,
}

impl Auto {
    fn new(idle: Duration) -> Self {
        Auto {
            idle,
            last_pick: AtomicU64::new(0),
        }
    }
}

/// 建一个分组要的东西，由 build 准备好。
pub struct GroupSpec {
    pub tag: String,
    pub id: usize,
    /// 不能为空。
    pub members: Vec<Outbound>,
    /// 初始选择，要在范围内。
    pub selected: usize,
    pub kind: Kind,
    pub condition: Arc<Condition>,
    pub interval: Duration,
    pub checker: Arc<Checker>,
    pub ui: Option<GroupUi>,
}

impl Group {
    pub fn new(spec: GroupSpec) -> Self {
        assert!(spec.selected < spec.members.len(), "build 检查过");
        let policy = match spec.kind {
            Kind::Selector => Policy::Selector,
            Kind::UrlTest { idle, tolerance } => Policy::UrlTest {
                auto: Auto::new(idle),
                tolerance,
            },
            Kind::Fallback { idle } => Policy::Fallback {
                auto: Auto::new(idle),
            },
            Kind::LoadBalance { idle } => Policy::LoadBalance {
                auto: Auto::new(idle),
                // 还没有测试结果，所有成员都是未知的
                available: RwLock::new((0..spec.members.len()).collect()),
                next: AtomicUsize::new(0),
            },
        };
        let published = RwLock::new(vec![None; spec.members.len()].into());
        Group {
            tag: spec.tag,
            id: spec.id,
            published,
            members: spec.members.into(),
            selected: AtomicUsize::new(spec.selected),
            policy,
            condition: spec.condition,
            interval: spec.interval,
            checker: spec.checker,
            ui: spec.ui,
        }
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    pub fn id(&self) -> usize {
        self.id
    }

    pub fn members(&self) -> &[Outbound] {
        &self.members
    }

    pub fn condition(&self) -> &Arc<Condition> {
        &self.condition
    }

    fn auto(&self) -> Option<&Auto> {
        match &self.policy {
            Policy::Selector => None,
            Policy::UrlTest { auto, .. }
            | Policy::Fallback { auto }
            | Policy::LoadBalance { auto, .. } => Some(auto),
        }
    }

    /// 是不是按健康检查自动选的分组（url-test、fallback）。
    pub fn is_auto(&self) -> bool {
        self.auto().is_some()
    }

    /// 自动分组最近 `idle` 以内被用到过。调度器只给活跃的分组定时测试。
    pub fn is_active(&self, now_ms: u64) -> bool {
        self.auto().is_some_and(|auto| {
            let last = auto.last_pick.load(Ordering::Relaxed);
            last != 0 && now_ms.saturating_sub(last) <= duration_ms(auto.idle)
        })
    }

    /// 重载时从旧配置里同名的分组接过来：都是自动分组，它选中的成员还在就先用它；它正在被用到就算这个也用到了，
    /// 调度器一启动就测一轮。
    pub fn inherit(&self, old: &Group) {
        let (Some(auto), true) = (self.auto(), old.is_auto()) else {
            return;
        };
        if let Ok(index) = self.index_of(old.peek().tag()) {
            self.selected.store(index, Ordering::Relaxed);
        }
        if old.is_active(old.checker.now_ms()) {
            auto.last_pick
                .store(self.checker.now_ms(), Ordering::Relaxed);
        }
    }

    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// 这次用哪个成员（[`Outbound::pick`] 调用，"真的要用"）。自动分组会记下被用到的时间；
    /// 空闲后第一次被用到时请求补测一轮，但不等它，先用现有的选择。
    pub(super) fn choose(&self) -> io::Result<Outbound> {
        if let Some(auto) = self.auto() {
            let now = self.checker.now_ms();
            // fetch_max：并发的 pick 先后写入时，不让较早取到的时间覆盖较新的
            let last = auto.last_pick.fetch_max(now, Ordering::Relaxed);
            if last == 0 || now.saturating_sub(last) > duration_ms(auto.idle) {
                let id = self.id;
                self.checker.request(|r| {
                    r.groups.insert(id);
                });
            }
        }
        if let Policy::LoadBalance {
            available, next, ..
        } = &self.policy
        {
            let available = available.read().unwrap_or_else(|e| e.into_inner()).clone();
            let i = next.fetch_add(1, Ordering::Relaxed) % available.len();
            return Ok(self.members[available[i]].clone());
        }
        Ok(self.peek())
    }

    /// 现在选中的成员。只读，不算"用到"（面板、重新计算用它）。load-balance 是下一次会用的那个，不前进。
    pub fn peek(&self) -> Outbound {
        if let Policy::LoadBalance {
            available, next, ..
        } = &self.policy
        {
            let available = available.read().unwrap_or_else(|e| e.into_inner());
            let i = next.load(Ordering::Relaxed) % available.len();
            return self.members[available[i]].clone();
        }
        self.members[self.selected.load(Ordering::Relaxed)].clone()
    }

    /// 手动切换到直接成员 `member`。只对 selector 有效。之后的连接、flow 用新的选择，已有的不受影响。
    pub fn select(&self, member: &str) -> anyhow::Result<()> {
        if !matches!(self.policy, Policy::Selector) {
            bail!("分组 {} 是自动选择的，只有 selector 能手动切换", self.tag);
        }
        let index = self.index_of(member)?;
        let old = self.selected.swap(index, Ordering::Relaxed);
        if old != index {
            tracing::info!(
                "分组 {} 切换到 {member}（原来是 {}）",
                self.tag,
                self.members[old].tag()
            );
            // 外层的自动分组按成员现在的叶节点评分，要重新算
            self.checker.request(|r| r.recompute = true);
        }
        Ok(())
    }

    /// 直接成员的下标。
    pub fn index_of(&self, member: &str) -> anyhow::Result<usize> {
        self.members
            .iter()
            .position(|m| m.tag() == member)
            .with_context(|| format!("`{member}` 不是分组 {} 的成员", self.tag))
    }

    /// 测第 `member` 个直接成员要测的：它现在的叶节点，按这个分组的条件。
    pub fn probe_key(&self, member: usize) -> Key {
        Key {
            node: self.members[member].peek_node(),
            condition: self.condition.clone(),
        }
    }

    /// 每个直接成员在这个分组看来的状态：看成员现在的叶节点，按这个分组的测试条件和 `interval`。
    fn states(&self, now: Instant) -> Vec<State> {
        self.members
            .iter()
            .map(|m| {
                let node = m.peek_node();
                self.checker
                    .health
                    .state(&self.condition, &node.tag, self.interval, now)
            })
            .collect()
    }

    /// 按健康表重新算自动分组的选择（docs/design/groups.md 第 4 节）。selector 什么都不做。
    /// 内层的分组要先算（调度器按 `Tunnel::groups` 的顺序调用）。选择变了返回 true。
    pub fn recompute(&self, now: Instant) -> bool {
        let current = self.selected.load(Ordering::Relaxed);
        let next = match &self.policy {
            Policy::Selector => return false,
            Policy::LoadBalance { available, .. } => {
                let states = self.states(now);
                let mut up: Vec<usize> = (0..states.len())
                    .filter(|&i| states[i] != State::Down)
                    .collect();
                if up.is_empty() {
                    // 都不通时在所有成员里轮流，宁可试一下（和 url-test、fallback 一样）
                    up = (0..states.len()).collect();
                }
                let tags: Vec<_> = up.iter().map(|&i| self.members[i].tag()).collect();
                {
                    // 写锁只拿这一小会儿，新连接选成员时要读它
                    let mut available = available.write().unwrap_or_else(|e| e.into_inner());
                    if *available.as_ref() == *up {
                        return false;
                    }
                    *available = up.into();
                }
                tracing::info!("分组 {} 轮流的成员改为 {}", self.tag, tags.join(", "));
                return true;
            }
            Policy::UrlTest { tolerance, .. } => url_test(&self.states(now), current, *tolerance),
            Policy::Fallback { .. } => {
                let recovered = |i: usize| {
                    let node = self.members[i].peek_node();
                    self.checker
                        .health
                        .recovered(&self.condition, &node.tag, self.interval, now)
                };
                fallback(&self.states(now), current, recovered)
            }
        };
        if next == current {
            return false;
        }
        self.selected.store(next, Ordering::Relaxed);
        tracing::info!(
            "分组 {} 自动切换到 {}（原来是 {}）",
            self.tag,
            self.members[next].tag(),
            self.members[current].tag()
        );
        true
    }

    /// 把健康表里成员现在的结果发布给快照。调度器在分组不忙（一轮测完）时调用，和 [`recompute`](Self::recompute) 同时。
    pub fn publish(&self) {
        let records: Arc<[Option<Record>]> = self
            .members
            .iter()
            .map(|m| self.checker.health.get(&self.condition, &m.peek_node().tag))
            .collect();
        *self.published.write().unwrap_or_else(|e| e.into_inner()) = records;
    }

    /// 只发布一个成员：用户点名测了它，测完就要看到，不等这个分组可能正在测的一轮。`key` 是测的那个；
    /// 测的期间成员换了叶节点的话不是它的结果，不发布。
    pub fn publish_member(&self, member: usize, key: &Key) {
        if self.probe_key(member) != *key {
            return;
        }
        let record = self.checker.health.get(&key.condition, &key.node.tag);
        let mut published = self.published.write().unwrap_or_else(|e| e.into_inner());
        Arc::make_mut(&mut *published)[member] = record;
    }

    /// 配置里的 `type`，比如 `selector`。
    pub fn kind(&self) -> &'static str {
        match &self.policy {
            Policy::Selector => "selector",
            Policy::UrlTest { .. } => "url-test",
            Policy::Fallback { .. } => "fallback",
            Policy::LoadBalance { .. } => "load-balance",
        }
    }

    /// 给面板、FFI 看的快照。只读，不改变任何状态，不算"用到"。测试结果是最近一次发布的（见 [`publish`](Self::publish)）。
    pub fn info(&self) -> GroupInfo {
        let now = Instant::now();
        let published = self
            .published
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let members = self
            .members
            .iter()
            .zip(published.iter())
            .map(|(m, record)| {
                let record = record.clone();
                let state = record
                    .as_ref()
                    .map_or(State::Unknown, |r| r.state(self.interval, now));
                MemberInfo {
                    tag: m.tag().to_string(),
                    kind: m.kind(),
                    state: match state {
                        State::Up(_) => "up",
                        State::Down => "down",
                        State::Unknown => "unknown",
                    },
                    delay_ms: match state {
                        State::Up(delay) => Some(duration_ms(delay)),
                        _ => None,
                    },
                    error: match (&state, record.map(|r| r.result)) {
                        (State::Down, Some(Err(e))) => Some(e.to_string()),
                        _ => None,
                    },
                }
            })
            .collect();
        GroupInfo {
            tag: self.tag.clone(),
            kind: self.kind(),
            members,
            selected: self.peek().tag().to_string(),
            ui: self.ui.clone(),
        }
    }
}

fn duration_ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// url-test 的选择：
/// 1. 有通的：现在的是通的、且比最快的慢不超过 `tolerance` 就不换；否则换成（延迟，顺序）最小的；
/// 2. 没有通的、但有未知的：现在的是未知的就不换（比如空闲期间结果都过期了），否则第一个未知的；
/// 3. 都不通：第一个。
fn url_test(states: &[State], current: usize, tolerance: Duration) -> usize {
    let best = states
        .iter()
        .enumerate()
        .filter_map(|(i, s)| match s {
            State::Up(delay) => Some((*delay, i)),
            _ => None,
        })
        .min();
    if let Some((best_delay, best)) = best {
        return match states[current] {
            State::Up(delay) if delay.saturating_sub(best_delay) <= tolerance => current,
            _ => best,
        };
    }
    if states[current] == State::Unknown {
        return current;
    }
    states
        .iter()
        .position(|s| *s == State::Unknown)
        .unwrap_or(0)
}

/// fallback 的选择：
/// 1. 现在的是通的或未知的：只有排在它前面的成员连续成功两次（`recovered`）才切回去；
/// 2. 现在的不通了：立即换成第一个通的；没有就第一个未知的；
/// 3. 都不通：第一个。
fn fallback(states: &[State], current: usize, recovered: impl Fn(usize) -> bool) -> usize {
    if states[current] != State::Down {
        return (0..current)
            .find(|&i| matches!(states[i], State::Up(_)) && recovered(i))
            .unwrap_or(current);
    }
    states
        .iter()
        .position(|s| matches!(s, State::Up(_)))
        .or_else(|| states.iter().position(|s| *s == State::Unknown))
        .unwrap_or(0)
}

/// 分组的状态快照。序列化成 FFI 的 `scepter_groups` 返回的 JSON。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct GroupInfo {
    pub tag: String,
    /// 配置里的 `type`，比如 `selector`。
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// 直接成员，按顺序。
    pub members: Vec<MemberInfo>,
    /// 现在用的直接成员。
    pub selected: String,
    /// 配置里写了 `ui` 才有。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui: Option<GroupUi>,
}

/// 一个直接成员在分组看来的健康状态（按这个分组的测试条件）。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct MemberInfo {
    pub tag: String,
    /// 配置里的 `type`：节点是协议（`direct`、`socks`、`trojan`），分组是分组的种类。
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// `up`、`down` 或 `unknown`（没测过、结果过期了）。
    pub state: &'static str,
    /// `up` 时的延迟（毫秒）。
    pub delay_ms: Option<u64>,
    /// `down` 时的失败原因。
    pub error: Option<String>,
}

/// [`Outbound::pick`] 的结果：实际拨号的节点，一路经过的分组，和节点经过的 detour 路径。
/// clone 复制的是选好的路径（几个 `Arc`），不会重新选：hysteria2 跳端口、WireGuard 的一次运行都按它一直走同一条路径。
#[derive(Clone)]
pub struct Picked {
    pub node: Arc<Node>,
    /// 从外到内。直接路由到节点时为空（不分配内存）。
    pub groups: Vec<Arc<Group>>,
    /// 节点写了 detour 时，对 detour 选出的路径（它也可能有自己的 detour）。一个操作选一次，见 docs/design/layers.md 第 3 节。
    pub via: Option<Box<Picked>>,
}

impl Picked {
    /// 这一跳本身：`proxy/auto/hk`。
    pub fn hop(&self) -> String {
        let mut out = String::new();
        for group in &self.groups {
            out.push_str(&group.tag);
            out.push('/');
        }
        out.push_str(&self.node.tag);
        out
    }

    /// detour 路径上的各跳（不含自己），从近到远，每一跳写成 [`hop`](Self::hop)。连接表的 `via`。
    pub fn via_hops(&self) -> Vec<String> {
        let mut hops = Vec::new();
        let mut next = self.via.as_deref();
        while let Some(p) = next {
            hops.push(p.hop());
            next = p.via.as_deref();
        }
        hops
    }

    /// 实际经过的节点，从近到远（`[exit, access]`）：UDP 通道、DNS 连接池按它分。
    pub fn path(&self) -> Vec<String> {
        let mut path = vec![self.node.tag.clone()];
        let mut next = self.via.as_deref();
        while let Some(p) = next {
            path.push(p.node.tag.clone());
            next = p.via.as_deref();
        }
        path
    }
}

/// 写成 `proxy/auto/hk`，有 detour 时接着写 ` 经 uplink/access`，日志用。
impl fmt::Display for Picked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hop())?;
        let mut next = self.via.as_deref();
        while let Some(p) = next {
            write!(f, " 经 {}", p.hop())?;
            next = p.via.as_deref();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::build;
    use crate::config::Config;

    /// 一路选到节点；切换只改变之后的 pick；只能切到直接成员。
    #[test]
    fn pick_and_select() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds:
  - { tag: a, type: direct }
  - { tag: b, type: direct }
  - { tag: c, type: direct }
groups:
  - { tag: proxy, type: selector, members: [inner, c] }
  - { tag: inner, type: selector, members: [a, b] }
route: { final: proxy }";
        let tunnel = build(&Config::parse(text).unwrap(), &Default::default()).unwrap();
        let [inner, proxy] = tunnel.groups() else {
            panic!("两个分组")
        };
        let root = Outbound::Group(proxy.clone());
        let first = root.pick().unwrap();
        assert_eq!(first.to_string(), "proxy/inner/a");

        inner.select("b").unwrap();
        assert_eq!(root.pick().unwrap().to_string(), "proxy/inner/b");
        // 之前选出的不受影响
        assert_eq!(first.node.tag, "a");

        proxy.select("c").unwrap();
        assert_eq!(root.pick().unwrap().to_string(), "proxy/c");
        // 只能选直接成员；失败时不改变选择
        assert!(proxy.select("a").is_err());
        assert_eq!(proxy.info().selected, "c");
    }

    /// 快照里的测试结果是发布过的那份：健康表里已经有了新结果、还没发布时（一轮测到一半）看到的还是上一轮。
    #[test]
    fn info_shows_published_results() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds:
  - { tag: a, type: direct }
  - { tag: b, type: direct }
groups:
  - { tag: auto, type: url-test, members: [a, b] }
route: { final: auto }";
        let tunnel = build(&Config::parse(text).unwrap(), &Default::default()).unwrap();
        let auto = tunnel.groups()[0].clone();
        let health = &tunnel.checker().health;
        let states = || -> Vec<_> { auto.info().members.iter().map(|m| m.state).collect() };
        let now = Instant::now();

        health.record(auto.condition(), "a", Ok(Duration::from_millis(50)), now);
        assert_eq!(states(), ["unknown", "unknown"], "还没发布");
        auto.publish();
        assert_eq!(states(), ["up", "unknown"]);
        assert_eq!(auto.info().members[0].delay_ms, Some(50));

        // 下一轮测到一半：a 失败了、b 还没回来。快照还是上一轮的
        health.record(
            auto.condition(),
            "a",
            Err(crate::health::Failure::Timeout),
            now,
        );
        assert_eq!(states(), ["up", "unknown"]);
        health.record(auto.condition(), "b", Ok(Duration::from_millis(80)), now);
        auto.publish();
        assert_eq!(states(), ["down", "up"]);
    }

    /// 每次 pick 前进一个；读状态（peek、info）不前进。
    #[test]
    fn load_balance_rotates() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds:
  - { tag: a, type: direct }
  - { tag: b, type: direct }
  - { tag: c, type: direct }
groups:
  - { tag: lb, type: load-balance, members: [a, b, c] }
route: { final: lb }";
        let tunnel = build(&Config::parse(text).unwrap(), &Default::default()).unwrap();
        let lb = tunnel.groups()[0].clone();
        let root = Outbound::Group(lb.clone());
        let mut seen = Vec::new();
        for _ in 0..4 {
            for _ in 0..3 {
                assert_eq!(lb.info().selected, lb.peek().tag());
            }
            seen.push(root.pick().unwrap().node.tag.clone());
        }
        assert_eq!(seen, ["a", "b", "c", "a"]);
        assert_eq!(lb.info().kind, "load-balance");

        // b 不通了：只在 a、c 之间轮流
        let checker = tunnel.checker();
        let now = Instant::now();
        checker.health.record(
            lb.condition(),
            "b",
            Err(crate::health::Failure::Timeout),
            now,
        );
        assert!(lb.recompute(now));
        assert!(!lb.recompute(now), "没变化");
        let seen: Vec<_> = (0..4)
            .map(|_| root.pick().unwrap().node.tag.clone())
            .collect();
        assert!(!seen.contains(&"b".to_string()), "{seen:?}");
        // 都不通：所有成员轮流
        for tag in ["a", "c"] {
            checker.health.record(
                lb.condition(),
                tag,
                Err(crate::health::Failure::Timeout),
                now,
            );
        }
        lb.recompute(now);
        let seen: Vec<_> = (0..3)
            .map(|_| root.pick().unwrap().node.tag.clone())
            .collect();
        let mut sorted = seen.clone();
        sorted.sort();
        assert_eq!(sorted, ["a", "b", "c"]);
    }

    const UP: fn(u64) -> State = |ms| State::Up(Duration::from_millis(ms));
    const DOWN: State = State::Down;
    const UNKNOWN: State = State::Unknown;

    #[test]
    fn url_test_rules() {
        let tol = Duration::from_millis(50);
        // 冷启动：都未知，留在第一个
        assert_eq!(url_test(&[UNKNOWN, UNKNOWN], 0, tol), 0);
        // 有通的就在通的里选最快的
        assert_eq!(url_test(&[UNKNOWN, UP(100), UP(80)], 0, tol), 2);
        // 现在的在容差内不换；超出才换
        assert_eq!(url_test(&[UP(120), UP(80)], 0, tol), 0);
        assert_eq!(url_test(&[UP(131), UP(80)], 0, tol), 1);
        // 一样快按顺序；现在的一样快就不换（结果回来的先后不影响）
        assert_eq!(url_test(&[UP(80), UP(80)], 1, tol), 1);
        assert_eq!(url_test(&[UP(80), UP(80), DOWN], 2, tol), 0);
        // 现在的不通了
        assert_eq!(url_test(&[UP(300), DOWN], 1, tol), 0);
        // 没有通的：现在的未知就不换（空闲后结果都过期）；现在的不通就换到第一个未知的
        assert_eq!(url_test(&[UNKNOWN, UNKNOWN], 1, tol), 1);
        assert_eq!(url_test(&[DOWN, UNKNOWN, DOWN], 0, tol), 1);
        // 都不通：第一个
        assert_eq!(url_test(&[DOWN, DOWN], 1, tol), 0);
    }

    #[test]
    fn fallback_rules() {
        let none = |_: usize| false;
        let all = |_: usize| true;
        // 第一个通就用第一个
        assert_eq!(fallback(&[UP(10), UP(5)], 0, none), 0);
        // 现在的不通了：立即换成第一个通的（不要求连续两次）
        assert_eq!(fallback(&[DOWN, UP(5), UP(1)], 0, none), 1);
        assert_eq!(fallback(&[UP(10), DOWN, UP(1)], 1, none), 0);
        // 没有通的：第一个未知的；都不通：第一个
        assert_eq!(fallback(&[DOWN, UNKNOWN], 0, none), 1);
        assert_eq!(fallback(&[DOWN, DOWN], 1, none), 0);
        // 前面的恢复了：要连续成功两次才切回
        assert_eq!(fallback(&[UP(10), UP(5)], 1, none), 1);
        assert_eq!(fallback(&[UP(10), UP(5)], 1, all), 0);
        assert_eq!(fallback(&[UP(10), UP(5), UP(1)], 2, |i| i == 1), 1);
        // 现在的未知（结果过期）也不换，除非前面的恢复了
        assert_eq!(fallback(&[DOWN, UNKNOWN], 1, all), 1);
        assert_eq!(fallback(&[UNKNOWN, UNKNOWN], 1, all), 1);
    }
}
