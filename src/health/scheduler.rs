//! 调度器：一个实例一个任务，决定什么时候测什么（docs/design/groups.md 6.3）。
//!
//! - 定时：活跃的自动分组按自己的 `interval` 到期时测一轮（它每个直接成员现在的叶节点）；空闲的不测。
//! - 请求：手动测试分组、空闲后又被用到（[`Requests::groups`]），立即测一轮；
//!   手动测试一个成员、正常流量拨节点失败（[`Requests::passive`]），测那一个，不算一轮。
//! - 排队：要测的键（节点 + 条件）进一个先进先出的队列，有空位（`limits.probes`）才起任务。
//!   同一个键同时只在队列里或正在测一次，所以队列长度不超过节点数 × 条件数，不会有成员永远排不上。
//! - 发布：一个分组只在自己这一轮测完后才按新结果重新算，别的分组测完、被动测试、用户切换都不会
//!   让它用上半轮的结果。这样最终的选择不因结果回来的先后而不同。
//!   手动测试的那一个成员例外：结果马上给快照看，但选择照旧等这一轮。
//!
//! 由 `Instance` 启动之后起、停止时第一个取消（`build` 不起任务）。测试在子任务里，
//! 也登记在 `Tunnel` 上，停止时一起等它们结束。

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;

use super::{Checker, Done, Failure, Key, Target, probe};
use crate::outbound::{Group, Outbound};
use crate::tunnel::Tunnel;

/// 调度器的 future 存在期间 `Checker::is_running` 为 true：建 future 时就置上（不等任务第一次运行，
/// 否则刚启动时的手动测试会被拒绝），future 被 drop（结束、被取消，包括还没运行就被取消）时改回 false，
/// 还没取走的手动测试通知中断。
struct Running(Arc<Checker>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// 返回调度器的 future。调用时就算开始运行。
pub fn run(tunnel: Arc<Tunnel>) -> impl Future<Output = ()> + Send + 'static {
    let checker = tunnel.checker().clone();
    checker.start();
    let running = Running(checker);
    async move {
        let _running = running;
        schedule(tunnel).await
    }
}

async fn schedule(tunnel: Arc<Tunnel>) {
    Scheduler::new(tunnel).run().await
}

/// 测试期间 detour 换了路径时最多重测几次（见 [`Scheduler::finished`]）。
const MAX_RESTARTS: u8 = 2;

/// 一次探测的结果：测的是什么、经过的 detour 路径（没有 detour 是 None）、结果。
type Probed = (Key, Option<Vec<String>>, Result<Duration, Failure>);

/// 手动测试的一个成员（分组、成员的下标）。不算分组的一轮：测完就通知，不等正在测的整轮。
struct Single {
    group: usize,
    member: usize,
    done: Done,
}

struct Scheduler {
    tunnel: Arc<Tunnel>,
    checker: Arc<Checker>,
    /// 同时最多几个测试（`limits.probes`）。
    limit: usize,
    /// 每个分组下次定时测试的时间。None = 还没测过（活跃时立即测）。
    next_due: Vec<Option<Instant>>,
    /// 每个分组这一轮还在等的测试。不为空 = 这一轮没测完：不开始新的一轮，也不重新计算它。
    rounds: Vec<HashSet<Key>>,
    /// 这一轮测完了、但还在等子组测完，没有按新结果算过。只要有一个为 true，所有分组都暂不开始
    /// 新的一轮（见 [`holding`](Self::holding)）。
    unpublished: Vec<bool>,
    /// 因为上面的原因推迟的请求，暂停结束时和到期的分组一起开始，不丢掉。
    deferred: BTreeSet<usize>,
    /// 每个分组还没开始的手动测试的通知（被暂停推迟的），等它这一轮开始。
    waiting: Vec<Vec<Done>>,
    /// 每个分组正在测的这一轮的通知：这一轮测完、按新结果算过（[`recompute`](Self::recompute)）时完成。
    /// 调度器停止时随它丢掉，通知中断。
    armed: Vec<Vec<Done>>,
    /// 手动测试点名的成员，按它们正在排队或者正在测的键。
    singles: HashMap<Key, Vec<Single>>,
    /// 上一个取的是不是点名的（见 [`next`](Self::next)）。
    took_named: bool,
    /// 等空位的测试，先进先出；`queued` 是同样的内容，用来去重。
    queue: VecDeque<Key>,
    queued: HashSet<Key>,
    /// 正在测的。
    running: HashSet<Key>,
    /// 因为 detour 换了路径而重测了几次（见 [`finished`](Self::finished)），测完清掉。
    restarts: HashMap<Key, u8>,
    probes: JoinSet<Probed>,
}

impl Scheduler {
    fn new(tunnel: Arc<Tunnel>) -> Self {
        let checker = tunnel.checker().clone();
        let groups = tunnel.groups().len();
        Scheduler {
            limit: tunnel.probe_limit(),
            tunnel,
            checker,
            next_due: vec![None; groups],
            rounds: vec![HashSet::new(); groups],
            unpublished: vec![false; groups],
            deferred: BTreeSet::new(),
            waiting: (0..groups).map(|_| Vec::new()).collect(),
            armed: (0..groups).map(|_| Vec::new()).collect(),
            singles: HashMap::new(),
            took_named: false,
            queue: VecDeque::new(),
            queued: HashSet::new(),
            running: HashSet::new(),
            restarts: HashMap::new(),
            probes: JoinSet::new(),
        }
    }

    async fn run(&mut self) {
        loop {
            self.dispatch();
            self.fill();
            let wake = self.next_wake();
            let sleep = async {
                match wake {
                    Some(t) => tokio::time::sleep_until(t).await,
                    // 没有要定时测的分组：只等请求
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                Some(joined) = self.probes.join_next() => match joined {
                    Ok((key, path, result)) => self.finished(key, path, result),
                    Err(e) if e.is_cancelled() => {}
                    Err(e) => std::panic::resume_unwind(e.into_panic()),
                },
                () = self.checker.notify.notified() => {}
                // 定时到了。顺便按现在的时间重新算，结果过期的成员变成未知
                () = sleep => self.recompute(None),
            }
        }
    }

    /// 处理请求，开始到期的一轮。
    fn dispatch(&mut self) {
        let now = Instant::now();
        let now_ms = self.checker.now_ms();
        let mut requests = self.checker.take_requests();
        let mut singles = Vec::new();
        for (Target { group, member }, done) in requests.manual {
            match member {
                None => {
                    requests.groups.insert(group);
                    self.waiting[group].push(done);
                }
                Some(member) => singles.push(Single {
                    group,
                    member,
                    done,
                }),
            }
        }
        // 手动测试、空闲后又被用到：先按现有的结果重新算一次（空闲期间结果可能过期了，
        // 别的分组可能刚测过同样的节点），再开始测
        if requests.recompute || !requests.groups.is_empty() {
            self.recompute(None);
        }
        // 重新算之后才定测哪个叶节点，和整组的一致
        for single in singles {
            self.start_single(single);
        }
        let groups = self.tunnel.groups().to_vec();
        let holding = self.holding();
        let mut requested = std::mem::take(&mut self.deferred);
        requested.extend(requests.groups);
        for group in &groups {
            let id = group.id();
            // 正在测：手动测试合并进这一轮
            if !self.rounds[id].is_empty() {
                self.armed[id].append(&mut self.waiting[id]);
                continue;
            }
            let wanted = requested.contains(&id);
            if holding {
                if wanted {
                    self.deferred.insert(id);
                }
                continue;
            }
            let due = group.is_active(now_ms) && self.next_due[id].is_none_or(|t| now >= t);
            if wanted || due {
                self.start_round(group, now);
                self.armed[id].append(&mut self.waiting[id]);
            }
        }
        for key in requests.passive {
            self.enqueue(key);
        }
    }

    /// 测一轮：分组每个直接成员现在的叶节点（同一个节点只测一次）。
    fn start_round(&mut self, group: &Group, now: Instant) {
        let id = group.id();
        if group.is_auto() {
            // 各分组错开一点，不要同时开始
            let spread = group.interval() * u32::try_from(id % 8).unwrap_or(0) / 80;
            self.next_due[id] = Some(now + group.interval() + spread);
        }
        for member in 0..group.members().len() {
            let key = group.probe_key(member);
            if self.rounds[id].insert(key.clone()) {
                self.enqueue(key);
            }
        }
        tracing::debug!(
            "分组 {} 开始测试 {} 个节点",
            group.tag(),
            self.rounds[id].len()
        );
    }

    /// 只测一个成员：照常排队，[`next`](Self::next) 会先取。
    fn start_single(&mut self, single: Single) {
        let key = self.tunnel.groups()[single.group].probe_key(single.member);
        self.singles.entry(key.clone()).or_default().push(single);
        self.enqueue(key);
    }

    /// 放进队列。已经在排队或者正在测就不重复放：结果出来时，等它的每一轮都会收到。
    fn enqueue(&mut self, key: Key) {
        if self.running.contains(&key) || !self.queued.insert(key.clone()) {
            return;
        }
        self.queue.push_back(key);
    }

    /// 取下一个要测的。有人点名的和队列最前面的交替取：前面排着很多时点名的不用等到最后，
    /// 不停地点名也不会让队列里的一直排不上。
    fn next(&mut self) -> Option<Key> {
        // 先看有没有点名的在排队（多半已经在测了），有才去找它在哪
        let named = if !std::mem::take(&mut self.took_named)
            && self.singles.keys().any(|k| self.queued.contains(k))
        {
            self.queue.iter().position(|k| self.singles.contains_key(k))
        } else {
            None
        };
        self.took_named = named.is_some();
        let key = self.queue.remove(named.unwrap_or(0))?;
        self.queued.remove(&key);
        Some(key)
    }

    /// 有空位就从队列里取出来开始测。
    fn fill(&mut self) {
        while self.running.len() < self.limit {
            let Some(key) = self.next() else {
                return;
            };
            self.running.insert(key.clone());
            let tunnel = self.tunnel.clone();
            self.probes.spawn(self.tunnel.shared().track(async move {
                // 节点有 detour 时只读地选路径（不刷新自动分组的活跃时间、不轮转），探测走真实的 detour
                // （docs/design/layers.md 第 3 节）。探测里经 DNS detour 选分组时同样不算"用到"（dns-detour.md 第 2 节）
                let (path, result) = match key.node.detour_path(true) {
                    Ok(via) => {
                        let path = via.as_ref().map(|p| p.path());
                        let result = crate::dns::quietly(probe(
                            &key.node,
                            via.as_deref(),
                            &key.condition,
                            tunnel.dns(),
                        ))
                        .await;
                        (path, result)
                    }
                    Err(e) => (None, Err(Failure::Dial(e.to_string()))),
                };
                (key, path, result)
            }));
        }
    }

    /// `path`：探测经过的 detour 路径（[`Picked::path`](crate::outbound::Picked::path)），没有 detour 是 None。
    fn finished(&mut self, key: Key, path: Option<Vec<String>>, result: Result<Duration, Failure>) {
        // 测的期间 detour 换了路径（比如 detour 是分组、切换了选择）：结果是旧路径的，不记，按新路径重测
        let current = key.node.detour_path(true).ok().flatten().map(|p| p.path());
        // 最多重测 MAX_RESTARTS 次：detour 是 load-balance 时业务连接一直在轮转，路径可能每次都变，
        // 不封顶的话这一轮一直测不完，等它的回调、等它发布的父组都卡住。到了就记下最后这次的结果
        if current != path {
            let restarts = self.restarts.entry(key.clone()).or_default();
            if *restarts < MAX_RESTARTS {
                *restarts += 1;
                tracing::debug!("{} 测试期间 detour 换了路径，重测", key.node.tag);
                self.running.remove(&key);
                self.enqueue(key);
                return;
            }
        }
        self.restarts.remove(&key);
        match &result {
            Ok(delay) => tracing::debug!("{} 测试成功 {delay:?}", key.node.tag),
            Err(e) => tracing::debug!("{} 测试失败: {e}", key.node.tag),
        }
        self.checker
            .health
            .record(&key.condition, &key.node.tag, result, Instant::now());
        self.running.remove(&key);
        let mut in_round = false;
        let mut round_done = false;
        for (id, round) in self.rounds.iter_mut().enumerate() {
            if round.remove(&key) {
                in_round = true;
                if round.is_empty() {
                    round_done = true;
                    self.unpublished[id] = true;
                }
            }
        }
        let singles = self.singles.remove(&key);
        // 有分组的一轮测完了，或者是单独测的：重新算（还在测的分组不算，见 recompute）
        if round_done || !in_round || singles.is_some() {
            self.recompute(singles.map(|singles| (key, singles)));
        }
    }

    /// 自动分组按依赖顺序（内层在前）重新算，用同一个时刻。
    ///
    /// 分组自己、或者它经过的子分组还有一轮没测完时跳过，等它们都测完再算：否则先回来的结果
    /// 在容差内会被留下来，最终选择取决于结果回来的先后。父组排在子组后面，子组测完的那一次
    /// 重新计算里，子组先发布新选择，父组再按它评分。
    ///
    /// 子组换了节点后，父组可能还没有这个节点在自己测试条件下的结果（条件不同）：活跃的话补测一轮。
    ///
    /// `tested`：刚测完的键，和点名测它的成员。
    fn recompute(&mut self, tested: Option<(Key, Vec<Single>)>) {
        let now = Instant::now();
        let now_ms = self.checker.now_ms();
        let groups = self.tunnel.groups().to_vec();
        let busy = self.busy();
        let mut resample = Vec::new();
        let mut done = Vec::new();
        for group in &groups {
            if busy[group.id()] {
                continue;
            }
            group.recompute(now);
            group.publish();
            self.unpublished[group.id()] = false;
            // 不忙就是这一轮测完了：手动测试按新结果算过了
            done.append(&mut self.armed[group.id()]);
            let missing = || {
                group.members().iter().any(|m| {
                    let node = m.peek_node();
                    self.checker
                        .health
                        .get(group.condition(), &node.tag)
                        .is_none()
                })
            };
            if group.is_auto() && group.is_active(now_ms) && missing() {
                resample.push(group.clone());
            }
        }
        // 忙的分组上面跳过了，点名的那一个单独发布。要在所有分组重新算之后：子组可能刚换了叶节点
        if let Some((key, singles)) = tested {
            for single in singles {
                if busy[single.group] {
                    groups[single.group].publish_member(single.member, &key);
                }
                done.push(single.done);
            }
        }
        let holding = self.holding();
        for group in resample {
            if self.rounds[group.id()].is_empty() && !holding {
                self.start_round(&group, now);
            }
        }
        // 先通知再完成手动测试：等测完的宿主回头读分组时，看着变化的宿主也已经被叫醒
        self.tunnel.shared().touch();
        for d in done {
            d.finish(true);
        }
    }

    /// 每个分组忙不忙：自己、或者它一路往下的子分组正在测一轮。
    /// 按 `Tunnel::groups` 的顺序（子组在前）一遍算完，共用的子组只算一次。
    fn busy(&self) -> Vec<bool> {
        let groups = self.tunnel.groups();
        let mut busy = vec![false; groups.len()];
        for group in groups {
            busy[group.id()] = !self.rounds[group.id()].is_empty()
                || group
                    .members()
                    .iter()
                    .any(|m| matches!(m, Outbound::Group(g) if busy[g.id()]));
        }
        busy
    }

    /// 有分组测完了一轮、在等子组发布时，所有分组都暂不开始新的一轮。
    ///
    /// 只挡住等待者的子组不够：子组一轮接一轮地测（一轮比 interval 还长时），或者两个父组共用一个子组、
    /// 轮流挡住它，都可能让父组或者被推迟的请求永远轮不到。全局暂停时，正在测的照常测完、
    /// 测完的就能发布，所以暂停一定会结束；结束时到期的分组和推迟的请求在同一次一起开始，谁都不会一直排不上。
    /// 只有父组等子组时才会暂停，平时没有影响。
    fn holding(&self) -> bool {
        self.unpublished.iter().any(|&u| u)
    }

    /// 下次要醒来定时测试的时间。正在测的分组不算：它的下一轮要等这一轮测完（测完会叫醒循环），
    /// 算上的话，一轮比 `interval` 还长时会一直空转。
    /// 暂停（`holding`）期间不定时醒：暂停在处理测试结果的那次循环里结束，循环本来就醒着。
    fn next_wake(&self) -> Option<Instant> {
        let now_ms = self.checker.now_ms();
        if self.holding() {
            return None;
        }
        self.tunnel
            .groups()
            .iter()
            .filter(|g| g.is_active(now_ms) && self.rounds[g.id()].is_empty())
            .map(|g| self.next_due[g.id()].unwrap_or_else(Instant::now))
            .min()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::{Failure, Group, Scheduler, Target};

    use crate::build::build;
    use crate::config::Config;

    /// future 还没运行就被 drop（比如启动后马上停止）时，也要改回"没在运行"。
    #[test]
    fn running_flag() {
        const G: Target = Target {
            group: 0,
            member: None,
        };
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
groups: [{ tag: g, type: selector, members: [direct] }]
route: { final: g }";
        let tunnel = Arc::new(build(&Config::parse(text).unwrap(), &Default::default()).unwrap());
        assert!(!tunnel.checker().is_running(), "build 不起调度器");
        let future = super::run(tunnel.clone());
        assert!(tunnel.checker().is_running(), "建好 future 就算在运行");
        // 受理了、调度器一次都没运行就停了：也要通知中断，正好一次
        let (tx, rx) = std::sync::mpsc::channel();
        assert!(
            tunnel
                .checker()
                .probe(G, Box::new(move |ok| tx.send(ok).unwrap()))
        );
        drop(future);
        assert!(!tunnel.checker().is_running());
        assert_eq!(rx.try_iter().collect::<Vec<_>>(), [false]);
        assert!(
            !tunnel
                .checker()
                .probe(G, Box::new(|_| panic!("没受理不通知")))
        );
    }

    /// 父组自己的一轮测完了、子组还在测（这个中间状态不发布）时再要一次父组：推迟到子组发布、父组按新选择
    /// 算过之后的下一轮；第一次的通知在父组发布时到，正好一次。不起探测任务，按顺序喂结果，结果是确定的。
    #[tokio::test]
    async fn request_while_waiting_for_child_is_deferred() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds:
  - { tag: a, type: socks, server: '127.0.0.1:1' }
  - { tag: b, type: socks, server: '127.0.0.1:2' }
  - { tag: z, type: socks, server: '127.0.0.1:3' }
groups:
  - { tag: p, type: url-test, members: [c, z], url: 'http://probe.test/', tolerance: 1s }
  - { tag: c, type: fallback, members: [a, b], url: 'http://probe.test/' }
route: { final: p }";
        let tunnel = Arc::new(build(&Config::parse(text).unwrap(), &Default::default()).unwrap());
        let group = |tag: &str| {
            tunnel
                .groups()
                .iter()
                .find(|g| g.tag() == tag)
                .unwrap()
                .clone()
        };
        let (p, c) = (group("p"), group("c"));
        let checker = tunnel.checker().clone();
        checker.start();
        let mut scheduler = Scheduler::new(tunnel.clone());
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let probe = |id: usize, name: &'static str| {
            let calls = calls.clone();
            assert!(checker.probe(
                Target {
                    group: id,
                    member: None,
                },
                Box::new(move |ok| calls.lock().unwrap().push((name, ok)))
            ));
        };
        // 按 `group` 这一轮要测的键，给出结果（a 不通，其余通）
        let finish = |scheduler: &mut Scheduler, group: &Group| {
            for member in 0..group.members().len() {
                let key = group.probe_key(member);
                let result = if key.node.tag == "a" {
                    Err(Failure::Dial("不通".into()))
                } else {
                    Ok(Duration::from_millis(10))
                };
                scheduler.finished(key, None, result);
            }
        };
        probe(c.id(), "c");
        probe(p.id(), "first");
        scheduler.dispatch();
        // p 自己的一轮测完（c 现在是 a，不通；z 通），c 还在测：p 不算、不通知
        finish(&mut scheduler, &p);
        assert!(scheduler.unpublished[p.id()] && calls.lock().unwrap().is_empty());
        // 这时再要一次 p：推迟
        probe(p.id(), "second");
        scheduler.dispatch();
        assert!(scheduler.deferred.contains(&p.id()));
        // c 测完：c 换到 b，p 按它算（容差内留在 c），第一次通知到；推迟的那次开始新的一轮
        finish(&mut scheduler, &c);
        scheduler.dispatch();
        assert_eq!(c.info().selected, "b");
        assert_eq!(p.info().selected, "c");
        assert_eq!(*calls.lock().unwrap(), [("c", true), ("first", true)]);
        assert!(!scheduler.rounds[p.id()].is_empty(), "第二次开始了新的一轮");
        finish(&mut scheduler, &p);
        assert_eq!(calls.lock().unwrap().last(), Some(&("second", true)));
        assert_eq!(calls.lock().unwrap().len(), 3);
    }

    /// 单独测一个成员：先取它，但和别的交替，不停地点也不会让整轮的一直排不上。
    /// 分组自己的一轮没测完时马上通知；结果让子组换了叶节点的话，不能算成员现在的。
    /// 不起探测任务，按顺序喂结果。
    #[tokio::test]
    async fn single_member() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds:
  - { tag: a, type: socks, server: '127.0.0.1:1' }
  - { tag: b, type: socks, server: '127.0.0.1:2' }
  - { tag: y, type: socks, server: '127.0.0.1:3' }
  - { tag: z, type: socks, server: '127.0.0.1:4' }
groups:
  - { tag: p, type: url-test, members: [y, z, c] }
  - { tag: c, type: fallback, members: [a, b] }
route: { final: p }";
        let tunnel = Arc::new(build(&Config::parse(text).unwrap(), &Default::default()).unwrap());
        let group = |tag: &str| tunnel.groups().iter().find(|g| g.tag() == tag).unwrap();
        let (p, c) = (group("p"), group("c"));
        let checker = tunnel.checker().clone();
        checker.start();
        let mut scheduler = Scheduler::new(tunnel.clone());
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let probe = |member: Option<usize>| {
            let calls = calls.clone();
            let target = Target {
                group: p.id(),
                member,
            };
            assert!(checker.probe(
                target,
                Box::new(move |ok| calls.lock().unwrap().push((member, ok)))
            ));
        };
        // 和 `fill` 一样登记成正在测，只是不起任务
        let next = |scheduler: &mut Scheduler| {
            let key = scheduler.next()?;
            assert!(scheduler.running.insert(key.clone()));
            Some(key.node.tag.clone())
        };
        let states = || -> Vec<_> { p.info().members.iter().map(|m| m.state).collect() };
        probe(None);
        probe(Some(2));
        scheduler.dispatch();
        assert_eq!(next(&mut scheduler).as_deref(), Some("a"), "点名的先测");
        // 正在测的只多一个等通知的；再点名 z，轮到队列最前面的 y
        probe(Some(2));
        probe(Some(1));
        scheduler.dispatch();
        assert_eq!(next(&mut scheduler).as_deref(), Some("y"), "交替");
        assert_eq!(next(&mut scheduler).as_deref(), Some("z"));
        assert!(next(&mut scheduler).is_none(), "不重复排");

        let a = p.probe_key(2);
        scheduler.finished(a, None, Err(Failure::Timeout));
        assert_eq!(*calls.lock().unwrap(), [(Some(2), true); 2]);
        assert_eq!(c.info().selected, "b");
        assert_eq!(states(), ["unknown"; 3], "a 的结果不是 b 的");

        scheduler.finished(p.probe_key(1), None, Ok(Duration::from_millis(10)));
        assert_eq!(states(), ["unknown", "up", "unknown"]);
        assert_eq!(p.info().selected, "y", "选择等整轮");
        assert_eq!(calls.lock().unwrap().len(), 3);
    }
}
