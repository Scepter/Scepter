//! 接口看到的"这一次运行"：运行的身份、内核的控制接口，和接口自己为这次运行记的两样东西——
//! 手动测试的进度（[`Probes`]）、分组的共享快照（[`GroupsHub`]）。运行结束时整个丢掉。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

use super::model::{Group, ProbeState, RuleSet};
use crate::control::Control;

/// 分组快照多久重读一次（没有通知的变化：成员的状态过了测试间隔会变成 `unknown`）。
pub(super) const GROUPS_RECHECK: Duration = Duration::from_secs(5);

pub(super) struct Run {
    pub id: String,
    /// 墙钟，Unix 毫秒，只用来显示。
    pub started_at: u64,
    pub control: Control,
    /// 建的时候是第几份配置，见 [`is_current`](Self::is_current)。
    generation: u64,
    pub probes: Arc<Probes>,
    pub hub: GroupsHub,
}

impl Run {
    pub fn new(control: Control) -> Self {
        let probes = Arc::new(Probes::default());
        let generation = control.generation();
        Run {
            id: random_id(),
            started_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_millis() as u64),
            hub: GroupsHub::new(&control, &probes),
            generation,
            control,
            probes,
        }
    }

    /// 还是不是现在的配置。重载以后是另一次运行（新的 id）：分组可能全变了，记着的下标、进度都不能再用。
    pub fn is_current(&self) -> bool {
        self.generation == self.control.generation()
    }

    /// 重载以后的那一次：新的身份。连接、流量接着记，所以开始的时间也接着算。
    pub fn renewed(&self) -> Self {
        Run {
            started_at: self.started_at,
            ..Run::new(self.control.clone())
        }
    }

    /// 远程规则集现在的样子，按配置里的顺序。
    pub fn rule_sets(&self) -> Vec<RuleSet> {
        let status = self.control.rule_sets();
        status.into_iter().map(RuleSet::from).collect()
    }

    /// 要求更新规则集，返回受理之后的样子。已经不是这一次运行的配置时什么都不做，返回 None。
    pub fn update_rule_sets(&self, id: Option<&str>) -> anyhow::Result<Option<Vec<RuleSet>>> {
        let accepted = self.control.update_rule_sets_in(self.generation, id)?;
        Ok(accepted.map(|status| status.into_iter().map(RuleSet::from).collect()))
    }

    /// 所有分组现在的样子，按配置里的顺序。
    pub fn groups(&self) -> Vec<Group> {
        let probes = self.probes.states();
        self.control
            .groups()
            .into_iter()
            .enumerate()
            .map(|(group, info)| Group::new(info, |member| probes.get(&(group, member)).copied()))
            .collect()
    }
}

/// 不透明的随机 ID（运行、进程）：16 个十六进制字符。
pub(super) fn random_id() -> String {
    let mut bytes = [0u8; 8];
    // 取不到随机数时用时间：ID 只要求两次运行不一样
    if getrandom::fill(&mut bytes).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        bytes = nanos.to_le_bytes();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 测的是哪个：分组在配置里的下标，和成员在分组里的下标（None 是整个分组）。
pub(super) type ProbeTarget = (usize, Option<usize>);

/// 经接口发起的手动测试的进度，每个测过的分组、单独测过的成员两个计数（docs/design/control-api.md 5.3）。
///
/// 只描述接口发起的测试，调度器自己定时测的不算。内核受理之后才对外加 `requested`：
/// 别的请求不会并进一轮内核没受理的测试。
#[derive(Default)]
pub(super) struct Probes {
    /// 一次只提交一个：检查"正在测"和提交给内核之间不让别的请求插进来。
    submit: Mutex<()>,
    slots: Mutex<HashMap<ProbeTarget, Slot>>,
    tokens: AtomicU64,
    /// 进度变了发一次：看着分组的事件流、共享快照被叫醒。
    changes: watch::Sender<()>,
}

#[derive(Clone, Copy, Default)]
struct Slot {
    state: ProbeState,
    /// 正在测的那一轮是哪一次提交的。
    current: Option<u64>,
}

impl Slot {
    fn finish(&mut self, ok: bool) {
        self.state.completed = self.state.requested;
        self.state.last = Some(ok);
        self.current = None;
    }
}

impl Probes {
    fn slots(&self) -> MutexGuard<'_, HashMap<ProbeTarget, Slot>> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn states(&self) -> HashMap<ProbeTarget, ProbeState> {
        let slots = self.slots();
        slots.iter().map(|(&at, slot)| (at, slot.state)).collect()
    }

    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    /// 测 `target`，`tags` 是它的分组和成员的 tag。正在测就并进那一轮，什么都不做。
    /// 内核没受理（已经停了）返回错误，进度不变。
    ///
    /// 返回受理（或者并进去）那一刻的进度：调用的人等 `completed` 追上其中的 `requested`。
    /// 不能事后再读：这一轮结束、别人又发起下一轮之后，读到的是别人那一轮的编号。
    pub fn request(
        self: &Arc<Self>,
        control: &Control,
        target: ProbeTarget,
        tags: (&str, Option<&str>),
    ) -> anyhow::Result<ProbeState> {
        let _submit = self.submit.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = self.slots().get(&target)
            && slot.current.is_some()
        {
            return Ok(slot.state);
        }
        let token = self.tokens.fetch_add(1, Ordering::Relaxed) + 1;
        // 回调可能在 `probe` 返回之前就到（在调度器的线程上）：那时这一轮还没登记，先记在这里
        let early = Arc::new(AtomicU8::new(0));
        let (this, flag) = (self.clone(), early.clone());
        control.probe(tags.0, tags.1, move |ok| {
            let mut slots = this.slots();
            match slots.get_mut(&target) {
                Some(slot) if slot.current == Some(token) => {
                    slot.finish(ok);
                    drop(slots);
                    this.changes.send_replace(());
                }
                _ => flag.store(if ok { 1 } else { 2 }, Ordering::Relaxed),
            }
        })?;
        let state = {
            // 回调和这里都在 `slots` 的锁里看、改：要么回调先到（看 `early`），要么它之后看到登记好的 `current`
            let mut slots = self.slots();
            let slot = slots.entry(target).or_default();
            slot.state.requested += 1;
            match early.load(Ordering::Relaxed) {
                0 => slot.current = Some(token),
                result => slot.finish(result == 1),
            }
            slot.state
        };
        self.changes.send_replace(());
        Ok(state)
    }
}

/// 分组的共享快照：所有看着分组的事件流共用一份，谁被叫醒谁来对一下，变了的分组版本加一。
/// 每个流只记自己发到了哪个版本，不各存一份。
pub(super) struct GroupsHub {
    state: Mutex<Hub>,
}

struct Hub {
    /// 内核那边变了（切换、测试结果）。
    kernel: watch::Receiver<()>,
    /// 手动测试的进度变了。
    probes: watch::Receiver<()>,
    checked: Option<Instant>,
    /// 最近一次有分组变了时的版本。
    version: u64,
    entries: Vec<Entry>,
}

struct Entry {
    version: u64,
    /// 这个分组编码好的 JSON。
    json: Arc<str>,
}

impl GroupsHub {
    fn new(control: &Control, probes: &Probes) -> Self {
        GroupsHub {
            state: Mutex::new(Hub {
                kernel: control.changes(),
                probes: probes.changes(),
                checked: None,
                version: 0,
                entries: Vec::new(),
            }),
        }
    }

    /// 有通知、或者隔了 [`GROUPS_RECHECK`] 就重读一遍分组，和上一份逐个比，不一样的版本加一。返回现在的版本。
    pub fn sync(&self, run: &Run) -> u64 {
        let mut hub = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let notified =
            hub.kernel.has_changed().unwrap_or(false) | hub.probes.has_changed().unwrap_or(false);
        let stale = hub.checked.is_none_or(|at| at.elapsed() >= GROUPS_RECHECK);
        if !notified && !stale {
            return hub.version;
        }
        // 先收下通知再读：读的途中又变了的，下一次还会重读
        hub.kernel.borrow_and_update();
        hub.probes.borrow_and_update();
        hub.checked = Some(Instant::now());
        let groups = run.groups();
        // 读的时候已经重载了：不是这一次运行的分组
        if !run.is_current() {
            return hub.version;
        }
        let version = hub.version + 1;
        let mut changed = false;
        for (index, group) in groups.iter().enumerate() {
            let json = serde_json::to_string(group).unwrap_or_default();
            match hub.entries.get_mut(index) {
                Some(entry) if *entry.json == *json => {}
                Some(entry) => {
                    *entry = Entry {
                        version,
                        json: json.into(),
                    };
                    changed = true;
                }
                None => {
                    hub.entries.push(Entry {
                        version,
                        json: json.into(),
                    });
                    changed = true;
                }
            }
        }
        if changed {
            hub.version = version;
        }
        hub.version
    }

    /// 从第 `from` 个分组起，第一个比 `floor` 新的：它的下标和 JSON。
    pub fn next_after(&self, floor: u64, from: usize) -> Option<(usize, Arc<str>)> {
        let hub = self.state.lock().unwrap_or_else(|e| e.into_inner());
        hub.entries
            .iter()
            .enumerate()
            .skip(from)
            .find(|(_, entry)| entry.version > floor)
            .map(|(index, entry)| (index, entry.json.clone()))
    }
}
