//! 用户显式选过的策略：分组选择（`selections.json`）和出站模式（`mode.json`）的保存
//! （docs/design/storage.md 第 3、4 节）。
//!
//! 只记用户显式切换过的，不记整张快照：没切换过的分组跟着配置里的 `default` 走。
//! 两个文件都由 `shared.lock` 保护，每次在锁里重读、只改一项、原子写回：iOS 上 App 和扩展都会写。

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::fs::{self, Access, FileLock};
use crate::mode::Mode;

/// 分组选择：`{分组 tag → 成员 tag}`。按字节区分 tag。成员已经不在分组里时忽略，回到默认。
pub type Selections = HashMap<String, String>;

const SELECTIONS: &str = "selections.json";
const MODE: &str = "mode.json";
const LOCK: &str = "shared.lock";
const LOCK_WHAT: &str = "配置和选择";
const SELECTIONS_LIMIT: usize = 1 << 20;
const MODE_LIMIT: usize = 1 << 10;
/// 运行中切换时，保存最多等多久的锁：等不到就报告没保存。
const COMMIT_WAIT: Duration = Duration::from_secs(2);

/// 启动、预览用的保存的策略。
#[derive(Debug, Default, Clone)]
pub(crate) struct SavedPolicy {
    pub selections: Selections,
    pub mode: Option<Mode>,
}

impl SavedPolicy {
    /// 用这一份盖住 `older`，没有的照旧。
    fn overlay(&self, older: &mut SavedPolicy) {
        older.selections.extend(self.selections.clone());
        older.mode = self.mode.or(older.mode);
    }
}

/// 保存的文件读不出来或者坏了：当作没有，照常启动、预览，原因放在这里。
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyProblems {
    pub selections: Option<String>,
    pub mode: Option<String>,
}

/// 用户的一次显式选择。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Choice {
    Member { group: String, member: String },
    Mode(Mode),
}

/// 一次切换保存了没有。切换本身已经生效。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Persistence {
    Saved,
    /// 没有文件来源（只给了配置文本）：只在这次运行有效。
    Disabled,
    /// 这次运行已经生效，没能保存，下次启动会回到旧的。
    Failed(String),
}

/// 实例已经在停：切换没有执行。
#[derive(Debug)]
pub struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("内核已经停止")
    }
}

impl std::error::Error for Stopped {}

/// `selections.json` 的一项。文件是数组：用映射的话，Swift 那样按规范等价比较键的读者会把两个 tag 合成一个。
#[derive(Serialize, Deserialize)]
struct Entry {
    group: String,
    member: String,
}

/// 同一个分组出现多次时后面的生效。
fn parse_selections(bytes: &[u8]) -> serde_json::Result<Selections> {
    let entries: Vec<Entry> = serde_json::from_slice(bytes)?;
    Ok(entries.into_iter().map(|e| (e.group, e.member)).collect())
}

fn parse_mode(bytes: &[u8]) -> anyhow::Result<Mode> {
    serde_json::from_slice::<String>(bytes)?.parse()
}

/// 保存策略的地方。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyStore {
    /// 出站模式和锁：几份配置共用。
    dir: PathBuf,
    /// 分组选择：每份配置各自的。只有一份配置时和 `dir` 是同一个。
    own: PathBuf,
}

/// 从磁盘读出来、还没解析的策略文件（锁里只读，解析放在锁外）。
pub(super) struct Raw {
    selections: anyhow::Result<Option<Vec<u8>>>,
    mode: anyhow::Result<Option<Vec<u8>>>,
}

impl PolicyStore {
    pub fn new(dir: &Path, own: &Path) -> Self {
        PolicyStore {
            dir: dir.into(),
            own: own.into(),
        }
    }

    fn selections(&self) -> PathBuf {
        self.own.join(SELECTIONS)
    }

    /// `path`（解析过符号链接的）是不是这里的文件：保存时会被整个换掉，不能拿来当规则集。
    pub(super) fn owns(&self, path: &Path) -> bool {
        [self.selections(), self.dir.join(MODE), self.dir.join(LOCK)]
            .iter()
            .any(|own| own.canonicalize().is_ok_and(|p| p == path))
    }

    /// 持锁读：`with` 在锁里跑（读主配置，和策略是同一刻的），之后读它给的那一处的策略文件。
    /// `with` 返回 None 就不读了。
    ///
    /// 状态目录还没有：从来没保存过，整个当作没选过，不再分别去读两个文件（这期间别人可能正好建好、写了一半的那几个）。
    /// 建不了锁文件（不能写这个目录）时只读地打开已有的；连锁文件都没有就是没有人经内核写过，直接读。
    pub(super) fn read_with<T>(
        &self,
        access: Access<'_>,
        with: impl FnOnce() -> anyhow::Result<Option<(T, PolicyStore)>>,
    ) -> anyhow::Result<Option<(T, Raw)>> {
        use std::io::ErrorKind::{NotADirectory, NotFound, PermissionDenied, ReadOnlyFilesystem};
        if access.cancel.is_some_and(|c| c.is_cancelled()) {
            anyhow::bail!(fs::CANCELLED);
        }
        let path = self.dir.join(LOCK);
        let file = match fs::open_lock(&path) {
            Ok(file) => Some(file),
            Err(e) if matches!(e.kind(), NotFound | NotADirectory) => {
                return Ok(with()?.map(|(value, _)| (value, Raw::empty())));
            }
            Err(e) if matches!(e.kind(), PermissionDenied | ReadOnlyFilesystem) => {
                fs::open_lock_read_only(&path).ok()
            }
            Err(e) => return Err(e).context("打开锁文件"),
        };
        let _lock = file
            .map(|file| FileLock::acquire(file, LOCK_WHAT, access))
            .transpose()?;
        Ok(with()?.map(|(value, store)| (value, store.read())))
    }

    pub(super) fn lock_for_write<'a>(&self, access: Access<'a>) -> anyhow::Result<FileLock<'a>> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("建状态目录 {}", self.dir.display()))?;
        let file = fs::open_lock(&self.dir.join(LOCK))
            .with_context(|| format!("打开 {} 里的锁文件", self.dir.display()))?;
        FileLock::acquire(file, LOCK_WHAT, access)
    }

    fn read(&self) -> Raw {
        Raw {
            selections: fs::read_strict(&self.selections(), SELECTIONS_LIMIT),
            mode: fs::read_strict(&self.dir.join(MODE), MODE_LIMIT),
        }
    }

    /// 写下一个选择，要持锁。文件坏了从空表重建；读不出来时不写，不拿空表覆盖读不到的。
    pub(super) fn commit(&self, choice: &Choice) -> anyhow::Result<()> {
        self.sweep();
        match choice {
            Choice::Mode(mode) => fs::replace(
                &self.dir.join(MODE),
                &[&serde_json::to_vec(&mode.to_string())?],
            ),
            Choice::Member { group, member } => {
                let path = self.selections();
                let old = fs::read_strict(&path, SELECTIONS_LIMIT)
                    .context("读不出保存的分组选择，没有覆盖它")?;
                let mut selections = old
                    .and_then(|bytes| parse_selections(&bytes).ok())
                    .unwrap_or_default();
                selections.insert(group.clone(), member.clone());
                let mut entries: Vec<Entry> = selections
                    .into_iter()
                    .map(|(group, member)| Entry { group, member })
                    .collect();
                entries.sort_by(|a, b| a.group.cmp(&b.group));
                let bytes = serde_json::to_vec(&entries)?;
                if bytes.len() > SELECTIONS_LIMIT {
                    anyhow::bail!("保存的分组选择超过 {SELECTIONS_LIMIT} 字节");
                }
                fs::replace(&path, &[&bytes])
            }
        }
    }

    /// 清掉写到一半被杀掉留下的临时文件。持着锁，这时没有别人在写；只认这两个文件的。
    fn sweep(&self) {
        let entries = [&self.dir, &self.own]
            .into_iter()
            .filter_map(|dir| std::fs::read_dir(dir).ok());
        for entry in entries.flatten().flatten() {
            let name = entry.file_name();
            let target = name.to_str().and_then(fs::temp_name);
            if matches!(target, Some(SELECTIONS | MODE)) {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

impl Raw {
    fn empty() -> Self {
        Raw {
            selections: Ok(None),
            mode: Ok(None),
        }
    }

    /// 什么问题都当作没有，说明原因。
    pub(super) fn parse(self) -> (SavedPolicy, PolicyProblems) {
        fn item<T, E: Into<anyhow::Error>>(
            what: &str,
            bytes: anyhow::Result<Option<Vec<u8>>>,
            parse: impl FnOnce(&[u8]) -> Result<T, E>,
        ) -> (Option<T>, Option<String>) {
            match bytes {
                Ok(None) => (None, None),
                Ok(Some(bytes)) => match parse(&bytes) {
                    Ok(value) => (Some(value), None),
                    Err(e) => (
                        None,
                        Some(format!("保存的{what}格式不对，忽略：{:#}", e.into())),
                    ),
                },
                Err(e) => (None, Some(format!("读取保存的{what}失败，忽略：{e:#}"))),
            }
        }
        let (selections, bad_selections) = item("分组选择", self.selections, parse_selections);
        let (mode, bad_mode) = item("出站模式", self.mode, parse_mode);
        let saved = SavedPolicy {
            selections: selections.unwrap_or_default(),
            mode,
        };
        let problems = PolicyProblems {
            selections: bad_selections,
            mode: bad_mode,
        };
        (saved, problems)
    }
}

/// 一个实例里所有显式切换的入口，这个实例的 [`Control`](crate::Control) 都共用它。
///
/// `serial` 盖住"改内存 → 写盘"整段：不然两次切换可能在内存里是 A、B，在磁盘上是 B、A。
pub(crate) struct PolicyWriter {
    serial: Mutex<()>,
    /// 锁住它的时候只改内存、不写盘，而且换配置也在这把锁里（[`replay`](Self::replay)）：
    /// 切换不会落在已经换下来的那一份上，也不会写进另一份配置的文件。
    chosen: Mutex<Chosen>,
    /// 停止的一方异步地等，不占线程：宿主的阻塞线程可能只有一个，正被 `stop` 的调用方占着。
    state: watch::Sender<WriterState>,
}

struct Chosen {
    /// 正在用的那份配置存在哪。
    store: Option<PolicyStore>,
    /// 这次运行里切换过的，不管保存成功没有：重载时在新的配置上再做一遍。
    policy: SavedPolicy,
}

impl Chosen {
    /// 换到了另一份配置：分组的名字可能一样，意思却不一样，选过的不带过去。出站模式是共用的。
    fn move_to(&mut self, store: Option<PolicyStore>) {
        if self.store != store {
            self.policy.selections.clear();
            self.store = store;
        }
    }
}

#[derive(Default)]
struct WriterState {
    closing: bool,
    /// 有一次切换正在进行（改内存、写盘）。
    busy: bool,
}

/// 切换结束（包括 panic）时清掉 `busy`。
struct Busy<'a>(&'a watch::Sender<WriterState>);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.send_modify(|s| s.busy = false);
    }
}

impl PolicyWriter {
    pub fn new(store: Option<PolicyStore>) -> Self {
        PolicyWriter {
            serial: Mutex::new(()),
            chosen: Mutex::new(Chosen {
                store,
                policy: SavedPolicy::default(),
            }),
            state: watch::Sender::default(),
        }
    }

    /// 先 `apply`（改内存，出错就什么都没发生），再保存。会阻塞（等锁、写盘），不要在异步运行时的线程上调。
    pub fn change(
        &self,
        choice: &Choice,
        apply: impl FnOnce() -> anyhow::Result<()>,
    ) -> anyhow::Result<Persistence> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        // 看有没有在停、标成正在进行，要是同一步：不然停止的一方可能刚好在中间看到没有人在写
        let mut stopped = false;
        self.state.send_modify(|s| {
            stopped = s.closing;
            s.busy = !s.closing;
        });
        if stopped {
            return Err(Stopped.into());
        }
        let _busy = Busy(&self.state);
        let store = {
            let mut chosen = self.chosen();
            apply()?;
            match choice {
                Choice::Mode(mode) => chosen.policy.mode = Some(*mode),
                Choice::Member { group, member } => {
                    let selections = &mut chosen.policy.selections;
                    selections.insert(group.clone(), member.clone());
                }
            }
            chosen.store.clone()
        };
        let Some(store) = store else {
            return Ok(Persistence::Disabled);
        };
        let access = Access {
            wait: COMMIT_WAIT,
            ..Default::default()
        };
        let saved = store
            .lock_for_write(access)
            .and_then(|_lock| store.commit(choice));
        Ok(match saved {
            Ok(()) => Persistence::Saved,
            Err(e) => {
                let e = format!("{e:#}");
                tracing::warn!("本轮已切换，但没能保存：{e}");
                Persistence::Failed(e)
            }
        })
    }

    fn chosen(&self) -> MutexGuard<'_, Chosen> {
        self.chosen.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 用这次运行里切换过的盖住从 `store` 读到的 `saved`：没能保存的话磁盘上是更早的选择。
    /// `store` 是另一份配置的时，分组选择不带过去。
    pub fn overlay(&self, store: Option<&PolicyStore>, saved: &mut SavedPolicy) {
        let chosen = self.chosen();
        if chosen.store.as_ref() == store {
            chosen.policy.overlay(saved);
        } else {
            saved.mode = chosen.policy.mode.or(saved.mode);
        }
    }

    /// 重载：把用户的选择交给 `each`，再 `publish` 换上新的配置。中间不会有别的切换。
    ///
    /// `saved` 是从 `store` 读到的，这次运行里切换过的盖住它：没能保存的话磁盘上是更早的选择，
    /// 切换到的成员没了时要用新配置的默认，不能退回到那个。之后的切换存到 `store`。
    pub fn replay<T>(
        &self,
        store: Option<PolicyStore>,
        mut saved: SavedPolicy,
        mut each: impl FnMut(Choice),
        publish: impl FnOnce() -> T,
    ) -> T {
        let mut chosen = self.chosen();
        chosen.move_to(store);
        chosen.policy.overlay(&mut saved);
        if let Some(mode) = saved.mode {
            each(Choice::Mode(mode));
        }
        for (group, member) in saved.selections {
            each(Choice::Member { group, member });
        }
        publish()
    }

    /// 之后的切换都不执行。
    pub fn close(&self) {
        self.state.send_modify(|s| s.closing = true);
    }

    /// 等正在进行的那一次写完。先 [`close`](Self::close)。
    pub async fn drain(&self) {
        // 发送端是自己的，不会关
        let _ = self.state.subscribe().wait_for(|s| !s.busy).await;
    }
}
