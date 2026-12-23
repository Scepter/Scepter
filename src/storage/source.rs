//! 文件来源 [`FileSource`] 和一次取定的输入 [`Inputs`]。

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};

use super::fs::Access;
use super::policy::{Choice, PolicyProblems, PolicyStore, SavedPolicy};
use crate::config::{Config, Defaults, GroupPreview};
use crate::mode::ModeInfo;

/// 内核的文件在哪。只能由宿主给，配置里不能写。路径在构造时定下来，之后换工作目录不影响。
#[derive(Debug, Clone)]
pub struct FileSource {
    config: PathBuf,
    /// 资源目录：规则集的 `path` 相对它。
    pub(crate) resources: PathBuf,
    /// 丢了就找不回来的数据。
    state: PathBuf,
    /// 可以重新下载的数据，随时可能被清掉。
    pub(crate) cache: PathBuf,
}

impl FileSource {
    /// 主配置文件的路径，其余的都放在它旁边（CLI）：规则集的 `path` 相对它所在的目录，状态在
    /// `.scepter-state/<配置文件名>/`，缓存在 `.scepter-cache/`。
    ///
    /// 状态按配置文件名分开：同一个目录里的两份配置可能有同名的分组，意思却不一样。
    pub fn at(config: impl AsRef<Path>) -> anyhow::Result<Self> {
        let config = std::path::absolute(config).context("配置文件的路径")?;
        let (Some(dir), Some(name)) = (config.parent(), config.file_name()) else {
            bail!("{} 不是文件的路径", config.display());
        };
        Ok(FileSource {
            resources: dir.into(),
            state: dir.join(".scepter-state").join(name),
            cache: dir.join(".scepter-cache"),
            config,
        })
    }

    /// 一个专用的目录（iOS 的 App Group）：`root` 里是 `config.yaml`、规则集文件和状态，不能被系统清理；
    /// `cache` 是可以被清理的缓存目录。
    pub fn shared(root: impl AsRef<Path>, cache: impl AsRef<Path>) -> anyhow::Result<Self> {
        let root = std::path::absolute(root).context("数据目录")?;
        Ok(FileSource {
            config: root.join("config.yaml"),
            resources: root.clone(),
            state: root,
            cache: std::path::absolute(cache).context("缓存目录")?,
        })
    }

    pub(crate) fn policy(&self) -> PolicyStore {
        PolicyStore::new(&self.state)
    }

    /// 读配置和保存的策略。没有配置文件时报错。
    pub fn load(&self, defaults: &Defaults) -> anyhow::Result<Inputs> {
        self.load_with(defaults, Access::default())?
            .with_context(|| format!("没有配置文件 {}", self.config.display()))
    }

    /// 同 [`load`](Self::load)，没有配置文件时是 None。
    ///
    /// 配置和策略在同一次持锁里读出来，是同一刻的；解析在锁外。
    pub fn load_with(
        &self,
        defaults: &Defaults,
        access: Access<'_>,
    ) -> anyhow::Result<Option<Inputs>> {
        let store = self.policy();
        let Some((bytes, raw)) = store.read_with(access, || self.read_config())? else {
            return Ok(None);
        };
        let digest = Sha256::digest(&bytes).into();
        let text = std::str::from_utf8(&bytes).context("配置要用 UTF-8 编码")?;
        let config = Config::parse_with(text, defaults)?;
        // iOS 上资源和状态在同一个目录：第一次保存就会把这份名单整个换掉
        for set in &config.rule_sets {
            if let Some(path) = &set.path
                && let Ok(path) = self.resources.join(path).canonicalize()
                && store.owns(&path)
            {
                bail!(
                    "规则集 {} 的 path 是内核自己的状态文件，要换个名字",
                    set.tag
                );
            }
        }
        let (saved, problems) = raw.parse();
        Ok(Some(Inputs {
            config,
            files: Some(self.clone()),
            saved,
            digest: Some(digest),
            problems,
        }))
    }

    /// 位置是宿主给的：可以是符号链接，也可以是管道。
    fn read_config(&self) -> anyhow::Result<Option<Vec<u8>>> {
        match std::fs::read(&self.config) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("读取配置 {} 失败", self.config.display())),
        }
    }
}

/// 一次取定的输入：解析好的配置和同一刻保存的策略。预览、下载规则集、启动都用它，之后文件再变也不影响。
///
/// 从 [`FileSource::load`] 来；也可以从只有文本的 [`Config`] 转换：没有文件来源，规则集只能用 `inline`，
/// 切换只在这次运行有效。
#[derive(Debug)]
pub struct Inputs {
    pub(crate) config: Config,
    pub(crate) files: Option<FileSource>,
    pub(crate) saved: SavedPolicy,
    digest: Option<[u8; 32]>,
    problems: PolicyProblems,
}

impl From<Config> for Inputs {
    fn from(config: Config) -> Self {
        Inputs {
            config,
            files: None,
            saved: SavedPolicy::default(),
            digest: None,
            problems: PolicyProblems::default(),
        }
    }
}

/// 启动时会是什么样：各分组（按书写顺序）和出站模式。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Preview {
    pub groups: Vec<GroupPreview>,
    pub mode: ModeInfo,
    pub problems: PolicyProblems,
}

/// [`Inputs::preselect`] 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preselected {
    Saved,
    /// 配置文件已经不是这一份：没有写。
    ConfigChanged,
}

impl Inputs {
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// 配置文件原始字节的 SHA-256。没有文件来源时是 None。
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.digest
    }

    /// 启动时把读策略文件遇到的问题记进日志：读的时候宿主可能还没装上日志。
    pub(crate) fn log_problems(&self) {
        for problem in [&self.problems.selections, &self.problems.mode]
            .into_iter()
            .flatten()
        {
            tracing::warn!("{problem}");
        }
    }

    /// 不需要实例，也不建任何运行时对象、不读名单、不联网：给 App 在隧道没运行时显示、预选
    /// （docs/design/groups.md 7.1）。规则和启动时完全相同（同一份代码），但只检查分组和模式的目标，
    /// 路由、DNS、TUN 的错误要到启动时才报。
    pub fn preview(&self) -> anyhow::Result<Preview> {
        let (groups, mode) = self.config.preview(&self.saved)?;
        Ok(Preview {
            groups,
            mode,
            problems: self.problems.clone(),
        })
    }

    /// 实例没在运行时预先选好，下次启动生效。按这一份配置检查，持锁确认配置文件还是这一份才写。
    /// 会阻塞（等锁、写盘）。
    pub fn preselect(&self, choice: &Choice, access: Access<'_>) -> anyhow::Result<Preselected> {
        let Some(files) = &self.files else {
            bail!("没有文件来源（只给了配置文本），不能保存");
        };
        // 模式的目标也在这里检查
        let (groups, _) = self.config.preview(&self.saved)?;
        if let Choice::Member { group, member } = choice {
            let found = groups
                .iter()
                .find(|g| &g.tag == group)
                .with_context(|| format!("分组 `{group}` 不存在"))?;
            if found.kind != "selector" {
                bail!("分组 {group} 是自动选择的，只有 selector 能手动切换");
            }
            if !found.members.iter().any(|m| &m.tag == member) {
                bail!("`{member}` 不是分组 {group} 的成员");
            }
        }
        // 持着锁重读管道会一直卡住
        if std::fs::metadata(&files.config).is_ok_and(|m| !m.is_file()) {
            bail!("配置不是普通文件，不能预选");
        }
        let store = files.policy();
        let _lock = store.lock_for_write(access)?;
        let now = files.read_config()?.map(|b| Sha256::digest(&b).into());
        if now != self.digest {
            return Ok(Preselected::ConfigChanged);
        }
        store.commit(choice)?;
        Ok(Preselected::Saved)
    }

    /// 更新远程规则集（docs/design/rule-set.md 7.5）：不需要实例、不开隧道也行，下载的只写成候选版本，
    /// 下次启动的本地准备再换上。必须在 tokio 运行时里调用。
    pub async fn update_resources(
        &self,
        request: crate::resource::UpdateRequest<'_>,
    ) -> anyhow::Result<crate::resource::UpdateReport> {
        crate::resource::update(self, request).await
    }

    /// 远程规则集的状态（磁盘上的版本），不联网。
    pub fn resource_status(&self) -> anyhow::Result<Vec<crate::resource::SetStatus>> {
        crate::resource::status(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::Mode;
    use crate::storage::{LockGate, Persistence, PolicyWriter, Stopped};
    use std::sync::Arc;
    use std::time::Duration;

    const CONFIG: &str = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: [{ tag: in, type: socks, listen: '127.0.0.1:0' }]
outbounds: [{ tag: a, type: direct }, { tag: b, type: direct }]
groups:
  - { tag: proxy, type: selector, members: [a, b] }
  - { tag: other, type: selector, members: [a, b] }
route: { final: proxy }";

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("scepter-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("home.yaml"), CONFIG).unwrap();
            Dir(dir)
        }

        fn files(&self) -> FileSource {
            FileSource::at(self.0.join("home.yaml")).unwrap()
        }

        fn state(&self, name: &str) -> PathBuf {
            self.0.join(".scepter-state/home.yaml").join(name)
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::create_dir_all(self.state("")).unwrap();
            std::fs::write(self.state(name), text).unwrap();
        }

        fn load(&self) -> Inputs {
            self.files().load(&Defaults::default()).unwrap()
        }

        /// 启动时的 (proxy 选中的, other 选中的, 模式)。
        fn seen(&self) -> (String, String, Mode) {
            let preview = self.load().preview().unwrap();
            let selected = |i: usize| preview.groups[i].selected.clone().unwrap();
            (selected(0), selected(1), preview.mode.mode)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn member(group: &str, member: &str) -> Choice {
        Choice::Member {
            group: group.into(),
            member: member.into(),
        }
    }

    fn seen(a: &str, b: &str, mode: Mode) -> (String, String, Mode) {
        (a.into(), b.into(), mode)
    }

    /// 只读不建目录；预选写下的下次读得到；同目录的另一份配置互不影响。
    #[test]
    fn saves_and_restores() {
        let dir = Dir::new("state-save");
        assert_eq!(dir.seen(), seen("a", "a", Mode::Rule));
        assert!(!dir.0.join(".scepter-state").exists(), "读取不写任何东西");

        let inputs = dir.load();
        let save = |choice| inputs.preselect(&choice, Access::default()).unwrap();
        assert_eq!(save(member("proxy", "b")), Preselected::Saved);
        assert_eq!(save(Choice::Mode(Mode::Direct)), Preselected::Saved);
        assert_eq!(dir.seen(), seen("b", "a", Mode::Direct));
        // 磁盘格式：App 的旧版本也认
        let text = |name| std::fs::read_to_string(dir.state(name)).unwrap();
        assert_eq!(
            text("selections.json"),
            r#"[{"group":"proxy","member":"b"}]"#
        );
        assert_eq!(text("mode.json"), r#""direct""#);

        std::fs::copy(dir.0.join("home.yaml"), dir.0.join("work.yaml")).unwrap();
        let work = FileSource::at(dir.0.join("work.yaml")).unwrap();
        let preview = work.load(&Defaults::default()).unwrap().preview().unwrap();
        assert_eq!(preview.groups[0].selected.as_deref(), Some("a"));

        // 不合法的不写
        for bad in [member("proxy", "x"), member("nope", "a")] {
            assert!(inputs.preselect(&bad, Access::default()).is_err());
        }
        // 配置换了：不写
        std::fs::write(dir.0.join("home.yaml"), format!("{CONFIG}\n")).unwrap();
        assert_eq!(save(member("proxy", "a")), Preselected::ConfigChanged);
        assert_eq!(dir.seen(), seen("b", "a", Mode::Direct));
        // 新的配置照样用保存的
        std::fs::remove_file(dir.0.join("home.yaml")).unwrap();
        assert_eq!(save(member("proxy", "a")), Preselected::ConfigChanged);
        assert!(dir.files().load(&Defaults::default()).is_err());
        let missing = dir
            .files()
            .load_with(&Defaults::default(), Access::default());
        assert!(missing.unwrap().is_none());
    }

    /// 坏了的当作没有并说明，两个文件互不连累；重新选时从空表重建。重复的后面的生效，
    /// 规范等价、字节不同的两个 tag 是两项。
    #[test]
    fn bad_files() {
        let dir = Dir::new("state-bad");
        dir.write("selections.json", r#"{"proxy":"b"}"#);
        dir.write("mode.json", r#""global""#);
        assert_eq!(dir.seen(), seen("a", "a", Mode::Global));
        let problems = dir.load().preview().unwrap().problems;
        assert!(problems.selections.is_some() && problems.mode.is_none());
        dir.write("mode.json", r#""nope""#);
        assert!(dir.load().preview().unwrap().problems.mode.is_some());

        let save = |choice| dir.load().preselect(&choice, Access::default());
        save(member("other", "b")).unwrap();
        assert_eq!(dir.seen(), seen("a", "b", Mode::Rule));

        dir.write(
            "selections.json",
            "[{\"group\":\"proxy\",\"member\":\"a\"},{\"group\":\"\u{e9}\",\"member\":\"1\"},
              {\"group\":\"e\u{301}\",\"member\":\"2\"},{\"group\":\"proxy\",\"member\":\"b\"}]",
        );
        assert_eq!(dir.seen(), seen("b", "a", Mode::Rule));
        // 别的分组（包括配置里没有的）原样留着；写到一半留下的临时文件清掉
        dir.write(".selections.json.0123456789abcdef.tmp", "x");
        save(member("other", "b")).unwrap();
        let text = std::fs::read_to_string(dir.state("selections.json")).unwrap();
        assert_eq!(text.matches("group").count(), 4, "{text}");
        assert!(!dir.state(".selections.json.0123456789abcdef.tmp").exists());
    }

    /// 读不出来的选择文件不能被空表覆盖；模式直接换掉。
    #[cfg(unix)]
    #[test]
    fn unreadable_selections_are_kept() {
        let dir = Dir::new("state-link");
        let elsewhere = dir.0.join("elsewhere.json");
        std::fs::write(&elsewhere, "[]").unwrap();
        dir.write("mode.json", "\"rule\"");
        std::os::unix::fs::symlink(&elsewhere, dir.state("selections.json")).unwrap();
        assert_eq!(dir.seen(), seen("a", "a", Mode::Rule));
        assert!(dir.load().preview().unwrap().problems.selections.is_some());
        let save = |choice| dir.load().preselect(&choice, Access::default());
        let e = format!("{:#}", save(member("proxy", "b")).unwrap_err());
        assert!(e.contains("没有覆盖"), "{e}");
        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "[]");
        save(Choice::Mode(Mode::Global)).unwrap();
        assert_eq!(dir.seen().2, Mode::Global);
    }

    /// 名单不能是会被内核换掉的状态文件；模式的目标不对时不保存模式。
    #[test]
    fn rejects_conflicts() {
        let dir = Dir::new("state-conflict");
        let root = &dir.0;
        let shared = FileSource::shared(root, root.join("cache")).unwrap();
        let list = "rule-set-version: 1\nentries:\n  domain: a.test\n";
        std::fs::write(root.join("mode.json"), list).unwrap();
        let text = format!("{CONFIG}\nrule-sets: [{{ tag: l, path: ./mode.json }}]\n");
        std::fs::write(root.join("config.yaml"), text).unwrap();
        let e = shared.load(&Defaults::default()).unwrap_err();
        assert!(e.to_string().contains("状态文件"), "{e:#}");

        let text = CONFIG.replace("final: proxy", "final: proxy, global: nope");
        std::fs::write(root.join("home.yaml"), text).unwrap();
        let saved = dir
            .load()
            .preselect(&Choice::Mode(Mode::Global), Access::default());
        assert!(saved.is_err());
        assert!(!dir.state("mode.json").exists());
    }

    /// 不能写状态目录时照样读得到保存的。
    #[cfg(unix)]
    #[test]
    fn read_only_state() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new("state-ro");
        dir.write("mode.json", "\"global\"");
        let chmod = |mode| {
            let permissions = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(dir.state(""), permissions).unwrap();
        };
        chmod(0o500);
        let seen = dir.seen();
        chmod(0o700);
        assert_eq!(seen.2, Mode::Global);
    }

    /// 许可拒绝、取消、到期都不再等锁；放开锁之后才告诉宿主出来了。
    #[test]
    fn lock_access() {
        struct Gate {
            file: PathBuf,
            open: bool,
        }
        impl LockGate for Gate {
            fn enter(&self) -> bool {
                self.open
            }
            fn leave(&self) {
                let file = std::fs::File::open(&self.file).unwrap();
                file.try_lock().expect("出来时锁已经放开");
            }
        }
        let dir = Dir::new("state-gate");
        dir.write("shared.lock", "");
        let mut gate = Gate {
            file: dir.state("shared.lock"),
            open: true,
        };
        fn try_load(dir: &Dir, access: Access<'_>) -> anyhow::Result<Option<Inputs>> {
            dir.files().load_with(&Defaults::default(), access)
        }
        let load = |access: Access<'static>| try_load(&dir, access);
        try_load(
            &dir,
            Access {
                gate: Some(&gate),
                ..Default::default()
            },
        )
        .unwrap();
        gate.open = false;
        let refused = try_load(
            &dir,
            Access {
                gate: Some(&gate),
                ..Default::default()
            },
        );
        assert!(refused.unwrap_err().to_string().contains("后台"));

        let held = std::fs::File::open(dir.state("shared.lock")).unwrap();
        held.lock().unwrap();
        let short = Access {
            wait: Duration::from_millis(30),
            ..Default::default()
        };
        assert!(load(short).unwrap_err().to_string().contains("占着"));
        let cancel = tokio_util::sync::CancellationToken::new();
        cancel.cancel();
        let cancelled = try_load(
            &dir,
            Access {
                cancel: Some(&cancel),
                ..Default::default()
            },
        );
        assert_eq!(cancelled.unwrap_err().to_string(), "已取消");
    }

    /// 并发切换：内存和磁盘最后是同一个；停止之后不再执行，`drain` 等到正在写的那次。
    #[test]
    fn writer_keeps_memory_and_disk_in_order() {
        let dir = Dir::new("state-order");
        let writer = Arc::new(PolicyWriter::new(Some(dir.files().policy())));
        let memory = Arc::new(std::sync::Mutex::new(String::new()));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let (writer, memory) = (writer.clone(), memory.clone());
                std::thread::spawn(move || {
                    for j in 0..5 {
                        let to = if (i + j) % 2 == 0 { "a" } else { "b" };
                        let saved = writer.change(&member("proxy", to), || {
                            *memory.lock().unwrap() = to.into();
                            Ok(())
                        });
                        assert_eq!(saved.unwrap(), Persistence::Saved);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(dir.seen().0, *memory.lock().unwrap());
        // 没有切换成的不写
        let failed = writer.change(&Choice::Mode(Mode::Global), || bail!("不行"));
        assert!(failed.is_err());
        assert_eq!(dir.seen().2, Mode::Rule);

        // 停止要等到正在写的那一次；等的时候不占线程
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let (started, wait_started) = std::sync::mpsc::channel();
        let (release, wait_release) = std::sync::mpsc::channel::<()>();
        let slow = {
            let writer = writer.clone();
            std::thread::spawn(move || {
                writer.change(&member("other", "b"), || {
                    started.send(()).unwrap();
                    wait_release.recv().unwrap();
                    Ok(())
                })
            })
        };
        wait_started.recv().unwrap();
        writer.close();
        runtime.block_on(async {
            let early = tokio::time::timeout(Duration::from_millis(50), writer.drain()).await;
            assert!(early.is_err(), "还在写");
            release.send(()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), writer.drain())
                .await
                .expect("写完了就不再等");
        });
        assert_eq!(dir.seen().1, "b", "等完时已经写好");
        assert_eq!(slow.join().unwrap().unwrap(), Persistence::Saved);
        let late = writer.change(&Choice::Mode(Mode::Global), || unreachable!());
        assert!(late.unwrap_err().is::<Stopped>());
    }
}
