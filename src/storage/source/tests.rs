use super::*;
use crate::Preselected;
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

/// 几份配置：`current` 决定用哪一份，分组选择各存各的，出站模式共用；取定之后再换不影响已经取定的。
#[test]
fn switches_between_configs() {
    let dir = Dir::new("state-many");
    let root = &dir.0;
    let files = FileSource::shared(root, root.join("cache")).unwrap();
    let try_load = || files.load_with(&Defaults::default(), Access::default());
    let load = || try_load().unwrap().unwrap();
    let proxy = || {
        let preview = load().preview().unwrap();
        (
            preview.groups[0].selected.clone().unwrap(),
            preview.mode.mode,
        )
    };
    let current = |id: &str| std::fs::write(root.join("current"), id).unwrap();
    // 没有 current：root 里的那一份
    assert!(try_load().unwrap().is_none());
    std::fs::write(root.join("config.yaml"), CONFIG).unwrap();
    assert_eq!(proxy(), ("a".into(), Mode::Rule));

    for id in ["home", "work"] {
        std::fs::create_dir_all(root.join("configs").join(id)).unwrap();
        std::fs::write(root.join("configs").join(id).join("config.yaml"), CONFIG).unwrap();
    }
    current("home\n");
    let home = load();
    let save = |choice| home.preselect(&choice, Access::default()).unwrap();
    current("work");
    assert_eq!(save(member("proxy", "b")), Preselected::Saved);
    assert_eq!(save(Choice::Mode(Mode::Global)), Preselected::Saved);
    assert_eq!(proxy(), ("a".into(), Mode::Global), "存在 home 里");
    current("home");
    assert_eq!(proxy(), ("b".into(), Mode::Global));
    assert!(root.join("configs/home/selections.json").exists());
    assert!(!root.join("selections.json").exists());

    current("gone");
    assert!(try_load().unwrap().is_none());
    for bad in ["", "..", "../home", "a/b"] {
        current(bad);
        assert!(try_load().is_err(), "{bad:?}");
    }
    // 配置已经删掉：不重新建它的目录
    std::fs::remove_dir_all(root.join("configs/home")).unwrap();
    assert_eq!(save(member("proxy", "a")), Preselected::ConfigChanged);
    assert!(!root.join("configs/home").exists());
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
