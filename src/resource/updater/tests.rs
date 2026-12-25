use std::collections::HashMap;
use std::path::PathBuf;

use super::*;
use crate::dial::Dialer;
use crate::resource::fetch::Fetching;
use crate::storage::{FileSource, Inputs};
use crate::tunnel::Tunnel;

const TIMEOUT: Duration = Duration::from_secs(5);

fn list(domain: &str) -> String {
    format!("rule-set-version: 1\nentries:\n  domain: [{domain}]\n")
}

/// `n` 个正则（每个不同）的名单。
fn regexes(n: usize, salt: &str) -> String {
    let mut text = String::from("rule-set-version: 1\nentries:\n  domain-regex:\n");
    for i in 0..n {
        text.push_str(&format!("    - '^{salt}{i}\\.test$'\n"));
    }
    text
}

/// 按 tag 给应答的假下载。没给的报错。
#[derive(Clone, Default)]
struct Fake(Arc<Mutex<Inner>>);

#[derive(Default)]
struct Inner {
    /// tag → （ETag，正文）。带着同样的 ETag 来问就回 304。
    lists: HashMap<String, (&'static str, String)>,
    /// 问过的：tag、带的 ETag。
    asked: Vec<(String, Option<String>)>,
    /// 应答之前先等它。
    gate: Option<Arc<Notify>>,
}

impl Fake {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap()
    }

    fn put(&self, tag: &str, etag: &'static str, text: String) {
        self.lock().lists.insert(tag.into(), (etag, text));
    }

    fn asked(&self) -> Vec<(String, Option<String>)> {
        std::mem::take(&mut self.lock().asked)
    }

    fn hold(&self) -> Arc<Notify> {
        self.lock().gate.insert(Arc::default()).clone()
    }
}

impl Fetcher for Fake {
    fn fetch<'a>(
        &'a self,
        remote: &'a Remote,
        _: &'a Dns,
        etag: Option<&'a str>,
        budget: &'a BodyBudget,
    ) -> Fetching<'a> {
        Box::pin(async move {
            let gate = {
                let mut inner = self.lock();
                let asked = (remote.tag.clone(), etag.map(str::to_owned));
                inner.asked.push(asked);
                inner.gate.clone()
            };
            if let Some(gate) = gate {
                gate.notified().await;
            }
            let inner = self.lock();
            let (now, text) = inner.lists.get(&remote.tag).context("没有这一份")?;
            Ok(match etag == Some(*now) {
                true => Response::NotModified,
                false => {
                    budget.take(text.len())?;
                    Response::Ok {
                        body: text.clone().into_bytes(),
                        etag: Some(now.to_string()),
                    }
                }
            })
        })
    }
}

struct Setup {
    dir: PathBuf,
    inputs: Inputs,
    fake: Fake,
}

impl Setup {
    /// `tags` 都是 url 名单，第一份被 DNS 规则引用。
    fn new(name: &str, tags: &[&str]) -> Self {
        let dir =
            std::env::temp_dir().join(format!("scepter-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sets: Vec<String> = tags
            .iter()
            .map(|t| format!("{{ tag: {t}, url: 'https://lists.test/{t}?token=x' }}"))
            .collect();
        let text = format!(
            "dns:
  servers: [{{ tag: up, address: 'udp://127.0.0.1:9' }}]
  rules: [{{ match: {{ rule-set: {} }}, server: up }}]
  final: up
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
rule-sets: [{}]
route: {{ final: direct }}",
            tags[0],
            sets.join(", ")
        );
        std::fs::write(dir.join("config.yaml"), text).unwrap();
        let files = FileSource::shared(&dir, dir.join("cache")).unwrap();
        Setup {
            inputs: files.load(&Default::default()).unwrap(),
            dir,
            fake: Fake::default(),
        }
    }

    /// 和启动一样建一份，只是下载换成假的。
    fn start(&self) -> (Tunnel, Arc<Updater>) {
        let sets = self.inputs.rule_sets().unwrap();
        let tunnel =
            crate::build::build_with(&self.inputs, sets, &Dialer::default(), false, None).unwrap();
        let mut updater = tunnel.updater().unwrap().clone();
        // Tunnel 里还有一份引用：另建一个一样的
        updater = Arc::new(Updater {
            fetcher: Box::new(self.fake.clone()),
            ..Updater::new(
                updater.sets.clone(),
                self.remotes(&tunnel),
                self.inputs.cache().unwrap(),
                updater.dns.clone(),
                2,
                watch::Sender::new(()),
            )
        });
        (tunnel, updater)
    }

    fn remotes(&self, tunnel: &Tunnel) -> Vec<Remote> {
        let from = &tunnel.updater().unwrap().remotes;
        self.inputs
            .config()
            .rule_sets
            .iter()
            .zip(from)
            .enumerate()
            .map(|(i, (c, r))| {
                Remote::new(i, c, c.url.as_deref().unwrap(), r.outbound.clone()).unwrap()
            })
            .collect()
    }

    fn matches(updater: &Updater, tag: &str, domain: &str) -> bool {
        let refs = updater.sets.refs(&[tag.into()]).unwrap();
        refs.matches_domain(&updater.sets.table(), domain)
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn eventually(what: &str, ok: impl Fn() -> bool) {
    let wait = async {
        while !ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(TIMEOUT, wait)
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

/// 后台跑着 [`Updater::run`]。
struct Running {
    task: tokio::task::JoinHandle<()>,
    cancel: CancellationToken,
    resets: watch::Sender<()>,
}

impl Running {
    fn new(updater: &Arc<Updater>) -> Self {
        let (cancel, resets) = (CancellationToken::new(), watch::Sender::new(()));
        let (updater, token, changed) = (updater.clone(), cancel.clone(), resets.subscribe());
        Running {
            task: tokio::spawn(async move { updater.run(changed, &token).await }),
            cancel,
            resets,
        }
    }

    async fn stop(self) {
        self.cancel.cancel();
        tokio::time::timeout(TIMEOUT, self.task)
            .await
            .expect("没有停下来")
            .unwrap();
    }
}

fn status(updater: &Updater, i: usize) -> RuleSetStatus {
    updater.status().swap_remove(i)
}

/// 下载好就在用，不用重启；换之前取的那一份不变；重新启动读到的是同一份。
#[tokio::test]
async fn takes_effect_at_once() {
    let setup = Setup::new("live", &["a"]);
    let (tunnel, updater) = setup.start();
    assert_eq!(updater.sets.missing(), [0]);
    let never = CancellationToken::new();
    setup.fake.put("a", "\"1\"", list("one.test"));
    updater.update(Wanted::Missing, &never).await.unwrap();
    let basis = tunnel.router().basis();
    let (before, revision) = (updater.sets.table(), updater.sets.revision());
    setup.fake.put("a", "\"2\"", list("two.test, three.test"));
    updater.update(Wanted::One("a"), &never).await.unwrap();
    assert!(!Setup::matches(&updater, "a", "one.test"));
    assert!(Setup::matches(&updater, "a", "two.test"));
    assert_eq!(updater.sets.revision(), revision + 1);
    assert_ne!(tunnel.router().basis(), basis, "记着的拒绝要重新判");
    let refs = updater.sets.refs(&["a".into()]).unwrap();
    assert!(refs.matches_domain(&before, "one.test"));

    let now = status(&updater, 0);
    assert_eq!((now.entries, now.error), (Some(2), None));
    assert_eq!(now.url, "https://lists.test/a");
    let offline = setup.inputs.rule_set_status().unwrap().remove(0);
    assert_eq!((offline.entries, offline.size), (Some(2), now.size));
    let apart = offline
        .checked_at
        .unwrap()
        .abs_diff(now.checked_at.unwrap());
    assert!(apart <= 1);
    let (_tunnel, again) = setup.start();
    assert!(Setup::matches(&again, "a", "two.test"));
    assert!(again.update(Wanted::One("nope"), &never).await.is_err());
}

/// 没变的只问一句；缓存被清掉了、被别的进程换过了，都整份重新下载。
#[tokio::test]
async fn asks_only_what_changed() {
    let setup = Setup::new("etag", &["a"]);
    let (_tunnel, updater) = setup.start();
    let never = CancellationToken::new();
    setup.fake.put("a", "\"1\"", list("one.test"));
    let update = async || updater.update(Wanted::All, &never).await.unwrap();
    update().await;
    update().await;
    let tag = |etag: Option<&str>| ("a".to_string(), etag.map(str::to_owned));
    assert_eq!(setup.fake.asked(), [tag(None), tag(Some("\"1\""))]);
    std::fs::remove_dir_all(setup.dir.join("cache")).unwrap();
    update().await;
    assert_eq!(setup.fake.asked(), [tag(None)]);
    let key = &updater.remotes[0].key;
    updater
        .cache
        .store(key, Some("\"other\""), &list("x.test"))
        .unwrap();
    update().await;
    assert_eq!(setup.fake.asked(), [tag(None)]);
    assert_eq!(updater.cache.etag(key).as_deref(), Some("\"1\""));
    assert_eq!(status(&updater, 0).error, None);
}

/// 用不了的不换上，也不写进缓存：格式不对、DNS 规则引用的只剩网段、和别的合起来超过上限、存不下。
#[tokio::test]
async fn bad_updates_change_nothing() {
    let setup = Setup::new("bad", &["a", "b"]);
    let (_tunnel, updater) = setup.start();
    let never = CancellationToken::new();
    setup.fake.put("a", "\"1\"", list("one.test"));
    setup.fake.put("b", "\"1\"", regexes(20, "b"));
    updater.update(Wanted::All, &never).await.unwrap();
    let revision = updater.sets.revision();
    let only_ip = "rule-set-version: 1\nentries:\n  ip-cidr: 10.0.0.0/8\n";
    for (text, why) in [
        ("payload: x".to_string(), "第 1 行"),
        (only_ip.to_string(), "只有网段"),
        (regexes(50, "a"), "正则个数合计超出上限"),
    ] {
        setup.fake.put("a", "\"2\"", text);
        updater.update(Wanted::One("a"), &never).await.unwrap();
        let now = status(&updater, 0);
        assert!(now.error.as_deref().unwrap().contains(why), "{now:?}");
        assert_eq!(now.entries, Some(1));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = setup.dir.join("cache/rule-sets");
        let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o500);
        setup.fake.put("a", "\"3\"", list("three.test"));
        updater.update(Wanted::One("a"), &never).await.unwrap();
        mode(0o700);
        assert!(status(&updater, 0).error.is_some());
    }
    assert_eq!(updater.sets.revision(), revision);
    assert!(Setup::matches(&updater, "a", "one.test"));
    let cached = updater
        .cache
        .load(&updater.remotes[0].key)
        .unwrap()
        .unwrap();
    assert_eq!(cached.text, list("one.test"));
}

/// 两份同时更新，分开都行、合起来超过上限：只有一份换上，磁盘上的合起来也没超。
#[tokio::test]
async fn limits_hold_when_updating_together() {
    let setup = Setup::new("together", &["z", "a", "b"]);
    let (_tunnel, updater) = setup.start();
    let never = CancellationToken::new();
    setup.fake.put("z", "\"1\"", list("z.test"));
    setup.fake.put("a", "\"1\"", regexes(20, "a"));
    setup.fake.put("b", "\"1\"", regexes(20, "b"));
    updater.update(Wanted::All, &never).await.unwrap();
    setup.fake.put("a", "\"2\"", regexes(40, "a"));
    setup.fake.put("b", "\"2\"", regexes(40, "b"));
    updater.update(Wanted::All, &never).await.unwrap();
    let entries = [1, 2].map(|i| status(&updater, i).entries.unwrap());
    assert_eq!(entries.iter().sum::<usize>(), 60, "{entries:?}");
    let sets = setup.inputs.rule_sets().unwrap();
    assert!(sets.missing().is_empty());
}

/// 运行中：缺的、到点的自己更新；手动要求的马上做，正在做的不重复；换网时失败的马上重试。
#[tokio::test]
async fn runs_in_the_background() {
    let setup = Setup::new("run", &["a", "b"]);
    let (_tunnel, updater) = setup.start();
    setup.fake.put("a", "\"1\"", list("one.test"));
    let running = Running::new(&updater);
    eventually("没有自己下载", || {
        status(&updater, 0).entries.is_some() && status(&updater, 1).error.is_some()
    })
    .await;
    let (a, b) = (status(&updater, 0), status(&updater, 1));
    assert!(a.next_at.unwrap() > a.checked_at.unwrap() + 80_000);
    assert!(
        b.next_at.unwrap() < a.checked_at.unwrap() + 120,
        "失败的早点重试"
    );

    setup.fake.asked();
    let gate = setup.fake.hold();
    updater.request(Wanted::One("a")).unwrap();
    assert!(status(&updater, 0).updating, "要求了就看得见");
    eventually("没有开始", || !setup.fake.lock().asked.is_empty()).await;
    updater.request(Wanted::One("a")).unwrap();
    setup.fake.lock().gate = None;
    gate.notify_waiters();
    eventually("没有做完", || !status(&updater, 0).updating).await;
    assert_eq!(setup.fake.asked().len(), 1);

    setup.fake.put("b", "\"1\"", list("b.test"));
    running.resets.send_replace(());
    eventually("换网后没有重试", || {
        status(&updater, 1).entries.is_some()
    })
    .await;
    running.stop().await;
}

/// 停下来：正在等下载的马上放弃，不算失败；没做完的手动要求（并进正在做的也算）再跑起来时接着做，
/// 重载换成新的一份也接着做。
#[tokio::test]
async fn resumes_what_was_interrupted() {
    let setup = Setup::new("resume", &["a"]);
    let (_tunnel, updater) = setup.start();
    setup.fake.put("a", "\"1\"", list("one.test"));
    let never = CancellationToken::new();
    updater.update(Wanted::All, &never).await.unwrap();
    setup.fake.asked();
    let _gate = setup.fake.hold();
    let running = Running::new(&updater);
    updater.request(Wanted::All).unwrap();
    eventually("没有开始", || !setup.fake.lock().asked.is_empty()).await;
    updater.request(Wanted::All).unwrap();
    running.stop().await;
    assert_eq!(status(&updater, 0).error, None);
    let (_next, next) = setup.start();
    next.inherit(&updater);
    assert!(status(&next, 0).updating);
    setup.fake.put("a", "\"2\"", list("two.test"));
    setup.fake.lock().gate = None;
    let running = Running::new(&updater);
    eventually("没有接着做", || {
        Setup::matches(&updater, "a", "two.test")
    })
    .await;
    running.stop().await;
}

/// 本地的先算：额度不够时让出来的是能重新下载的那份，和书写顺序无关，更新一次就能修好。
#[tokio::test]
async fn local_lists_come_first() {
    let mut setup = Setup::new("order", &["a", "b"]);
    let cache = setup.inputs.cache().unwrap();
    cache
        .store(
            &cache_key("b", "https://lists.test/b?token=x"),
            None,
            &regexes(60, "b"),
        )
        .unwrap();
    let regexes: Vec<String> = (0..20).map(|i| format!("'^l{i}$'")).collect();
    let local = format!(
        "{{ tag: local, inline: {{ domain-regex: [{}] }} }}",
        regexes.join(", ")
    );
    let local = serde_yaml_ng::from_str(&local).unwrap();
    setup.inputs.config.rule_sets.push(local);
    cache
        .store(
            &cache_key("a", "https://lists.test/a?token=x"),
            None,
            &list("a.test"),
        )
        .unwrap();
    let sets = setup.inputs.rule_sets().unwrap();
    // 放得下的那份也重新下载：占着额度的可能是它的旧内容
    assert_eq!(sets.missing(), [0, 1]);
    assert_eq!(sets.get(2).unwrap().entries(), 20);
}
