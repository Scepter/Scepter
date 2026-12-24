use super::*;
use crate::config::Defaults;
use std::sync::Mutex;

const LIST: &str = "rule-set-version: 1\nentries:\n  domain: [+.a.test]\n";
const LIST2: &str = "rule-set-version: 1\nentries:\n  domain: [+.b.test]\n";
/// 只有网段：被 DNS 规则引用时 build 报错（"DNS 规则只看域名条目"）
const ONLY_IP: &str = "rule-set-version: 1\nentries:\n  ip-cidr: 10.0.0.0/8\n";

fn url(tag: &str) -> String {
    format!("https://lists.test/{tag}.yaml")
}

/// `n` 个正则（每个不同）的名单。
fn regexes(n: usize, salt: &str) -> String {
    let mut text = String::from("rule-set-version: 1\nentries:\n  domain-regex:\n");
    for i in 0..n {
        text.push_str(&format!("    - '^{salt}{i}\\.test$'\n"));
    }
    text
}

/// 几份 url 名单（`https://lists.test/<tag>.yaml`），第一份被 DNS 规则引用（命中的问 `hit`，见 [`hits`]）。
/// 缓存目录、资源目录都在临时目录里。
fn setup(name: &str, tags: &[&str]) -> (PathBuf, Inputs) {
    let dir = std::env::temp_dir().join(format!("scepter-remote-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let sets: Vec<String> = tags
        .iter()
        .map(|t| format!("{{ tag: {t}, url: '{}' }}", url(t)))
        .collect();
    let text = format!(
        "dns:\n  servers: [{{ tag: hit, address: 'udp://127.0.0.1:9' }}, {{ tag: miss, address: 'udp://127.0.0.1:8' }}]\n  rules:\n    - {{ match: {{ rule-set: {} }}, server: hit }}\n  final: miss\n\
             inbounds: []\noutbounds: [{{ tag: direct, type: direct }}]\n\
             rule-sets: [{}]\nroute: {{ rules: [], final: direct }}\n",
        tags[0],
        sets.join(", ")
    );
    std::fs::create_dir_all(dir.join("res")).unwrap();
    std::fs::write(dir.join("res/config.yaml"), &text).unwrap();
    let config = FileSource::shared(dir.join("res"), dir.join("cache"))
        .unwrap()
        .load(&Defaults::default())
        .unwrap();
    (dir, config)
}

type Hook = Box<dyn Fn() + Send + Sync>;

/// 假的下载：按 tag 给出准备好的应答（每份一次），记下每次带的 ETag；`hook` 在下载"期间"跑（模拟别的进程）。
struct Fake {
    replies: Mutex<Vec<(&'static str, anyhow::Result<Response>)>>,
    etags: Mutex<Vec<Option<String>>>,
    hook: Option<Hook>,
}

impl Fake {
    fn new(replies: Vec<(&'static str, anyhow::Result<Response>)>) -> Self {
        Fake {
            replies: Mutex::new(replies),
            etags: Mutex::new(Vec::new()),
            hook: None,
        }
    }
}

impl Fetcher for Fake {
    fn fetch<'a>(
        &'a self,
        set: &'a RemoteSet,
        _: &'a Dns,
        etag: Option<&'a str>,
        _: &'a BodyBudget,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>> {
        self.etags.lock().unwrap().push(etag.map(Into::into));
        let mut replies = self.replies.lock().unwrap();
        let i = replies
            .iter()
            .position(|(tag, _)| *tag == set.tag)
            .unwrap_or_else(|| panic!("{} 多下载了一次", set.tag));
        let reply = replies.remove(i).1;
        if let Some(hook) = &self.hook {
            hook();
        }
        Box::pin(async move { reply })
    }
}

fn ok(text: &str, etag: Option<&str>) -> anyhow::Result<Response> {
    Ok(Response::Ok {
        body: text.as_bytes().to_vec(),
        etag: etag.map(Into::into),
    })
}

async fn update(config: &Inputs, fake: &Fake, all: bool) -> UpdateReport {
    let req = UpdateRequest {
        tags: None,
        all,
        hosted: false,
        verify: true,
        cancel: Default::default(),
    };
    update_with(config, &Dialer::default(), req, fake)
        .await
        .unwrap()
}

/// 启动前的本地准备，返回要启动的那份运行时对象。
fn start(config: &Inputs) -> anyhow::Result<Tunnel> {
    prepare_local(config, &Dialer::default(), false, &Default::default())
}

/// 要启动的运行时对象里，第一份名单（DNS 规则引用的那份）有没有 `name`。
fn hits(tunnel: &Tunnel, name: &str) -> bool {
    let query = crate::dns::Query {
        domain: name,
        inbound: None,
        purpose: crate::dns::Purpose::Route,
        qtype: None,
    };
    tunnel.dns().pick_why(&query).unwrap().0.tag == "hit"
}

fn manifest(config: &Inputs, tag: &str) -> cache::Manifest {
    Cache::open(&config.files.as_ref().unwrap().cache)
        .unwrap()
        .manifest(tag, &url(tag))
        .unwrap()
}

fn current_text(config: &Inputs, tag: &str) -> String {
    let cache = Cache::open(&config.files.as_ref().unwrap().cache).unwrap();
    let m = manifest(config, tag);
    String::from_utf8(
        cache
            .read(m.current.as_ref().unwrap(), SOURCE_LIMIT)
            .unwrap()
            .unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn download_is_separate_from_start() {
    let (dir, config) = setup("first", &["a"]);
    // 没下载过：启动（本地准备）不联网，直接报错
    let e = format!("{:#}", start(&config).err().unwrap());
    assert!(e.contains("还没下载") && e.contains("a"), "{e}");
    // 下载失败：逐份报，不 ready，清单记下错误
    let r = update(
        &config,
        &Fake::new(vec![("a", Err(anyhow::anyhow!("连不上")))]),
        false,
    )
    .await;
    assert!(
        !r.ready && r.missing == ["a"] && r.items[0].error.as_deref().unwrap().contains("连不上")
    );
    assert!(manifest(&config, "a").error.unwrap().contains("连不上"));
    // 下载的不是名单
    let r = update(&config, &Fake::new(vec![("a", ok("<html>", None))]), false).await;
    assert!(!r.items[0].ok);
    // 成功：只写成候选，ready；错误清掉
    let r = update(
        &config,
        &Fake::new(vec![("a", ok(LIST, Some("\"v1\"")))]),
        false,
    )
    .await;
    assert!(r.ready && r.items[0].changed, "{r:?}");
    let m = manifest(&config, "a");
    assert!(m.current.is_none() && m.candidate.is_some() && m.error.is_none());
    // 启动时换上
    let tunnel = start(&config).unwrap();
    let m = manifest(&config, "a");
    assert_eq!(m.current.as_ref().unwrap().etag.as_deref(), Some("\"v1\""));
    assert!(m.candidate.is_none());
    assert!(hits(&tunnel, "a.test"));
    // missing 范围：有版本的不再下载
    let r = update(&config, &Fake::new(vec![]), false).await;
    assert!(r.ready && r.items.is_empty());
    // 状态
    let st = status(&config).unwrap();
    assert_eq!(st[0].tag, "a");
    assert_eq!(st[0].url, url("a"));
    assert_eq!(st[0].current.as_ref().unwrap().size, LIST.len() as u64);
    assert!(st[0].candidate.is_none() && st[0].error.is_none() && st[0].due.is_some());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 名单里有永远不会命中的条目（`domain` 写成 URL、IP，`ip-cidr` 整个是 IPv4 映射地址）：下载、启动都照常，
/// 这些条目跳过，不连累整份名单。
#[tokio::test]
async fn unmatchable_entries_do_not_reject_the_list() {
    let (dir, config) = setup("unmatchable", &["a"]);
    let list = "rule-set-version: 1\nentries:\n  domain: [+.a.test, 'a.test:443', '1.1.1.1']\n  ip-cidr: ['::ffff:0:0/96']\n";
    let r = update(&config, &Fake::new(vec![("a", ok(list, None))]), false).await;
    assert!(r.ready && r.items[0].ok && r.items[0].changed, "{r:?}");
    let tunnel = start(&config).unwrap();
    assert!(hits(&tunnel, "x.a.test") && !hits(&tunnel, "b.test"));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn candidates_are_checked_before_promotion() {
    let (dir, config) = setup("promote", &["a"]);
    update(&config, &Fake::new(vec![("a", ok(LIST, None))]), false).await;
    start(&config).unwrap();
    // all：304 只更新时间；内容一样不留候选；新内容成为候选（当前版本不变）
    update(
        &config,
        &Fake::new(vec![("a", Ok(Response::NotModified))]),
        true,
    )
    .await;
    update(&config, &Fake::new(vec![("a", ok(LIST, None))]), true).await;
    assert!(manifest(&config, "a").candidate.is_none());
    let r = update(
        &config,
        &Fake::new(vec![("a", ok(LIST2, Some("\"v2\"")))]),
        true,
    )
    .await;
    assert!(r.ready && r.items[0].changed);
    // 有候选时条件请求按候选的 ETag
    let fake = Fake::new(vec![("a", Ok(Response::NotModified))]);
    update(&config, &fake, true).await;
    assert_eq!(fake.etags.lock().unwrap()[0].as_deref(), Some("\"v2\""));
    // 启动：检查通过，换上
    let tunnel = start(&config).unwrap();
    assert_eq!(current_text(&config, "a"), LIST2);
    assert!(hits(&tunnel, "b.test") && !hits(&tunnel, "a.test"));
    // 新版本只有网段：更新时就报"不会换上"（下次启动照旧用当前版本）；启动时丢掉候选，当前版本不动
    let r = update(&config, &Fake::new(vec![("a", ok(ONLY_IP, None))]), true).await;
    assert!(r.ready && r.rejected == ["a"], "{r:?}");
    start(&config).unwrap();
    assert!(manifest(&config, "a").candidate.is_none());
    assert_eq!(current_text(&config, "a"), LIST2);
    // 当前版本的正文丢了：304 之前就不带条件；收到同样的内容时把正文补回来
    let cache = Cache::open(&config.files.as_ref().unwrap().cache).unwrap();
    let v = manifest(&config, "a").current.unwrap();
    std::fs::remove_file(
        config
            .files
            .as_ref()
            .unwrap()
            .cache
            .join("rule-sets")
            .join(&v.file),
    )
    .unwrap();
    let fake = Fake::new(vec![("a", ok(LIST2, None))]);
    update(&config, &fake, true).await;
    assert_eq!(fake.etags.lock().unwrap()[0], None);
    assert!(cache.intact(&v, SOURCE_LIMIT));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 两份候选各自和对方的当前版本合起来都没超限，但两份候选合起来超过正则上限（64）：只能换上其中一份。
#[tokio::test]
async fn promotion_checks_the_combination_that_is_committed() {
    let (dir, config) = setup("combo", &["a", "b"]);
    update(
        &config,
        &Fake::new(vec![
            ("a", ok(&regexes(20, "a"), None)),
            ("b", ok(&regexes(20, "b"), None)),
        ]),
        false,
    )
    .await;
    start(&config).unwrap();
    update(
        &config,
        &Fake::new(vec![
            ("a", ok(&regexes(40, "A"), None)),
            ("b", ok(&regexes(40, "B"), None)),
        ]),
        true,
    )
    .await;
    let tunnel = start(&config).unwrap();
    assert_eq!(current_text(&config, "a"), regexes(40, "A"));
    assert_eq!(current_text(&config, "b"), regexes(20, "b"));
    // 要启动的就是换上的那组
    assert!(hits(&tunnel, "a30.test"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 必需的那组自己不过，加上一份让条目变少的候选反而能过：必需的 c 20 条；a 从 45 降到 10，b 从 1 涨到 40。
#[tokio::test]
async fn a_shrinking_candidate_can_rescue_the_required_ones() {
    let (dir, config) = setup("shrink", &["a", "b", "c"]);
    update(
        &config,
        &Fake::new(vec![
            ("a", ok(&regexes(45, "a"), None)),
            ("b", ok(&regexes(1, "b"), None)),
            ("c", ok(&regexes(1, "c"), None)),
        ]),
        false,
    )
    .await;
    start(&config).unwrap();
    let tags = ["a".to_string(), "b".to_string()];
    let req = UpdateRequest {
        tags: Some(&tags),
        all: true,
        hosted: false,
        verify: true,
        cancel: Default::default(),
    };
    let fake = Fake::new(vec![
        ("a", ok(&regexes(10, "A"), None)),
        ("b", ok(&regexes(40, "B"), None)),
    ]);
    update_with(&config, &Dialer::default(), req, &fake)
        .await
        .unwrap();
    // c 的当前版本没了，重新下载到 20 条（必需）
    let cache = Cache::open(&config.files.as_ref().unwrap().cache).unwrap();
    let mut c = manifest(&config, "c");
    c.current = None;
    cache.commit(&c).unwrap();
    update(
        &config,
        &Fake::new(vec![("c", ok(&regexes(20, "C"), None))]),
        false,
    )
    .await;
    let tunnel = start(&config).unwrap();
    assert_eq!(current_text(&config, "a"), regexes(10, "A"));
    assert_eq!(current_text(&config, "b"), regexes(1, "b"));
    assert_eq!(current_text(&config, "c"), regexes(20, "C"));
    // 回退时逐个试过几个组合，要启动的是最后选中的那组
    assert!(hits(&tunnel, "a5.test") && !hits(&tunnel, "a30.test"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 坏的候选（a 只有网段，DNS 规则引用它）：不挡住 b 的下载；启动时丢掉，之后重新下载。
#[tokio::test]
async fn bad_candidates_do_not_block_and_are_redownloaded() {
    let (dir, config) = setup("blocked", &["a", "b"]);
    let r = update(
        &config,
        &Fake::new(vec![
            ("a", ok(ONLY_IP, None)),
            ("b", Err(anyhow::anyhow!("超时"))),
        ]),
        false,
    )
    .await;
    assert_eq!(r.missing, ["b"]);
    // b 照样去下载（临时对象里 a 是待下载，不读它的坏候选）
    let fake = Fake::new(vec![("b", ok(LIST2, None))]);
    let r = update(&config, &fake, false).await;
    assert!(fake.replies.lock().unwrap().is_empty(), "b 被下载了");
    // 没有能启动的组合：更新时就丢掉没有当前版本的候选（CLI 在启动前就退出，等不到启动时清理），又算缺了
    assert!(!r.ready && r.check_error.is_some(), "{r:?}");
    assert!(r.missing.contains(&"a".to_string()), "{r:?}");
    assert!(manifest(&config, "a").candidate.is_none());
    assert!(format!("{:#}", start(&config).err().unwrap()).contains("还没下载"));
    // 上游改好了：重新下载两份，能启动
    let r = update(
        &config,
        &Fake::new(vec![("a", ok(LIST, None)), ("b", ok(LIST2, None))]),
        false,
    )
    .await;
    assert!(r.ready, "{r:?}");
    assert!(hits(&start(&config).unwrap(), "a.test"));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 条件请求发出后正文被清掉了：304 不能当成"别人更新了"，要报错（下次不带条件重下）。
#[tokio::test]
async fn a_vanished_base_is_not_mistaken_for_a_newer_version() {
    let (dir, config) = setup("vanished", &["a"]);
    update(
        &config,
        &Fake::new(vec![("a", ok(LIST, Some("\"v1\"")))]),
        false,
    )
    .await;
    start(&config).unwrap();
    let cache_dir = config.files.as_ref().unwrap().cache.clone();
    let file = manifest(&config, "a").current.unwrap().file;
    let mut fake = Fake::new(vec![("a", Ok(Response::NotModified))]);
    fake.hook = Some(Box::new(move || {
        std::fs::remove_file(cache_dir.join("rule-sets").join(&file)).unwrap();
    }));
    let r = update(&config, &fake, true).await;
    assert!(
        !r.items[0].ok && r.items[0].error.as_deref().unwrap().contains("重新下载"),
        "{r:?}"
    );
    // 再更新：没有可用的版本了，不带条件
    let fake = Fake::new(vec![("a", ok(LIST, Some("\"v1\"")))]);
    let r = update(&config, &fake, true).await;
    assert_eq!(fake.etags.lock().unwrap()[0], None);
    assert!(r.ready, "{r:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 下载期间别的进程发布了新版本：这次的结果作废（不盖掉别人的），也不记失败（codex 审查的场景）。
#[tokio::test]
async fn results_against_an_outdated_base_are_discarded() {
    let (dir, config) = setup("stale", &["a"]);
    update(&config, &Fake::new(vec![("a", ok(LIST, None))]), false).await;
    start(&config).unwrap();
    let cache_dir = config.files.as_ref().unwrap().cache.clone();
    let other = move || {
        // 另一个进程这时写进了一个候选
        let cache = Cache::open(&cache_dir).unwrap();
        let mut m = cache.manifest("a", &url("a")).unwrap();
        let mut v = cache.write_body("a", &url("a"), LIST2.as_bytes()).unwrap();
        v.etag = Some("\"other\"".into());
        m.candidate = Some(v);
        cache.commit(&m).unwrap();
    };
    let mut fake = Fake::new(vec![("a", ok(&regexes(3, "x"), Some("\"mine\"")))]);
    fake.hook = Some(Box::new(other));
    let r = update(&config, &fake, true).await;
    assert!(r.items[0].ok && !r.items[0].changed, "{r:?}");
    let m = manifest(&config, "a");
    assert_eq!(m.candidate.unwrap().etag.as_deref(), Some("\"other\""));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 读写缓存、检查原文都在阻塞线程上做：单线程的运行时上，下载一份名单的同时别的任务照常跑。
/// 假的下载、锁都是立刻就绪的，这些工作要是在运行时的线程上做，整个 `fetch_one` 一次都不让出。
#[tokio::test]
async fn heavy_work_leaves_the_runtime_free() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let (dir, config) = setup("blocking", &["a"]);
    let mut text = String::from("rule-set-version: 1\nentries:\n  domain:\n");
    for i in 0..20_000 {
        text.push_str(&format!("    - +.host{i}.example.com\n"));
    }
    let pending = Overrides::from([("a".to_string(), Override::Pending)]);
    let temp = build_with(&config, &Dialer::default(), false, &pending).unwrap();
    let cache = Cache::open(&config.files.as_ref().unwrap().cache).unwrap();
    let fake = Fake::new(vec![("a", ok(&text, None))]);
    let (budget, lock) = (
        BodyBudget::new(SOURCE_LIMIT),
        lock_path(config.files.as_ref().unwrap()),
    );
    let ctx = FetchCtx {
        dns: temp.dns(),
        cache: &cache,
        lock: &lock,
        fetcher: &fake,
        budget: &budget,
        cancel: &Default::default(),
    };
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticker = tokio::spawn({
        let ticks = ticks.clone();
        async move {
            loop {
                ticks.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        }
    });
    let item = fetch_one(&temp.remote_sets()[0], &ctx, true).await;
    ticker.abort();
    assert!(item.ok && item.changed, "{item:?}");
    assert!(
        ticks.load(Ordering::Relaxed) > 0,
        "同一个运行时上的任务被卡住了"
    );
    assert!(manifest(&config, "a").candidate.is_some());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn urls() {
    let u = RemoteUrl::parse("https://assets.oxio.uno/rules/geo/geosite/scepter/tiktok@!cn.yaml")
        .unwrap();
    assert_eq!((u.host.as_str(), u.port), ("assets.oxio.uno", 443));
    assert_eq!(u.path, "/rules/geo/geosite/scepter/tiktok@!cn.yaml");
    let u = RemoteUrl::parse("https://a.example:8443?token=x").unwrap();
    assert_eq!((u.port, u.path.as_str()), (8443, "/?token=x"));
    assert_eq!(u.display(), "https://a.example:8443/");
    let u = RemoteUrl::parse("https://[2001:db8::1]/x").unwrap();
    assert_eq!(u.host_header(), "[2001:db8::1]");
    for bad in [
        "http://a.example/x",
        "https://user:pw@a.example/x",
        "https://a.example/x#y",
        "https://a.example:0/x",
        "https://a.example:99999/x",
        "https:///x",
        "https://a b/x",
        "https://[::1/x",
    ] {
        assert!(RemoteUrl::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn intervals_and_backoff() {
    assert_eq!(check_interval(None).unwrap(), DEFAULT_INTERVAL);
    assert!(check_interval(Some(Duration::from_secs(59 * 60))).is_err());
    let hour = Duration::from_secs(3600);
    let b1 = backoff(1, DEFAULT_INTERVAL);
    assert!(
        b1 >= Duration::from_secs(54) && b1 <= Duration::from_secs(66),
        "{b1:?}"
    );
    let b20 = backoff(20, DEFAULT_INTERVAL);
    assert!(b20 <= hour, "{b20:?}");
    assert!(backoff(20, hour) <= hour);
    assert!(backoff(30, DEFAULT_INTERVAL) <= hour);
}
