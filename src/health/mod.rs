//! 分组的健康检查：测试条件、健康表、HTTP 测试和调度器。见 docs/design/groups.md 第 6 节。
//!
//! 健康表只记原始结果（每个节点在每种测试条件下最近一次怎么样），"通不通""要不要换"
//! 由各分组按自己的设置判断（outbound/group.rs）。

mod probe;
mod scheduler;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::sync::Notify;
use tokio::time::Instant;

pub use probe::probe;
pub use scheduler::run;

/// 手动测试的完成通知：正好调一次。`true` = 测完了（整组的，选择已经按新结果重新算过）；没调就被丢掉（调度器停了）
/// 时调 `false`（中断）。见 docs/design/groups.md 6.3「手动」。
pub(crate) struct Done(Option<Box<dyn FnOnce(bool) + Send>>);

impl Done {
    pub(crate) fn finish(mut self, ok: bool) {
        if let Some(f) = self.0.take() {
            f(ok);
        }
    }
}

impl Drop for Done {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f(false);
        }
    }
}

use crate::outbound::Node;

/// 结果超过分组 `interval` 的这么多倍没更新，就当作没测过。
const STALE_INTERVALS: u32 = 3;
/// 正常流量拨同一个节点失败，同一个测试条件最多多久触发一次测试。
const PASSIVE_COOLDOWN: Duration = Duration::from_secs(30);

/// 测试条件。条件相同的分组共用健康表里的结果；`timeout` 也算在内：
/// 同一个节点 3 秒才回，对 `timeout: 1s` 是失败，对 `timeout: 5s` 是成功。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Condition {
    pub url: TestUrl,
    pub expect: u16,
    pub timeout: Duration,
}

impl Condition {
    /// 分组配置里不写时的默认值，selector 手动测试也用它。
    pub fn default_for_manual() -> Self {
        Condition {
            url: TestUrl::parse(&crate::config::default_test_url()).expect("默认地址合法"),
            expect: crate::config::default_expect(),
            timeout: crate::config::default_test_timeout(),
        }
    }
}

/// `http(s)://host[:port][/path]`。https 时在节点给的流上再做一次 TLS（内置根证书）。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TestUrl {
    /// 是 https。和主机、端口一起决定是不是同一个测试：同一个端口上的 http 和 https 结果不同。
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// 以 `/` 开头，含查询串。
    pub path: String,
}

impl TestUrl {
    pub fn parse(url: &str) -> anyhow::Result<Self> {
        let (https, rest) = if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else {
            bail!("测试地址要以 http:// 或 https:// 开头");
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
            Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
            None => (rest, "/".to_string()),
        };
        if authority.contains('@') {
            bail!("测试地址不能带用户名密码");
        }
        if path.contains(|c: char| c.is_ascii_control() || c == ' ') || path.contains('#') {
            bail!("测试地址的路径里不能有空格、控制字符或 #");
        }
        // [v6]:port、[v6]、host:port、host
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (ip, after) = v6.split_once(']').context("IPv6 地址少了 ]")?;
            let port = match after {
                "" => None,
                p => Some(p.strip_prefix(':').context("] 后面只能是 :端口")?),
            };
            (ip, port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        let port = match port {
            None if https => 443,
            None => 80,
            Some(p) => p.parse().ok().filter(|&p| p != 0).context("端口不合法")?,
        };
        if host.is_empty() {
            bail!("测试地址缺少主机名");
        }
        // 主机名原样写进 Host 头，只允许域名和 IP 里会有的字符
        if authority.starts_with('[') {
            host.parse::<Ipv6Addr>()
                .with_context(|| format!("`{host}` 不是 IPv6 地址"))?;
        } else if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
        {
            bail!("主机名 `{host}` 里有不允许的字符（IPv6 地址要加方括号）");
        }
        Ok(TestUrl {
            https,
            host: host.to_string(),
            port,
            path,
        })
    }
}

impl TestUrl {
    /// 这个 scheme 的默认端口。
    pub fn default_port(&self) -> u16 {
        if self.https { 443 } else { 80 }
    }
}

impl fmt::Display for TestUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        if self.host.contains(':') {
            write!(f, "{scheme}://[{}]:{}{}", self.host, self.port, self.path)
        } else {
            write!(f, "{scheme}://{}:{}{}", self.host, self.port, self.path)
        }
    }
}

/// 一次测试为什么失败。分开记，面板能看出原因。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failure {
    /// 经过节点连不到测试地址（含代理握手失败）。
    Dial(String),
    Timeout,
    /// 状态码不是期望的（比如被认证页劫持成 200 / 302）。
    Status(u16),
    /// 对方回的不是 HTTP，或者状态行太长、连接中途断了。
    Protocol(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Dial(e) => write!(f, "连接失败: {e}"),
            Failure::Timeout => f.write_str("超时"),
            Failure::Status(code) => write!(f, "状态码 {code}"),
            Failure::Protocol(e) => write!(f, "响应不对: {e}"),
        }
    }
}

/// 健康表的一项：一个节点在一种测试条件下最近的结果。
#[derive(Clone, Debug)]
pub struct Record {
    /// 延迟，或者失败原因。
    pub result: Result<Duration, Failure>,
    pub at: Instant,
    /// 最近两次连续成功的时间，新的在前。失败时清空。fallback 用它判断"连续成功两次"。
    pub successes: [Option<Instant>; 2],
}

/// 一个成员在某个分组看来的状态（docs/design/groups.md 第 4 节）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// 有没过期的成功结果。
    Up(Duration),
    /// 有没过期的失败结果。
    Down,
    /// 没测过，或者结果过期了。
    Unknown,
}

impl Record {
    fn fresh(at: Instant, interval: Duration, now: Instant) -> bool {
        now.saturating_duration_since(at) <= interval * STALE_INTERVALS
    }

    /// 按用结果的分组的 `interval` 判断。
    pub fn state(&self, interval: Duration, now: Instant) -> State {
        if !Self::fresh(self.at, interval, now) {
            return State::Unknown;
        }
        match self.result {
            Ok(delay) => State::Up(delay),
            Err(_) => State::Down,
        }
    }

    /// 最近两次都成功，而且都没过期。
    pub fn recovered(&self, interval: Duration, now: Instant) -> bool {
        self.successes
            .iter()
            .all(|t| t.is_some_and(|t| Self::fresh(t, interval, now)))
    }
}

/// 健康表，全实例一张，所有分组共用。key 是（测试条件，节点 tag）。
#[derive(Default)]
pub struct Health {
    records: Mutex<HashMap<Condition, HashMap<String, Record>>>,
}

impl Health {
    /// 完整的一项（含失败原因的文字），面板用。选路用 [`state`](Self::state)，不复制字符串。
    pub fn get(&self, condition: &Condition, node: &str) -> Option<Record> {
        self.with(condition, node, Clone::clone)
    }

    /// `node` 在用 `interval` 的分组看来的状态。
    pub fn state(
        &self,
        condition: &Condition,
        node: &str,
        interval: Duration,
        now: Instant,
    ) -> State {
        self.with(condition, node, |r| r.state(interval, now))
            .unwrap_or(State::Unknown)
    }

    /// 见 [`Record::recovered`]。
    pub fn recovered(
        &self,
        condition: &Condition,
        node: &str,
        interval: Duration,
        now: Instant,
    ) -> bool {
        self.with(condition, node, |r| r.recovered(interval, now))
            .unwrap_or(false)
    }

    fn with<T>(
        &self,
        condition: &Condition,
        node: &str,
        f: impl FnOnce(&Record) -> T,
    ) -> Option<T> {
        let records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        records.get(condition)?.get(node).map(f)
    }

    pub fn record(
        &self,
        condition: &Condition,
        node: &str,
        result: Result<Duration, Failure>,
        now: Instant,
    ) {
        let mut records = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let by_node = records.entry(condition.clone()).or_default();
        let successes = match (&result, by_node.get(node)) {
            (Err(_), _) => [None, None],
            (Ok(_), Some(old)) => [Some(now), old.successes[0]],
            (Ok(_), None) => [Some(now), None],
        };
        by_node.insert(
            node.to_string(),
            Record {
                result,
                at: now,
                successes,
            },
        );
    }

    /// 只留下还在配置里的节点和条件（以后热更新时用；现在一份 Tunnel 用到底）。
    #[cfg(test)]
    fn len(&self) -> usize {
        let records = self.records.lock().unwrap();
        records.values().map(HashMap::len).sum()
    }
}

/// 一次测试：哪个节点、什么条件。条件相同的分组共用结果。
#[derive(Clone)]
pub struct Key {
    pub node: Arc<Node>,
    pub condition: Arc<Condition>,
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.node.tag == other.node.tag && self.condition == other.condition
    }
}

impl Eq for Key {}

impl Hash for Key {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.node.tag.hash(state);
        self.condition.hash(state);
    }
}

/// 分组和调度器之间共用的东西：健康表，和"要测什么"的请求。
/// 分组（`pick`、手动测试、切换）只登记请求、叫醒调度器，不等测试。
pub struct Checker {
    pub health: Health,
    /// 计时起点：分组记最近一次 `pick` 的时间时，存的是相对它的毫秒数。
    base: Instant,
    notify: Notify,
    requests: Mutex<Requests>,
    /// 被动测试每个（节点 tag，条件）上次被受理的时间。只记 tag，不拿着节点：这里的记录一直留着，而节点可能
    /// 拿着分组（WireGuard 定下的 detour 路径），分组又拿着这个 `Checker`，成了环就释放不掉。
    passive_at: Mutex<HashMap<Arc<Condition>, HashMap<String, Instant>>>,
    /// 调度器在运行（`Instance` 启动之后、停止之前）。`build` 不起任务，预检时它不在运行。
    /// 只在持 `requests` 锁时改：受理手动测试和调度器停止互斥（见 [`probe`](Self::probe)）。
    running: AtomicBool,
}

/// 手动测试测什么：整个分组，或者它的一个直接成员。都是下标（`Tunnel::groups`、`Group::members`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub group: usize,
    /// None 是测一轮所有成员。
    pub member: Option<usize>,
}

/// 等调度器处理的请求。分组、测试是去重的集合，大小不超过配置里的分组数、节点数 × 条件数；
/// `manual` 按受理的手动测试次数增长，调度器每次醒来都取走。
#[derive(Default)]
pub(crate) struct Requests {
    /// 要立即测一轮的分组（在 `Tunnel::groups` 里的下标）：空闲后又被用到。
    pub groups: BTreeSet<usize>,
    /// 正常流量拨节点失败了，按经过的自动分组的条件测它一次。
    pub passive: HashSet<Key>,
    /// 选择变了（用户切换了 selector），自动分组要重新算。
    pub recompute: bool,
    /// 手动测试，和它的完成通知。
    pub manual: Vec<(Target, Done)>,
}

impl Default for Checker {
    fn default() -> Self {
        Checker {
            health: Health::default(),
            base: Instant::now(),
            notify: Notify::new(),
            requests: Mutex::default(),
            passive_at: Mutex::default(),
            running: AtomicBool::new(false),
        }
    }
}

impl Checker {
    /// 现在，相对 `base` 的毫秒数，至少是 1（0 留给"从没有"）。
    pub fn now_ms(&self) -> u64 {
        let ms = Instant::now()
            .saturating_duration_since(self.base)
            .as_millis();
        u64::try_from(ms).unwrap_or(u64::MAX).max(1)
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub(crate) fn request(&self, f: impl FnOnce(&mut Requests)) {
        f(&mut self.lock_requests());
        self.notify.notify_one();
    }

    /// 正常流量拨 `key.node` 失败。同一个（节点，条件）[`PASSIVE_COOLDOWN`] 内只受理一次，
    /// 在这里就限频，不让请求在队列里堆积。
    /// 调度器不在运行时不受理：没人来取，请求里的节点会一直留着。
    pub(crate) fn passive(&self, key: Key) {
        if !self.is_running() {
            return;
        }
        let now = Instant::now();
        {
            let mut at = self.passive_at.lock().unwrap_or_else(|e| e.into_inner());
            let at = at.entry(key.condition.clone()).or_default();
            if at
                .get(&key.node.tag)
                .is_some_and(|t| now.saturating_duration_since(*t) < PASSIVE_COOLDOWN)
            {
                return;
            }
            at.insert(key.node.tag.clone(), now);
        }
        tracing::debug!("拨 {} 失败，测试它", key.node.tag);
        // 上面看过之后调度器可能刚停：在锁里再看一次，和 stop 互斥，停了之后队列里不会再有东西
        let mut requests = self.lock_requests();
        if self.is_running() {
            requests.passive.insert(key);
            drop(requests);
            self.notify.notify_one();
        }
    }

    /// 手动测 `target`，测完调 `done`。调度器不在运行时不受理，返回 false，`done` 一次也不调。
    /// 检查和登记在同一把锁里：调度器停止时也持这把锁关掉入口、取走剩下的通知（[`stop`](Self::stop)），
    /// 受理了的就一定有人通知。
    pub(crate) fn probe(&self, target: Target, done: Box<dyn FnOnce(bool) + Send>) -> bool {
        let mut requests = self.lock_requests();
        if !self.is_running() {
            return false;
        }
        requests.manual.push((target, Done(Some(done))));
        drop(requests);
        self.notify.notify_one();
        true
    }

    /// 调度器开始运行。
    fn start(&self) {
        let _requests = self.lock_requests();
        self.running.store(true, Ordering::Relaxed);
    }

    /// 调度器停了：不再受理手动测试，还没取走的请求丢掉，其中手动测试的通知中断（解锁后才调）。
    fn stop(&self) {
        let requests = {
            let mut requests = self.lock_requests();
            self.running.store(false, Ordering::Relaxed);
            std::mem::take(&mut *requests)
        };
        drop(requests);
    }

    fn take_requests(&self) -> Requests {
        std::mem::take(&mut self.lock_requests())
    }

    fn lock_requests(&self) -> std::sync::MutexGuard<'_, Requests> {
        self.requests.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 被动检查的记录不拿着节点：节点可能经 WireGuard 定下的 detour 路径拿着分组，分组又拿着健康表，
    /// 成环的话实例停止后一整份配置都释放不掉。
    #[test]
    fn passive_records_do_not_hold_nodes() {
        use crate::outbound::wireguard::fake;
        let endpoint = fake::endpoint("127.0.0.1:9".parse().unwrap());
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
{endpoint}    detour: inner
outbounds: [{{ tag: direct, type: direct }}]
groups:
  - {{ tag: inner, type: selector, members: [direct] }}
  - {{ tag: outer, type: url-test, members: [wg] }}
route: {{ final: outer }}"
        );
        let config = crate::config::Config::parse(&text).unwrap();
        let tunnel = crate::build::build(&config, &Default::default()).unwrap();
        let checker = tunnel.checker().clone();
        let outer = tunnel.groups().iter().find(|g| g.tag() == "outer").unwrap();
        let picked = crate::outbound::Outbound::Group(outer.clone())
            .pick()
            .unwrap();
        assert!(picked.via.is_some(), "detour 路径定下了，端点拿着 inner");
        let key = || Key {
            node: picked.node.clone(),
            condition: outer.condition().clone(),
        };
        checker.start();
        checker.passive(key());
        assert_eq!(checker.take_requests().passive.len(), 1);
        checker.passive(key());
        assert!(
            checker.take_requests().passive.is_empty(),
            "冷却期内不再受理"
        );
        // 冷却按（节点，条件）分：换个条件照样受理，下面停了之后也不是被冷却挡住的
        let other = |status| Key {
            node: picked.node.clone(),
            condition: Arc::new(Condition {
                expect: status,
                ..Condition::default_for_manual()
            }),
        };
        checker.passive(other(201));
        assert_eq!(checker.lock_requests().passive.len(), 1);
        checker.stop();
        assert!(
            checker.lock_requests().passive.is_empty(),
            "停的时候丢掉剩下的"
        );
        checker.passive(other(202));
        assert!(checker.lock_requests().passive.is_empty(), "停了就不再受理");

        let node = Arc::downgrade(&picked.node);
        let checker = {
            let weak = Arc::downgrade(&checker);
            drop(checker);
            weak
        };
        drop(picked);
        drop(tunnel);
        assert!(node.upgrade().is_none(), "节点释放了");
        assert!(checker.upgrade().is_none(), "健康表释放了");
    }

    /// 受理和停止并发：不管怎么交错，停了之后队列里都不留东西。
    #[test]
    fn passive_races_with_stop() {
        let config = crate::config::Config::parse(
            "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
groups: [{ tag: g, type: selector, members: [direct] }]
route: { final: g }",
        )
        .unwrap();
        let tunnel = crate::build::build(&config, &Default::default()).unwrap();
        let node = tunnel.groups()[0].members()[0].peek_node();
        for round in 0..2000 {
            let checker = Checker::default();
            checker.start();
            let key = Key {
                node: node.clone(),
                condition: Arc::new(Condition::default_for_manual()),
            };
            let barrier = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    barrier.wait();
                    checker.passive(key);
                });
                barrier.wait();
                checker.stop();
            });
            assert!(checker.lock_requests().passive.is_empty(), "第 {round} 轮");
        }
    }

    #[test]
    fn test_url() {
        let url = |s: &str| TestUrl::parse(s).map(|u| (u.host, u.port, u.path));
        assert_eq!(
            url("https://www.gstatic.com/generate_204").unwrap(),
            ("www.gstatic.com".into(), 443, "/generate_204".into())
        );
        assert!(TestUrl::parse("https://a/").unwrap().https);
        assert!(!TestUrl::parse("http://a/").unwrap().https);
        // 同一主机端口的 http 和 https 是两个测试
        assert_ne!(
            TestUrl::parse("http://a:443/").unwrap(),
            TestUrl::parse("https://a/").unwrap()
        );
        assert_eq!(
            url("http://www.gstatic.com/generate_204").unwrap(),
            ("www.gstatic.com".into(), 80, "/generate_204".into())
        );
        assert_eq!(
            url("http://1.1.1.1:8080").unwrap(),
            ("1.1.1.1".into(), 8080, "/".into())
        );
        assert_eq!(
            url("http://[::1]:81/a?b=c").unwrap(),
            ("::1".into(), 81, "/a?b=c".into())
        );
        assert_eq!(
            url("http://example.com?x").unwrap(),
            ("example.com".into(), 80, "/?x".into())
        );
        for bad in [
            "ftp://x",
            "http://",
            "http://:80/",
            "http://a:0/",
            "http://a:x/",
            "http://u:p@a/",
            "http://a/ b",
            "http://a/\r\nX: y",
            "http://[::1/",
            "http://[nothex]/",
            "http://::1/",
            "http://a b/",
            "http://a\r\nX:y/",
            "http://a\u{0}/",
            "http://ä.com/",
        ] {
            assert!(TestUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn records() {
        let health = Health::default();
        let cond = Condition::default_for_manual();
        let t0 = Instant::now();
        let interval = Duration::from_secs(60);
        let ok = |ms| Ok(Duration::from_millis(ms));

        assert!(health.get(&cond, "a").is_none());
        health.record(&cond, "a", ok(100), t0);
        let r = health.get(&cond, "a").unwrap();
        assert_eq!(r.state(interval, t0), State::Up(Duration::from_millis(100)));
        assert!(!r.recovered(interval, t0), "只成功了一次");
        // 过期：超过 3 个 interval
        assert_eq!(r.state(interval, t0 + interval * 4), State::Unknown);

        health.record(&cond, "a", ok(90), t0 + interval);
        let r = health.get(&cond, "a").unwrap();
        assert!(r.recovered(interval, t0 + interval));
        // 第一次成功过期了，不能和第二次凑成两次
        assert!(!r.recovered(interval, t0 + interval * 3 + Duration::from_secs(1)));

        health.record(&cond, "a", Err(Failure::Timeout), t0 + interval * 2);
        let r = health.get(&cond, "a").unwrap();
        assert_eq!(r.state(interval, t0 + interval * 2), State::Down);
        assert_eq!(r.successes, [None, None], "失败清空连续成功");

        // 条件不同（这里是 timeout）分开记
        let short = Condition {
            timeout: Duration::from_secs(1),
            ..cond.clone()
        };
        assert!(health.get(&short, "a").is_none());
        health.record(&short, "a", ok(10), t0);
        assert_eq!(health.len(), 2);
    }
}
