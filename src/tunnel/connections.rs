//! 连接表：每条 TCP 连接、每个 UDP flow 一条记录，活跃的和最近关闭的。设计见 docs/design/connections.md。
//!
//! 转发路径只碰 [`Entry`] 里的原子计数和关闭标志，不查表；表锁只在登记、更新路由信息、结束和读取时拿，
//! 锁内不等待、不唤醒任务以外的事。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

use super::history::{History, Window};
use crate::session::{Address, Metadata, Network};

/// 最近关闭的默认留多少条（测试、没给名额时用；运行时按 `limits` 的 `connection_history`）。
const HISTORY: usize = 256;
/// 关闭记录的错误文本最长多少字节。
const ERROR_LIMIT: usize = 256;
/// 路由时解析的地址最多记几个。
const RESOLVED_LIMIT: usize = 8;

/// 一次运行的连接表，归 `Tunnel` 所有。
pub struct Connections {
    /// 表建好（这次运行开始）的时间。读数带着距它多久（[`uptime_ms`](Self::uptime_ms)），宿主按它算速度。
    born: Instant,
    /// 最近关闭的留多少条。
    history_limit: usize,
    state: Mutex<State>,
    /// 内核在停止：之后结束的连接记成 `stopped`（宿主关闭的除外）。
    stopping: AtomicBool,
    /// 这次运行一共传了多少字节（客户端这一侧，口径同每条连接），包括已经关闭的连接，
    /// 和不属于哪条连接的流量（共用通道的 UDP 回包、TUN 的 system-dns）。宿主拿它算总速度、画流量图。
    total: Totals,
    /// 和 `total` 同一个口径的按秒流水账，画流量图用（离开页面、App 在后台期间也连续）。
    history: History,
}

impl Default for Connections {
    fn default() -> Self {
        Connections::new(HISTORY)
    }
}

impl Connections {
    /// `history`：最近关闭的留多少条。读得慢的宿主落后超过这么多条关闭记录就有缺口（`gap`）。
    pub fn new(history: usize) -> Self {
        Connections {
            born: Instant::now(),
            history_limit: history.max(1),
            state: Mutex::default(),
            stopping: AtomicBool::default(),
            total: Totals::default(),
            history: History::default(),
        }
    }

    /// 一张同样上限的空表（这次运行从现在算起，见 `Tunnel::begin`）。
    pub fn fresh(&self) -> Self {
        Connections::new(self.history_limit)
    }
}

#[derive(Default)]
struct Totals {
    upload: AtomicU64,
    download: AtomicU64,
}

#[derive(Default)]
struct State {
    /// 打开、更新、关闭共用的序号，最后一个发出的（见 docs/design/connections.md 第 4 节）。
    seq: u64,
    active: HashMap<u64, Row>,
    /// 活跃记录按 `rev` 排的索引（`rev → id`）：读一页只走 `since` 之后的那几条，不扫整张表
    /// （桌面上 UDP flow 默认不限量）。和 `active` 一起改。
    revs: BTreeMap<u64, u64>,
    /// 按关闭的先后。
    closed: VecDeque<Closed>,
    /// 最后一个被挤出 `closed` 的关闭序号。
    evicted: u64,
}

/// 一条活跃的记录。
struct Row {
    /// 最后一次打开或更新的序号。
    rev: u64,
    entry: Arc<Entry>,
    info: Info,
}

struct Closed {
    seq: u64,
    entry: Arc<Entry>,
    info: Info,
    /// 关账时的计数，之后不再变（docs/design/connections.md 第 3 节）。
    traffic: Traffic,
    end: u64,
    reason: Reason,
    error: Option<String>,
}

/// 转发路径和记录共用的部分：不变的身份、计数、关闭请求。
pub struct Entry {
    id: u64,
    network: Network,
    inbound: Arc<str>,
    source: SocketAddr,
    destination: Address,
    echo_id: Option<u16>,
    start: u64,
    upload: AtomicU64,
    download: AtomicU64,
    close: AtomicBool,
    /// owner 等关闭请求的地方：TCP 每条连接一个，UDP 一个映射共用一个。
    wake: Arc<Notify>,
}

/// 路由之后才知道、可能更新的信息。只在表锁里改。
#[derive(Clone, Default)]
struct Info {
    active: bool,
    route: Option<Route>,
    /// 下行能不能按这条记录算：共用通道的 UDP flow 不能。
    download_known: bool,
}

/// 路由的结果，见 [`Tunnel::route`](super::Tunnel::route)。
#[derive(Clone)]
pub struct Route {
    /// 目标是 IP 时反查到、嗅出的域名，和它是怎么来的。
    pub domain: Option<(Arc<str>, DomainSource)>,
    /// 规则改写后的目标（没改写是 None）。
    pub override_dst: Option<Address>,
    /// 路由时解析的地址和回答的服务器。
    pub resolved: Option<(Vec<IpAddr>, String)>,
    pub rule: Arc<str>,
    /// 分组从外到内，最后是节点；劫持的 DNS 是 `hijack-dns`，拒绝是 `reject` / `reject(drop)`；路由失败是空的。
    pub chain: Vec<String>,
    /// 节点经过的 detour 路径，每一跳写成 `分组/…/节点`，从近到远（`A.detour=B`、`B.detour=C` 时是 `[B, C]`，
    /// 本机先连 C）。没有 detour 是空的。见 docs/design/layers.md 3.1。
    pub via: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DomainSource {
    /// fake-ip 换回的域名，替换了目标。
    FakeIp,
    /// real-ip 反查的提示，只给规则用。
    Hint,
    /// 从首包嗅出的提示（docs/design/sniff.md），只给规则用：TLS 的 SNI、HTTP 的 Host、QUIC 的 SNI。
    Tls,
    Http,
    Quic,
}

impl DomainSource {
    /// 日志里的写法，和连接表里的一样。
    pub fn name(self) -> &'static str {
        match self {
            DomainSource::FakeIp => "fake-ip",
            DomainSource::Hint => "hint",
            DomainSource::Tls => "tls",
            DomainSource::Http => "http",
            DomainSource::Quic => "quic",
        }
    }

    pub fn sniffed(protocol: crate::sniff::Protocol) -> Self {
        match protocol {
            crate::sniff::Protocol::Tls => DomainSource::Tls,
            crate::sniff::Protocol::Http => DomainSource::Http,
            crate::sniff::Protocol::Quic => DomainSource::Quic,
        }
    }
}

/// 连接为什么结束。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reason {
    Done,
    Error,
    /// 被宿主关闭。
    Closed,
    /// 空闲结束：UDP flow 空闲删掉了；TCP 半关闭以后两个方向都太久没有数据（tunnel/relay.rs 的 `HALF_CLOSE_IDLE`）。
    Idle,
    NetworkChanged,
    /// 重载了配置：只留给已经在转发的 TCP，见 [`Live`](super::Live)。
    Reloaded,
    Stopped,
    /// 被规则拒绝（docs/design/reject.md）。
    Rejected,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl Connections {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 登记一条连接。`wake` 是 owner 等关闭请求的地方。返回的登记由 owner 持有，drop 时结束。
    pub fn open(self: &Arc<Self>, meta: &Metadata, wake: Arc<Notify>) -> Registration {
        let mut state = self.lock();
        state.seq += 1;
        let id = state.seq;
        let entry = Arc::new(Entry {
            id,
            network: meta.network,
            inbound: meta.inbound.clone(),
            source: meta.source,
            destination: meta.dst.clone(),
            echo_id: meta.echo_id,
            start: now_ms(),
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
            close: AtomicBool::new(false),
            wake,
        });
        // UDP 的下行要等路由完、知道用哪种通道才知道算不算得了（见 Handle::established）
        let info = Info {
            // ping 的回复只属于这个 flow，算得了
            download_known: matches!(meta.network, Network::Tcp | Network::Icmp),
            ..Default::default()
        };
        state.active.insert(
            id,
            Row {
                rev: id,
                entry: entry.clone(),
                info,
            },
        );
        state.revs.insert(id, id);
        Registration {
            handle: Handle {
                entry,
                table: self.clone(),
            },
            reason: Reason::Done,
            error: None,
            epoch: 0,
        }
    }

    /// 改一条活跃记录的信息，发一个新序号。已经结束的不管。
    fn update(&self, id: u64, f: impl FnOnce(&mut Info)) {
        let mut state = self.lock();
        let state = &mut *state;
        let seq = state.seq + 1;
        if let Some(row) = state.active.get_mut(&id) {
            f(&mut row.info);
            state.revs.remove(&row.rev);
            state.revs.insert(seq, id);
            row.rev = seq;
            state.seq = seq;
        }
    }

    fn finish(&self, entry: &Arc<Entry>, reason: Reason, error: Option<String>) {
        let mut state = self.lock();
        // 宿主的关闭请求在表锁里受理（`close` 返回 true），这里也在锁里看：受理了的关闭优先，
        // 不会因为和自然结束（EOF、drop 等到上限）同时发生而记成别的原因
        let reason = if entry.close.load(Ordering::Relaxed) {
            Reason::Closed
        } else {
            reason
        };
        // 停止期间结束的连接都是被停止打断的（出错多半也是因为它），宿主关闭的除外
        let stopping = self.stopping.load(Ordering::Relaxed);
        let (reason, error) = match reason {
            Reason::Closed => (reason, None),
            _ if stopping => (Reason::Stopped, None),
            _ => (reason, error),
        };
        let Some(row) = state.active.remove(&entry.id) else {
            return;
        };
        state.revs.remove(&row.rev);
        state.seq += 1;
        let seq = state.seq;
        state.closed.push_back(Closed {
            seq,
            traffic: row.entry.traffic(&row.info),
            entry: row.entry,
            info: row.info,
            end: now_ms(),
            reason,
            error,
        });
        if state.closed.len() > self.history_limit {
            let old = state.closed.pop_front().expect("不会是空的");
            state.evicted = old.seq;
        }
    }

    /// 不属于哪条连接的上行，只记进总量（TUN 的 system-dns 查询）。
    pub fn count_upload(&self, bytes: usize) {
        self.total.upload.fetch_add(bytes as u64, Ordering::Relaxed);
        self.history.record(bytes as u64, 0);
    }

    /// 不属于哪条连接的下行，只记进总量（共用通道的 UDP 回包、system-dns 的应答）。
    pub fn count_download(&self, bytes: usize) {
        self.total
            .download
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.history.record(0, bytes as u64);
    }

    /// 这次运行开始多久了（单调时钟，毫秒）。和连接页的读数一起给宿主：两次读数的字节差除以它的差就是每条连接的速度，
    /// 不受 IPC 来回快慢的影响。只在同一次运行里比较。
    pub fn uptime_ms(&self) -> u64 {
        self.born.elapsed().as_millis() as u64
    }

    /// 按秒的流水账里 `since` 之后已经结束的秒，见 [`History::read`]。
    pub fn history(&self, since: Option<u64>) -> Window {
        self.history.read(since)
    }

    /// 这次运行一共的 `(上行, 下行)` 字节。
    pub fn totals(&self) -> (u64, u64) {
        (
            self.total.upload.load(Ordering::Relaxed),
            self.total.download.load(Ordering::Relaxed),
        )
    }

    /// 内核开始停止：之后结束的连接记成 `stopped`（宿主关闭的除外）。
    pub fn stopping(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }

    /// 请求关闭一条活跃的连接。返回受理了没有（不活跃就没有）；受理不等于已经关闭。
    pub fn close(&self, id: u64) -> bool {
        let state = self.lock();
        let Some(row) = state.active.get(&id) else {
            return false;
        };
        row.entry.request_close();
        true
    }

    /// 这些连接现在的计数，按 `ids` 的顺序；不活跃的（已经关了、没有过）是 None。每个 O(1)。
    pub fn counters(&self, ids: &[u64]) -> Vec<Option<Traffic>> {
        let state = self.lock();
        ids.iter()
            .map(|id| state.active.get(id).map(|row| row.entry.traffic(&row.info)))
            .collect()
    }

    /// 请求关闭现在所有活跃的连接，返回几条。之后新来的不受影响。
    pub fn close_all(&self) -> usize {
        let state = self.lock();
        for row in state.active.values() {
            row.entry.request_close();
        }
        state.active.len()
    }

    /// 读 `since` 之后的变化，最多 `limit` 条（至少 1 条）；`with_active` 时附上所有活跃连接的计数
    /// （docs/design/connections.md 第 4 节）。`since` 比现在的序号还大（别的运行的游标）时当成 0。
    pub fn read(&self, since: u64, limit: usize, with_active: bool) -> ConnectionPage {
        let state = self.lock();
        let since = if since > state.seq { 0 } else { since };
        let limit = limit.max(1);
        // 活跃的（按 rev 的索引）和关闭的（按关闭序号排着）都是有序的，两路归并，只走这一页要的那几条
        let mut active = state.revs.range(since + 1..).peekable();
        let start = state.closed.partition_point(|c| c.seq <= since);
        let mut closed = state.closed.range(start..).peekable();
        let mut connections = Vec::new();
        let mut last = since;
        let more = loop {
            let take_active = match (active.peek(), closed.peek()) {
                (None, None) => break false,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some((rev, _)), Some(closed)) => **rev < closed.seq,
            };
            if connections.len() == limit {
                break true;
            }
            if take_active {
                let (rev, id) = active.next().expect("刚看过");
                last = *rev;
                connections.push(state.active[id].describe());
            } else {
                let closed = closed.next().expect("刚看过");
                last = closed.seq;
                connections.push(closed.describe());
            }
        };
        let next = if more { last } else { state.seq };
        let active = with_active.then(|| {
            let traffic = |row: &Row| row.entry.traffic(&row.info);
            state.active.values().map(traffic).collect::<Vec<_>>()
        });
        let gap = since < state.evicted;
        let evicted = state.evicted;
        let head = state.seq;
        let sampled = self.uptime_ms();
        drop(state);
        ConnectionPage {
            connections,
            next,
            more,
            gap,
            evicted,
            head,
            sampled,
            active: active.map(|mut active| {
                active.sort_unstable_by_key(|t| t.0);
                active
            }),
        }
    }
}

impl Entry {
    fn request_close(&self) {
        // 先置标志再唤醒：owner 醒来（或者下一次开始等）时一定看得到
        self.close.store(true, Ordering::Relaxed);
        self.wake.notify_one();
    }

    fn traffic(&self, info: &Info) -> Traffic {
        let download = self.download.load(Ordering::Relaxed);
        Traffic(
            self.id,
            self.upload.load(Ordering::Relaxed),
            info.download_known.then_some(download),
        )
    }

    fn describe(&self, info: &Info, Traffic(_, upload, download): Traffic) -> ConnectionInfo {
        let route = info.route.as_ref();
        ConnectionInfo {
            id: self.id,
            network: self.network,
            inbound: self.inbound.to_string(),
            // ICMP 没有端口，只显示 IP（docs/design/icmp.md 第 4 节）
            source: match self.network {
                Network::Icmp => self.source.ip().to_string(),
                _ => self.source.to_string(),
            },
            destination: match (self.network, &self.destination) {
                (Network::Icmp, Address::Ip(addr)) => addr.ip().to_string(),
                _ => self.destination.to_string(),
            },
            echo_id: self.echo_id,
            domain: route
                .and_then(|r| r.domain.as_ref())
                .map(|(d, _)| d.to_string()),
            domain_source: route.and_then(|r| r.domain.as_ref()).map(|(_, s)| *s),
            override_dst: route
                .and_then(|r| r.override_dst.as_ref())
                .map(ToString::to_string),
            resolved: route
                .and_then(|r| r.resolved.as_ref())
                .map(|(ips, server)| Resolved {
                    ips: ips.clone(),
                    server: server.clone(),
                }),
            rule: route.map(|r| r.rule.to_string()),
            chain: route.map(|r| r.chain.clone()).unwrap_or_default(),
            via: route.map(|r| r.via.clone()).unwrap_or_default(),
            upload,
            download,
            start: self.start,
            rev: 0,
            phase: if info.active { "active" } else { "connecting" },
            end: None,
            reason: None,
            error: None,
        }
    }
}

impl Row {
    fn describe(&self) -> ConnectionInfo {
        ConnectionInfo {
            rev: self.rev,
            ..self
                .entry
                .describe(&self.info, self.entry.traffic(&self.info))
        }
    }
}

impl Closed {
    fn describe(&self) -> ConnectionInfo {
        ConnectionInfo {
            rev: self.seq,
            phase: "closed",
            end: Some(self.end),
            reason: Some(self.reason),
            error: self.error.clone(),
            ..self.entry.describe(&self.info, self.traffic)
        }
    }
}

/// owner 用来更新信息、计数、等关闭请求的句柄，可以复制给子任务（比如 UDP 的路由任务、收包任务）。
#[derive(Clone)]
pub struct Handle {
    entry: Arc<Entry>,
    table: Arc<Connections>,
}

impl Handle {
    /// 路由完了：记下结果。
    pub fn routed(&self, route: Route) {
        self.table
            .update(self.entry.id, |info| info.route = Some(route));
    }

    /// 连上了（UDP 是路由完了）。`download_known`：下行能不能按这条记录算。
    pub fn established(&self, download_known: bool) {
        self.table.update(self.entry.id, |info| {
            info.active = true;
            info.download_known = download_known;
        });
    }

    /// 被规则拒绝了：不会有应用的数据，下行也是已知的 0（不是"没法算"）。不算连上，留在 `connecting`。
    pub fn rejected(&self) {
        self.table
            .update(self.entry.id, |info| info.download_known = true);
    }

    pub fn upload(&self, bytes: usize) {
        self.entry.upload.fetch_add(bytes as u64, Ordering::Relaxed);
        self.table.count_upload(bytes);
    }

    pub fn download(&self, bytes: usize) {
        self.table.count_download(bytes);
        self.entry
            .download
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn close_requested(&self) -> bool {
        self.entry.close.load(Ordering::Relaxed)
    }

    /// 等到有人请求关闭。只用在每条连接自己一个 `wake` 的 owner（TCP）上：UDP 的映射自己等共用的 `wake`。
    pub async fn closed(&self) {
        while !self.close_requested() {
            self.entry.wake.notified().await;
        }
    }
}

/// 一条连接的登记，归 owner（TCP 的连接任务、UDP 的 flow）。drop 时结束，变成关闭记录；
/// 原因在 drop 之前用 [`end`](Self::end) / [`fail`](Self::fail) 写下，没写的是 `done`。
pub struct Registration {
    handle: Handle,
    reason: Reason,
    error: Option<String>,
    /// TCP：登记时是第几代网络（`Tunnel` 每换一次网加一）。开始转发时代数变了，就是登记之后、转发之前换过网。
    epoch: u64,
}

impl Registration {
    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    /// 记下登记时是第几代网络（见 `epoch`）。
    pub(super) fn at_epoch(mut self, epoch: u64) -> Self {
        self.epoch = epoch;
        self
    }

    pub(super) fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn end(&mut self, reason: Reason) {
        self.reason = reason;
        self.error = None;
    }

    /// 因为出错结束。被请求关闭时的出错（比如关闭打断了拨号）算 `closed`。
    pub fn fail(&mut self, error: &impl std::fmt::Display) {
        if self.handle.close_requested() {
            return self.end(Reason::Closed);
        }
        let mut text = error.to_string();
        if text.len() > ERROR_LIMIT {
            let mut end = ERROR_LIMIT;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            text.truncate(end);
        }
        self.reason = Reason::Error;
        self.error = Some(text);
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let reason = match self.reason {
            Reason::Done if self.handle.close_requested() => Reason::Closed,
            reason => reason,
        };
        self.handle
            .table
            .finish(&self.handle.entry, reason, self.error.take());
    }
}

/// 给连接表看的一条记录，序列化成 FFI 的 JSON（字段见 docs/design/connections.md 第 2 节）。
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionInfo {
    pub id: u64,
    pub network: Network,
    pub inbound: String,
    pub source: String,
    pub destination: String,
    /// ping 的 Echo ID。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub echo_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_source: Option<DomainSource>,
    #[serde(rename = "override", skip_serializing_if = "Option::is_none")]
    pub override_dst: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved: Option<Resolved>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    pub chain: Vec<String>,
    /// 见 [`Route::via`]。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub via: Vec<String>,
    pub upload: u64,
    /// None：没法按这条连接算（共用通道的 UDP）。
    pub download: Option<u64>,
    pub start: u64,
    /// 这一行最后一次变化（打开、更新、关闭）的序号。不序列化：页要裁短的宿主（Control API 按字节截）
    /// 拿留下的最后一行的它当 `next`。
    #[serde(skip)]
    pub rev: u64,
    /// `connecting`、`active` 或 `closed`。
    pub phase: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Resolved {
    pub ips: Vec<IpAddr>,
    pub server: String,
}

/// 活跃连接的 `[id, upload, download]`。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Traffic(pub u64, pub u64, pub Option<u64>);

/// 一次读取的结果，见 [`Connections::read`]。
#[derive(Debug, Serialize)]
pub struct ConnectionPage {
    /// 打开、更新、关闭了的记录（各自最新的样子），按序号从小到大。
    pub connections: Vec<ConnectionInfo>,
    /// 下一次从这里接着读。
    pub next: u64,
    /// 还没读完，马上再读一次。
    pub more: bool,
    /// `since` 之后有关闭记录已经被挤掉了。
    pub gap: bool,
    /// 读的时候最后一个被挤掉的关闭序号（`gap` 就是 `since` 比它小）。不序列化：翻页重建的宿主拿它分辨
    /// "开始重建之前就挤掉的"（和这一轮拿到的行无关）和"翻页期间新挤掉的"（可能漏了刚拿到的行的关闭）。
    #[serde(skip)]
    pub evicted: u64,
    /// 读的时候表的序号（最后一个发出的）。不序列化：这一页里的行之后再有变化，序号一定比它大。
    #[serde(skip)]
    pub head: u64,
    /// 读的时候这次运行开始多久了（毫秒，[`Connections::uptime_ms`]）：`active` 的计数是这时取的。
    pub sampled: u64,
    /// 要了（`with_active`）才有：这时所有活跃连接的计数，按 id 排。不在里面的活跃行已经关了。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<Vec<Traffic>>,
}

impl Route {
    /// 解析结果最多记 [`RESOLVED_LIMIT`] 个地址。
    pub fn resolved(ips: &[IpAddr], server: &str) -> (Vec<IpAddr>, String) {
        (
            ips.iter().take(RESOLVED_LIMIT).copied().collect(),
            server.to_string(),
        )
    }
}

/// 客户端那一端包一层，数读到（上行）和写出（下行）的字节（docs/design/connections.md 第 3 节）。
pub struct Counted<'a, S> {
    inner: &'a mut S,
    handle: &'a Handle,
}

impl<'a, S> Counted<'a, S> {
    pub fn new(inner: &'a mut S, handle: &'a Handle) -> Self {
        Counted { inner, handle }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut *this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = poll {
            this.handle.upload(buf.filled().len() - before);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut *this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(n)) = poll {
            this.handle.download(n);
        }
        poll
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut *this.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = poll {
            this.handle.download(n);
        }
        poll
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(port: u16) -> Metadata {
        let source = "127.0.0.1:1".parse().unwrap();
        Metadata::new(
            "in".into(),
            Network::Tcp,
            source,
            Address::Domain("x.test".into(), port),
        )
    }

    fn open(table: &Arc<Connections>, port: u16) -> Registration {
        table.open(&meta(port), Arc::new(Notify::new()))
    }

    /// 总量的两个入口（每条连接的计数也经过它们）都记进按秒的流水账，和总量一样多。
    #[test]
    fn totals_feed_the_history() {
        let table = Arc::new(Connections::default());
        let reg = open(&table, 1);
        reg.handle().upload(5);
        reg.handle().download(7);
        table.count_upload(11);
        table.count_download(13);
        assert_eq!(table.totals(), (16, 20));
        assert_eq!(table.history.recorded(), (16, 20));
    }

    fn ids(page: &ConnectionPage) -> Vec<(u64, &str)> {
        page.connections.iter().map(|c| (c.id, c.phase)).collect()
    }

    fn route() -> Route {
        Route {
            domain: None,
            override_dst: None,
            resolved: None,
            rule: "final".into(),
            chain: vec!["proxy".into(), "hk".into()],
            via: Vec::new(),
        }
    }

    /// 分页按序号接着读；读完才给活跃名单；没有变化时游标不动。
    #[test]
    fn pages_and_membership() {
        let table = Arc::new(Connections::default());
        let a = open(&table, 1);
        let b = open(&table, 2);
        let page = table.read(0, 1, false);
        assert_eq!(ids(&page), [(1, "connecting")]);
        assert!(page.more && page.active.is_none(), "没要就不给");
        let page = table.read(page.next, 10, true);
        assert_eq!(ids(&page), [(2, "connecting")]);
        assert!(!page.more);
        let active: Vec<u64> = page.active.unwrap().iter().map(|t| t.0).collect();
        assert_eq!(active, [1, 2]);
        let again = table.read(page.next, 10, false);
        assert!(again.connections.is_empty());
        assert_eq!(again.next, page.next);
        drop((a, b));
    }

    /// 读过之后路由、连上：同一条以新序号再出现，带着规则和链。
    #[test]
    fn updates_are_republished() {
        let table = Arc::new(Connections::default());
        let a = open(&table, 1);
        let next = table.read(0, 10, true).next;
        a.handle().routed(route());
        a.handle().established(true);
        let page = table.read(next, 10, true);
        assert_eq!(ids(&page), [(1, "active")]);
        assert_eq!(page.connections[0].chain, ["proxy", "hk"]);
        assert_eq!(page.connections[0].rule.as_deref(), Some("final"));
    }

    /// 窗口里打开又关闭的只出现一次（关闭的那条）；活跃名单里没有它。
    #[test]
    fn opened_and_closed_in_window() {
        let table = Arc::new(Connections::default());
        let mut a = open(&table, 1);
        a.fail(&"拨号失败");
        drop(a);
        let page = table.read(0, 10, true);
        assert_eq!(ids(&page), [(1, "closed")]);
        assert_eq!(page.connections[0].reason, Some(Reason::Error));
        assert_eq!(page.connections[0].error.as_deref(), Some("拨号失败"));
        assert!(page.active.unwrap().is_empty());
    }

    /// 重建的空表留着原来的历史上限（`Tunnel::begin` 靠它，不然运行时的上限退回默认值）。
    #[test]
    fn fresh_keeps_history_limit() {
        let table = Arc::new(Connections::new(HISTORY + 8).fresh());
        for port in 0..(HISTORY + 8) as u16 {
            drop(open(&table, port));
        }
        let page = table.read(0, 1000, false);
        assert!(!page.gap, "还没超过上限，不该挤掉");
        assert_eq!(page.connections.len(), HISTORY + 8);
        assert_eq!(page.head, page.next);
    }

    /// 关闭记录挤掉之后，读的位置在被挤掉的之前才算缺口。
    #[test]
    fn gap_after_eviction() {
        let table = Arc::new(Connections::default());
        for port in 0..(HISTORY + 3) as u16 {
            drop(open(&table, port));
        }
        let page = table.read(0, 1000, true);
        assert!(page.gap);
        assert_eq!(page.connections.len(), HISTORY);
        let evicted = table.lock().evicted;
        assert!(!table.read(evicted, 1000, true).gap, "被挤掉的都读过了");
        assert!(table.read(evicted - 1, 1000, true).gap);
    }

    /// 关闭记录的计数是关账时的值：之后迟到的加法不改它，谁什么时候读都一样。
    #[test]
    fn counts_frozen_at_close() {
        let table = Arc::new(Connections::default());
        let a = open(&table, 1);
        let handle = a.handle().clone();
        handle.upload(5);
        drop(a);
        handle.download(7);
        let c = &table.read(0, 10, true).connections[0];
        assert_eq!((c.upload, c.download), (5, Some(0)));
    }

    /// 关闭请求：先请求再开始等也能等到；结束原因是 closed；不活跃的不受理。停止时没写原因的记成 stopped。
    #[tokio::test]
    async fn close_request() {
        let table = Arc::new(Connections::default());
        let a = open(&table, 1);
        assert!(table.close(1));
        assert!(!table.close(99));
        tokio::time::timeout(std::time::Duration::from_secs(1), a.handle().closed())
            .await
            .expect("请求在等之前也不丢");
        drop(a);
        assert!(!table.close(1), "已经关了");
        let b = open(&table, 2);
        let c = open(&table, 3);
        assert_eq!(table.close_all(), 2);
        assert!(b.handle().close_requested() && c.handle().close_requested());
        drop((b, c));
        table.stopping();
        drop(open(&table, 4));
        let reasons: Vec<_> = table
            .read(0, 10, true)
            .connections
            .iter()
            .map(|c| c.reason)
            .collect();
        assert_eq!(
            reasons,
            [
                Some(Reason::Closed),
                Some(Reason::Closed),
                Some(Reason::Closed),
                Some(Reason::Stopped)
            ]
        );
    }

    /// 共用通道的 UDP flow 下行是未知（null），不是 0。
    #[test]
    fn unknown_download_is_null() {
        let table = Arc::new(Connections::default());
        let a = open(&table, 1);
        a.handle().established(false);
        let page = table.read(0, 10, true);
        assert_eq!(page.connections[0].download, None);
        assert_eq!(page.active.unwrap()[0], Traffic(1, 0, None));
        let json = serde_json::to_string(&page.connections[0]).unwrap();
        assert!(json.contains("\"download\":null"), "{json}");
    }
}
