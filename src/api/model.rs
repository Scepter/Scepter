//! Control API 对外的 JSON（docs/design/control-api.md 第 4、5 节）。
//!
//! 和内核内部的类型、FFI 的 JSON 分开：这里的字段名、取值是公共契约，改名要等 `/v2`。约定：
//! - 字段 `snake_case`；没有的值写 `null`，不省略字段。
//! - 会一直涨的量（累计字节、累计次数、序号）是十进制字符串，客户端按 64 位整数读；
//!   瞬时量、时间、延迟、一秒里的字节是数字。
//! - ID 和游标是不透明的字符串。

use std::net::IpAddr;

use serde::Serialize;
use serde_json::value::RawValue;

use crate::control::{ConnectionInfo, GroupInfo, Stats, TrafficPage};
use crate::logs::{LogLevel, LogRecord};
use crate::mode::{Mode, ModeInfo};
use crate::resource::RuleSetStatus;
use crate::session::Network;
use crate::tunnel::Reason;

pub(super) const API_VERSION: &str = "1.3";

/// 错误（RFC 9457）。`code` 是稳定的；`detail` 给人看。
#[derive(Debug, Serialize)]
pub(super) struct Problem {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub title: &'static str,
    pub status: u16,
    pub code: &'static str,
    pub detail: String,
}

impl Problem {
    pub fn new(status: u16, code: &'static str, detail: impl Into<String>) -> Self {
        Problem {
            kind: "about:blank",
            title: super::http::reason(status),
            status,
            code,
            detail: detail.into(),
        }
    }

    pub fn invalid(detail: impl Into<String>) -> Self {
        Problem::new(400, "invalid_request", detail)
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Problem::new(404, "not_found", detail)
    }

    pub fn not_running() -> Self {
        Problem::new(503, "not_running", "现在没有运行中的内核")
    }
}

#[derive(Serialize)]
pub(super) struct Runtime<'a> {
    pub api_version: &'static str,
    pub scepter_version: &'static str,
    pub process_id: &'a str,
    pub run_id: Option<&'a str>,
    pub started_at: Option<u64>,
    pub uptime_ms: Option<u64>,
    pub features: Vec<&'static str>,
}

/// 切换的响应：切换后的状态（同 GET），和这一次保存了没有。
#[derive(Serialize)]
pub(super) struct Changed<T: Serialize> {
    #[serde(flatten)]
    pub state: T,
    pub persistence: Persistence,
}

#[derive(Serialize)]
pub(super) struct Persistence {
    pub status: &'static str,
    pub error: Option<String>,
}

impl From<crate::storage::Persistence> for Persistence {
    fn from(p: crate::storage::Persistence) -> Self {
        use crate::storage::Persistence::{Disabled, Failed, Saved};
        let (status, error) = match p {
            Saved => ("saved", None),
            Disabled => ("disabled", None),
            Failed(error) => ("failed", Some(error)),
        };
        Persistence { status, error }
    }
}

#[derive(Serialize)]
pub(super) struct ModeState<'a> {
    pub run_id: &'a str,
    pub mode: Mode,
    pub global_target: String,
    pub direct_target: String,
}

impl<'a> ModeState<'a> {
    pub fn new(run_id: &'a str, info: ModeInfo) -> Self {
        ModeState {
            run_id,
            mode: info.mode,
            global_target: info.global,
            direct_target: info.direct,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Group {
    pub id: String,
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub selected: Option<String>,
    pub members: Vec<Member>,
    pub probe: Probe,
    pub ui: Option<Ui>,
}

#[derive(Serialize)]
pub(super) struct Member {
    pub id: String,
    pub tag: String,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub state: &'static str,
    pub delay_ms: Option<u64>,
    pub error: Option<String>,
    /// 单独测这个成员的进度，没单独测过是 None。
    pub probe: Option<Probe>,
}

/// 经这个接口发起的手动测试（[`super::probe`]）。`requested > completed` 是正在测。
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct ProbeState {
    pub requested: u64,
    pub completed: u64,
    /// 最近结束的那一轮：true 是测完了，false 是中断了。
    pub last: Option<bool>,
}

#[derive(Serialize)]
pub(super) struct Probe {
    pub requested: String,
    pub completed: String,
    pub last_result: Option<&'static str>,
}

#[derive(Serialize)]
pub(super) struct Ui {
    pub hidden: bool,
}

impl Group {
    /// 现在 id 就是 tag（docs/design/providers.md 第 5 节：以后来自 provider 的是 `provider/tag`）。
    /// `probe`：第几个成员（None 是整个分组）的手动测试进度，没测过是 None。
    pub fn new(info: GroupInfo, probe: impl Fn(Option<usize>) -> Option<ProbeState>) -> Self {
        Group {
            id: info.tag.clone(),
            // 轮流用的分组没有"选中的那一个"：下一次用谁每拨一次就变
            selected: (info.kind != "load-balance").then_some(info.selected),
            tag: info.tag,
            kind: info.kind,
            members: info
                .members
                .into_iter()
                .enumerate()
                .map(|(i, m)| Member {
                    id: m.tag.clone(),
                    tag: m.tag,
                    kind: m.kind,
                    state: m.state,
                    delay_ms: m.delay_ms,
                    error: m.error,
                    probe: probe(Some(i)).map(Probe::from),
                })
                .collect(),
            probe: probe(None).unwrap_or_default().into(),
            ui: info.ui.map(|ui| Ui { hidden: ui.hidden }),
        }
    }
}

impl From<ProbeState> for Probe {
    fn from(probe: ProbeState) -> Self {
        Probe {
            requested: probe.requested.to_string(),
            completed: probe.completed.to_string(),
            last_result: probe
                .last
                .map(|ok| if ok { "completed" } else { "interrupted" }),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Groups<'a> {
    pub run_id: &'a str,
    pub groups: Vec<Group>,
}

#[derive(Serialize)]
pub(super) struct OneGroup<'a, G: Serialize> {
    pub run_id: &'a str,
    pub group: G,
}

#[derive(Serialize)]
pub(super) struct RuleSets<'a> {
    pub run_id: &'a str,
    pub rule_sets: Vec<RuleSet>,
}

/// 一份远程规则集。现在 id 就是 tag。
#[derive(Serialize)]
pub(super) struct RuleSet {
    pub id: String,
    pub tag: String,
    pub url: String,
    pub detour: Option<String>,
    pub interval_seconds: u64,
    pub size_bytes: Option<usize>,
    pub entries: Option<usize>,
    pub checked_at: Option<u64>,
    pub next_update_at: Option<u64>,
    pub updating: bool,
    pub error: Option<String>,
}

impl From<RuleSetStatus> for RuleSet {
    fn from(s: RuleSetStatus) -> Self {
        RuleSet {
            id: s.tag.clone(),
            tag: s.tag,
            url: s.url,
            detour: s.detour,
            interval_seconds: s.interval,
            size_bytes: s.size,
            entries: s.entries,
            checked_at: s.checked_at.map(|at| at * 1000),
            next_update_at: s.next_at.map(|at| at * 1000),
            updating: s.updating,
            error: s.error,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Connection {
    pub id: String,
    pub network: Network,
    pub inbound: String,
    pub source: String,
    pub destination: String,
    pub echo_id: Option<u16>,
    pub domain: Option<String>,
    pub domain_source: Option<&'static str>,
    #[serde(rename = "override")]
    pub override_dst: Option<String>,
    pub resolved: Option<Resolved>,
    pub rule: Option<String>,
    pub chain: Vec<String>,
    pub via: Vec<String>,
    pub upload: String,
    pub download: Option<String>,
    pub started_at: u64,
    pub phase: &'static str,
    pub ended_at: Option<u64>,
    pub reason: Option<Reason>,
    pub error: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Resolved {
    pub ips: Vec<IpAddr>,
    pub server: String,
}

/// 连接的 ID：运行的 ID 加这次运行里的序号。重启后序号从头编，带着运行的 ID 就不会认错。
pub(super) fn connection_id(run_id: &str, seq: u64) -> String {
    format!("{run_id}-{seq}")
}

/// 解出这次运行里的序号；不是这次运行的、写法不对的是 None。
pub(super) fn parse_connection_id(run_id: &str, id: &str) -> Option<u64> {
    let seq = id.strip_prefix(run_id)?.strip_prefix('-')?;
    decimal(seq)
}

/// 只收十进制数字（`parse` 还认前面的 `+`）。
pub(super) fn decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

impl Connection {
    pub fn new(run_id: &str, info: ConnectionInfo) -> Self {
        Connection {
            id: connection_id(run_id, info.id),
            network: info.network,
            inbound: info.inbound,
            source: info.source,
            destination: info.destination,
            echo_id: info.echo_id,
            domain: info.domain,
            domain_source: info.domain_source.map(|s| s.name()),
            override_dst: info.override_dst,
            resolved: info.resolved.map(|r| Resolved {
                ips: r.ips,
                server: r.server,
            }),
            rule: info.rule,
            chain: info.chain,
            via: info.via,
            upload: info.upload.to_string(),
            download: info.download.map(|n| n.to_string()),
            started_at: info.start,
            phase: info.phase,
            ended_at: info.end,
            reason: info.reason,
            error: info.error,
        }
    }
}

/// 连接的一页。行在锁外一行一行编码好（按字节截页），所以是现成的 JSON。
#[derive(Serialize)]
pub(super) struct Connections<'a> {
    pub run_id: &'a str,
    pub reset: bool,
    pub connections: Vec<Box<RawValue>>,
    pub next: String,
    pub more: bool,
    pub gap: bool,
    pub sampled_ms: u64,
}

#[derive(Serialize)]
pub(super) struct Counters<'a> {
    pub run_id: &'a str,
    pub sampled_ms: u64,
    pub counters: Vec<Counter>,
    pub inactive: Vec<String>,
}

#[derive(Serialize)]
pub(super) struct Counter {
    pub id: String,
    pub upload: String,
    pub download: Option<String>,
}

#[derive(Serialize)]
pub(super) struct Accepted<'a> {
    pub run_id: &'a str,
    pub accepted: bool,
}

#[derive(Serialize)]
pub(super) struct AcceptedCount<'a> {
    pub run_id: &'a str,
    pub accepted_count: usize,
}

#[derive(Serialize)]
pub(super) struct Traffic<'a> {
    pub run_id: &'a str,
    pub reset: bool,
    pub from: u64,
    pub to: u64,
    pub buckets: Vec<[u64; 3]>,
    pub next: String,
    pub sampled_ms: Option<u64>,
    pub upload: String,
    pub download: String,
    pub connections: usize,
}

impl<'a> Traffic<'a> {
    /// `cursor` 是请求带来的（上一次的 `to`）。给的不是接在它后面的就是时间窗的全量：`reset`。
    pub fn new(run_id: &'a str, cursor: Option<u64>, page: TrafficPage) -> Self {
        Traffic {
            run_id,
            reset: cursor != Some(page.from),
            from: page.from,
            to: page.to,
            buckets: page.buckets,
            next: format!("{run_id}.{}", page.to),
            sampled_ms: page.sampled_ms,
            upload: page.upload.to_string(),
            download: page.download.to_string(),
            connections: page.connections,
        }
    }
}

/// 资源占用（数字）和累计量（字符串）。`counters` 里是诊断用的累计计数，名字随实现增减，不在稳定性承诺里。
#[derive(Serialize)]
pub(super) struct StatsModel<'a> {
    pub run_id: &'a str,
    pub uptime_ms: u64,
    pub upload: String,
    pub download: String,
    pub tasks: usize,
    pub tcp_connections: usize,
    pub udp_mappings: usize,
    pub udp_flows: usize,
    pub udp_channels: usize,
    pub udp_buffer_bytes: usize,
    pub dns_inflight: usize,
    pub dns_cache_entries: usize,
    pub fake_ip_entries: usize,
    pub reverse_mapping_entries: usize,
    pub counters: serde_json::Map<String, serde_json::Value>,
}

impl<'a> StatsModel<'a> {
    pub fn new(run_id: &'a str, stats: Stats) -> Self {
        // 顶层这几项以外，`Stats` 里剩下的都是累计计数：整个搬进 `counters`，内核加了新的计数这里不用跟着改
        const FIXED: &[&str] = &[
            "upload",
            "download",
            "uptime_ms",
            "tasks",
            "tcp_connections",
            "udp_mappings",
            "udp_flows",
            "udp_channels",
            "udp_buffer",
            "dns_inflight",
            "dns_cache",
            "fake_ip",
            "reverse_mapping",
        ];
        let mut counters = serde_json::Map::new();
        if let Ok(serde_json::Value::Object(all)) = serde_json::to_value(&stats) {
            for (name, value) in all {
                if !FIXED.contains(&name.as_str())
                    && let Some(n) = value.as_u64()
                {
                    counters.insert(name, n.to_string().into());
                }
            }
        }
        StatsModel {
            run_id,
            uptime_ms: stats.uptime_ms,
            upload: stats.upload.to_string(),
            download: stats.download.to_string(),
            tasks: stats.tasks,
            tcp_connections: stats.tcp_connections,
            udp_mappings: stats.udp_mappings,
            udp_flows: stats.udp_flows,
            udp_channels: stats.udp_channels,
            udp_buffer_bytes: stats.udp_buffer,
            dns_inflight: stats.dns_inflight,
            dns_cache_entries: stats.dns_cache,
            fake_ip_entries: stats.fake_ip,
            reverse_mapping_entries: stats.reverse_mapping,
            counters,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Logs<'a> {
    pub process_id: &'a str,
    pub reset: bool,
    /// 一条一条编码好的 [`Log`]。
    pub records: Vec<Box<RawValue>>,
    pub next: String,
    pub more: bool,
    pub gap: bool,
}

#[derive(Serialize)]
pub(super) struct Log {
    pub seq: String,
    pub time_at: u64,
    pub level: LogLevel,
    pub message: Box<str>,
}

impl From<LogRecord> for Log {
    fn from(record: LogRecord) -> Self {
        Log {
            seq: record.seq.to_string(),
            time_at: record.time,
            level: record.level,
            message: record.message,
        }
    }
}

/// 日志级别的写法（查询参数、续传标记里）。
pub(super) fn parse_level(text: &str) -> Option<LogLevel> {
    Some(match text {
        "error" => LogLevel::Error,
        "warn" => LogLevel::Warn,
        "info" => LogLevel::Info,
        "debug" => LogLevel::Debug,
        "trace" => LogLevel::Trace,
        _ => return None,
    })
}

pub(super) fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Error => "error",
        LogLevel::Warn => "warn",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
        LogLevel::Trace => "trace",
    }
}

#[derive(Serialize)]
pub(super) struct Hello<'a> {
    pub api_version: &'static str,
    pub process_id: &'a str,
    pub run_id: Option<&'a str>,
    pub topics: Vec<&'static str>,
}

#[derive(Serialize)]
pub(super) struct Stopped<'a> {
    pub run_id: &'a str,
}
