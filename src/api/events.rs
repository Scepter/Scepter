//! 事件流（SSE）：`GET /v1/events`（docs/design/control-api.md 第 6 节）。
//!
//! 不给订阅者排队。每个主题在这条流上只有一个游标（或者"发到了哪个版本"），到点了从内核现读一页、写出去、游标前进。
//! 客户端读得慢时停在写上，不读也不攒；恢复后从游标接着读，落后太多的按各主题的规矩重来（`reset`）。
//! 所以一条流占的内存是常数，第一次连接、断线续传、落后追赶走的是同一条路。

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::sync::watch;
use tokio::time::Instant;

use super::http::{Conn, Request};
use super::model::{self, Problem};
use super::pages::{self, ConnCursor};
use super::run::{GROUPS_RECHECK, Run};
use super::server::{self, Shared, WRITE_TIMEOUT};
use crate::logs::LogLevel;
use crate::mode::Mode;

/// 这么久没有事件就发一行注释：中间的代理不断开，服务端也能发现死掉的连接。
const KEEPALIVE: Duration = Duration::from_secs(15);
/// 连接、日志多久看一次有没有新的。
const CONNECTIONS_INTERVAL: Duration = Duration::from_secs(1);
const LOGS_INTERVAL: Duration = Duration::from_millis(500);
/// 分组变了之后，离上一轮至少这么久再发下一轮（一轮测试里结果是一批一批出来的）。
const GROUPS_INTERVAL: Duration = Duration::from_millis(500);
/// 规则集变了之后等这么久再看。
const RULE_SETS_DELAY: Duration = Duration::from_millis(200);
/// 流量对准内核的整秒之后再晚这么一点读：那一秒已经结束。
const TRAFFIC_MARGIN_MS: u64 = 20;
/// 事件里连接的一页、日志的一页最多几行（另有字节上限，见 [`pages::PAGE_BYTES`]）。
const CONNECTIONS_PAGE: usize = 128;
const LOGS_PAGE: usize = 200;
/// 续传标记最长多少字节，更长的当没有。
const RESUME_LIMIT: usize = 256;

/// 一条流订阅了什么。
pub(super) struct Subscription {
    mode: bool,
    groups: bool,
    rule_sets: bool,
    traffic: bool,
    connections: bool,
    logs: bool,
    level: LogLevel,
    resume: Option<Resume>,
}

/// 续传标记里的东西：上一条流各主题写出去的位置，和它们属于谁。
#[derive(Debug, Default, PartialEq, Eq)]
struct Resume {
    process: String,
    run: String,
    connections: Option<ConnCursor>,
    traffic: Option<u64>,
    logs: Option<u64>,
    level: String,
}

impl Resume {
    /// `1;进程;运行;连接序号.边界;流量;日志;日志级别`，没有的写 `-`。客户端不解析它；解不开就当没有。
    fn parse(text: &str) -> Option<Resume> {
        let mut parts = text.split(';');
        if parts.next()? != "1" {
            return None;
        }
        let process = parts.next()?.to_string();
        let run = parts.next()?.to_string();
        let connections = parts.next()?.split_once('.').and_then(|(seq, floor)| {
            Some(ConnCursor {
                seq: model::decimal(seq)?,
                floor: model::decimal(floor)?,
            })
        });
        let traffic = model::decimal(parts.next()?);
        let logs = model::decimal(parts.next()?);
        let level = parts.next()?.to_string();
        Some(Resume {
            process,
            run,
            connections,
            traffic,
            logs,
            level,
        })
    }
}

impl Subscription {
    pub fn parse(request: &Request, shared: &Shared) -> Result<Self, Problem> {
        let topics = request.param("topics").ok_or_else(|| {
            Problem::invalid(
                "要带 topics：mode、groups、rule-sets、traffic、connections、logs，用逗号分开",
            )
        })?;
        let mut subscription = Subscription {
            mode: false,
            groups: false,
            rule_sets: false,
            traffic: false,
            connections: false,
            logs: false,
            level: server::level(request, "log_level")?,
            resume: request
                .header("last-event-id")
                .filter(|id| id.len() <= RESUME_LIMIT)
                .and_then(Resume::parse),
        };
        for topic in topics.split(',') {
            match topic {
                "mode" => subscription.mode = true,
                "groups" => subscription.groups = true,
                "rule-sets" => subscription.rule_sets = true,
                "traffic" => subscription.traffic = true,
                "connections" => subscription.connections = true,
                "logs" => subscription.logs = true,
                other => return Err(Problem::invalid(format!("没有主题 `{other}`"))),
            }
        }
        if subscription.logs && shared.logs.is_none() {
            return Err(Problem::invalid(
                "这个进程没有日志缓冲（runtime 的 features 里没有 logs），不能订阅 logs",
            ));
        }
        Ok(subscription)
    }

    fn topics(&self) -> Vec<&'static str> {
        [
            (self.mode, "mode"),
            (self.groups, "groups"),
            (self.rule_sets, "rule-sets"),
            (self.traffic, "traffic"),
            (self.connections, "connections"),
            (self.logs, "logs"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect()
    }
}

/// 流为什么停下。
enum End {
    /// 运行换了（开始、结束）：发新的 `hello`，接着来。
    RunChanged,
    /// 服务在停：把流正常结束。
    Closed,
}

struct Stream<'a> {
    conn: &'a mut Conn,
    shared: &'a Shared,
    subscription: Subscription,
    runs: watch::Receiver<Option<Arc<Run>>>,
    /// 各主题写出去的位置。连接和流量的属于 `run`，日志的属于进程。
    connections: Option<ConnCursor>,
    traffic: Option<u64>,
    logs: Option<u64>,
    /// 现在这一次运行的 ID（写进续传标记）。
    run: Option<String>,
    written: Instant,
}

/// 各主题下一次什么时候看。None 是不用看（没订阅，或者等通知）。
#[derive(Default)]
struct Due {
    mode: Option<Instant>,
    groups: Option<Instant>,
    rule_sets: Option<Instant>,
    traffic: Option<Instant>,
    connections: Option<Instant>,
    logs: Option<Instant>,
}

impl Due {
    fn earliest(&self) -> Option<Instant> {
        [
            self.mode,
            self.groups,
            self.rule_sets,
            self.traffic,
            self.connections,
            self.logs,
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

/// 分组这个主题在这条流上的进度：一轮从头到尾把比 `floor` 新的分组各发一帧。
#[derive(Default)]
struct GroupsPass {
    /// 已经发到的版本。
    floor: u64,
    /// 正在发的这一轮：开始时快照的版本，和下一个要看的分组。
    target: Option<u64>,
    index: usize,
    started: Option<Instant>,
}

pub(super) async fn run(
    conn: &mut Conn,
    shared: &Arc<Shared>,
    mut subscription: Subscription,
    cors: Vec<(&'static str, String)>,
) {
    let mut headers = vec![
        ("Content-Type", "text/event-stream".to_string()),
        ("Cache-Control", "no-store".to_string()),
        // 让反向代理不要攒着再发
        ("X-Accel-Buffering", "no".to_string()),
    ];
    headers.extend(cors);
    if !matches!(
        tokio::time::timeout(WRITE_TIMEOUT, conn.begin_stream(&headers)).await,
        Ok(Ok(()))
    ) {
        return;
    }
    let resume = subscription.resume.take().unwrap_or_default();
    let mut stream = Stream {
        conn,
        shared,
        runs: shared.run.subscribe(),
        // 日志的游标跟着进程；换了过滤的级别就不接着读，免得和客户端手上按旧级别攒的混在一起
        logs: resume.logs.filter(|_| {
            resume.process == shared.process_id
                && resume.level == model::level_name(subscription.level)
        }),
        connections: resume.connections,
        traffic: resume.traffic,
        run: Some(resume.run),
        subscription,
        written: Instant::now(),
    };
    if stream.serve().await.is_ok() {
        // 服务在停：把流正常结束
        let _ = tokio::time::timeout(WRITE_TIMEOUT, stream.conn.end_stream()).await;
    }
}

/// 等通知；没有可等的就一直等下去。
async fn notified(receiver: &mut Option<watch::Receiver<()>>) {
    if let Some(receiver) = receiver
        && receiver.changed().await.is_ok()
    {
        return;
    }
    // 发的那一头没了（运行结束）：运行换了的通知会来
    std::future::pending().await
}

impl Stream<'_> {
    /// 一直发到客户端走了或者写不出去（Err），或者服务停了（Ok）。
    async fn serve(&mut self) -> std::io::Result<()> {
        loop {
            let run = self.runs.borrow_and_update().clone();
            let id = run.as_ref().map(|run| run.id.clone());
            // 连接、流量的游标只在它们那一次运行里有意义
            if self.run != id {
                self.connections = None;
                self.traffic = None;
            }
            self.run = id;
            let hello = serde_json::to_string(&model::Hello {
                api_version: model::API_VERSION,
                process_id: &self.shared.process_id,
                run_id: self.run.as_deref(),
                topics: self.subscription.topics(),
            })?;
            self.send_json("hello", &hello).await?;
            match self.epoch(run.as_deref()).await? {
                End::Closed => return Ok(()),
                End::RunChanged => {
                    if let Some(run) = &run {
                        self.send("stopped", &model::Stopped { run_id: &run.id })
                            .await?;
                    }
                }
            }
        }
    }

    /// 一次运行（或者没有运行的一段）里的循环。
    async fn epoch(&mut self, run: Option<&Run>) -> std::io::Result<End> {
        let now = Instant::now();
        let on = |subscribed: bool| (subscribed && run.is_some()).then_some(now);
        let mut due = Due {
            mode: on(self.subscription.mode),
            groups: on(self.subscription.groups),
            rule_sets: on(self.subscription.rule_sets),
            traffic: on(self.subscription.traffic),
            connections: on(self.subscription.connections),
            // 日志属于进程，没有运行中的内核也发
            logs: self.subscription.logs.then_some(now),
        };
        let notified_by_kernel =
            self.subscription.mode || self.subscription.groups || self.subscription.rule_sets;
        let mut kernel = run
            .filter(|_| notified_by_kernel)
            .map(|run| run.control.changes());
        let mut probes = run
            .filter(|_| self.subscription.groups)
            .map(|run| run.probes.changes());
        let mut mode_sent = None;
        let mut rule_sets_sent = None;
        let mut pass = GroupsPass::default();
        loop {
            // 到点的主题各发一帧（有没发完的下一圈接着发）：一个主题的积压不会饿着别的
            let now = Instant::now();
            let ready = |at: Option<Instant>| at.is_some_and(|at| at <= now);
            if let Some(run) = run {
                // 重载过了：不等通知，马上换成新的一次运行
                if !run.is_current() {
                    self.shared.renew();
                    return Ok(End::RunChanged);
                }
                if ready(due.mode) {
                    due.mode = None;
                    self.mode(run, &mut mode_sent).await?;
                }
                if ready(due.groups) {
                    due.groups = Some(self.groups(run, &mut pass).await?);
                }
                if ready(due.rule_sets) {
                    due.rule_sets = None;
                    self.rule_sets(run, &mut rule_sets_sent).await?;
                }
                if ready(due.traffic) {
                    due.traffic = Some(self.traffic(run).await?);
                }
                if ready(due.connections) {
                    due.connections = Some(self.connections(run).await?);
                }
            }
            if ready(due.logs) {
                due.logs = Some(self.logs().await?);
            }
            if self.written.elapsed() >= KEEPALIVE {
                self.write(b": keepalive\n\n").await?;
            }
            let wake = due.earliest().map_or(self.written + KEEPALIVE, |at| {
                at.min(self.written + KEEPALIVE)
            });
            tokio::select! {
                biased;
                // 运行的变化排在服务停止前面：停服务时两个一起来，先把 `stopped` 发了再结束
                changed = self.runs.changed() => {
                    return Ok(if changed.is_ok() { End::RunChanged } else { End::Closed });
                }
                () = self.shared.closing.cancelled() => return Ok(End::Closed),
                () = self.conn.closed() => return Err(std::io::ErrorKind::ConnectionAborted.into()),
                () = notified(&mut kernel) => {
                    let now = Instant::now();
                    if self.subscription.mode {
                        due.mode = Some(now);
                    }
                    if self.subscription.rule_sets {
                        // 全部更新时一份接一份地变：攒一下再看
                        due.rule_sets.get_or_insert(now + RULE_SETS_DELAY);
                    }
                    if self.subscription.groups {
                        // 一轮正在发就不用管：发完会再对一次
                        let gate = pass.started.map_or(now, |at| at + GROUPS_INTERVAL).max(now);
                        due.groups = Some(due.groups.map_or(gate, |at| at.min(gate)));
                    }
                }
                () = notified(&mut probes) => {
                    let now = Instant::now();
                    let gate = pass.started.map_or(now, |at| at + GROUPS_INTERVAL).max(now);
                    due.groups = Some(due.groups.map_or(gate, |at| at.min(gate)));
                }
                () = tokio::time::sleep_until(wake) => {}
            }
        }
    }

    /// 出站模式变了才发（第一次一定发）。
    async fn mode(&mut self, run: &Run, sent: &mut Option<Mode>) -> std::io::Result<()> {
        let info = run.control.mode();
        if *sent == Some(info.mode) || !run.is_current() {
            return Ok(());
        }
        *sent = Some(info.mode);
        self.send("mode", &model::ModeState::new(&run.id, info))
            .await
    }

    /// 有哪份变了就发整份列表（第一次一定发）：一共就几十份。
    async fn rule_sets(&mut self, run: &Run, sent: &mut Option<String>) -> std::io::Result<()> {
        let data = serde_json::to_string(&model::RuleSets {
            run_id: &run.id,
            rule_sets: run.rule_sets(),
        })?;
        if sent.as_ref() == Some(&data) || !run.is_current() {
            return Ok(());
        }
        self.send_json("rule-sets", &data).await?;
        *sent = Some(data);
        Ok(())
    }

    /// 发一个变了的分组，返回下一次什么时候再看。
    async fn groups(&mut self, run: &Run, pass: &mut GroupsPass) -> std::io::Result<Instant> {
        let now = Instant::now();
        if pass.target.is_none() {
            let version = run.hub.sync(run);
            if version <= pass.floor {
                return Ok(now + GROUPS_RECHECK);
            }
            pass.target = Some(version);
            pass.index = 0;
            pass.started = Some(now);
        }
        match run.hub.next_after(pass.floor, pass.index) {
            Some((index, group)) => {
                pass.index = index + 1;
                #[derive(Serialize)]
                struct Event<'a> {
                    run_id: &'a str,
                    group: &'a serde_json::value::RawValue,
                }
                if let Ok(group) = serde_json::from_str(&group) {
                    self.send(
                        "group",
                        &Event {
                            run_id: &run.id,
                            group,
                        },
                    )
                    .await?;
                }
            }
            // 这一轮发完了。途中又变了的比 `target` 新，下一轮会发：离这一轮开始至少 GROUPS_INTERVAL
            None => {
                pass.floor = pass.target.take().unwrap_or(pass.floor);
                return Ok(pass.started.map_or(now, |at| now.max(at + GROUPS_INTERVAL)));
            }
        }
        Ok(now)
    }

    /// 每秒一帧，对准内核的整秒。
    async fn traffic(&mut self, run: &Run) -> std::io::Result<Instant> {
        let page = run.control.traffic(self.traffic);
        // 这一秒里已经过了多少：等到下一秒结束再读。没取到时间就隔一秒
        let wait = page
            .sampled_ms
            .map_or(1000, |ms| 1000 - ms % 1000 + TRAFFIC_MARGIN_MS);
        let cursor = self.traffic.replace(page.to);
        self.send("traffic", &model::Traffic::new(&run.id, cursor, page))
            .await?;
        Ok(Instant::now() + Duration::from_millis(wait))
    }

    async fn connections(&mut self, run: &Run) -> std::io::Result<Instant> {
        let page = pages::connections(run, self.connections, CONNECTIONS_PAGE);
        self.connections = Some(page.next);
        let more = page.body.more;
        if page.body.reset || !page.body.connections.is_empty() {
            self.send("connections", &page.body).await?;
        }
        Ok(Instant::now()
            + if more {
                Duration::ZERO
            } else {
                CONNECTIONS_INTERVAL
            })
    }

    async fn logs(&mut self) -> std::io::Result<Instant> {
        let Some(buffer) = &self.shared.logs else {
            return Ok(Instant::now() + LOGS_INTERVAL);
        };
        let page = pages::logs(
            buffer,
            &self.shared.process_id,
            self.logs,
            LOGS_PAGE,
            self.subscription.level,
        );
        self.logs = Some(page.next);
        let more = page.body.more;
        if page.body.reset || page.body.gap || !page.body.records.is_empty() {
            self.send("logs", &page.body).await?;
        }
        Ok(Instant::now() + if more { Duration::ZERO } else { LOGS_INTERVAL })
    }

    /// 续传标记：各主题已经写出去的位置。调用的人先把这一帧的游标记下，再发这一帧。
    fn resume(&self) -> String {
        let number = |n: Option<u64>| n.map_or("-".to_string(), |n| n.to_string());
        format!(
            "1;{};{};{};{};{};{}",
            self.shared.process_id,
            self.run.as_deref().unwrap_or("-"),
            self.connections
                .map_or("-".to_string(), |c| format!("{}.{}", c.seq, c.floor)),
            number(self.traffic),
            number(self.logs),
            model::level_name(self.subscription.level),
        )
    }

    async fn send(&mut self, event: &str, data: &impl Serialize) -> std::io::Result<()> {
        let data = serde_json::to_string(data)?;
        self.send_json(event, &data).await
    }

    /// `data` 是 serde_json 的紧凑输出：里面没有换行，正好是 SSE 的一行 data。
    async fn send_json(&mut self, event: &str, data: &str) -> std::io::Result<()> {
        let frame = format!("event: {event}\nid: {}\ndata: {data}\n\n", self.resume());
        self.write(frame.as_bytes()).await
    }

    async fn write(&mut self, frame: &[u8]) -> std::io::Result<()> {
        match tokio::time::timeout(WRITE_TIMEOUT, self.conn.chunk(frame)).await {
            Ok(result) => result?,
            Err(_) => return Err(std::io::ErrorKind::TimedOut.into()),
        }
        self.written = Instant::now();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 续传标记解得回来；写法不对的当没有。
    #[test]
    fn resume_round_trip() {
        let resume = Resume::parse("1;p1;r1;12.3;45;678;info").unwrap();
        assert_eq!(
            resume,
            Resume {
                process: "p1".into(),
                run: "r1".into(),
                connections: Some(ConnCursor { seq: 12, floor: 3 }),
                traffic: Some(45),
                logs: Some(678),
                level: "info".into(),
            }
        );
        let partial = Resume::parse("1;p1;-;-;-;9;trace").unwrap();
        assert_eq!(
            (partial.connections, partial.traffic, partial.logs),
            (None, None, Some(9))
        );
        for bad in ["", "2;p;r;-;-;-;info", "1;p;r", "garbage"] {
            assert_eq!(Resume::parse(bad), None, "{bad}");
        }
    }
}
