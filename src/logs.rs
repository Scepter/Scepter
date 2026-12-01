//! 最近的日志，按序号读取。给要显示日志的宿主用（iOS 的 App 经 IPC 拉取，以后的控制接口也一样），
//! 设计见 docs/design/connections.md 第 5 节。
//!
//! 内核仍然不初始化日志（见 lib.rs）：宿主自己决定要不要 [`LogBuffer`]，把 [`layer`] 装进自己的 subscriber。
//! tracing 的 subscriber 是进程全局的，所以缓冲也是进程级的，不属于某一个 [`Instance`](crate::Instance)：
//! 启动失败的日志也在里面。
//!
//! 每条日志在这里格式化一次（消息加上其余字段 `key=value`，边写边限长），放进缓冲，再交给宿主的回调（比如写文件）。

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// 一条日志最长这么多字节（含截断标记），超出的截掉（日志里可能带着整段报文）。
const LINE_LIMIT: usize = 4 << 10;
const TRUNCATED: &str = "…（截断）";
/// 每条记录除了消息以外大约占的字节（序号、时间、级别、`VecDeque` 的槽位、`String` 的头）。
const RECORD_OVERHEAD: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl From<Level> for LogLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::ERROR => LogLevel::Error,
            Level::WARN => LogLevel::Warn,
            Level::INFO => LogLevel::Info,
            Level::DEBUG => LogLevel::Debug,
            Level::TRACE => LogLevel::Trace,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct LogRecord {
    /// 进程内从 1 开始单调递增，读取时当游标用。
    pub seq: u64,
    /// Unix 毫秒。墙钟，只用来显示。
    pub time: u64,
    pub level: LogLevel,
    pub message: Box<str>,
}

/// 一次读取的结果。
#[derive(Debug, Serialize)]
pub struct LogPage {
    /// 按序号从小到大。
    pub records: Vec<LogRecord>,
    /// 下一次从这里接着读（传给 `since`）。没有新日志时等于传进来的 `since`。
    pub next: u64,
    /// `since` 之后有日志已经被挤出缓冲：`records` 和上一次读到的之间缺了一段。
    pub gap: bool,
    /// 还没读完（受 `limit` 限制），马上再读一次。
    pub more: bool,
}

/// 最近的日志，条数和字节数都有上限，满了挤掉最旧的（字节数按 [`LINE_LIMIT`] 截过的消息算，
/// 加上每条的固定开销）。
pub struct LogBuffer {
    max_records: usize,
    max_bytes: usize,
    ring: Mutex<Ring>,
}

#[derive(Default)]
struct Ring {
    records: VecDeque<LogRecord>,
    bytes: usize,
    /// 最后一条记录的序号（还没有记录时为 0）。
    last: u64,
}

impl LogBuffer {
    pub fn new(max_records: usize, max_bytes: usize) -> Self {
        LogBuffer {
            max_records,
            max_bytes,
            ring: Mutex::default(),
        }
    }

    /// 记一条。超过 [`LINE_LIMIT`] 的截掉。
    pub fn push(&self, level: LogLevel, message: &str) {
        let mut line = Bounded::default();
        line.push_str(message);
        self.insert(level, line.finish());
    }

    fn insert(&self, level: LogLevel, message: Box<str>) {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.last += 1;
        let seq = ring.last;
        ring.bytes += message.len() + RECORD_OVERHEAD;
        ring.records.push_back(LogRecord {
            seq,
            time,
            level,
            message,
        });
        while ring.records.len() > self.max_records || ring.bytes > self.max_bytes {
            let Some(old) = ring.records.pop_front() else {
                break;
            };
            ring.bytes -= old.message.len() + RECORD_OVERHEAD;
        }
    }

    /// 读 `since` 之后的日志，最多 `limit` 条（至少 1 条）、消息合计大约不超过 `max_bytes`（至少 1 条）。
    /// 第一次读传 0。`since` 比最后一条还大（别的进程给的游标）时当成 0。
    pub fn read(&self, since: u64, limit: usize, max_bytes: usize) -> LogPage {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let since = if since > ring.last { 0 } else { since };
        // 已经挤掉的最后一条；记录的序号是连续的，直接算下标
        let evicted = ring.records.front().map_or(ring.last, |r| r.seq - 1);
        let start = since.saturating_sub(evicted) as usize;
        let mut bytes = 0;
        let records: Vec<LogRecord> = ring
            .records
            .iter()
            .skip(start)
            .take(limit.max(1))
            .take_while(|r| {
                let first = bytes == 0;
                bytes += r.message.len() + 1;
                first || bytes <= max_bytes
            })
            .cloned()
            .collect();
        let next = records.last().map_or(since.max(evicted), |r| r.seq);
        LogPage {
            gap: since < evicted,
            more: next < ring.last,
            next,
            records,
        }
    }
}

/// 把日志放进 `buffer`（可以没有），再交给 `hook`（比如宿主的回调）。级别过滤由宿主的 subscriber 负责，
/// `hook` 自己再决定要哪些。
pub fn layer<S, F>(buffer: Option<std::sync::Arc<LogBuffer>>, hook: F) -> impl Layer<S>
where
    S: Subscriber,
    F: Fn(LogLevel, &str) + Send + Sync + 'static,
{
    Recorder { buffer, hook }
}

struct Recorder<F> {
    buffer: Option<std::sync::Arc<LogBuffer>>,
    hook: F,
}

impl<S, F> Layer<S> for Recorder<F>
where
    S: Subscriber,
    F: Fn(LogLevel, &str) + Send + Sync + 'static,
{
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let level = LogLevel::from(*event.metadata().level());
        // 和 tracing_subscriber 的 fmt 一样：`消息 key=value key=value`，消息在前
        let mut line = Bounded::default();
        event.record(&mut Message(&mut line));
        event.record(&mut Fields(&mut line));
        let message = line.finish();
        // 先放进缓冲再交给回调：回调里马上来读的话，能读到这一条
        if let Some(buffer) = &self.buffer {
            buffer.insert(level, message.clone());
        }
        (self.hook)(level, &message);
    }
}

/// 只取 `message` 字段。
struct Message<'a>(&'a mut Bounded);

impl Visit for Message<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        }
    }
}

/// 其余字段，写成 ` key=value`。
struct Fields<'a>(&'a mut Bounded);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() != "message" {
            if !self.0.text.is_empty() {
                self.0.push_str(" ");
            }
            let _ = write!(self.0, "{}={value:?}", field.name());
        }
    }
}

/// 边写边限长的一行：写到 [`LINE_LIMIT`] 就不再收（截在字符边界上），结束时加上截断标记。
/// 超长的值不会先整个格式化出来再截。
#[derive(Default)]
struct Bounded {
    text: String,
    truncated: bool,
}

impl Bounded {
    fn push_str(&mut self, s: &str) {
        let room = LINE_LIMIT - TRUNCATED.len() - self.text.len();
        if s.len() <= room {
            self.text.push_str(s);
            return;
        }
        let mut end = room;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(&s[..end]);
        self.truncated = true;
    }

    fn finish(mut self) -> Box<str> {
        if self.truncated {
            self.text.push_str(TRUNCATED);
        }
        self.text.into_boxed_str()
    }
}

impl fmt::Write for Bounded {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.truncated {
            // 让格式化提前停下：后面的内容反正都不要了
            return Err(fmt::Error);
        }
        self.push_str(s);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    const ALL: usize = usize::MAX;

    fn messages(page: &LogPage) -> Vec<&str> {
        page.records.iter().map(|r| &*r.message).collect()
    }

    fn filled(count: usize) -> LogBuffer {
        let buffer = LogBuffer::new(100, 1 << 20);
        for i in 0..count {
            buffer.push(LogLevel::Info, &format!("m{i}"));
        }
        buffer
    }

    /// 按序号接着读，按条数、字节数分页，读完 more 为 false，没有新日志时游标不动。
    #[test]
    fn read_in_pages() {
        let buffer = filled(5);
        let page = buffer.read(0, 2, ALL);
        assert_eq!(messages(&page), ["m0", "m1"]);
        assert!(page.more && !page.gap);
        let page = buffer.read(page.next, 10, 6);
        assert_eq!(messages(&page), ["m2", "m3"], "每条算上换行 3 字节");
        let page = buffer.read(page.next, 10, 0);
        assert_eq!(messages(&page), ["m4"], "至少一条");
        assert!(!page.more);
        let again = buffer.read(page.next, 10, ALL);
        assert!(again.records.is_empty());
        assert_eq!(again.next, page.next);
    }

    /// 奇怪的游标和页长：0 条当 1 条，比最后一条还大的游标当成 0，u64::MAX 不溢出。
    #[test]
    fn odd_arguments() {
        let buffer = filled(3);
        assert_eq!(messages(&buffer.read(0, 0, ALL)), ["m0"]);
        assert_eq!(messages(&buffer.read(4, 10, ALL)), ["m0", "m1", "m2"]);
        assert_eq!(buffer.read(u64::MAX, 10, ALL).records.len(), 3);
        let empty = LogBuffer::new(10, 1 << 20);
        let page = empty.read(0, 10, ALL);
        assert_eq!((page.next, page.gap, page.more), (0, false, false));
    }

    /// 条数、字节数满了挤掉最旧的；读的位置已经被挤掉时报告缺口，从最早还在的读起。
    #[test]
    fn evicts_and_reports_gap() {
        let buffer = LogBuffer::new(3, 1 << 20);
        for i in 0..5 {
            buffer.push(LogLevel::Info, &format!("m{i}"));
        }
        let page = buffer.read(0, 10, ALL);
        assert_eq!(messages(&page), ["m2", "m3", "m4"]);
        assert!(page.gap);
        assert!(!buffer.read(2, 10, ALL).gap, "m2 之前的读过了，不算缺口");

        let small = LogBuffer::new(100, 2 * RECORD_OVERHEAD + 4);
        for i in 0..4 {
            small.push(LogLevel::Info, &format!("m{i}"));
        }
        assert_eq!(messages(&small.read(0, 10, ALL)), ["m2", "m3"]);
        // 一条就超过字节上限：不留
        small.push(LogLevel::Info, &"x".repeat(1000));
        let page = small.read(0, 10, ALL);
        assert!(page.records.is_empty());
        assert_eq!(page.next, 5, "游标照样前进");
    }

    /// 超长的日志边写边截：总长不超过上限，截断标记在最后，缓冲里存的就是截过的。
    #[test]
    fn long_lines_are_bounded() {
        let buffer = Arc::new(LogBuffer::new(10, 1 << 20));
        let subscriber =
            tracing_subscriber::registry().with(layer(Some(buffer.clone()), |_, _| {}));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(big = %"字".repeat(LINE_LIMIT), "前面");
        });
        buffer.push(LogLevel::Info, &"y".repeat(LINE_LIMIT * 2));
        for record in buffer.read(0, 10, ALL).records {
            assert!(
                record.message.len() <= LINE_LIMIT,
                "{}",
                record.message.len()
            );
            assert!(record.message.ends_with(TRUNCATED));
        }
    }

    /// 消息和字段的格式与 fmt 一样，回调和缓冲拿到同一行；回调里已经能读到这一条。
    #[test]
    fn layer_formats_once() {
        let buffer = Arc::new(LogBuffer::new(10, 1 << 20));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let hook = {
            let (seen, buffer) = (seen.clone(), buffer.clone());
            move |level, line: &str| {
                let stored = buffer.read(0, 10, ALL).records.len();
                seen.lock().unwrap().push((level, line.to_string(), stored));
            }
        };
        let subscriber = tracing_subscriber::registry().with(layer(Some(buffer.clone()), hook));
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(peer = "1.2.3.4", n = 3, "连接 {} 失败", "x");
        });
        let page = buffer.read(0, 10, ALL);
        assert_eq!(
            &*page.records[0].message,
            "连接 x 失败 peer=\"1.2.3.4\" n=3"
        );
        assert_eq!(page.records[0].level, LogLevel::Warn);
        let seen = seen.lock().unwrap();
        assert_eq!(
            seen[0],
            (LogLevel::Warn, page.records[0].message.to_string(), 1)
        );
    }
}
