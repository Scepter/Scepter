//! 按游标读的三样东西：连接、流量、日志。普通请求和事件流读的是同一份，所以放在一起
//! （docs/design/control-api.md 5.4–5.6、6.3）。
//!
//! 游标对客户端是不透明的字符串，里面带着它属于谁（运行或进程）：拿别的运行的游标来读，
//! 不会被当成这次运行里的一个位置，而是从头读，并在结果里说明（`reset`）。

use serde_json::value::RawValue;

use super::model::{self, Connection, Log};
use super::run::Run;
use crate::logs::{LogBuffer, LogLevel};

/// 一页（一个响应、一个事件）的行最多编码成这么多字节，至少一行。
pub(super) const PAGE_BYTES: usize = 256 << 10;

/// 连接表的游标。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ConnCursor {
    /// 读到了哪个序号。
    pub seq: u64,
    /// 这一轮从头读开始时表的序号。这一轮交出去的行，之后的结局（关闭）序号一定比它大：
    /// 比它大、又在 `seq` 后面的关闭记录被挤掉了，才可能漏掉手上某一行的结局（见 [`connections`]）。
    pub floor: u64,
}

impl ConnCursor {
    pub fn parse(run_id: &str, text: &str) -> Option<Self> {
        let rest = text.strip_prefix(run_id)?.strip_prefix('.')?;
        let (seq, floor) = rest.split_once('.')?;
        Some(ConnCursor {
            seq: model::decimal(seq)?,
            floor: model::decimal(floor)?,
        })
    }

    /// 读到这里的客户端可能漏了手上某一行的关闭记录：`evicted`（现在被挤掉的最后一个关闭序号）在游标后面，
    /// 而且那条记录是这一轮开始之后才有的。从头读的第一页（`seq` 是 0）手上还什么都没有，不算。
    fn missed(&self, evicted: u64) -> bool {
        self.seq > 0 && evicted > self.seq.max(self.floor)
    }

    pub fn encode(&self, run_id: &str) -> String {
        format!("{run_id}.{}.{}", self.seq, self.floor)
    }
}

pub(super) struct ConnPage<'a> {
    pub body: model::Connections<'a>,
    pub next: ConnCursor,
}

/// 连接表里 `cursor` 之后的变化，最多 `limit` 行、[`PAGE_BYTES`] 字节。`cursor` 是 None 时从头读。
///
/// 从头读的一轮（一页一页直到 `more` 为假）里，行是当时还活着的连接和留着的关闭记录。客户端落后太多、
/// 关闭记录在它读到之前被挤掉时，它手上可能留着一条其实已经关了的连接，而且再也等不到它的关闭记录：
/// 这时从头再读，结果标 `reset`，客户端丢掉手上的表重建。只有这一轮开始之后才关闭的记录被挤掉才算：
/// 开始之前就关了的和这一轮交出去的行无关，它们在翻页期间接着被挤掉是常态（历史满了以后每关一条就挤一条），
/// 拿这个当理由，活跃连接多于一页时会一直从头读。
pub(super) fn connections(run: &Run, cursor: Option<ConnCursor>, limit: usize) -> ConnPage<'_> {
    let (mut cursor, mut reset) = match cursor {
        Some(cursor) => (cursor, false),
        None => (ConnCursor::default(), true),
    };
    let mut page = run.control.connections(cursor.seq, limit, false);
    if cursor.missed(page.evicted) {
        cursor = ConnCursor::default();
        reset = true;
        page = run.control.connections(0, limit, false);
    }
    if cursor.seq == 0 {
        cursor.floor = page.head;
    }
    let mut rows: Vec<Box<RawValue>> = Vec::with_capacity(page.connections.len());
    let (mut bytes, mut next, mut more) = (0, page.next, page.more);
    let mut last = cursor.seq;
    for info in page.connections {
        let rev = info.rev;
        let Ok(json) = serde_json::to_string(&Connection::new(&run.id, info)) else {
            continue;
        };
        // 超了就截在这一行之前，下一页从留下的最后一行接着读。第一行再长也要
        if !rows.is_empty() && bytes + json.len() > PAGE_BYTES {
            next = last;
            more = true;
            break;
        }
        bytes += json.len();
        last = rev;
        if let Ok(raw) = RawValue::from_string(json) {
            rows.push(raw);
        }
    }
    let next = ConnCursor {
        seq: next,
        floor: cursor.floor,
    };
    ConnPage {
        body: model::Connections {
            run_id: &run.id,
            reset,
            connections: rows,
            next: next.encode(&run.id),
            more,
            gap: page.gap,
            sampled_ms: page.sampled,
        },
        next,
    }
}

/// 流量的游标（上一次的 `to`）。别的运行的、写法不对的是 None：给时间窗的全量。
pub(super) fn parse_traffic_cursor(run_id: &str, text: &str) -> Option<u64> {
    model::decimal(text.strip_prefix(run_id)?.strip_prefix('.')?)
}

/// 日志的游标（读到的序号）。日志缓冲属于进程，游标也跟着进程。
pub(super) fn parse_log_cursor(process_id: &str, text: &str) -> Option<u64> {
    model::decimal(text.strip_prefix(process_id)?.strip_prefix('.')?)
}

pub(super) struct LogPage<'a> {
    pub body: model::Logs<'a>,
    /// 扫到了哪个序号（过滤掉的也算读过）。
    pub next: u64,
}

/// 日志缓冲里 `cursor` 之后的日志，最多扫 `limit` 条，只留级别不低于 `level` 的。`cursor` 是 None 时从头读。
pub(super) fn logs<'a>(
    buffer: &LogBuffer,
    process_id: &'a str,
    cursor: Option<u64>,
    limit: usize,
    level: LogLevel,
) -> LogPage<'a> {
    let page = buffer.read(cursor.unwrap_or(0), limit, PAGE_BYTES);
    let (mut next, mut more) = (page.next, page.more);
    let mut records: Vec<Box<RawValue>> = Vec::new();
    let mut bytes = 0;
    for record in page.records {
        if record.level as u8 > level as u8 {
            continue;
        }
        let seq = record.seq;
        let Ok(json) = serde_json::to_string(&Log::from(record)) else {
            continue;
        };
        // 缓冲按消息的长度截过一次，这里按编码后的再截：控制字符编码后会变长。
        // 截在这一条之前，下一页从它接着读（序号是连续的）
        if !records.is_empty() && bytes + json.len() > PAGE_BYTES {
            next = seq - 1;
            more = true;
            break;
        }
        bytes += json.len();
        if let Ok(raw) = RawValue::from_string(json) {
            records.push(raw);
        }
    }
    LogPage {
        body: model::Logs {
            process_id,
            reset: cursor.is_none(),
            records,
            next: format!("{process_id}.{next}"),
            more,
            gap: page.gap,
        },
        next,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_round_trip() {
        let cursor = ConnCursor { seq: 12, floor: 3 };
        assert_eq!(ConnCursor::parse("r1", &cursor.encode("r1")), Some(cursor));
        // 别的运行的、写法不对的都不认
        for bad in ["r2.12.3", "r1.12", "r1.+1.3", "r1.12.3.4", "r1-12.3", ""] {
            assert_eq!(ConnCursor::parse("r1", bad), None, "{bad}");
        }
        assert_eq!(parse_traffic_cursor("r1", "r1.45"), Some(45));
        assert_eq!(parse_traffic_cursor("r1", "r2.45"), None);
        assert_eq!(parse_log_cursor("p1", "p1.7"), Some(7));
        assert_eq!(parse_log_cursor("p1", "p1.x"), None);
    }

    /// 什么时候要从头再读。
    #[test]
    fn restart_only_for_new_evictions() {
        // 从头读的第一页：关闭历史不全也只是不全
        assert!(!ConnCursor { seq: 0, floor: 0 }.missed(500));
        // 这一轮开始时表的序号是 500。活跃连接多于一页，第二页的游标还在前面。翻页期间接着挤掉的
        // 是这一轮开始之前就关了的（序号不超过 500）：不能因为这个再从头读，不然永远读不到后面的页
        let walking = ConnCursor {
            seq: 64,
            floor: 500,
        };
        assert!(!walking.missed(300));
        assert!(!walking.missed(500));
        // 这一轮开始之后才关的也被挤掉了：刚交出去的行可能就关在里面
        assert!(walking.missed(501));
        // 追上之后，挤掉的都在游标前面：没漏
        let caught_up = ConnCursor {
            seq: 900,
            floor: 500,
        };
        assert!(!caught_up.missed(800));
        // 落后太多，游标后面的关闭记录被挤掉了
        assert!(caught_up.missed(901));
    }
}
