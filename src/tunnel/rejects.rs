//! 名额用完时被拒绝的事：计数，并限频告警。
//!
//! 名额满了的时候往往是一大批包、连接同时被拒绝。逐个记 WARN 的话，日志本身就成了最大的开销
//! （见 apple/bench/README.md 的实测结果），所以每种原因第一次立刻告警，
//! 之后至少隔 [`INTERVAL`] 才再告警一次，报这段时间一共拒绝了多少次。不需要后台定时器：
//! 汇总在下一次拒绝时报出来，之后不再有拒绝就不报。累计次数也放进 [`Stats`](crate::Stats)。

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 同一种原因两次告警之间至少隔多久。
const INTERVAL: Duration = Duration::from_secs(10);

/// 被拒绝的是什么。
#[derive(Clone, Copy)]
pub enum Reject {
    /// UDP 映射满了，新来源的包丢掉（一个包算一次）。
    UdpMapping,
    /// UDP flow 满了（`limits.udp-flows`），新目标的包丢掉（一个包算一次）。
    UdpFlow,
    /// UDP 通道满了，建通道的请求被拒绝（一次拒绝可能连带丢掉这个 flow 攒着的几个包）。
    UdpChannel,
    /// TCP 连接满了，接受后马上关闭（一条连接算一次）。
    TcpConnection,
    /// 同时在回答的 system-dns 查询太多，查询丢掉（一个查询算一次）。
    SystemDns,
    /// UDP 缓冲预算（`limits.udp-buffer`）不够，包丢掉（一个包算一次，两个方向都算，DNS 的查询和应答也算）。
    UdpBuffer,
    /// 发回客户端的包排满了（入站来不及发），回包丢掉（一个包算一次）。
    UdpReplyQueue,
    /// 同时在等的 `method: drop` TCP 连接满了，改成立即拒绝（一条连接算一次）。
    TcpDropWait,
}

const KINDS: usize = 8;

impl Reject {
    fn describe(self) -> &'static str {
        match self {
            Reject::UdpMapping => "UDP 映射满了（limits.udp-mappings），丢掉新来源的包",
            Reject::UdpFlow => "UDP flow 满了（limits.udp-flows），丢掉发往新目标的包",
            Reject::UdpChannel => "UDP 通道满了（limits.udp-channels），新 flow 建不了通道",
            Reject::TcpConnection => "TCP 连接满了（limits.tcp-connections），关闭新连接",
            Reject::SystemDns => "同时在回答的系统 DNS 查询太多，丢掉新查询",
            Reject::UdpBuffer => "UDP 缓冲用完了（limits.udp-buffer），丢包",
            Reject::UdpReplyQueue => "发回客户端的 UDP 包排满了，丢包",
            Reject::TcpDropWait => "同时在等的 method: drop 的连接太多，改成立即拒绝",
        }
    }
}

pub struct Rejects {
    /// 每种原因的累计次数。
    counts: [AtomicU64; KINDS],
    /// 每种原因下次可以告警的时间（从 `start` 起的毫秒数）。不到时间的拒绝只计数、不加锁：
    /// 缓冲、回包队列满这几种在压力大时每个包都会发生。
    quiet_until: [AtomicU64; KINDS],
    /// 每种原因上次告警的时间，和那时的累计次数。
    warned: Mutex<[Option<(Instant, u64)>; KINDS]>,
    start: Instant,
}

impl Default for Rejects {
    fn default() -> Self {
        Rejects {
            counts: Default::default(),
            quiet_until: Default::default(),
            warned: Default::default(),
            start: Instant::now(),
        }
    }
}

impl Rejects {
    /// 记一次拒绝，必要时告警。拒绝本来就发生在名额满了的少见情况下，这里加一次锁不在热路径上。
    pub fn note(&self, kind: Reject) {
        let i = kind as usize;
        self.counts[i].fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let elapsed = now.duration_since(self.start).as_millis() as u64;
        if elapsed < self.quiet_until[i].load(Ordering::Relaxed) {
            return;
        }
        // 总数在锁里读：别的线程可能先加了数、先拿到锁，这样快照只会往前走
        let previous = {
            let mut warned = self.warned.lock().unwrap();
            let previous = warned[i];
            if previous.is_some_and(|(at, _)| now.duration_since(at) < INTERVAL) {
                return;
            }
            let count = self.counts[i].load(Ordering::Relaxed);
            warned[i] = Some((now, count));
            self.quiet_until[i].store(elapsed + INTERVAL.as_millis() as u64, Ordering::Relaxed);
            previous.map(|(at, before)| (now.duration_since(at), count - before))
        };
        // 日志回调可能慢（写到 App 那边），不在锁里调用
        match previous {
            None => tracing::warn!("{}", kind.describe()),
            Some((since, more)) => tracing::warn!(
                "{}：过去 {} 秒又有 {more} 次",
                kind.describe(),
                since.as_secs()
            ),
        }
    }

    pub fn count(&self, kind: Reject) -> u64 {
        self.counts[kind as usize].load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_every_reject_and_warns_rarely() {
        let rejects = Rejects::default();
        for _ in 0..1000 {
            rejects.note(Reject::UdpMapping);
        }
        rejects.note(Reject::TcpConnection);
        assert_eq!(rejects.count(Reject::UdpMapping), 1000);
        assert_eq!(rejects.count(Reject::TcpConnection), 1);
        assert_eq!(rejects.count(Reject::UdpFlow), 0);
        let mut warned = rejects.warned.lock().unwrap();
        // 1000 次只在第一次告警，记下的是那时的累计次数
        assert_eq!(warned[Reject::UdpMapping as usize].map(|(_, n)| n), Some(1));

        // 过了告警间隔，下一次拒绝报出这段时间的次数，快照跟上总数
        let at = warned[Reject::UdpMapping as usize].unwrap().0;
        warned[Reject::UdpMapping as usize] = Some((at - INTERVAL, 1));
        rejects.quiet_until[Reject::UdpMapping as usize].store(0, Ordering::Relaxed);
        drop(warned);
        rejects.note(Reject::UdpMapping);
        let warned = rejects.warned.lock().unwrap();
        assert_eq!(
            warned[Reject::UdpMapping as usize].map(|(_, n)| n),
            Some(1001)
        );
    }
}
