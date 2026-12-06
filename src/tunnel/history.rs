//! 按秒的流量流水账：首页的流量图在离开页面、App 进了后台期间也是连续的。设计见 docs/design/connections.md 第 7 节。
//!
//! 每次计数（[`Connections`](super::connections::Connections) 的总量入口）顺手把字节记进当前这一秒的桶，
//! 不起定时器：没有流量的秒里没有计数，读出来就是 0（真的是 0，不是缺数据），锁屏空闲时不为它唤醒。
//!
//! 写和读都在锁里取时间：读的人拿到锁时取的"现在这一秒"之前的秒都已经定稿，之后才拿到锁的写入
//! 取到的时间不会更早（时钟单调），只能记进现在这一秒或者更晚，不会改写已经交给宿主的秒。

use std::sync::{Mutex, MutexGuard};

use serde::Serialize;

/// 保留最近多少个已经结束的秒。宿主离开超过这么久，再读时拿到的是这段时间窗的全量。
pub const WINDOW: u64 = 120;
/// 已经结束的 `WINDOW` 个秒加上正在记的这一秒。
const SLOTS: usize = WINDOW as usize + 1;

pub struct History {
    ring: Mutex<Ring>,
}

/// 一次读取的结果，见 [`History::read`]。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Window {
    /// 覆盖的秒是 `[from, to)`：这些秒都已经结束、定稿。`to` 是读的时候正在记的这一秒，也是下一次的游标。
    pub from: u64,
    pub to: u64,
    /// 覆盖范围里有流量的秒，`[秒号, 上行字节, 下行字节]`，按秒号从小到大。范围里没列出来的秒是 0。
    pub buckets: Vec<[u64; 3]>,
    /// 读的时候这次运行开始了多少毫秒，和 `to` 是同一次取的时间（`sampled_ms / 1000 == to`）。宿主拿它把内核的秒
    /// 换算到自己的时钟上：对准下一个整秒去读、让图平滑地滚动。这次没取到时间时没有。
    pub sampled_ms: Option<u64>,
}

impl Default for History {
    fn default() -> Self {
        History {
            ring: Mutex::new(Ring {
                born: continuous_ms(),
                ..Ring::default()
            }),
        }
    }
}

impl History {
    /// 记一笔。转发路径上调，只拿一下锁、取一次时间。
    pub fn record(&self, upload: u64, download: u64) {
        if upload == 0 && download == 0 {
            return;
        }
        let mut ring = self.lock();
        let (second, _) = ring.advance(continuous_ms());
        ring.add(second, upload, download);
    }

    /// 读 `since`（上一次的 `to`）之后已经结束的秒。第一次、游标已经掉出时间窗（或者不合理）时读时间窗的全量：
    /// 宿主看 `from` 是不是自己的游标来决定接在后面还是整个替换。
    pub fn read(&self, since: Option<u64>) -> Window {
        let mut ring = self.lock();
        let (to, sampled_ms) = ring.advance(continuous_ms());
        Window {
            sampled_ms,
            ..ring.window(to, since)
        }
    }

    fn lock(&self) -> MutexGuard<'_, Ring> {
        // 锁里只做整数运算，不会 panic；真的中毒了也照样用
        self.ring.lock().unwrap_or_else(|e| e.into_inner())
    }
}

struct Ring {
    slots: [Slot; SLOTS],
    /// 这次运行开始时的时钟读数（毫秒，[`continuous_ms`]），秒号从它算起。建表时取不到就用第一次取到的。
    born: Option<u64>,
    /// 取到过的最大的时间（这次运行开始后的毫秒）。
    latest_ms: u64,
}

#[derive(Clone, Copy)]
struct Slot {
    /// 这个槽现在记的是哪一秒。槽按 `秒号 % SLOTS` 复用，秒号对不上就是更早的、已经过期的内容。
    second: u64,
    upload: u64,
    download: u64,
}

/// 没用过的槽：秒号不会等于任何真实的秒。
const EMPTY: Slot = Slot {
    second: u64::MAX,
    upload: 0,
    download: 0,
};

impl Default for Ring {
    fn default() -> Self {
        Ring {
            slots: [EMPTY; SLOTS],
            born: None,
            latest_ms: 0,
        }
    }
}

impl Ring {
    /// 用这次取到的时间（[`continuous_ms`]，取不到是 None）更新，返回现在的秒号和这次运行开始后的毫秒。
    /// 在锁里调。秒号不往回走：取时间失败、时间比上次还早时（不会真的发生）用上一次的秒号，不换时钟——换了原点会把
    /// 写入记进更早的槽，盖掉已经交给宿主的秒。这两种情况不给毫秒：那不是这一刻的时间，宿主不能拿它对时钟。
    fn advance(&mut self, now: Option<u64>) -> (u64, Option<u64>) {
        let sampled = now.and_then(|now| {
            let born = *self.born.get_or_insert(now);
            let elapsed = now.saturating_sub(born);
            (elapsed >= self.latest_ms).then(|| {
                self.latest_ms = elapsed;
                elapsed
            })
        });
        (self.latest_ms / 1000, sampled)
    }

    fn add(&mut self, second: u64, upload: u64, download: u64) {
        let slot = &mut self.slots[(second % SLOTS as u64) as usize];
        if slot.second != second {
            *slot = Slot {
                second,
                upload: 0,
                download: 0,
            };
        }
        slot.upload = slot.upload.saturating_add(upload);
        slot.download = slot.download.saturating_add(download);
    }

    /// `to` 是现在正在记的秒。`[to - WINDOW, to)` 的槽和 `to` 的槽不是同一个，读的时候不会被这一秒的写入盖掉。
    fn window(&self, to: u64, since: Option<u64>) -> Window {
        let oldest = to.saturating_sub(WINDOW);
        let from = match since {
            Some(since) if (oldest..=to).contains(&since) => since,
            _ => oldest,
        };
        let buckets = (from..to)
            .filter_map(|second| {
                let slot = self.slots[(second % SLOTS as u64) as usize];
                (slot.second == second && (slot.upload != 0 || slot.download != 0)).then_some([
                    second,
                    slot.upload,
                    slot.download,
                ])
            })
            .collect();
        Window {
            from,
            to,
            buckets,
            sampled_ms: None,
        }
    }
}

/// 单调时钟，毫秒，**含设备睡眠的时间**：图的横轴是真实经过的时间，解锁后睡前的流量不会被挤到"刚刚"。
/// Apple 上 `CLOCK_MONOTONIC` 睡眠时照样走（`CLOCK_UPTIME_RAW` 才停，`Instant` 用的是它），Linux 上是 `CLOCK_BOOTTIME`。
/// 取不到时是 None（调用方用上一次的，不换成别的时钟）。
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn continuous_ms() -> Option<u64> {
    #[cfg(target_vendor = "apple")]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts 是有效的可写指针
    if unsafe { libc::clock_gettime(CLOCK, &mut ts) } != 0 {
        return None;
    }
    Some(ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000)
}

/// 别的平台：不含睡眠的单调时钟，一直用它。
#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn continuous_ms() -> Option<u64> {
    use std::sync::OnceLock;
    use std::time::Instant;
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    Some(ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64)
}

impl History {
    /// 所有槽里记着的字节（不管是哪一秒的）。
    #[cfg(test)]
    pub(crate) fn recorded(&self) -> (u64, u64) {
        let ring = self.lock();
        ring.slots
            .iter()
            .filter(|s| s.second != u64::MAX)
            .fold((0, 0), |(u, d), s| (u + s.upload, d + s.download))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(ring: &Ring, to: u64, since: Option<u64>) -> (u64, u64, Vec<[u64; 3]>) {
        let w = ring.window(to, since);
        (w.from, w.to, w.buckets)
    }

    #[test]
    fn idle_seconds_are_zero_not_missing() {
        let mut ring = Ring::default();
        ring.add(3, 10, 100);
        ring.add(3, 5, 0);
        ring.add(7, 0, 8);
        // 4..7 没有计数：不列出来，范围覆盖到它们就是 0
        assert_eq!(
            read(&ring, 10, None),
            (0, 10, vec![[3, 15, 100], [7, 0, 8]])
        );
    }

    #[test]
    fn current_second_is_not_returned() {
        let mut ring = Ring::default();
        ring.add(5, 1, 1);
        ring.add(6, 2, 2);
        // 6 还在记：下一次从 6 接着读
        assert_eq!(read(&ring, 6, None), (0, 6, vec![[5, 1, 1]]));
        ring.add(6, 3, 3);
        assert_eq!(read(&ring, 7, Some(6)), (6, 7, vec![[6, 5, 5]]));
    }

    #[test]
    fn delta_and_empty_delta() {
        let mut ring = Ring::default();
        ring.add(1, 1, 0);
        ring.add(4, 0, 4);
        assert_eq!(read(&ring, 3, Some(0)), (0, 3, vec![[1, 1, 0]]));
        assert_eq!(read(&ring, 5, Some(3)), (3, 5, vec![[4, 0, 4]]));
        // 同一秒里又读：空的，范围也是空的
        assert_eq!(read(&ring, 5, Some(5)), (5, 5, Vec::new()));
    }

    #[test]
    fn stale_cursor_gets_the_whole_window() {
        let mut ring = Ring::default();
        for second in 0..300 {
            ring.add(second, second, 0);
        }
        let (from, to, buckets) = read(&ring, 300, Some(10));
        assert_eq!((from, to), (300 - WINDOW, 300));
        assert_eq!(buckets.len(), WINDOW as usize);
        assert_eq!(buckets[0], [180, 180, 0]);
        assert_eq!(buckets.last(), Some(&[299, 299, 0]));
        // 游标比现在还新（不是这次运行的）：也给全量
        assert_eq!(read(&ring, 300, Some(301)).0, 300 - WINDOW);
        // 游标正好在时间窗的边上：照样接着读
        assert_eq!(read(&ring, 300, Some(180)).0, 180);
    }

    #[test]
    fn reused_slots_do_not_leak_old_seconds() {
        let mut ring = Ring::default();
        ring.add(2, 9, 9);
        // 2 + SLOTS 复用了 2 的槽
        ring.add(2 + SLOTS as u64, 1, 1);
        let to = 3 + SLOTS as u64;
        let (_, _, buckets) = read(&ring, to, None);
        assert_eq!(buckets, vec![[2 + SLOTS as u64, 1, 1]]);
        // 很久没有流量：槽里都是过期的秒，什么都不列
        assert!(read(&ring, 10_000, None).2.is_empty());
    }

    #[test]
    fn record_counts_into_the_current_second() {
        let history = History::default();
        history.record(0, 0);
        history.record(7, 70);
        // 记进了某一秒的槽（测试可能刚好跨秒，所以不看是哪一秒）；0 字节的不碰锁也不记
        let ring = history.lock();
        let used: Vec<_> = ring.slots.iter().filter(|s| s.second != u64::MAX).collect();
        assert_eq!(used.len(), 1);
        assert_eq!((used[0].upload, used[0].download), (7, 70));
        // 读到的范围一定在这次运行开始之后，而且不含正在记的秒
        let to = ring.latest_ms / 1000;
        assert!(ring.window(to, None).buckets.iter().all(|b| b[0] < to));
    }

    #[test]
    fn read_samples_the_same_instant_as_to() {
        let history = History::default();
        let w = history.read(None);
        let ms = w.sampled_ms.expect("这些平台上取得到时间");
        assert_eq!(ms / 1000, w.to);
    }

    #[test]
    fn clock_moves_forward() {
        let a = continuous_ms().unwrap();
        let b = continuous_ms().unwrap();
        assert!(b >= a);
    }

    #[test]
    fn second_never_goes_back() {
        let mut ring = Ring::default();
        // 建表时没取到时间：第一次取到的就是原点
        assert_eq!(ring.advance(None), (0, None));
        assert_eq!(ring.advance(Some(5_000_000)), (0, Some(0)));
        // 毫秒和秒号是同一次取的
        assert_eq!(ring.advance(Some(5_130_500)), (130, Some(130_500)));
        // 取不到、取到更早的：都不往回走
        assert_eq!(ring.advance(None), (130, None));
        assert_eq!(ring.advance(Some(5_001_000)), (130, None));
        assert_eq!(ring.advance(Some(5_131_000)), (131, Some(131_000)));
    }
}
