//! 流式上游（`tcp://`、`tls://`、`https://`）的连接池，见 docs/design/dns-transport.md 4.2。
//!
//! 一条连接同一时间只跑一个查询。连接数（建立中 + 使用中 + 空闲）有上限，满了排队；
//! 用完、检查过的连接还回来，最多留几条空闲的，空闲太久就关掉。

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use crate::dial::Stream;

/// 每台上游最多几条连接（建立中 + 使用中 + 空闲）。
const MAX_CONNECTIONS: usize = 4;
/// 最多保留几条空闲连接。
const MAX_IDLE: usize = 2;
/// 空闲多久关掉。
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
pub struct Pool {
    state: Mutex<State>,
    /// 换网时通知还在问的查询放弃（[`reset_after`](Pool::reset_after)）。
    resets: Notify,
}

struct State {
    /// 连接名额，借出一条连接（或者准备新建）时拿着。换网时换一份新的：旧网上还在握手的连接不挡新网的查询。
    slots: Arc<Semaphore>,
    /// 空闲的连接，最近还回来的在后面。
    idle: Vec<Idle>,
    /// 网络代次：换网后加一，旧代次的连接不再还回池里。
    generation: u64,
    /// 回收空闲连接的任务在不在跑。
    reaper: bool,
    /// 实例停止了：还回来的连接都关掉。
    closed: bool,
}

impl Default for State {
    fn default() -> Self {
        State {
            slots: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            idle: Vec::new(),
            generation: 0,
            reaper: false,
            closed: false,
        }
    }
}

struct Idle {
    stream: Stream,
    since: Instant,
    /// 经过哪个节点（detour 选中的），直连是 None。只借给选中同一个节点的交换（docs/design/dns-detour.md 第 6 节）。
    via: Option<Arc<[String]>>,
}

/// 借出的连接名额。拿着它才能从池里取连接或者新建。
pub struct Slot {
    _permit: OwnedSemaphorePermit,
    /// 拿名额时的网络代次。
    generation: u64,
}

impl Pool {
    /// 等一个连接名额。
    pub async fn slot(&self) -> Slot {
        loop {
            let (slots, generation) = {
                let state = self.state.lock().unwrap();
                (state.slots.clone(), state.generation)
            };
            let permit = slots.acquire_owned().await.expect("信号量不会关闭");
            // 等的时候换了网：拿到的是旧名额，换新的再等（旧网上的查询被 reset_after 取消，旧名额很快就会放出来）
            if self.state.lock().unwrap().generation == generation {
                return Slot {
                    _permit: permit,
                    generation,
                };
            }
        }
    }

    /// 有空的连接名额就拿，没有时不等。
    pub fn try_slot(&self) -> Option<Slot> {
        let state = self.state.lock().unwrap();
        let permit = state.slots.clone().try_acquire_owned().ok()?;
        Some(Slot {
            _permit: permit,
            generation: state.generation,
        })
    }

    /// 等到 `slot` 拿到以后换了网。
    pub async fn reset_after(&self, slot: &Slot) {
        self.reset_since(slot.generation).await;
    }

    /// 现在的网络代次，配合 [`reset_since`](Self::reset_since) 用。
    pub fn generation(&self) -> u64 {
        self.state.lock().unwrap().generation
    }

    /// 等到代次不再是 `generation`（换了网）。
    pub async fn reset_since(&self, generation: u64) {
        loop {
            let notified = self.resets.notified();
            tokio::pin!(notified);
            // 先登记再检查代次：检查之后、等待之前的通知也不会漏掉
            notified.as_mut().enable();
            if self.state.lock().unwrap().generation != generation {
                return;
            }
            notified.await;
        }
    }

    /// 取一条经过 `via` 的空闲连接（最近还回来的），没有时返回 None，由调用方新建。
    pub fn take(&self, slot: &Slot, via: Option<&[String]>) -> Option<Stream> {
        let mut state = self.state.lock().unwrap();
        if state.generation != slot.generation {
            return None;
        }
        let now = Instant::now();
        state
            .idle
            .retain(|idle| now.duration_since(idle.since) < IDLE_TIMEOUT);
        let i = state
            .idle
            .iter()
            .rposition(|idle| idle.via.as_deref() == via)?;
        Some(state.idle.remove(i).stream)
    }

    /// 还回一条用完、检查过的连接。换过网（代次不对）、空闲的已经够多时直接关掉。
    pub fn put(self: &Arc<Self>, slot: &Slot, via: Option<&[String]>, stream: Stream) {
        let mut state = self.state.lock().unwrap();
        if state.generation != slot.generation || state.closed {
            return;
        }
        if state.idle.len() >= MAX_IDLE {
            // 关掉最旧的，留下刚用过的
            state.idle.remove(0);
        }
        state.idle.push(Idle {
            stream,
            since: Instant::now(),
            via: via.map(Arc::from),
        });
        if !state.reaper {
            state.reaper = true;
            tokio::spawn(reap(Arc::downgrade(self)));
        }
    }

    /// 换网了：空闲的都关掉，借出去的还回来时也关掉。
    pub fn reset(&self) {
        let mut state = self.state.lock().unwrap();
        state.generation += 1;
        state.idle.clear();
        state.slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        drop(state);
        self.resets.notify_waiters();
    }

    /// 实例停止：空闲的关掉，之后还回来的也关掉。
    pub fn close(&self) {
        let mut state = self.state.lock().unwrap();
        state.closed = true;
        state.idle.clear();
    }

    #[cfg(test)]
    pub fn idle(&self) -> usize {
        self.state.lock().unwrap().idle.len()
    }
}

/// 回收空闲太久的连接：睡到最早的那条到期，清掉过期的；空闲的清空了就退出，下次有连接还回来时再起。
/// 拿着 `Weak`：池被丢掉（实例停止）后醒来就退出，连接随池一起关掉。
async fn reap(pool: Weak<Pool>) {
    loop {
        let wake = {
            let Some(pool) = pool.upgrade() else { return };
            let mut state = pool.state.lock().unwrap();
            let now = Instant::now();
            state
                .idle
                .retain(|idle| now.duration_since(idle.since) < IDLE_TIMEOUT);
            match state.idle.first() {
                Some(oldest) => oldest.since + IDLE_TIMEOUT,
                None => {
                    state.reaper = false;
                    return;
                }
            }
        };
        tokio::time::sleep_until(wake).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stream() -> Stream {
        Box::new(tokio::io::empty())
    }

    #[tokio::test(start_paused = true)]
    async fn reuse_and_idle_timeout() {
        let pool = Arc::new(Pool::default());
        let slot = pool.slot().await;
        assert!(pool.take(&slot, None).is_none());
        pool.put(&slot, None, stream());
        pool.put(&slot, None, stream());
        pool.put(&slot, None, stream());
        // 最多留两条
        assert_eq!(pool.idle(), 2);
        assert!(pool.take(&slot, None).is_some());
        assert_eq!(pool.idle(), 1);
        drop(slot);

        // 空闲 30 秒后回收任务清掉，然后退出
        tokio::time::sleep(IDLE_TIMEOUT + Duration::from_millis(1)).await;
        assert_eq!(pool.idle(), 0);
        assert!(!pool.state.lock().unwrap().reaper);

        // 退出后再还回来，回收任务重新起
        let slot = pool.slot().await;
        pool.put(&slot, None, stream());
        assert!(pool.state.lock().unwrap().reaper);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_connection_not_taken() {
        let pool = Arc::new(Pool::default());
        let slot = pool.slot().await;
        pool.put(&slot, None, stream());
        // 回收任务还没醒（同一时刻到期），取的时候也要检查
        tokio::time::advance(IDLE_TIMEOUT).await;
        assert!(pool.take(&slot, None).is_none());
    }

    #[tokio::test]
    async fn reset_drops_old_generation() {
        let pool = Arc::new(Pool::default());
        let old = pool.slot().await;
        pool.put(&old, None, stream());
        pool.reset();
        assert_eq!(pool.idle(), 0);
        // 换网前借出的，还回来时关掉；换网前拿的名额也取不到新连接
        pool.put(&old, None, stream());
        assert_eq!(pool.idle(), 0);
        let new = pool.slot().await;
        pool.put(&new, None, stream());
        assert!(pool.take(&old, None).is_none());
        assert!(pool.take(&new, None).is_some());
    }

    /// 空闲连接只借给经过同一条路径（节点和它的 detour）的交换。按 tag 的列表比较，不拼字符串：
    /// tag 可以有任何字，`a<b` 一个节点和 `[a, b]` 两跳不能混。
    #[tokio::test]
    async fn take_by_node() {
        let path = |tags: &[&str]| tags.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        let pool = Arc::new(Pool::default());
        let slot = pool.slot().await;
        pool.put(&slot, Some(&path(&["a"])), stream());
        assert!(pool.take(&slot, Some(&path(&["b"]))).is_none());
        assert!(pool.take(&slot, None).is_none());
        assert!(pool.take(&slot, Some(&path(&["a", "b"]))).is_none());
        assert!(pool.take(&slot, Some(&path(&["a"]))).is_some());
        pool.put(&slot, Some(&path(&["a", "b"])), stream());
        assert!(pool.take(&slot, Some(&path(&["a<b"]))).is_none());
        assert!(pool.take(&slot, Some(&path(&["a", "b"]))).is_some());
    }

    /// 换网时，旧代次的名额上等着的 reset_after 醒来；新代次的不醒。
    #[tokio::test]
    async fn reset_wakes_old() {
        let pool = Pool::default();
        let old = pool.slot().await;
        let waiting = pool.reset_after(&old);
        tokio::pin!(waiting);
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        pool.reset();
        waiting.await;
        let new = pool.slot().await;
        let still = tokio::time::timeout(Duration::from_millis(20), pool.reset_after(&new)).await;
        assert!(still.is_err());
        // 已经换过网再等：马上返回
        pool.reset_after(&old).await;
    }

    /// 旧网上占满名额的连接不挡换网后的查询。
    #[tokio::test]
    async fn reset_replaces_slots() {
        let pool = Pool::default();
        let old: Vec<_> =
            futures_util::future::join_all((0..MAX_CONNECTIONS).map(|_| pool.slot())).await;
        pool.reset();
        let _new = tokio::time::timeout(Duration::from_secs(1), pool.slot())
            .await
            .unwrap();
        drop(old);
    }

    #[tokio::test]
    async fn close_drops_returned() {
        let pool = Arc::new(Pool::default());
        let slot = pool.slot().await;
        pool.put(&slot, None, stream());
        pool.close();
        assert_eq!(pool.idle(), 0);
        pool.put(&slot, None, stream());
        assert_eq!(pool.idle(), 0);
    }

    #[tokio::test]
    async fn slots_limit_connections() {
        let pool = Pool::default();
        let slots: Vec<_> =
            futures_util::future::join_all((0..MAX_CONNECTIONS).map(|_| pool.slot())).await;
        let waiting = tokio::time::timeout(Duration::from_millis(20), pool.slot()).await;
        assert!(waiting.is_err());
        drop(slots);
        let _slot = pool.slot().await;
    }
}
