//! 合并相同的并发查询（singleflight）：同一个 key 已经有查询在途时，后来的一起等它的结果，
//! 不再各发一个、各占一个上游名额。很多连接同时访问同一个新域名时（打开一个网页），上游只收到一个查询。
//!
//! 约定：
//! - 在途的查询是一个共享的 future（[`Shared`]），等待者（[`Waiter`]）都轮询它；另外还有一个任务一起等（[`Drivers`]），
//!   等待者全走了也照样查完：结果写进缓存，借来的连接还回池里。拨号用不到的另一族地址（`Late`）就是这样被丢掉的，
//!   要是查询跟着它取消，结果永远进不了缓存，每次拨号都要再等它、再拆一条连接。
//! - 没人等的查询只用空着的名额，不能让有人等的查询多等：只要有查询在排队等名额（[`Drivers::queue`]：
//!   `dns-inflight`、连接名额，它自己要排队也算），任务马上放弃它，连同它占着的名额和连接。不然上游一直不回答
//!   某一族时，被丢掉的查询会占着名额问到超时，挡住别的域名。又有人加入等它时照常推动。
//! - 这样的任务有上限，满了的查询不起任务，退回由等待者推动：所有人都走了，查询（连同它的上游名额）跟着 drop。
//!   实例停止时（[`Drivers::close`]）任务全部取消。
//! - 表里只记弱引用，没人拿着的查询不会被表留住。它的表项在下一次同一个 key 加入时替换掉，
//!   表变大时顺带清一遍，不会一直攒着。
//! - 查询自己带着时限，后来加入的不会把它延长，任务也就不会一直留着。
//! - 查完后由查询自己把表项删掉（只删自己那一代，不会删掉之后新建的）。

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use futures_util::FutureExt;
use futures_util::future::{Shared, WeakShared};
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

pub type Boxed<V> = Pin<Box<dyn Future<Output = V> + Send>>;

pub struct Flights<K, V> {
    inner: Mutex<Inner<K, V>>,
}

struct Inner<K, V> {
    /// 每个查询一个编号，删表项时认人；也是建过几个查询，按它摊销清理。
    next: u64,
    flights: HashMap<K, Entry<V>>,
}

/// 表里的一个查询：编号、弱引用，和在等它的人数（后来加入的也要记上）。
struct Entry<V> {
    id: u64,
    flight: WeakShared<Boxed<V>>,
    waiters: Arc<Count>,
}

impl<K, V> Default for Flights<K, V> {
    fn default() -> Self {
        Flights {
            inner: Mutex::new(Inner {
                next: 0,
                flights: HashMap::new(),
            }),
        }
    }
}

impl<K, V> Flights<K, V>
where
    K: Eq + Hash + Clone + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    /// 等 `key` 的结果：已经有在途的就一起等它，否则用 `query` 新建一个，交给 `drivers` 推动。
    pub fn join(
        self: &Arc<Self>,
        key: K,
        drivers: &Drivers,
        query: impl FnOnce() -> Boxed<V>,
    ) -> Waiter<V> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(entry) = inner.flights.get(&key)
            && let Some(flight) = entry.flight.upgrade()
        {
            return Waiter::new(flight, &entry.waiters);
        }
        let id = inner.next;
        inner.next += 1;
        let (flights, query, owner) = (self.clone(), query(), key.clone());
        let flight = (Box::pin(async move {
            let value = query.await;
            flights.finish(&owner, id);
            value
        }) as Boxed<V>)
            .shared();
        let weak = flight.downgrade().expect("刚建的还没完成");
        // 没人拿着了的查询留下的表项：每建 64 个查询清一遍，平摊下来每次很便宜
        if id % 64 == 63 {
            inner
                .flights
                .retain(|_, entry| entry.flight.upgrade().is_some());
        }
        let waiters = Arc::new(Count::default());
        inner.flights.insert(
            key,
            Entry {
                id,
                flight: weak,
                waiters: waiters.clone(),
            },
        );
        drop(inner);
        // 先记上这个等待者再起任务：任务看到的人数不会是 0
        let waiter = Waiter::new(flight.clone(), &waiters);
        drivers.drive(flight, waiters);
        waiter
    }

    /// 网络变了：之后的调用不再合并进现在在途的查询（它们的 socket 还在旧网络上），各自重新查。
    /// 已经在等的照常等完，查完时发现表项不是自己的了，也不会删掉新的。
    pub fn clear(&self) {
        self.inner.lock().unwrap().flights.clear();
    }

    /// 查询 `id` 查完了：表项还是它的就删掉。
    fn finish(&self, key: &K, id: u64) {
        let mut inner = self.inner.lock().unwrap();
        if inner.flights.get(key).is_some_and(|entry| entry.id == id) {
            inner.flights.remove(key);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().unwrap().flights.len()
    }
}

/// 等一个合并查询的结果。drop 时少记一个在等的人（见 [`Drivers`]）。
pub struct Waiter<V> {
    flight: Shared<Boxed<V>>,
    waiters: Arc<Count>,
}

impl<V> Waiter<V> {
    fn new(flight: Shared<Boxed<V>>, waiters: &Arc<Count>) -> Self {
        waiters.add();
        Waiter {
            flight,
            waiters: waiters.clone(),
        }
    }
}

impl<V: Clone> Future for Waiter<V> {
    type Output = V;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<V> {
        self.flight.poll_unpin(cx)
    }
}

impl<V> Drop for Waiter<V> {
    fn drop(&mut self) {
        self.waiters.sub();
    }
}

/// 推动在途查询的任务（见模块文档）。A/AAAA 和 ECH 的合并表共用一份。
pub struct Drivers {
    /// 同时最多几个任务，一个任务一个名额。
    permits: Arc<Semaphore>,
    /// 实例停止：取消所有任务，之后也不再起。
    closed: CancellationToken,
    /// 在排队等名额的查询数（[`queue`](Self::queue)）：不是 0 时，没人等的查询让开。
    queued: Arc<Count>,
}

impl Drivers {
    /// 同时最多 `max` 个任务。
    pub fn new(max: usize) -> Self {
        Drivers {
            permits: Arc::new(Semaphore::new(max)),
            closed: CancellationToken::new(),
            queued: Arc::default(),
        }
    }

    /// 排队等一个名额（`acquire`：`dns-inflight` 名额、连接名额）。有空的名额时直接拿，不经过这里：
    /// 排队的这段时间里，没人等的查询都放弃，让出它们占着的名额（见模块文档）。
    pub async fn queue<T>(&self, acquire: impl Future<Output = T>) -> T {
        self.queued.add();
        let _queued = Queued(&self.queued);
        acquire.await
    }

    /// 起一个任务一起等 `flight`，直到它查完；在等它的人数是 `waiters`，没人等了、又有查询在排队时放弃它。
    /// 名额满了、已经停止、不在 tokio 运行时里时不起，由等待者推动。
    fn drive<F>(&self, flight: F, waiters: Arc<Count>)
    where
        F: Future + Send + 'static,
        F::Output: Send,
    {
        if self.closed.is_cancelled() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            return;
        };
        let (closed, queued) = (self.closed.clone(), self.queued.clone());
        runtime.spawn(async move {
            let _permit = permit;
            tokio::select! {
                () = closed.cancelled() => {}
                _ = flight => {}
                () = unwanted(&waiters, &queued) => {}
            }
        });
    }

    /// 实例停止：取消所有任务。还有等待者的查询由等待者接着推动（它们也正在被取消），没有的跟着 drop。
    pub fn close(&self) {
        self.closed.cancel();
    }
}

/// 一个在排队的查询：drop 时离开队伍（拿到了名额，或者不等了）。
struct Queued<'a>(&'a Count);

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.0.sub();
    }
}

/// 等到没人在等这个查询、同时有查询在排队等名额。
async fn unwanted(waiters: &Count, queued: &Count) {
    loop {
        waiters.until(|n| n == 0).await;
        queued.until(|n| n > 0).await;
        // 等排队的时候又有人加入了：接着推动，等它再没人等
        if waiters.get() == 0 {
            return;
        }
    }
}

/// 一个变了能等到的计数：在等一个查询的人数，在排队等名额的查询数。
#[derive(Default)]
struct Count {
    n: AtomicUsize,
    changed: Notify,
}

impl Count {
    fn add(&self) {
        self.n.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn sub(&self) {
        self.n.fetch_sub(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn get(&self) -> usize {
        self.n.load(Ordering::SeqCst)
    }

    /// 等到计数满足 `ok`。
    async fn until(&self, ok: impl Fn(usize) -> bool) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            // 先登记再看：看过之后、等之前的变化也不会漏掉
            changed.as_mut().enable();
            if ok(self.get()) {
                return;
            }
            changed.await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::oneshot;

    use super::*;

    /// 一个要等 `release` 才返回的查询，记下被建了几次。
    fn slow(started: &Arc<AtomicUsize>, release: oneshot::Receiver<u32>) -> Boxed<u32> {
        started.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { release.await.unwrap_or(0) })
    }

    #[tokio::test]
    async fn concurrent_callers_share_one_query() {
        let flights = Arc::new(Flights::default());
        let drivers = Drivers::new(8);
        let started = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::channel();
        let mut rx = Some(rx);
        let a = flights.join("k", &drivers, || slow(&started, rx.take().unwrap()));
        let b = flights.join("k", &drivers, || unreachable!("在途的应该被合并"));
        tx.send(7).unwrap();
        assert_eq!(tokio::join!(a, b), (7, 7));
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(flights.len(), 0, "查完删掉表项");

        // 查完之后再来的是新的查询
        let (tx, rx) = oneshot::channel();
        let c = flights.join("k", &drivers, || slow(&started, rx));
        tx.send(8).unwrap();
        assert_eq!(c.await, 8);
        assert_eq!(started.load(Ordering::SeqCst), 2);
    }

    /// 换网后新来的不合并进旧的查询，各查各的；旧的照样查完，不会删掉新的表项。
    #[tokio::test]
    async fn clear_starts_fresh_queries() {
        let flights = Arc::new(Flights::default());
        let drivers = Drivers::new(8);
        let started = Arc::new(AtomicUsize::new(0));
        let (old_tx, old_rx) = oneshot::channel();
        let old = flights.join("k", &drivers, || slow(&started, old_rx));
        flights.clear();
        let (new_tx, new_rx) = oneshot::channel();
        let new = flights.join("k", &drivers, || slow(&started, new_rx));
        assert_eq!(started.load(Ordering::SeqCst), 2, "新的单独查");
        old_tx.send(1).unwrap();
        assert_eq!(old.await, 1);
        assert_eq!(flights.len(), 1, "旧的查完不删新的表项");
        new_tx.send(2).unwrap();
        assert_eq!(new.await, 2);
        assert_eq!(flights.len(), 0);
    }

    /// 等待者走了不影响别人；所有人都走了，查询由任务推动着照样查完，查完前再来的合并进它。
    #[tokio::test]
    async fn abandoned_query_finishes() {
        let flights = Arc::new(Flights::default());
        let drivers = Drivers::new(8);
        let started = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::channel();
        let first = flights.join("k", &drivers, || slow(&started, rx));
        let second = flights.join("k", &drivers, || unreachable!());
        drop(first);
        tx.send(5).unwrap();
        assert_eq!(second.await, 5);

        let (tx, rx) = oneshot::channel::<u32>();
        let only = flights.join("k", &drivers, || slow(&started, rx));
        // 轮询一下再走，模拟等到一半走掉
        assert!(
            tokio::time::timeout(Duration::from_millis(10), only)
                .await
                .is_err()
        );
        assert!(!tx.is_closed(), "没人等了，查询还在");
        let again = flights.join("k", &drivers, || unreachable!("还在途，合并进去"));
        tx.send(6).unwrap();
        assert_eq!(again.await, 6);
        assert_eq!(started.load(Ordering::SeqCst), 2);
        // 等任务也收尾
        tokio::task::yield_now().await;
        assert_eq!(flights.len(), 0);
        assert_eq!(drivers.permits.available_permits(), 8, "查完任务就结束");
    }

    /// 有查询开始排队等名额时，没人等的查询马上放弃；又有人等着的照常推动，等它再没人等了才放弃。
    /// 没有查询排队时，没人等的照样查完。
    #[tokio::test]
    async fn abandoned_query_yields_to_queue() {
        let flights = Arc::new(Flights::default());
        let drivers = Drivers::new(8);
        let started = Arc::new(AtomicUsize::new(0));
        let (mut abandoned_tx, rx) = oneshot::channel::<u32>();
        drop(flights.join("a", &drivers, || slow(&started, rx)));
        tokio::task::yield_now().await;
        assert!(!abandoned_tx.is_closed(), "没人排队，照样查");
        let (mut rejoined_tx, rx) = oneshot::channel::<u32>();
        drop(flights.join("b", &drivers, || slow(&started, rx)));
        let again = flights.join("b", &drivers, || unreachable!("还在途，合并进去"));

        let mut queued = Box::pin(drivers.queue(std::future::pending::<()>()));
        assert!(futures_util::poll!(queued.as_mut()).is_pending());
        tokio::time::timeout(Duration::from_secs(1), abandoned_tx.closed())
            .await
            .expect("没人等的放弃了");
        tokio::task::yield_now().await;
        assert!(!rejoined_tx.is_closed(), "有人等的照常推动");
        drop(again);
        tokio::time::timeout(Duration::from_secs(1), rejoined_tx.closed())
            .await
            .expect("再没人等时放弃");

        // 排队结束了：没人等的又能照样查完
        drop(queued);
        let (tx, rx) = oneshot::channel::<u32>();
        drop(flights.join("c", &drivers, || slow(&started, rx)));
        tokio::task::yield_now().await;
        assert!(!tx.is_closed());
        tx.send(1).unwrap();
        tokio::task::yield_now().await;
        assert_eq!(drivers.permits.available_permits(), 8, "任务都结束了");
        assert_eq!(started.load(Ordering::SeqCst), 3);
    }

    /// 任务满了的查询退回由等待者推动：所有人都走了就取消，下一次重新查。停止以后同样，正在跑的任务也取消。
    #[tokio::test]
    async fn bounded_and_closed() {
        let flights = Arc::new(Flights::default());
        let drivers = Drivers::new(1);
        let started = Arc::new(AtomicUsize::new(0));
        let (mut driven_tx, driven_rx) = oneshot::channel::<u32>();
        let driven = flights.join("a", &drivers, || slow(&started, driven_rx));
        drop(driven);
        assert_eq!(drivers.permits.available_permits(), 0);
        let (tx, rx) = oneshot::channel::<u32>();
        let undriven = flights.join("b", &drivers, || slow(&started, rx));
        drop(undriven);
        assert!(tx.is_closed(), "没有任务推动，跟着最后一个等待者 drop");
        tokio::task::yield_now().await;
        assert!(!driven_tx.is_closed(), "有任务推动的还在查");

        drivers.close();
        tokio::time::timeout(Duration::from_secs(1), driven_tx.closed())
            .await
            .expect("停止时任务取消，没人等的查询跟着 drop");
        assert_eq!(drivers.permits.available_permits(), 1);
        let (tx, rx) = oneshot::channel::<u32>();
        drop(flights.join("c", &drivers, || slow(&started, rx)));
        assert!(tx.is_closed(), "停止以后不再起任务");
    }
}
