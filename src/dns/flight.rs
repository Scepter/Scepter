//! 合并相同的并发查询（singleflight）：同一个 key 已经有查询在途时，后来的一起等它的结果，
//! 不再各发一个、各占一个上游名额。很多连接同时访问同一个新域名时（打开一个网页），上游只收到一个查询。
//!
//! 约定：
//! - 在途的查询由等待者轮询（[`Shared`]），没有后台任务。任何一个等待者取消都不影响别人：
//!   只要还有人在等，查询就继续；所有人都走了，查询（连同它的上游名额）跟着 drop。
//! - 表里只记弱引用，没人等的查询不会被表留住。它的表项在下一次同一个 key 加入时替换掉，
//!   表变大时顺带清一遍，不会一直攒着。
//! - 查询自己带着时限，后来加入的不会把它延长。
//! - 查完后由查询自己把表项删掉（只删自己那一代，不会删掉之后新建的）。

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use futures_util::FutureExt;
use futures_util::future::{Shared, WeakShared};

pub type Boxed<V> = Pin<Box<dyn Future<Output = V> + Send>>;

pub struct Flights<K, V> {
    inner: Mutex<Inner<K, V>>,
}

struct Inner<K, V> {
    /// 每个查询一个编号，删表项时认人；也是建过几个查询，按它摊销清理。
    next: u64,
    flights: HashMap<K, (u64, WeakShared<Boxed<V>>)>,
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
    /// 等 `key` 的结果：已经有在途的就一起等它，否则用 `query` 新建一个。
    pub fn join(self: &Arc<Self>, key: K, query: impl FnOnce() -> Boxed<V>) -> Shared<Boxed<V>> {
        let mut inner = self.inner.lock().unwrap();
        if let Some(shared) = inner.flights.get(&key).and_then(|(_, weak)| weak.upgrade()) {
            return shared;
        }
        let id = inner.next;
        inner.next += 1;
        let (flights, query, owner) = (self.clone(), query(), key.clone());
        let shared = (Box::pin(async move {
            let value = query.await;
            flights.finish(&owner, id);
            value
        }) as Boxed<V>)
            .shared();
        let weak = shared.downgrade().expect("刚建的还没完成");
        // 没人等了的查询留下的表项：每建 64 个查询清一遍，平摊下来每次很便宜
        if id % 64 == 63 {
            inner
                .flights
                .retain(|_, (_, weak)| weak.upgrade().is_some());
        }
        inner.flights.insert(key, (id, weak));
        shared
    }

    /// 网络变了：之后的调用不再合并进现在在途的查询（它们的 socket 还在旧网络上），各自重新查。
    /// 已经在等的照常等完，查完时发现表项不是自己的了，也不会删掉新的。
    pub fn clear(&self) {
        self.inner.lock().unwrap().flights.clear();
    }

    /// 查询 `id` 查完了：表项还是它的就删掉。
    fn finish(&self, key: &K, id: u64) {
        let mut inner = self.inner.lock().unwrap();
        if inner
            .flights
            .get(key)
            .is_some_and(|(current, _)| *current == id)
        {
            inner.flights.remove(key);
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().unwrap().flights.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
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
        let started = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::channel();
        let mut rx = Some(rx);
        let a = flights.join("k", || slow(&started, rx.take().unwrap()));
        let b = flights.join("k", || unreachable!("在途的应该被合并"));
        tx.send(7).unwrap();
        assert_eq!(tokio::join!(a, b), (7, 7));
        assert_eq!(started.load(Ordering::SeqCst), 1);
        assert_eq!(flights.len(), 0, "查完删掉表项");

        // 查完之后再来的是新的查询
        let (tx, rx) = oneshot::channel();
        let c = flights.join("k", || slow(&started, rx));
        tx.send(8).unwrap();
        assert_eq!(c.await, 8);
        assert_eq!(started.load(Ordering::SeqCst), 2);
    }

    /// 换网后新来的不合并进旧的查询，各查各的；旧的照样查完，不会删掉新的表项。
    #[tokio::test]
    async fn clear_starts_fresh_queries() {
        let flights = Arc::new(Flights::default());
        let started = Arc::new(AtomicUsize::new(0));
        let (old_tx, old_rx) = oneshot::channel();
        let old = flights.join("k", || slow(&started, old_rx));
        flights.clear();
        let (new_tx, new_rx) = oneshot::channel();
        let new = flights.join("k", || slow(&started, new_rx));
        assert_eq!(started.load(Ordering::SeqCst), 2, "新的单独查");
        old_tx.send(1).unwrap();
        assert_eq!(old.await, 1);
        assert_eq!(flights.len(), 1, "旧的查完不删新的表项");
        new_tx.send(2).unwrap();
        assert_eq!(new.await, 2);
        assert_eq!(flights.len(), 0);
    }

    /// 第一个等待者走了，别人照样拿到结果；所有人都走了，查询跟着取消，下一次重新查。
    #[tokio::test]
    async fn cancel_does_not_affect_others() {
        let flights = Arc::new(Flights::default());
        let started = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = oneshot::channel();
        let first = flights.join("k", || slow(&started, rx));
        let second = flights.join("k", || unreachable!());
        drop(first);
        tx.send(5).unwrap();
        assert_eq!(second.await, 5);

        let (tx, rx) = oneshot::channel::<u32>();
        let only = flights.join("k", || slow(&started, rx));
        // 轮询一下再取消，模拟等到一半走掉
        assert!(
            tokio::time::timeout(Duration::from_millis(10), only)
                .await
                .is_err()
        );
        assert!(tx.is_closed(), "没人等了，查询被 drop");
        let (tx, rx) = oneshot::channel();
        let again = flights.join("k", || slow(&started, rx));
        tx.send(6).unwrap();
        assert_eq!(again.await, 6);
        assert_eq!(started.load(Ordering::SeqCst), 3);
        assert_eq!(flights.len(), 0);
    }
}
