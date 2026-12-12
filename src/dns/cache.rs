//! 有上限的过期表（[`TtlMap`]）：A/AAAA 的缓存（[`Cache`]）、ECH 配置的缓存（ech.rs）、real-ip 反查表（reverse.rs）共用。

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::message::RecordType;

/// A/AAAA 的缓存。key 是 (服务器, 域名, 记录类型)：同一个域名问不同的服务器，结果分开存。
/// 命中时只复制地址列表的引用计数。换网后已有的条目留着，换网前发出的查询回来时不写。
pub type Cache = TtlMap<Key, Arc<[IpAddr]>>;

/// （服务器的序号，域名，记录类型）。查一次只复制两个引用计数，不分配：服务器用序号，域名是查询时就有的 `Arc<str>`。
/// 合并查询（`flight`）也用它当 key。
pub type Key = (usize, Arc<str>, RecordType);

/// 按 TTL 过期、条数有上限的表，带网络代次。
///
/// 满了就删最早加进来的条目（先进先出）：过期的条目多半也是早加进来的，不用为了找它们扫一遍。
/// 过期的条目不单独删，等着被新的结果覆盖或者被挤出去，这样 `order` 和 `entries` 总是一一对应。
pub struct TtlMap<K, V> {
    inner: Mutex<Inner<K, V>>,
    /// 条目上限：内核可能跑在内存很紧的环境里（见 platform.md），增长的结构都要有上限。
    max: usize,
}

struct Inner<K, V> {
    /// 什么时候过期，值。
    entries: HashMap<K, (Instant, V)>,
    order: VecDeque<K>,
    /// 网络换过几次（[`network_changed`](TtlMap::network_changed)），和条目在同一把锁里：
    /// 查询发出时记下（[`network`](TtlMap::network)），写入时核对，核对和写入之间不会插进一次换网。
    network: u64,
}

impl<K: Eq + Hash + Clone, V: Clone> TtlMap<K, V> {
    pub fn new(max: usize) -> Self {
        TtlMap {
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                network: 0,
            }),
            max,
        }
    }

    /// 现在是第几代网络，发查询前记下，写入时交给 [`insert`](Self::insert)。
    pub fn network(&self) -> u64 {
        self.inner.lock().unwrap().network
    }

    /// 默认网卡换了：之前发出的查询回来时不再写进来，盖不掉换网后查到的。`forget`：已有的条目也全部作废，
    /// 否则照常用到过期。
    pub fn network_changed(&self, forget: bool) {
        let mut inner = self.inner.lock().unwrap();
        inner.network += 1;
        if forget {
            inner.entries.clear();
            inner.order.clear();
        }
    }

    /// 现在有多少条（过期了还没被挤掉的也算）。
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    /// 没过期的值。
    pub fn get(&self, key: &K) -> Option<V> {
        let inner = self.inner.lock().unwrap();
        let (expires, value) = inner.entries.get(key)?;
        (Instant::now() < *expires).then(|| value.clone())
    }

    /// 写入 `entries`，都在 `ttl` 后过期。`ttl` 为 0 不写（只用这一次）；`network` 是查询发出时的
    /// [`network`](Self::network)，之后换过网就不写。已有的 key 原地更新，先后不变；新的满了先挤掉最早的。
    pub fn insert(&self, entries: impl IntoIterator<Item = (K, V)>, ttl: Duration, network: u64) {
        if ttl.is_zero() {
            return;
        }
        let expires = Instant::now() + ttl;
        let mut inner = self.inner.lock().unwrap();
        if inner.network != network {
            return;
        }
        let Inner {
            entries: map,
            order,
            ..
        } = &mut *inner;
        for (key, value) in entries {
            if let Some(old) = map.get_mut(&key) {
                *old = (expires, value);
                continue;
            }
            if map.len() >= self.max
                && let Some(oldest) = order.pop_front()
            {
                map.remove(&oldest);
            }
            order.push_back(key.clone());
            map.insert(key, (expires, value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 服务器 `server` 上 `x.com` 的 A 记录。
    fn key(server: usize) -> Key {
        (server, "x.com".into(), RecordType::A)
    }

    fn minute() -> Duration {
        Duration::from_secs(60)
    }

    #[test]
    fn bounded() {
        let cache = Cache::new(2);
        let ip: Arc<[IpAddr]> = [IpAddr::from([1, 1, 1, 1])].into();
        cache.insert([(key(1), ip.clone())], minute(), 0);
        cache.insert([(key(2), ip.clone())], minute(), 0);
        assert_eq!(cache.get(&key(1)), Some(ip.clone()));
        // 不同服务器分开存
        assert_eq!(cache.get(&key(3)), None);

        // 满了：挤掉最早的 1
        cache.insert([(key(3), ip.clone())], minute(), 0);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&key(1)), None);
        // 更新已有的不挤掉别的，也不多占一个位置
        cache.insert([(key(2), ip.clone())], minute(), 0);
        assert_eq!(cache.get(&key(3)), Some(ip.clone()));
        assert_eq!(cache.inner.lock().unwrap().order.len(), 2);

        // TTL 为 0 不缓存
        cache.insert([(key(4), ip)], Duration::ZERO, 0);
        assert_eq!(cache.get(&key(4)), None);
    }

    /// 一次写好几条（反查表一个应答里的几个 IP）：满了按顺序挤掉最早的。
    #[test]
    fn insert_many() {
        let map = TtlMap::new(2);
        map.insert([(1, "a"), (2, "a"), (3, "a")], minute(), 0);
        assert_eq!(
            (map.get(&1), map.get(&2), map.get(&3)),
            (None, Some("a"), Some("a"))
        );
        map.insert([(3, "b"), (4, "b")], minute(), 0);
        assert_eq!(
            (map.get(&2), map.get(&3), map.get(&4)),
            (None, Some("b"), Some("b"))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn expires() {
        let map = TtlMap::new(8);
        map.insert([(1, ())], minute(), 0);
        tokio::time::advance(minute() - Duration::from_millis(1)).await;
        assert_eq!(map.get(&1), Some(()));
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(map.get(&1), None, "过期");
        assert_eq!(map.len(), 1, "过期的不单独删");
    }

    /// 换网之前发出的查询，回来时不写；`forget` 时已有的也作废。
    #[test]
    fn network_changes() {
        let cache = Cache::new(8);
        let ip: Arc<[IpAddr]> = ["1.1.1.1".parse().unwrap()].into();
        let before = cache.network();
        cache.insert([(key(1), ip.clone())], minute(), before);
        cache.network_changed(false);
        cache.insert([(key(2), ip.clone())], minute(), before);
        assert!(cache.get(&key(2)).is_none());
        assert_eq!(cache.get(&key(1)), Some(ip.clone()), "已有的留着");
        cache.insert([(key(2), ip.clone())], minute(), cache.network());
        assert_eq!(cache.get(&key(2)), Some(ip));
        cache.network_changed(true);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.inner.lock().unwrap().order.len(), 0);
    }
}
