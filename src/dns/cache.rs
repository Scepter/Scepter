//! DNS 缓存。key 是 (服务器, 域名, 记录类型)：同一个域名问不同的服务器，结果分开存。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::message::RecordType;

/// （服务器的序号，域名，记录类型）。查一次只复制两个引用计数，不分配：服务器用序号，域名是查询时就有的 `Arc<str>`。
/// 合并查询（`flight`）也用它当 key。
pub type Key = (usize, Arc<str>, RecordType);

struct Entry {
    /// 命中时只复制引用计数，不复制地址。
    ips: Arc<[IpAddr]>,
    expires: Instant,
}

pub struct Cache {
    inner: Mutex<Inner>,
    /// 条目上限：内核可能跑在内存很紧的环境里（见 platform.md），增长的结构都要有上限。
    max_entries: usize,
}

/// 满了就删最早加进来的条目（先进先出）：过期的条目多半也是早加进来的，不用为了找它们扫一遍。
/// 过期的条目不单独删，等着被新的结果覆盖或者被挤出去，这样 `order` 和 `entries` 总是一一对应。
struct Inner {
    entries: HashMap<Key, Entry>,
    order: VecDeque<Key>,
    /// 网络换过几次（[`network_changed`](Cache::network_changed)），和条目在同一把锁里：
    /// 查询发出时记下（[`network`](Cache::network)），写入时核对，核对和写入之间不会插进一次换网。
    network: u64,
}

impl Cache {
    pub fn new(max_entries: usize) -> Self {
        Cache {
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                order: VecDeque::new(),
                network: 0,
            }),
            max_entries,
        }
    }

    /// 现在是第几代网络，发查询前记下，写入时交给 [`insert`](Self::insert)。
    pub fn network(&self) -> u64 {
        self.inner.lock().unwrap().network
    }

    /// 默认网卡换了：之前发出的查询回来时不再写进缓存，盖不掉换网后查到的。已有的条目留着。
    pub fn network_changed(&self) {
        self.inner.lock().unwrap().network += 1;
    }

    /// 现在有多少条（过期了还没被挤掉的也算）。
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    pub fn get(&self, key: &Key) -> Option<Arc<[IpAddr]>> {
        let inner = self.inner.lock().unwrap();
        let entry = inner.entries.get(key)?;
        (entry.expires > Instant::now()).then(|| entry.ips.clone())
    }

    /// 写入一条。`network` 是查询发出时的 [`network`](Self::network)，之后换过网就不写。
    pub fn insert(&self, key: Key, ips: Arc<[IpAddr]>, ttl: u32, network: u64) {
        if ttl == 0 {
            return;
        }
        let entry = Entry {
            ips,
            expires: Instant::now() + Duration::from_secs(ttl.into()),
        };
        let mut inner = self.inner.lock().unwrap();
        if inner.network != network {
            return;
        }
        let Inner { entries, order, .. } = &mut *inner;
        if let Some(old) = entries.get_mut(&key) {
            *old = entry;
            return;
        }
        if entries.len() >= self.max_entries
            && let Some(oldest) = order.pop_front()
        {
            entries.remove(&oldest);
        }
        order.push_back(key.clone());
        entries.insert(key, entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 服务器 `server` 上 `x.com` 的 A 记录。
    fn key(server: usize) -> Key {
        (server, "x.com".into(), RecordType::A)
    }

    #[test]
    fn bounded() {
        let cache = Cache::new(2);
        let ip: Arc<[IpAddr]> = [IpAddr::from([1, 1, 1, 1])].into();
        cache.insert(key(1), ip.clone(), 60, 0);
        cache.insert(key(2), ip.clone(), 60, 0);
        assert_eq!(cache.get(&key(1)), Some(ip.clone()));
        // 不同服务器分开存
        assert_eq!(cache.get(&key(3)), None);

        // 满了：挤掉最早的 1
        cache.insert(key(3), ip.clone(), 60, 0);
        assert_eq!(cache.inner.lock().unwrap().entries.len(), 2);
        assert_eq!(cache.get(&key(1)), None);
        // 更新已有的不挤掉别的
        cache.insert(key(2), ip.clone(), 60, 0);
        assert_eq!(cache.get(&key(3)), Some(ip.clone()));
        assert_eq!(cache.inner.lock().unwrap().order.len(), 2);

        // TTL 为 0 不缓存
        cache.insert(key(4), ip, 0, 0);
        assert_eq!(cache.get(&key(4)), None);
    }

    /// 换网之前发出的查询，回来时不写缓存。
    #[test]
    fn stale_network_is_not_written() {
        let cache = Cache::new(8);
        let ip: Arc<[IpAddr]> = ["1.1.1.1".parse().unwrap()].into();
        let before = cache.network();
        cache.network_changed();
        cache.insert(key(1), ip.clone(), 60, before);
        assert!(cache.get(&key(1)).is_none());
        cache.insert(key(1), ip.clone(), 60, cache.network());
        assert_eq!(cache.get(&key(1)), Some(ip));
    }
}
