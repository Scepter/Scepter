//! DNS 缓存。key 是 (服务器, 域名, 记录类型)：同一个域名问不同的服务器，结果分开存。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::message::RecordType;

type Key = (String, String, RecordType);

struct Entry {
    ips: Vec<IpAddr>,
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

    pub fn get(&self, server: &str, domain: &str, rtype: RecordType) -> Option<Vec<IpAddr>> {
        let key = (server.to_string(), domain.to_string(), rtype);
        let inner = self.inner.lock().unwrap();
        let entry = inner.entries.get(&key)?;
        (entry.expires > Instant::now()).then(|| entry.ips.clone())
    }

    /// 写入一条。`network` 是查询发出时的 [`network`](Self::network)，之后换过网就不写。
    pub fn insert(
        &self,
        server: &str,
        domain: &str,
        rtype: RecordType,
        ips: Vec<IpAddr>,
        ttl: u32,
        network: u64,
    ) {
        if ttl == 0 {
            return;
        }
        let key = (server.to_string(), domain.to_string(), rtype);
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

    #[test]
    fn bounded() {
        let cache = Cache::new(2);
        let ip = vec![IpAddr::from([1, 1, 1, 1])];
        cache.insert("a", "x.com", RecordType::A, ip.clone(), 60, 0);
        cache.insert("b", "x.com", RecordType::A, ip.clone(), 60, 0);
        assert_eq!(cache.get("a", "x.com", RecordType::A), Some(ip.clone()));
        // 不同服务器分开存
        assert_eq!(cache.get("c", "x.com", RecordType::A), None);

        // 满了：挤掉最早的 a
        cache.insert("c", "x.com", RecordType::A, ip.clone(), 60, 0);
        assert_eq!(cache.inner.lock().unwrap().entries.len(), 2);
        assert_eq!(cache.get("a", "x.com", RecordType::A), None);
        // 更新已有的不挤掉别的
        cache.insert("b", "x.com", RecordType::A, ip.clone(), 60, 0);
        assert_eq!(cache.get("c", "x.com", RecordType::A), Some(ip.clone()));
        assert_eq!(cache.inner.lock().unwrap().order.len(), 2);

        // TTL 为 0 不缓存
        cache.insert("d", "x.com", RecordType::A, ip, 0, 0);
        assert_eq!(cache.get("d", "x.com", RecordType::A), None);
    }

    /// 换网之前发出的查询，回来时不写缓存。
    #[test]
    fn stale_network_is_not_written() {
        let cache = Cache::new(8);
        let ip = vec!["1.1.1.1".parse().unwrap()];
        let before = cache.network();
        cache.network_changed();
        cache.insert("a", "x.com", RecordType::A, ip.clone(), 60, before);
        assert!(cache.get("a", "x.com", RecordType::A).is_none());
        cache.insert("a", "x.com", RecordType::A, ip.clone(), 60, cache.network());
        assert_eq!(cache.get("a", "x.com", RecordType::A), Some(ip));
    }
}
