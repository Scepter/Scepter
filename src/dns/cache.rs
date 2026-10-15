//! DNS 缓存。key 是 (服务器, 域名, 记录类型)：同一个域名问不同的服务器，结果分开存。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::message::RecordType;

/// 没有记录（域名不存在，或者没有这种类型的记录）时缓存多久。
/// 标准做法是读应答里 SOA 记录给的时间，这里先用固定值。
/// 不缓存的话，只有 IPv4 的域名每次都要再问一遍 AAAA。
const NEGATIVE_TTL: u32 = 30;

type Key = (String, String, RecordType);

struct Entry {
    ips: Vec<IpAddr>,
    expires: Instant,
}

pub struct Cache {
    entries: Mutex<HashMap<Key, Entry>>,
    /// 条目上限：内核可能跑在内存很紧的环境里（见 platform.md），增长的结构都要有上限。
    max_entries: usize,
}

impl Cache {
    pub fn new(max_entries: usize) -> Self {
        Cache {
            entries: Mutex::new(HashMap::new()),
            max_entries,
        }
    }

    pub fn get(&self, server: &str, domain: &str, rtype: RecordType) -> Option<Vec<IpAddr>> {
        let key = (server.to_string(), domain.to_string(), rtype);
        let entries = self.entries.lock().unwrap();
        let entry = entries.get(&key)?;
        (entry.expires > Instant::now()).then(|| entry.ips.clone())
    }

    pub fn insert(
        &self,
        server: &str,
        domain: &str,
        rtype: RecordType,
        ips: Vec<IpAddr>,
        ttl: u32,
    ) {
        let ttl = if ips.is_empty() { NEGATIVE_TTL } else { ttl };
        if ttl == 0 {
            return;
        }
        let now = Instant::now();
        let key = (server.to_string(), domain.to_string(), rtype);
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= self.max_entries && !entries.contains_key(&key) {
            entries.retain(|_, e| e.expires > now);
            // 清掉过期的还是满的：随便删一条。真正需要时再换成 LRU
            if entries.len() >= self.max_entries
                && let Some(k) = entries.keys().next().cloned()
            {
                entries.remove(&k);
            }
        }
        let expires = now + Duration::from_secs(ttl.into());
        entries.insert(key, Entry { ips, expires });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded() {
        let cache = Cache::new(2);
        let ip = vec![IpAddr::from([1, 1, 1, 1])];
        cache.insert("a", "x.com", RecordType::A, ip.clone(), 60);
        cache.insert("b", "x.com", RecordType::A, ip.clone(), 60);
        assert_eq!(cache.get("a", "x.com", RecordType::A), Some(ip.clone()));
        // 不同服务器分开存
        assert_eq!(cache.get("c", "x.com", RecordType::A), None);

        cache.insert("c", "x.com", RecordType::A, ip.clone(), 60);
        assert_eq!(cache.entries.lock().unwrap().len(), 2);

        // TTL 为 0 不缓存
        cache.insert("d", "x.com", RecordType::A, ip, 0);
        assert_eq!(cache.get("d", "x.com", RecordType::A), None);
    }
}
