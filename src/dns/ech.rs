//! 查 ECH 的配置：HTTPS 记录（类型 65）里的 ech（docs/design/tls.md 3.1）。
//!
//! 和 A / AAAA 的查询分开缓存（值是 ECHConfigList，不是 IP），但沿用同一套：
//! 查询名额（`dns-inflight`）、总时限、在途合并（[`Flights`]）、有上限的过期表（[`TtlMap`]，换网后旧应答不写进缓存）。

use std::sync::Arc;
use std::time::Duration;

use super::cache::TtlMap;
use super::flight::Flights;

/// 缓存最多多少条。每条一个节点的配置，几百字节。
const MAX_ENTRIES: usize = 256;
/// 查不到（没有记录、没有 ech）最多缓存多久：可能只是刚开始部署。
const MAX_NEGATIVE: Duration = Duration::from_secs(60);
/// 查到了最多缓存多久。
const MAX_POSITIVE: Duration = Duration::from_secs(24 * 60 * 60);

/// （服务器的序号，查的名字，端口，节点发的 ALPN，按 TLS 的线上格式）：后两项影响哪些记录能用。
pub type Key = (usize, Arc<str>, u16, Arc<[u8]>);
/// 能用的 ECHConfigList，按优先级排好。空 = 没有。
pub type Candidates = Arc<[Vec<u8>]>;
/// 合并的查询给每个等待者一份结果。
pub type Value = Result<Candidates, (std::io::ErrorKind, String)>;

pub struct EchCache {
    entries: TtlMap<Key, Candidates>,
    pub flights: Arc<Flights<Key, Value>>,
}

impl Default for EchCache {
    fn default() -> Self {
        EchCache {
            entries: TtlMap::new(MAX_ENTRIES),
            flights: Arc::default(),
        }
    }
}

impl EchCache {
    /// 没过期的结果。外层 None = 没缓存。
    pub fn get(&self, key: &Key) -> Option<Candidates> {
        self.entries.get(key)
    }

    /// 现在是第几代网络，发查询前记下，写入时交给 [`insert`](Self::insert)。
    pub fn network(&self) -> u64 {
        self.entries.network()
    }

    /// 写入。TTL 0 不缓存（只用这一次）；查询发出后换过网也不写。
    pub fn insert(&self, key: Key, value: Candidates, ttl: u32, network: u64) {
        let cap = if !value.is_empty() {
            MAX_POSITIVE
        } else {
            MAX_NEGATIVE
        };
        let ttl = Duration::from_secs(ttl.into()).min(cap);
        self.entries.insert([(key, value)], ttl, network);
    }

    /// 换网了：旧网络上查到的配置不一定对新网络有效（比如 DNS 被换了），全部作废，在途的查询结果也不写。
    pub fn network_changed(&self) {
        self.entries.network_changed(true);
        self.flights.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: &str) -> Key {
        (0, n.into(), 443, b"\x08http/1.1"[..].into())
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_and_caps() {
        let cache = EchCache::default();
        let some: Candidates = vec![vec![1u8]].into();
        let none: Candidates = Vec::new().into();
        cache.insert(key("a"), some.clone(), 30, 0);
        cache.insert(key("zero"), some, 0, 0);
        cache.insert(key("none"), none.clone(), 3600, 0);
        assert!(!cache.get(&key("a")).unwrap().is_empty());
        assert_eq!(cache.get(&key("zero")), None, "TTL 0 不缓存");
        assert_eq!(cache.get(&key("none")), Some(none), "负缓存");
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(cache.get(&key("none")), None, "负缓存最多 60 秒");
        assert_eq!(cache.get(&key("a")), None, "过期");
    }

    #[test]
    fn bounded() {
        let cache = EchCache::default();
        for i in 0..MAX_ENTRIES + 10 {
            cache.insert(key(&i.to_string()), Vec::new().into(), 30, 0);
        }
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert_eq!(cache.get(&key("0")), None, "最早的被挤掉");
        let net = cache.network();
        cache.network_changed();
        assert_eq!(cache.get(&key(&(MAX_ENTRIES + 5).to_string())), None);
        // 换网前发出的查询回来了：不写
        cache.insert(key("late"), Vec::new().into(), 30, net);
        assert_eq!(cache.get(&key("late")), None);
    }
}
