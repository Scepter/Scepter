//! real-ip 反查：客户端查询拿到的真实 IP → 当时问的域名。
//!
//! 只是提示（docs/design/tun.md 4.2 第 4 条）：连接进来时只带着 IP，证明不了它对应的是哪一次查询
//! （CDN 上很多域名共用一个 IP，不同客户端问的也可能不一样）。所以反查出的域名只用来匹配域名规则，
//! 不改连接的目标，出站照样连这个 IP。
//!
//! 同一个 IP 被多个域名用到时，后写的覆盖先写的：连接通常紧跟着最近的一次查询，
//! `example.com` 和 `www.example.com` 指向同一个地址也是最常见的情况。
//!
//! 有效期取 TTL（从问的域名沿 CNAME 链走到地址，链上最小的），最长 [`MAX_KEEP`]：过了 TTL，
//! 这个地址可能已经不属于这个域名了。条数有上限（`limits.reverse-mapping`），满了挤掉最早写入的，和 DNS 缓存一样。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_KEEP: Duration = Duration::from_secs(60 * 60);

pub struct Reverse {
    inner: Mutex<Inner>,
    max_entries: usize,
}

/// 同 DNS 缓存：先进先出，过期的不单独删，`order` 和 `entries` 一一对应。
struct Inner {
    entries: HashMap<IpAddr, Entry>,
    order: VecDeque<IpAddr>,
}

struct Entry {
    domain: Arc<str>,
    expires: Instant,
}

impl Reverse {
    pub fn new(max_entries: usize) -> Self {
        Reverse {
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
            max_entries,
        }
    }

    /// 现在记着多少个 IP（过期了还没被挤掉的也算）。
    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().entries.len()
    }

    /// 记下应答里的 IP 是 `domain` 的。TTL 为 0 的不记（不该被缓存）。
    pub fn insert(&self, ips: &[IpAddr], domain: &str, ttl: u32) {
        if ips.is_empty() || ttl == 0 {
            return;
        }
        let keep = Duration::from_secs(ttl.into()).min(MAX_KEEP);
        let expires = Instant::now() + keep;
        let domain: Arc<str> = domain.into();
        let mut inner = self.inner.lock().unwrap();
        let Inner { entries, order } = &mut *inner;
        for ip in ips {
            // 连接的目标都规范化过（IPv4 映射的 IPv6 还原成 IPv4），这里也一样，才对得上
            let ip = ip.to_canonical();
            let entry = Entry {
                domain: domain.clone(),
                expires,
            };
            if let Some(old) = entries.get_mut(&ip) {
                *old = entry;
                continue;
            }
            if entries.len() >= self.max_entries
                && let Some(oldest) = order.pop_front()
            {
                entries.remove(&oldest);
            }
            order.push_back(ip);
            entries.insert(ip, entry);
        }
    }

    pub fn get(&self, ip: IpAddr) -> Option<Arc<str>> {
        let inner = self.inner.lock().unwrap();
        let entry = inner.entries.get(&ip)?;
        (entry.expires > Instant::now()).then(|| entry.domain.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_and_overwritten() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let reverse = Reverse::new(2);
        reverse.insert(&[ip("1.1.1.1"), ip("::1")], "a.com", 300);
        assert_eq!(reverse.get(ip("::1")).as_deref(), Some("a.com"));
        // 后写的覆盖，不占新的位置
        reverse.insert(&[ip("1.1.1.1")], "www.a.com", 300);
        assert_eq!(reverse.get(ip("1.1.1.1")).as_deref(), Some("www.a.com"));
        assert_eq!(reverse.inner.lock().unwrap().order.len(), 2);
        // 满了挤掉最早的
        reverse.insert(&[ip("2.2.2.2")], "b.com", 300);
        assert_eq!(reverse.get(ip("1.1.1.1")), None);
        assert_eq!(reverse.get(ip("2.2.2.2")).as_deref(), Some("b.com"));
        // TTL 为 0 不记
        reverse.insert(&[ip("3.3.3.3")], "c.com", 0);
        assert_eq!(reverse.get(ip("3.3.3.3")), None);
    }
}
