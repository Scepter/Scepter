//! fake-ip 的地址池和"假 IP ↔ 域名"映射表。设计见 docs/design/README.md 4.1 和第 7 节第 8 条。
//!
//! 全内核一份（最多一个 fake-ip 服务器），与入站无关：连接不管从哪个入站进来，目标落在池里就反查。
//!
//! **槽位。** 映射表有 N 个槽，一个域名占一个，A 和 AAAA 共用。槽 i 在第 g 代用的地址是
//! `首地址 + i + (g mod G) × N`（G = 池里能放下几轮 N 个地址，IPv4、IPv6 各算各的）。
//! 所以假 IP 直接算出是哪个槽、哪一代，反查不用第二张表；正查是一张 `域名 → 槽` 的哈希表。
//!
//! **回收。** 槽按最近使用排成一条链（发出假 IP、连接反查命中、活跃的 UDP flow 续期都算使用），
//! 满了回收最久没用的那个，代数加一，换一个新地址发给新域名。用过的地址在 [`keep`](FakeIp::new)
//! （应答的 TTL）内一定有效：最久没用的槽也在这段时间内用过时不回收，这次查询失败（[`Full`]）。
//! 还缓存着旧地址的应用再连过来，查到的是 miss（连接被拒绝），而不是连到别的域名上：
//! 旧地址要等这个槽再被回收 G - 1 次后才会重新发出。
//!
//! **已有的连接。** TCP 连接在反查时就拿到了域名，之后和映射无关。UDP 的 flow 按假 IP 记，后面的包不再反查，
//! 所以 flow 拿着一个 [`Lease`]：每个包检查一次槽还是不是那一代（一次原子读，不加锁），
//! 不是了就重新路由；活跃的 flow 隔一会续一次期，不让映射被回收。
//!
//! **重启。** 映射表不落盘。每次启动随机选一个起始代数，重启前发出的地址多半对不上任何槽，连过来是 miss。
//! G 越大越可靠，所以 N 不要接近池的大小（默认 16384 个槽，`198.18.0.0/15` 能放 7 轮）。
//!
//! 分配、反查在一把锁里 O(1) 完成，不 await。DNS 查询和新连接的频率远低于收发包，一把锁足够。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

/// 链表里"没有"的下标。
const NIL: u32 = u32::MAX;

pub struct FakeIp {
    v4: Option<Range>,
    v6: Option<Range>,
    /// 槽的个数 N。
    slots: u32,
    /// 用过的地址至少保留多久（应答的 TTL）。
    keep: Duration,
    /// 每个槽现在是第几代。只在锁里改，[`Lease`] 不加锁读。一开始就分配好 N 个（每个 8 字节）。
    generations: Box<[AtomicU64]>,
    /// 已经用上的槽数（槽按顺序启用），[`Lease`] 不加锁读。
    used: AtomicU32,
    inner: Mutex<Inner>,
}

/// 映射表满了，而且所有槽都还在保留期内。
#[derive(Debug)]
pub struct Full;

/// 反查时拿到的映射：槽和当时的代数。UDP flow 拿着它检查映射还在不在。
#[derive(Clone)]
pub struct Lease {
    pool: Arc<FakeIp>,
    slot: u32,
    generation: u64,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "槽 {} 第 {} 代", self.slot, self.generation)
    }
}

impl Lease {
    /// 槽还是不是那一代（没被回收过）。不加锁。
    pub fn valid(&self) -> bool {
        self.pool.generations[self.slot as usize].load(Ordering::Acquire) == self.generation
    }

    /// 续期：算作用了一次，保留期从现在重新算。
    pub fn keep_alive(&self) {
        let mut inner = self.pool.inner.lock().unwrap();
        if self.valid() {
            inner.touch(self.slot, Instant::now());
        }
    }
}

/// 一种地址族的地址池。
struct Range {
    net: IpNet,
    /// 第一个能发的地址（网段地址的下一个），按 128 位整数算。
    first: u128,
    /// 能放下几轮 N 个地址（G），至少 1。
    generations: u64,
}

struct Inner {
    /// 用上的槽，按需增长到 N 个。
    slots: Vec<Slot>,
    index: HashMap<Arc<str>, u32>,
    /// 最近用过的槽。
    head: u32,
    /// 最久没用的槽，满了先回收它。
    tail: u32,
}

struct Slot {
    domain: Arc<str>,
    /// 最后一次用的时间。每次用都移到链表最前面，所以链表从头到尾按这个时间排好了。
    used: Instant,
    prev: u32,
    next: u32,
}

impl Range {
    fn addr(&self, slot: u32, generation: u64, slots: u32) -> IpAddr {
        let offset =
            u128::from(slot) + u128::from(generation % self.generations) * u128::from(slots);
        from_bits(self.first + offset, self.net.addr().is_ipv6())
    }

    /// 这个地址是哪个槽的第几代（mod G）。不在池里、或者在池尾凑不满一轮 N 的部分时为 None。
    fn slot(&self, ip: IpAddr, slots: u32) -> Option<(u32, u64)> {
        let offset = bits(ip).checked_sub(self.first)?;
        let n = u128::from(slots);
        let generation = u64::try_from(offset / n).ok()?;
        (generation < self.generations).then(|| ((offset % n) as u32, generation))
    }
}

/// 不能当假 IP 的网段：系统或应用会特殊对待它们（本机、链路本地、组播、IPv4 映射的 IPv6……），
/// 连接到不了 TUN，或者到了也会被换成别的地址，反查不到。
const RESERVED: [&str; 9] = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/3",
    "::/8",
    "64:ff9b::/96",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
];

impl FakeIp {
    /// 地址段、槽数、保留期都一样：重载配置时接着用原来的池，发出去的假 IP 还认得。
    pub fn same_pool(&self, other: &FakeIp) -> bool {
        let net = |range: &Option<Range>| range.as_ref().map(|r| r.net);
        net(&self.v4) == net(&other.v4)
            && net(&self.v6) == net(&other.v6)
            && self.slots == other.slots
            && self.keep == other.keep
    }

    /// `limit` 是槽数的上限（`limits.fake-ip`），实际槽数还不超过每个池能发的地址数。
    /// `keep` 是用过的地址至少保留多久。
    pub fn new(
        v4: Option<Ipv4Net>,
        v6: Option<Ipv6Net>,
        limit: usize,
        keep: Duration,
    ) -> anyhow::Result<Self> {
        if v4.is_none() && v6.is_none() {
            bail!("inet4-range、inet6-range 至少要写一个");
        }
        // IPv4 不发网段地址和广播地址，IPv6 不发网段地址（子网路由器任播地址）。
        // 先算出每个池能发几个地址，N 不超过它们，再换算成能放几轮
        let v4 = v4.map(|net| {
            let total = 1u128 << (32 - net.prefix_len());
            (IpNet::V4(net.trunc()), total.saturating_sub(2))
        });
        let v6 = v6.map(|net| {
            let total = 1u128
                .checked_shl(128 - u32::from(net.prefix_len()))
                .unwrap_or(u128::MAX);
            (IpNet::V6(net.trunc()), total - 1)
        });
        let mut slots = u32::try_from(limit).unwrap_or(u32::MAX).min(NIL - 1);
        for (net, usable) in v4.iter().chain(&v6) {
            for reserved in RESERVED {
                let reserved: IpNet = reserved.parse().expect("常量");
                if reserved.contains(&net.network()) || net.contains(&reserved.network()) {
                    bail!("{net} 和保留的网段 {reserved} 重叠，不能当假 IP");
                }
            }
            if *usable == 0 {
                bail!("{net} 里没有能发的地址");
            }
            slots = slots.min(u32::try_from(*usable).unwrap_or(u32::MAX));
        }
        if slots == 0 {
            bail!("limits.fake-ip 不能是 0");
        }
        let range = |pool: Option<(IpNet, u128)>| {
            pool.map(|(net, usable)| Range {
                net,
                first: bits(net.network()) + 1,
                generations: u64::try_from(usable / u128::from(slots)).unwrap_or(u64::MAX),
            })
        };
        // 起始代数只取 32 位：之后每回收一次加一，永远加不到 u64 的上限，不会绕回去
        let start = u64::from(getrandom::u32().context("fake-ip 的起始代数要用系统随机数")?);
        Ok(FakeIp {
            v4: range(v4),
            v6: range(v6),
            slots,
            keep,
            generations: (0..slots).map(|_| AtomicU64::new(start)).collect(),
            used: AtomicU32::new(0),
            inner: Mutex::new(Inner {
                slots: Vec::new(),
                index: HashMap::new(),
                head: NIL,
                tail: NIL,
            }),
        })
    }

    /// 启动时记一下容量：能放几轮决定了回收的旧地址多久后才会重新发出。只能放一轮时，回收的地址马上就会发给别的域名。
    pub fn log_capacity(&self, tag: &str) {
        for range in self.v4.iter().chain(&self.v6) {
            if range.generations < 2 {
                tracing::warn!(
                    "fake-ip {tag}：{} 只放得下一轮 {} 个槽，回收的地址会马上发给别的域名，还缓存着旧地址的应用会连错；把地址池调大或者 limits.fake-ip 调小",
                    range.net,
                    self.slots
                );
            } else {
                tracing::debug!(
                    "fake-ip {tag}：{}，{} 个槽，能放 {} 轮",
                    range.net,
                    self.slots,
                    range.generations
                );
            }
        }
    }

    /// 地址池的网段，IPv4 在前。
    pub fn nets(&self) -> impl Iterator<Item = IpNet> + '_ {
        self.v4.iter().chain(&self.v6).map(|r| r.net)
    }

    fn range(&self, v6: bool) -> Option<&Range> {
        if v6 {
            self.v6.as_ref()
        } else {
            self.v4.as_ref()
        }
    }

    /// 已经用上的槽数（只增不减，满了以后一直是槽数）。
    pub fn len(&self) -> usize {
        self.used.load(Ordering::Relaxed) as usize
    }

    /// `ip` 在不在地址池的网段里（不管有没有分出去）。不加锁。`ip` 要先规范化（IPv4 映射的 IPv6 还原成 IPv4）。
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.range(ip.is_ipv6())
            .is_some_and(|r| r.net.contains(&ip))
    }

    /// 给域名一个假 IP：已经有槽就用它的，没有就分一个（满了回收最久没用的）。
    /// 这种地址族没有配地址池时是 None。`domain` 已经 normalize。
    pub fn assign(&self, domain: &str, v6: bool) -> Result<Option<IpAddr>, Full> {
        let Some(range) = self.range(v6) else {
            return Ok(None);
        };
        let mut inner = self.inner.lock().unwrap();
        // 在锁里取时间：链表按时间排序靠的是"移到最前面的总是最新的"
        let now = Instant::now();
        let slot = match inner.index.get(domain) {
            Some(&slot) => {
                inner.touch(slot, now);
                slot
            }
            None => self.allocate(&mut inner, domain, now)?,
        };
        let generation = self.generations[slot as usize].load(Ordering::Relaxed);
        Ok(Some(range.addr(slot, generation, self.slots)))
    }

    /// 假 IP 对应的域名，和这时的映射（同一把锁里拿到，对得上）。
    /// 地址不在池里、还没分出去、或者槽已经被回收（代数对不上）时为 None。
    pub fn domain(self: &Arc<Self>, ip: IpAddr) -> Option<(Arc<str>, Lease)> {
        self.locate(ip)?;
        let mut inner = self.inner.lock().unwrap();
        // 锁里再找一次：可能刚被回收。代数只在锁里改，这次的结果和域名对得上
        let (slot, generation) = self.locate(ip)?;
        let domain = inner.slots[slot as usize].domain.clone();
        inner.touch(slot, Instant::now());
        let lease = Lease {
            pool: self.clone(),
            slot,
            generation,
        };
        Some((domain, lease))
    }

    /// 这个地址现在属于哪个槽，和槽当前的代数。槽还没用上、或者代数对不上时为 None。
    fn locate(&self, ip: IpAddr) -> Option<(u32, u64)> {
        let range = self.range(ip.is_ipv6())?;
        let (slot, generation) = range.slot(ip, self.slots)?;
        if slot >= self.used.load(Ordering::Acquire) {
            return None;
        }
        let current = self.generations[slot as usize].load(Ordering::Acquire);
        (current % range.generations == generation).then_some((slot, current))
    }

    /// 给新域名一个槽，放到链表最前面。满了回收最久没用的槽，它在保留期内用过时不回收。
    fn allocate(&self, inner: &mut Inner, domain: &str, now: Instant) -> Result<u32, Full> {
        let domain: Arc<str> = domain.into();
        let slot = if (inner.slots.len() as u32) < self.slots {
            let slot = inner.slots.len() as u32;
            inner.slots.push(Slot {
                domain: domain.clone(),
                used: now,
                prev: NIL,
                next: NIL,
            });
            self.used.store(slot + 1, Ordering::Release);
            slot
        } else {
            let slot = inner.tail;
            // 链表按时间排好了，链尾都还在保留期内，别的槽更是
            if now.duration_since(inner.slots[slot as usize].used) < self.keep {
                return Err(Full);
            }
            inner.unlink(slot);
            let old = std::mem::replace(&mut inner.slots[slot as usize].domain, domain.clone());
            inner.index.remove(&old);
            // 换一代：旧地址失效，拿着它的 Lease 也失效
            self.generations[slot as usize].fetch_add(1, Ordering::Release);
            slot
        };
        inner.index.insert(domain, slot);
        inner.push_front(slot, now);
        Ok(slot)
    }
}

impl Inner {
    fn touch(&mut self, slot: u32, now: Instant) {
        self.unlink(slot);
        self.push_front(slot, now);
    }

    fn unlink(&mut self, slot: u32) {
        let Slot { prev, next, .. } = self.slots[slot as usize];
        match prev {
            NIL => self.head = next,
            p => self.slots[p as usize].next = next,
        }
        match next {
            NIL => self.tail = prev,
            n => self.slots[n as usize].prev = prev,
        }
    }

    fn push_front(&mut self, slot: u32, now: Instant) {
        let head = self.head;
        let s = &mut self.slots[slot as usize];
        s.used = now;
        s.prev = NIL;
        s.next = head;
        match head {
            NIL => self.tail = slot,
            h => self.slots[h as usize].prev = slot,
        }
        self.head = slot;
    }
}

/// 地址按 128 位整数算：IPv4 直接放在低 32 位。
fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u32::from(ip).into(),
        IpAddr::V6(ip) => ip.into(),
    }
}

fn from_bits(bits: u128, v6: bool) -> IpAddr {
    if v6 {
        Ipv6Addr::from(bits).into()
    } else {
        Ipv4Addr::from(bits as u32).into()
    }
}

#[cfg(test)]
mod tests;
