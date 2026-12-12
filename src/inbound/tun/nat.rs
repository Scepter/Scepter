//! TCP 的地址转换表：一条"客户端 → 目标"的连接对应一个端口。IPv4、IPv6 各一张表。
//!
//! 客户端的包改写成"网卡的下一个地址:这个端口 → 监听"后交给系统的 TCP 协议栈，
//! 监听接受连接时、系统回包时，按这个端口找回原来的客户端和目标。

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

/// 连接结束（或者一直没被接受）后，端口至少空闲这么久才换给别的连接：
/// 比各系统 TIME_WAIT 最长的 4 分钟还长，旧连接迟到的包不会被当成新连接的。
/// 从开始空闲算起，迟到的包不续期：过了这么久，系统协议栈那边的旧连接早就没了。
const IDLE: Duration = Duration::from_secs(5 * 60);

const PORTS: RangeInclusive<u16> = 10000..=65535;

/// 一条被转换的连接。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Flow {
    pub client: SocketAddr,
    pub dst: SocketAddr,
}

pub struct Nat {
    inner: Mutex<Inner>,
}

struct Inner {
    ports: HashMap<Flow, u16>,
    entries: HashMap<u16, Entry>,
    /// 还没用过的端口从这里往后分，分完了是 None。
    fresh: Option<u16>,
    last: u16,
    /// 开始空闲的端口和时间，按时间先后排队，分配端口时先从队头回收空闲够久的。
    /// 一个端口每开始空闲一次排一次。和表里对不上的是过时的（连接又被接受了、又开始空闲了、
    /// 端口已经换了人），取到时跳过。
    idle: VecDeque<(u16, Instant)>,
}

struct Entry {
    flow: Flow,
    /// 监听接受的连接还没结束。这时不管空闲多久都不回收（比如没开 keepalive 的 SSH）。
    open: bool,
    /// 开始空闲的时间：建立转换时，或者连接结束时。
    since: Instant,
}

impl Nat {
    pub fn new() -> Self {
        Nat::with_ports(PORTS)
    }

    fn with_ports(ports: RangeInclusive<u16>) -> Self {
        Nat {
            inner: Mutex::new(Inner {
                ports: HashMap::new(),
                entries: HashMap::new(),
                fresh: Some(*ports.start()),
                last: *ports.end(),
                idle: VecDeque::new(),
            }),
        }
    }

    /// 判决通过的新连接的 SYN（judge.rs）：返回这个连接的转换端口，没有就分一个，端口都占满时返回 None。
    /// 只有这里会建转换：别的包（包括带 RST 的 SYN）只能查已有的（[`forward`](Self::forward)），
    /// 不经判决就占不了端口。
    ///
    /// 客户端可能用同一对地址重新连（比如固定了本地端口），新的 SYN 落在空着的旧转换上：
    /// 从现在重新算空闲，否则它可能排在队头，在监听接受之前就被换给别的连接。
    pub fn allocate(&self, flow: Flow) -> Option<u16> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        if let Some(&port) = inner.ports.get(&flow) {
            let entry = inner.entries.get_mut(&port).expect("两张表一致");
            if !entry.open {
                entry.since = now;
                inner.queue(port, now);
            }
            return Some(port);
        }
        let port = inner.allocate(now)?;
        inner.ports.insert(flow, port);
        inner.entries.insert(
            port,
            Entry {
                flow,
                open: false,
                since: now,
            },
        );
        // 一直没被接受的转换也要能回收，所以建立时就排队
        inner.queue(port, now);
        Some(port)
    }

    /// 客户端发出的包（判决的 SYN 之外的，包括重传的 SYN）：返回改写用的端口。只查已有的转换，
    /// 找不到返回 None（丢掉），不会新建。
    pub fn forward(&self, flow: Flow) -> Option<u16> {
        self.inner.lock().unwrap().ports.get(&flow).copied()
    }

    /// 只读：这个连接现在有没有转换（端口），监听是不是正接受着它。不新建、不续期。
    pub fn lookup(&self, flow: Flow) -> Option<(u16, bool)> {
        let inner = self.inner.lock().unwrap();
        let port = *inner.ports.get(&flow)?;
        Some((port, inner.entries.get(&port).is_some_and(|e| e.open)))
    }

    /// 系统协议栈回给客户端的包：按端口找回原来的连接。
    pub fn back(&self, port: u16) -> Option<Flow> {
        let inner = self.inner.lock().unwrap();
        Some(inner.entries.get(&port)?.flow)
    }

    /// 监听接受了这个端口上的连接。返回的 [`Open`] 活着时，端口不会换给别人。
    pub fn open(self: &Arc<Self>, port: u16) -> Option<(Flow, Open)> {
        let mut inner = self.inner.lock().unwrap();
        let entry = inner.entries.get_mut(&port)?;
        entry.open = true;
        let open = Open {
            nat: self.clone(),
            port,
        };
        Some((entry.flow, open))
    }
}

impl Inner {
    /// 找一个空闲的端口：先回收 `idle` 队头空闲够久的，没有才用没用过的。
    /// 旧的转换在这时才删掉。先回收再用新端口：平稳使用时表的大小接近"最近 [`IDLE`] 内的连接数 + 开着的连接数"，
    /// 不会因为新端口还没用完就一路攒到几万条早就结束的转换。一阵突发之后表不会缩回去
    /// （每次回收是一删一增），只是不再继续涨。
    ///
    /// 只看队头：队是按开始空闲的时间排的，队头不够久，后面的也不够久。
    fn allocate(&mut self, now: Instant) -> Option<u16> {
        while let Some(&(port, since)) = self.idle.front() {
            if !self.current(port, since) {
                self.idle.pop_front();
                continue;
            }
            if now - since <= IDLE {
                break;
            }
            self.idle.pop_front();
            let entry = self.entries.remove(&port).expect("刚检查过");
            self.ports.remove(&entry.flow);
            return Some(port);
        }
        let port = self.fresh?;
        self.fresh = (port < self.last).then(|| port + 1);
        Some(port)
    }

    /// 端口从 `since` 开始空闲，排进队尾。过时的排队记录多过端口数时清掉一遍，队不会无限变长。
    fn queue(&mut self, port: u16, since: Instant) {
        self.idle.push_back((port, since));
        if self.idle.len() > 2 * self.entries.len() {
            let mut idle = std::mem::take(&mut self.idle);
            idle.retain(|&(port, since)| self.current(port, since));
            self.idle = idle;
        }
    }

    /// 这条排队记录还算数：端口空着，而且就是从这时开始空闲的。
    fn current(&self, port: u16, since: Instant) -> bool {
        self.entries
            .get(&port)
            .is_some_and(|e| !e.open && e.since == since)
    }
}

/// 一条被监听接受、还没结束的连接。drop 时开始计算空闲时间。
pub struct Open {
    nat: Arc<Nat>,
    port: u16,
}

impl Drop for Open {
    fn drop(&mut self) {
        let mut inner = self.nat.inner.lock().unwrap();
        let now = Instant::now();
        if let Some(entry) = inner.entries.get_mut(&self.port) {
            entry.open = false;
            entry.since = now;
            inner.queue(self.port, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(client_port: u16) -> Flow {
        Flow {
            client: SocketAddr::from(([172, 19, 0, 1], client_port)),
            dst: SocketAddr::from(([1, 2, 3, 4], 443)),
        }
    }

    /// 只有判决过的 SYN 建转换，别的包只查；重传的 SYN 拿到同一个端口。
    #[test]
    fn only_allocate_creates() {
        let nat = Nat::new();
        assert_eq!(nat.forward(flow(1)), None);
        assert_eq!(nat.forward(flow(1)), None, "查不会新建");
        let port = nat.allocate(flow(1)).unwrap();
        assert_eq!(nat.allocate(flow(1)), Some(port));
        assert_eq!(nat.forward(flow(1)), Some(port));
        assert_ne!(nat.allocate(flow(2)), Some(port));
        assert_eq!(nat.back(port), Some(flow(1)));
        assert_eq!(nat.back(port.wrapping_sub(1)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn reuse_only_idle_and_closed() {
        let nat = Arc::new(Nat::with_ports(1..=3));
        for i in 1..=3 {
            assert_eq!(nat.allocate(flow(i)), Some(i));
        }
        let (_, open) = nat.open(1).unwrap();
        // 端口满了，没有空闲够久的
        assert_eq!(nat.allocate(flow(10)), None);

        // 空闲够久，但端口 1 的连接还开着，跳过它用端口 2
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(11)), Some(2));
        assert_eq!(nat.back(2), Some(flow(11)));
        // 旧的转换已经删掉了
        assert_eq!(nat.forward(flow(2)), None);

        // 端口 1 的连接结束后重新排队，排在端口 3、2 后面；还要再空闲够久
        drop(open);
        assert_eq!(nat.allocate(flow(12)), Some(3));
        assert_eq!(nat.allocate(flow(13)), None);
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(13)), Some(2));
        assert_eq!(nat.allocate(flow(14)), Some(1));
    }

    /// 迟到的包不续期：队头的端口一直有包经过，也照样回收，不会把表判满。
    #[tokio::test(start_paused = true)]
    async fn late_packets_do_not_extend() {
        let nat = Arc::new(Nat::with_ports(1..=2));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        assert_eq!(nat.allocate(flow(2)), Some(2));
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.back(1), Some(flow(1)));
        assert_eq!(nat.forward(flow(1)), Some(1));
        assert_eq!(nat.allocate(flow(3)), Some(1));

        // 被接受过又结束的端口，从结束时开始算，排在刚分出去的端口 1 后面
        let (_, open) = nat.open(2).unwrap();
        drop(open);
        assert_eq!(nat.allocate(flow(4)), None);
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(4)), Some(1));
        assert_eq!(nat.allocate(flow(5)), Some(2));
    }

    /// 有空闲够久的旧端口时先回收它，不用新端口：表不会一直变大。
    #[tokio::test(start_paused = true)]
    async fn reclaims_before_fresh() {
        let nat = Arc::new(Nat::with_ports(1..=3));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(2)), Some(1));
        assert_eq!(nat.forward(flow(1)), None, "旧的转换删掉了");
        // 队头不够久时才用新端口
        assert_eq!(nat.allocate(flow(3)), Some(2));
        assert_eq!(nat.inner.lock().unwrap().entries.len(), 2);
    }

    /// 空着的旧转换上来了新的 SYN：重新算空闲，不会在被接受之前换给别人。
    #[tokio::test(start_paused = true)]
    async fn new_syn_on_idle_entry_restarts() {
        let nat = Arc::new(Nat::with_ports(1..=2));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        assert_eq!(nat.allocate(flow(2)), Some(2));
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(1)), Some(1));
        // 端口 1 刚重新开始空闲，回收的是端口 2
        assert_eq!(nat.allocate(flow(3)), Some(2));
        assert_eq!(nat.allocate(flow(4)), None);
        assert_eq!(nat.back(1), Some(flow(1)));
    }
}
