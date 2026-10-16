//! TCP 的地址转换表：一条"客户端 → 目标"的连接对应一个端口。
//!
//! 客户端的包改写成"网卡的下一个地址:这个端口 → 监听"后交给系统的 TCP 协议栈，
//! 监听接受连接时、系统回包时，按这个端口找回原来的客户端和目标。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

/// 连接结束（或者一直没被接受）后，端口至少空闲这么久才换给别的连接：
/// 比各系统 TIME_WAIT 最长的 4 分钟还长，旧连接迟到的包不会被当成新连接的。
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
    /// 下次从哪个端口开始找空闲的。轮着用，同一个端口尽量隔久一点再用。
    next: u16,
}

struct Entry {
    flow: Flow,
    /// 最后一次有包经过。
    active: Instant,
    /// 监听接受的连接还没结束。这时不管空闲多久都不回收（比如没开 keepalive 的 SSH）。
    open: bool,
}

impl Nat {
    pub fn new() -> Self {
        Nat {
            inner: Mutex::new(Inner {
                ports: HashMap::new(),
                entries: HashMap::new(),
                next: *PORTS.start(),
            }),
        }
    }

    /// 客户端发出的包：返回改写用的端口。只有 SYN 能建新的转换，别的包找不到就返回 None（丢掉）；
    /// 重传的 SYN 拿到同一个端口，由系统协议栈去重。端口都占满时也返回 None。
    pub fn forward(&self, flow: Flow, syn: bool) -> Option<u16> {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        if let Some(&port) = inner.ports.get(&flow) {
            inner.entries.get_mut(&port)?.active = now;
            return Some(port);
        }
        if !syn {
            return None;
        }
        let port = inner.allocate(now)?;
        inner.ports.insert(flow, port);
        inner.entries.insert(
            port,
            Entry {
                flow,
                active: now,
                open: false,
            },
        );
        Some(port)
    }

    /// 系统协议栈回给客户端的包：按端口找回原来的连接。
    pub fn back(&self, port: u16) -> Option<Flow> {
        let mut inner = self.inner.lock().unwrap();
        let entry = inner.entries.get_mut(&port)?;
        entry.active = Instant::now();
        Some(entry.flow)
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
    /// 找一个空闲的端口：没用过的，或者连接已经结束、空闲够久的。旧的转换在这时才删掉，
    /// 所以表最多有端口数那么大。
    fn allocate(&mut self, now: Instant) -> Option<u16> {
        for _ in PORTS {
            let port = self.next;
            self.next = if port == *PORTS.end() {
                *PORTS.start()
            } else {
                port + 1
            };
            match self.entries.get(&port) {
                None => return Some(port),
                Some(e) if !e.open && now - e.active > IDLE => {
                    self.ports.remove(&e.flow);
                    self.entries.remove(&port);
                    return Some(port);
                }
                Some(_) => {}
            }
        }
        None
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
        if let Some(entry) = inner.entries.get_mut(&self.port) {
            entry.open = false;
            entry.active = Instant::now();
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

    #[test]
    fn syn_creates_and_retransmit_reuses() {
        let nat = Nat::new();
        assert_eq!(nat.forward(flow(1), false), None);
        let port = nat.forward(flow(1), true).unwrap();
        assert_eq!(nat.forward(flow(1), true), Some(port));
        assert_eq!(nat.forward(flow(1), false), Some(port));
        assert_ne!(nat.forward(flow(2), true), Some(port));
        assert_eq!(nat.back(port), Some(flow(1)));
        assert_eq!(nat.back(port.wrapping_sub(1)), None);
    }

    /// 把所有端口都占上，`first` 是第一个分到的端口。
    fn fill(nat: &Nat) -> u16 {
        let first = nat.forward(flow(0), true).unwrap();
        for i in 1..PORTS.len() {
            assert!(nat.forward(flow(i as u16), true).is_some());
        }
        first
    }

    #[tokio::test(start_paused = true)]
    async fn reuse_only_idle_and_closed() {
        let nat = Arc::new(Nat::new());
        let first = fill(&nat);
        let (_, open) = nat.open(first).unwrap();
        // 端口满了，没有空闲够久的
        assert_eq!(nat.forward(flow(u16::MAX), true), None);

        // 空闲够久，但第一个连接还开着，跳过它用第二个
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        let second = nat.forward(flow(u16::MAX), true).unwrap();
        assert_eq!(second, first + 1);
        assert_eq!(nat.back(second), Some(flow(u16::MAX)));

        // 连接结束后还要再空闲够久
        drop(open);
        assert_eq!(nat.forward(flow(u16::MAX - 1), true), Some(first + 2));
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        nat.inner.lock().unwrap().next = first;
        assert_eq!(nat.forward(flow(u16::MAX - 2), true), Some(first));
        // 旧的转换已经删掉了
        assert_eq!(nat.forward(flow(0), false), None);
    }
}
