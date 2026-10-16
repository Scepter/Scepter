//! UDP：按 flow 路由，按 NAT 映射收发。设计见 docs/architecture.md 第 1 节。
//!
//! 分两层：
//! - **flow**：同一个来源发往同一个目标的一串包，是路由的单位。第一个包决定走哪个出站，
//!   flow 有效期内不变（空闲 [`udp_timeout`](Tunnel::udp_timeout) 后重新路由）。
//! - **NAT 映射**：一个来源的所有 flow，见 [`mapping`]。同一个来源经过同一个出站的 flow 共用一个报文通道，
//!   所以不管发往哪个目标，对外都是同一个地址（RFC 4787 的 endpoint-independent mapping；
//!   范围和例外见 docs/architecture.md）；
//!   没联系过的地址发到这个端口的包也照样交给客户端（endpoint-independent filtering）。
//!   两者合起来就是俗称的 full-cone，P2P 打洞、游戏的 NAT 类型检测靠的就是这一点。
//!
//! 入站只负责协议（比如 socks5 的 UDP 包头）和校验客户端；它把收到的包交给 [`UdpSession`]，
//! 再从 [`UdpSession`] 取回包发给客户端。
//!
//! 映射的任务从不等待回包队列：满了就丢，这样它总能及时处理计时器和其他通道的事。

mod mapping;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use self::mapping::Mapping;
use super::Tunnel;
use crate::session::Address;

/// 每个映射最多排多少个还没处理的包，满了就丢。
const MAPPING_QUEUE: usize = 32;
/// 每个会话最多排多少个还没交给入站的回包。
const REPLY_QUEUE: usize = 64;

/// 发回给客户端的一个包。入站发完、丢掉它时，它占着的缓冲预算还回去。
pub struct Reply {
    /// 发给哪个客户端地址。
    pub client: SocketAddr,
    /// 客户端看到的发送方。
    pub from: Address,
    data: Held,
}

impl Reply {
    pub fn data(&self) -> &[u8] {
        &self.data.data
    }
}

/// 排队中的一个包，带着它占着的缓冲预算，丢掉时还回去。
struct Held {
    data: Vec<u8>,
    _budget: OwnedSemaphorePermit,
}

impl Held {
    /// 先拿预算再复制，预算不够时不复制、返回 None，这个包就丢了。
    fn new(budget: &Arc<Semaphore>, data: &[u8]) -> Option<Self> {
        let len = u32::try_from(data.len()).ok()?;
        let _budget = budget.clone().try_acquire_many_owned(len).ok()?;
        Some(Held {
            data: data.to_vec(),
            _budget,
        })
    }
}

/// 一组 NAT 映射，归一个入站会话所有（比如一次 socks5 UDP ASSOCIATE）。
/// drop 时它的所有映射、通道一起结束。
pub struct UdpSession {
    tunnel: Arc<Tunnel>,
    inbound: Arc<str>,
    /// 每个来源一个映射，这里是它的包队列。映射结束时由 [`recv`](Self::recv) 删掉。
    mappings: HashMap<SocketAddr, mpsc::Sender<(Address, Held)>>,
    /// 映射的任务，结束时返回自己的来源。
    tasks: JoinSet<SocketAddr>,
    /// 自己留一个发送端，这样 `reply_rx` 永远不会因为没有发送端而结束。
    reply_tx: mpsc::Sender<Reply>,
    reply_rx: mpsc::Receiver<Reply>,
}

impl Tunnel {
    /// `inbound` 是入站的 tag。
    pub fn udp_session(self: &Arc<Self>, inbound: Arc<str>) -> UdpSession {
        let (reply_tx, reply_rx) = mpsc::channel(REPLY_QUEUE);
        UdpSession {
            tunnel: self.clone(),
            inbound,
            mappings: HashMap::new(),
            tasks: JoinSet::new(),
            reply_tx,
            reply_rx,
        }
    }
}

impl UdpSession {
    /// 交给 Tunnel 一个包：`source` 发往 `dst`。不会等待，队列满了、预算不够或者映射太多时丢包。
    /// 先确定有地方放，再拿预算、复制。
    pub fn submit(&mut self, source: SocketAddr, dst: Address, payload: &[u8]) {
        if let Some(queue) = self.mappings.get(&source) {
            match queue.try_reserve() {
                Ok(slot) => {
                    if let Some(payload) = hold(&self.tunnel.udp_buffer, source, payload) {
                        slot.send((dst, payload));
                    }
                    return;
                }
                Err(TrySendError::Full(())) => {
                    tracing::trace!("{source} 的 UDP 队列已满，丢包");
                    return;
                }
                // 这个映射刚结束（空闲超时），还没来得及删，建一个新的
                Err(TrySendError::Closed(())) => {}
            }
        }

        let Ok(permit) = self.tunnel.udp_mappings.clone().try_acquire_owned() else {
            tracing::warn!("UDP 映射太多，丢掉 {source} 的包");
            return;
        };
        let Some(payload) = hold(&self.tunnel.udp_buffer, source, payload) else {
            return;
        };
        let packet = (dst, payload);
        let (queue, rx) = mpsc::channel(MAPPING_QUEUE);
        queue.try_send(packet).expect("新队列不会满");
        self.mappings.insert(source, queue);
        let mapping = Mapping::new(
            self.tunnel.clone(),
            self.inbound.clone(),
            source,
            self.reply_tx.clone(),
        );
        let run = mapping.run(rx, permit);
        self.tasks.spawn(self.tunnel.track(async move {
            run.await;
            source
        }));
    }

    /// 取一个要发回客户端的包。可以在等待中途取消。
    pub async fn recv(&mut self) -> Reply {
        loop {
            tokio::select! {
                Some(reply) = self.reply_rx.recv() => return reply,
                // 回收结束的映射。同一个来源可能已经建了新映射，那个的队列还开着，不删
                Some(source) = self.tasks.join_next() => {
                    let source = source.expect("UDP 映射任务不会 panic");
                    if self.mappings.get(&source).is_some_and(|q| q.is_closed()) {
                        self.mappings.remove(&source);
                    }
                }
            }
        }
    }
}

fn hold(budget: &Arc<Semaphore>, source: SocketAddr, payload: &[u8]) -> Option<Held> {
    let held = Held::new(budget, payload);
    if held.is_none() {
        tracing::debug!("UDP 缓冲用完了，丢掉 {source} 的包");
    }
    held
}

/// 把一个回包交给会话。不等待：队列满了或者预算不够就丢，UDP 本来就可能丢包。
/// 会话已经关闭时也丢掉，映射马上会被取消。
fn deliver(
    replies: &mpsc::Sender<Reply>,
    budget: &Arc<Semaphore>,
    client: SocketAddr,
    from: Address,
    data: &[u8],
) {
    let Some(data) = Held::new(budget, data) else {
        tracing::debug!("UDP 缓冲用完了，丢掉发给 {client} 的回包");
        return;
    };
    let reply = Reply { client, from, data };
    if let Err(TrySendError::Full(_)) = replies.try_send(reply) {
        tracing::trace!("发给 {client} 的回包排满了，丢包");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    /// 预算按字节算，包丢掉时还回去。
    #[test]
    fn budget_is_returned() {
        let budget = Arc::new(Semaphore::new(10));
        let held = Held::new(&budget, &[0; 8]).unwrap();
        assert!(Held::new(&budget, &[0; 3]).is_none(), "超出预算");
        assert!(Held::new(&budget, &[0; 2]).is_some());
        drop(held);
        assert_eq!(budget.available_permits(), 10);
    }

    /// 回包队列满了就丢，不等待，丢掉的包不占预算。
    #[test]
    fn deliver_never_waits() {
        let budget = Arc::new(Semaphore::new(1024));
        let (tx, mut rx) = mpsc::channel(1);
        let from = Address::Ip(addr());
        deliver(&tx, &budget, addr(), from.clone(), &[1; 100]);
        deliver(&tx, &budget, addr(), from, &[2; 100]);
        assert_eq!(budget.available_permits(), 1024 - 100);
        assert_eq!(rx.try_recv().unwrap().data(), [1; 100]);
        assert!(rx.try_recv().is_err());
    }
}
