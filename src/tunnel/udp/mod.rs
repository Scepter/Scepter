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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::watch;
use tokio::task::JoinSet;

use self::mapping::Mapping;
use super::connections::Handle;
use super::{Live, Reject, Shared, Tunnel};
use crate::budget::Held;
use crate::dns::Via;
use crate::packet::unreachable_allowed;
use crate::session::Address;

/// 每个映射最多排多少个还没处理的包，满了就丢。
const MAPPING_QUEUE: usize = 256;
/// 每个会话最多排多少个还没交给入站的回包。
const REPLY_QUEUE: usize = 1024;

/// 发回给客户端的一个包。入站发完、丢掉它时，它占着的缓冲预算还回去。
pub struct Reply {
    /// 发给哪个客户端地址。
    pub client: SocketAddr,
    /// 客户端看到的发送方。是 [`ReplyKind::Unreachable`] 时是客户端原来的目标。
    pub from: Address,
    pub kind: ReplyKind,
    data: Held,
}

/// 回包是什么。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyKind {
    /// 发给客户端的 UDP 包，载荷是 [`Reply::data`]。
    Data,
    /// `from` 拒绝了客户端发给它的包（规则 `reject`，docs/design/reject.md 第 5 节）：TUN 回一个 ICMP 端口不可达，
    /// 引用 [`Reply::quote`]（原包包头）和 [`Reply::data`]（原包载荷）。只有交过包头
    /// （[`UdpSession::submit_quoted`]）的入站才会收到，别的入站忽略它。
    Unreachable,
}

impl Reply {
    pub fn data(&self) -> &[u8] {
        self.data.data()
    }

    /// 被拒绝的原包包头，见 [`ReplyKind::Unreachable`]。
    pub fn quote(&self) -> Option<&[u8]> {
        self.data.quote()
    }
}

/// 一组 NAT 映射，归一个入站会话所有（比如一次 socks5 UDP ASSOCIATE）。
/// drop 时它的所有映射、通道一起结束。
///
/// 它可能一直开着，跨过重载：每个新映射用当时的配置，重载时已有的映射都结束，下一个包重新建。
pub struct UdpSession {
    shared: Arc<Shared>,
    /// 现在的配置，和它被换掉的通知。
    tunnel: Arc<Tunnel>,
    tunnels: watch::Receiver<Arc<Tunnel>>,
    inbound: Arc<str>,
    /// 每个来源一个映射，这里是它的包队列。映射结束时由 [`recv`](Self::recv) 删掉。
    mappings: HashMap<SocketAddr, mpsc::Sender<(Address, Held)>>,
    /// 映射的任务，结束时返回自己的来源。
    tasks: JoinSet<SocketAddr>,
    /// [`submit_dns`](Self::submit_dns) 交来的查询，一个查询一个任务。
    dns: JoinSet<()>,
    /// 自己留一个发送端，这样 `reply_rx` 永远不会因为没有发送端而结束。
    /// 交给映射的回包队列（自己留一个发送端，见上）和 ICMP 的总限频。
    replies: Replies,
    reply_rx: mpsc::Receiver<Reply>,
}

impl Live {
    /// `inbound` 是入站的 tag。
    pub fn udp_session(&self, inbound: Arc<str>) -> UdpSession {
        let (tunnel, tunnels) = self.follow();
        UdpSession::new(tunnel, tunnels, inbound)
    }
}

impl Tunnel {
    /// 只用这一份配置的会话：重载后不换到新的，已有的映射结束，新来的包也马上丢掉。
    pub fn udp_session(self: &Arc<Self>, inbound: Arc<str>) -> UdpSession {
        // 发送端没了，永远不会有变化
        let (_, tunnels) = watch::channel(self.clone());
        UdpSession::new(self.clone(), tunnels, inbound)
    }
}

impl UdpSession {
    fn new(tunnel: Arc<Tunnel>, tunnels: watch::Receiver<Arc<Tunnel>>, inbound: Arc<str>) -> Self {
        let (reply_tx, reply_rx) = mpsc::channel(REPLY_QUEUE);
        UdpSession {
            shared: tunnel.shared.clone(),
            tunnel,
            tunnels,
            inbound,
            mappings: HashMap::new(),
            tasks: JoinSet::new(),
            dns: JoinSet::new(),
            replies: Replies::new(reply_tx),
            reply_rx,
        }
    }

    pub(crate) fn counters(&self) -> &crate::udp_stats::UdpCounters {
        self.shared.udp_counters()
    }

    /// 这个会话的 ICMP 不可达总限频，同一块网卡的 ping 会话共用（[`Live::echo_session`](super::Live::echo_session)）。
    pub(crate) fn unreachable_limit(&self) -> Arc<UnreachableLimit> {
        self.replies.unreachable.clone()
    }

    /// 重载了就换到新的配置：已有的映射不再收包，它们自己也会结束（`Lifetime::retired`）。
    fn follow(&mut self) {
        // 只读一个原子数，每个包看一次不贵
        if self.tunnels.has_changed().unwrap_or(false) {
            self.switch();
        }
    }

    fn switch(&mut self) {
        // 发布的一方接着也会触发，这里先做：映射看到的是重载，不是会话关闭
        self.tunnel.lifetime.retired.cancel();
        self.tunnel = self.tunnels.borrow_and_update().clone();
        self.mappings.clear();
    }

    /// 交给 Tunnel 一个包：`source` 发往 `dst`。不会等待，队列满了、预算不够或者映射太多时丢包。
    /// 先确定有地方放，再拿预算、复制。
    pub fn submit(&mut self, source: SocketAddr, dst: Address, payload: &[u8]) {
        self.submit_quoted(source, dst, &[], payload);
    }

    /// 同 [`submit`](Self::submit)，带上收到这个包时的原始包头（IP 头到 UDP 头末尾）：规则拒绝时
    /// 用它回 ICMP 端口不可达（[`ReplyKind::Unreachable`]）。空的、放不下的（超过 [`crate::budget::HEADROOM`]）就不回。
    pub fn submit_quoted(
        &mut self,
        source: SocketAddr,
        dst: Address,
        header: &[u8],
        payload: &[u8],
    ) {
        self.follow();
        if let Some(queue) = self.mappings.get(&source) {
            match queue.try_reserve() {
                Ok(slot) => {
                    if let Some(payload) = self.shared.udp_buffer.hold_quoted(header, payload) {
                        slot.send((dst, payload));
                    }
                    return;
                }
                Err(TrySendError::Full(())) => {
                    self.counters().mapping_queue_rejects.inc();
                    tracing::trace!("{source} 的 UDP 队列已满，丢包");
                    return;
                }
                // 这个映射刚结束（空闲超时），还没来得及删，建一个新的
                Err(TrySendError::Closed(())) => {}
            }
        }

        let Some(permit) = self.shared.udp_mappings.take() else {
            self.shared.reject(Reject::UdpMapping);
            return;
        };
        let Some(payload) = self.shared.udp_buffer.hold_quoted(header, payload) else {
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
            self.replies.clone(),
        );
        let run = mapping.run(rx, permit);
        self.tasks.spawn(self.shared.track(async move {
            run.await;
            source
        }));
    }

    /// 交给 Tunnel 一个确定是 DNS 查询的包：`client` 发往 `dst`，由 DNS 模块回答，应答的发送方是 `dst`。
    /// 不建 NAT 映射，不经过路由：用在规则里已经确定要劫持的地址上（TUN 的 `system-dns`）。
    /// 系统每个查询都换一个源端口，走 [`submit`](Self::submit) 的话每个查询都占一个映射名额十秒，
    /// 查询一密，映射名额就被占满，DNS 和其他 UDP 一起断（真机实测）。
    /// 不会等待：同时在答的查询太多（`Tunnel::system_dns_concurrency`）、预算不够时丢掉，客户端会重试。
    pub fn submit_dns(&mut self, client: SocketAddr, dst: SocketAddr, query: &[u8]) {
        self.follow();
        if self.dns.len() >= self.tunnel.system_dns_concurrency {
            // 答完了、还没被 recv 回收的不算
            while let Some(done) = self.dns.try_join_next() {
                dns_done(done);
            }
            if self.dns.len() >= self.tunnel.system_dns_concurrency {
                self.shared.reject(Reject::SystemDns);
                return;
            }
        }
        let Some(query) = self.shared.udp_buffer.hold(query) else {
            return;
        };
        self.shared.connections().count_upload(query.data().len());
        let tunnel = self.tunnel.clone();
        let inbound = self.inbound.clone();
        let replies = self.replies.tx.clone();
        // 网络变了（Live::reset）、重载了时和映射一样结束：上游查询的 socket 还在旧网卡上
        let reset = tunnel.shared.network.next();
        self.dns.spawn(self.shared.track(async move {
            tokio::select! {
                biased;
                () = tunnel.lifetime.retired.cancelled() => {}
                () = reset => {}
                () = answer_dns(&tunnel, &inbound, client, Address::Ip(dst), query, &replies, None) => {}
            }
        }));
    }

    /// 不等待，把已经排着的回包再取最多 `limit` 个交给 `f`，返回取了几个。
    ///
    /// 入站收客户端的包是一次一批（[`crate::dial::READ_BATCH`]），回包也要按批取：每次唤醒只取一个的话，
    /// 两边都忙时回包只分到约 1/批量 的处理机会，回包队列很快排满，过载时几乎全丢。
    pub fn drain_replies(&mut self, limit: usize, mut f: impl FnMut(Reply)) -> usize {
        let mut n = 0;
        while n < limit {
            let Ok(reply) = self.reply_rx.try_recv() else {
                break;
            };
            f(reply);
            n += 1;
        }
        n
    }

    /// 取一个要发回客户端的包。可以在等待中途取消。
    pub async fn recv(&mut self) -> Reply {
        loop {
            tokio::select! {
                Some(reply) = self.reply_rx.recv() => return reply,
                // 回收结束的映射。同一个来源可能已经建了新映射，那个的队列还开着，不删
                Some(joined) = self.tasks.join_next() => match joined {
                    Ok(source) => {
                        if self.mappings.get(&source).is_some_and(|q| q.is_closed()) {
                            self.mappings.remove(&source);
                        }
                    }
                    // 映射自己的代码 panic 了：只丢掉这个映射，会话和入站照常（TUN 的同一个任务还管着 TCP）。
                    // 不知道是哪个来源的，任务已经结束的映射队列都关了，一起删掉
                    Err(e) => {
                        tracing::error!("UDP 映射的任务出错退出了: {e}");
                        self.mappings.retain(|_, queue| !queue.is_closed());
                    }
                },
                Some(done) = self.dns.join_next() => dns_done(done),
                // 没有包来时也要放掉旧的配置
                Ok(()) = self.tunnels.changed() => self.switch(),
            }
        }
    }
}

/// 回收一个回答 system-dns 查询的任务。它 panic 了只丢这一个查询（客户端会重试），不影响会话。
fn dns_done(done: Result<(), tokio::task::JoinError>) {
    if let Err(e) = done
        && e.is_panic()
    {
        tracing::error!("回答 DNS 查询的任务出错退出了: {e}");
    }
}

/// ICMP 端口不可达最多引用多少字节载荷：IPv6 的错误包总长 1280 减去 IPv6 头、ICMPv6 头、被引用的 IPv6 和 UDP 或 ICMP Echo 头。
/// 多的不留着：排队时只占用得上的预算。
pub(super) const UNREACHABLE_PAYLOAD: usize = 1280 - 40 - 8 - 40 - 8;

/// 每个会话（一块 TUN 网卡一个）每秒最多回几个 ICMP 端口不可达（docs/design/reject.md 第 5 节）。
const UNREACHABLE_PER_SECOND: u32 = 64;

/// ICMP 端口不可达的总限频，会话里所有映射共用：每一秒的窗口里最多 [`UNREACHABLE_PER_SECOND`] 个。
/// 在占用回包队列之前检查，超出的不回（被拒绝的包照样丢），也不占那个目标每秒一次的额度。
/// 每个映射里同一个目标每秒一个的限频在映射里，这里管轮换源端口、目标的客户端。
/// UDP 拒绝和 ping 的不可达共用一个（同一块网卡，docs/design/icmp.md 第 3 节）。
#[derive(Default)]
pub(crate) struct UnreachableLimit(Mutex<(Option<Instant>, u32)>);

impl UnreachableLimit {
    pub(crate) fn allow(&self) -> bool {
        let now = Instant::now();
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let (window, sent) = &mut *state;
        if window.is_none_or(|start| now.duration_since(start) >= Duration::from_secs(1)) {
            *window = Some(now);
            *sent = 0;
        }
        *sent += 1;
        *sent <= UNREACHABLE_PER_SECOND
    }
}

/// 映射回包要用的：会话的回包队列和 ICMP 总限频。
#[derive(Clone)]
pub(super) struct Replies {
    pub tx: mpsc::Sender<Reply>,
    unreachable: Arc<UnreachableLimit>,
}

impl Replies {
    /// 一个会话的：新的总限频。
    pub(super) fn new(tx: mpsc::Sender<Reply>) -> Self {
        Replies {
            tx,
            unreachable: Arc::default(),
        }
    }
}

/// 告诉客户端 `from` 拒绝了它的包（[`ReplyKind::Unreachable`]）。`data` 是被拒绝的那个包，
/// 没有原包包头（不是 TUN 交来的）、地址不该回应、超出总限频、回包队列满了时不发。
/// 原包就地截到引用得上的长度，多余的预算马上还回去。返回发出去没有：没发出去的不占这个目标每秒一次的额度。
fn unreachable(
    tunnel: &Tunnel,
    replies: &Replies,
    client: SocketAddr,
    from: Address,
    mut data: Held,
) -> bool {
    let (Some(_), Address::Ip(dst)) = (data.quote(), &from) else {
        return false;
    };
    if !unreachable_allowed(dst.ip(), client.ip()) || !replies.unreachable.allow() {
        return false;
    }
    let slot = match replies.tx.try_reserve() {
        Ok(slot) => slot,
        Err(TrySendError::Full(())) => {
            tunnel.shared.reject(Reject::UdpReplyQueue);
            return false;
        }
        Err(TrySendError::Closed(())) => return false,
    };
    data.truncate(UNREACHABLE_PAYLOAD);
    slot.send(Reply {
        client,
        from,
        kind: ReplyKind::Unreachable,
        data,
    });
    true
}

/// 回答一个被劫持的 DNS 查询，应答交给会话，发送方是 `dst`（客户端原来的目标）。
/// 查询期间一直占着它的预算。`conn` 是查询所属的 flow 的记录（TUN 的 `system-dns` 没有）：
/// 应答记进它的下行；等上游回答期间它被关闭了，应答就不交了。
async fn answer_dns(
    tunnel: &Tunnel,
    inbound: &str,
    client: SocketAddr,
    dst: Address,
    query: Held,
    replies: &mpsc::Sender<Reply>,
    conn: Option<&Handle>,
) {
    let answer = match tunnel.dns.exchange(query.data(), inbound, Via::Udp).await {
        Ok(answer) => answer,
        // 一个查询失败不影响其他查询；客户端自己会重试
        Err(e) => return tracing::debug!("{client} 的 DNS 查询失败: {e}"),
    };
    if conn.is_some_and(Handle::close_requested) {
        return;
    }
    if deliver(replies, tunnel, client, dst, &answer) {
        match conn {
            Some(conn) => conn.download(answer.len()),
            // system-dns 不进连接表，只记进总量
            None => tunnel.shared.connections().count_download(answer.len()),
        }
    }
}

/// 把一个回包交给会话，返回交出去了没有。不等待：队列满了或者预算不够就丢，UDP 本来就可能丢包。
/// 会话已经关闭时也丢掉，映射马上会被取消。先占队列的位置再复制：队列满时（过载）不白复制一遍。
fn deliver(
    replies: &mpsc::Sender<Reply>,
    tunnel: &Tunnel,
    client: SocketAddr,
    from: Address,
    data: &[u8],
) -> bool {
    let slot = match replies.try_reserve() {
        Ok(slot) => slot,
        Err(TrySendError::Full(())) => {
            tunnel.shared.reject(Reject::UdpReplyQueue);
            return false;
        }
        Err(TrySendError::Closed(())) => return false,
    };
    let Some(data) = Held::new(&tunnel.shared.udp_buffer, data) else {
        return false;
    };
    slot.send(Reply {
        client,
        from,
        kind: ReplyKind::Data,
        data,
    });
    true
}

#[cfg(test)]
mod tests;
