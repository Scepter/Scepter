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
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinSet;

use self::mapping::Mapping;
use super::connections::Handle;
use super::{Reject, Tunnel};
use crate::dial::Held;
use crate::dns::Via;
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
pub struct UdpSession {
    tunnel: Arc<Tunnel>,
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

impl Tunnel {
    /// `inbound` 是入站的 tag。
    pub fn udp_session(self: &Arc<Self>, inbound: Arc<str>) -> UdpSession {
        let (reply_tx, reply_rx) = mpsc::channel(REPLY_QUEUE);
        UdpSession {
            tunnel: self.clone(),
            inbound,
            mappings: HashMap::new(),
            tasks: JoinSet::new(),
            dns: JoinSet::new(),
            replies: Replies::new(reply_tx),
            reply_rx,
        }
    }
}

impl UdpSession {
    pub(crate) fn counters(&self) -> &crate::udp_stats::UdpCounters {
        self.tunnel.udp_counters()
    }

    /// 这个会话的 ICMP 不可达总限频，同一块网卡的 ping 会话共用（[`Tunnel::echo_session`](super::Tunnel::echo_session)）。
    pub(crate) fn unreachable_limit(&self) -> Arc<UnreachableLimit> {
        self.replies.unreachable.clone()
    }

    /// 交给 Tunnel 一个包：`source` 发往 `dst`。不会等待，队列满了、预算不够或者映射太多时丢包。
    /// 先确定有地方放，再拿预算、复制。
    pub fn submit(&mut self, source: SocketAddr, dst: Address, payload: &[u8]) {
        self.submit_quoted(source, dst, &[], payload);
    }

    /// 同 [`submit`](Self::submit)，带上收到这个包时的原始包头（IP 头到 UDP 头末尾）：规则拒绝时
    /// 用它回 ICMP 端口不可达（[`ReplyKind::Unreachable`]）。空的、放不下的（超过 [`crate::dial::HEADROOM`]）就不回。
    pub fn submit_quoted(
        &mut self,
        source: SocketAddr,
        dst: Address,
        header: &[u8],
        payload: &[u8],
    ) {
        if let Some(queue) = self.mappings.get(&source) {
            match queue.try_reserve() {
                Ok(slot) => {
                    if let Some(payload) = hold(&self.tunnel, header, payload) {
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

        let Ok(permit) = self.tunnel.udp_mappings.clone().try_acquire_owned() else {
            self.tunnel.reject(Reject::UdpMapping);
            return;
        };
        let Some(payload) = hold(&self.tunnel, header, payload) else {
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
        self.tasks.spawn(self.tunnel.track(async move {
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
        if self.dns.len() >= self.tunnel.system_dns_concurrency {
            // 答完了、还没被 recv 回收的不算
            while let Some(done) = self.dns.try_join_next() {
                dns_done(done);
            }
            if self.dns.len() >= self.tunnel.system_dns_concurrency {
                self.tunnel.reject(Reject::SystemDns);
                return;
            }
        }
        let Some(query) = hold(&self.tunnel, &[], query) else {
            return;
        };
        self.tunnel.connections.count_upload(query.data().len());
        let tunnel = self.tunnel.clone();
        let inbound = self.inbound.clone();
        let replies = self.replies.tx.clone();
        // 网络变了（Tunnel::reset）时和映射一样结束：上游查询的 socket 还在旧网卡上
        let reset = tunnel.reset_signal();
        self.dns.spawn(self.tunnel.clone().track(async move {
            tokio::select! {
                () = answer_dns(&tunnel, &inbound, client, Address::Ip(dst), query, &replies, None) => {}
                () = reset => {}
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

/// 客户端发来的包先拿预算再复制，预算不够时丢掉（记一次拒绝）。
/// 发往出站的包前面留出包头的位置（[`crate::dial::HEADROOM`]），代理协议加包头时不用再挪数据。
fn hold(tunnel: &Tunnel, header: &[u8], payload: &[u8]) -> Option<Held> {
    let mut held = tunnel.udp_buffer.hold(payload)?;
    held.set_quote(header);
    Some(held)
}

/// ICMP 端口不可达最多引用多少字节载荷：IPv6 的错误包总长 1280 减去 IPv6 头、ICMPv6 头、被引用的 IPv6 和 UDP 头。
/// 多的不留着：排队时只占用得上的预算。
const UNREACHABLE_PAYLOAD: usize = 1280 - 40 - 8 - 40 - 8;

/// 能不能为发往 `from` 的包给 `to` 回 ICMP 错误（RFC 1122 3.2.2）：两边都得是普通的单播地址，
/// 不是未指定、组播、广播、环回、IPv4 映射的 IPv6 地址。TUN 构包时还会排除网卡网段的定向广播。
pub fn unreachable_allowed(from: IpAddr, to: IpAddr) -> bool {
    let ok = |ip: IpAddr| match ip {
        IpAddr::V4(ip) => {
            !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_loopback())
        }
        IpAddr::V6(ip) => {
            !(ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_loopback()
                || ip.to_ipv4_mapped().is_some())
        }
    };
    from.is_ipv4() == to.is_ipv4() && ok(from) && ok(to)
}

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
            tunnel.reject(Reject::UdpReplyQueue);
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
            None => tunnel.connections.count_download(answer.len()),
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
            tunnel.reject(Reject::UdpReplyQueue);
            return false;
        }
        Err(TrySendError::Closed(())) => return false,
    };
    let Some(data) = Held::new(&tunnel.udp_buffer, data) else {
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
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::dial;

    fn addr() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    /// 预算按字节算（小包最少按 MIN_PACKET_CHARGE 算），包丢掉时还回去。
    #[test]
    fn budget_is_returned() {
        let min = dial::MIN_PACKET_CHARGE;
        let budget = Arc::new(dial::ByteBudget::new(2 * min + 100));
        let small = Held::new(&budget, &[0; 8]).unwrap();
        assert_eq!(budget.available(), min + 100, "空包、小包也占预算");
        let big = Held::new(&budget, &vec![0; min + 50]).unwrap();
        assert_eq!(budget.available(), 50, "大包按实际长度");
        assert!(Held::new(&budget, &[0; 1]).is_none(), "超出预算");
        drop((small, big));
        assert_eq!(budget.available(), 2 * min + 100);
    }

    pub(super) fn tunnel(extra: &str) -> Arc<Tunnel> {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}
{extra}"
        );
        let config = crate::config::Config::parse(&text).unwrap();
        Arc::new(crate::config::build::build(&config, &Default::default()).unwrap())
    }

    /// 在同一轮塞满映射队列，任务还没机会取包。先拒绝排队，不再扣预算。
    #[tokio::test]
    async fn mapping_queue_full_before_budget() {
        let tunnel = tunnel("limits: { udp-buffer: 64KiB }");
        let mut session = tunnel.udp_session("in".into());
        let dst = Address::Ip(addr());
        for _ in 0..MAPPING_QUEUE {
            session.submit(addr(), dst.clone(), b"x");
        }
        assert_eq!(tunnel.stats().udp_mapping_queue_rejects, 0);
        session.submit(addr(), dst.clone(), b"x");
        assert_eq!(tunnel.stats().udp_mapping_queue_rejects, 1);
        assert_eq!(tunnel.stats().udp_buffer_rejects, 0);

        // 另一个来源还有队列位置，但预算用完了。
        session.submit("127.0.0.1:2".parse().unwrap(), dst, b"x");
        assert_eq!(tunnel.stats().udp_buffer_rejects, 1);
        assert_eq!(tunnel.stats().udp_mapping_queue_rejects, 1);
        drop(session);
        tunnel.reset();
        assert_eq!(tunnel.stats().udp_mapping_queue_rejects, 1);
        assert_eq!(tunnel.stats().udp_buffer_rejects, 1);
    }

    /// 回包队列满了、预算不够都丢，不等待，丢掉的包不占预算，各记一次拒绝。
    #[test]
    fn deliver_never_waits() {
        let tunnel = tunnel("limits: { udp-buffer: 64KiB }");
        let (tx, mut rx) = mpsc::channel(1);
        let from = Address::Ip(addr());
        deliver(&tx, &tunnel, addr(), from.clone(), &[1; 100]);
        deliver(&tx, &tunnel, addr(), from.clone(), &[2; 100]);
        assert_eq!(tunnel.stats().udp_buffer, dial::MIN_PACKET_CHARGE);
        assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
        assert_eq!(rx.try_recv().unwrap().data(), [1; 100]);
        assert!(rx.try_recv().is_err());

        let (tx, _rx) = mpsc::channel(8);
        deliver(&tx, &tunnel, addr(), from, &[0; 65 * 1024]);
        assert_eq!(tunnel.stats().udp_buffer_rejects, 1);
        assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
        let fresh = self::tunnel("");
        assert_eq!(fresh.stats().udp_buffer_rejects, 0);
        assert_eq!(fresh.stats().udp_reply_queue_rejects, 0);
    }

    #[test]
    fn unreachable_counts_full_but_not_closed() {
        let tunnel = tunnel("");
        let (tx, rx) = mpsc::channel(1);
        let replies = Replies::new(tx);
        let client = "172.19.0.1:5000".parse().unwrap();
        let from = Address::Ip("192.0.2.1:443".parse().unwrap());
        let send = || {
            let data = hold(&tunnel, &[0x45; 28], b"x").unwrap();
            unreachable(&tunnel, &replies, client, from.clone(), data)
        };
        assert!(send());
        assert!(!send());
        assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
        drop(rx);
        assert!(!send());
        assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
        assert_eq!(tunnel.stats().udp_buffer, 0);
    }

    /// 回 ICMP 用被拒绝的原包就地截短：预算已经用完也回得出去，截下来的部分马上还回去；
    /// 每个会话每秒最多 64 个，超出的返回 false（不占那个目标的额度）。
    #[test]
    fn unreachable_reuses_budget() {
        let tunnel = tunnel("limits: { udp-buffer: 64KiB }");
        let (tx, mut rx) = mpsc::channel(128);
        let replies = Replies::new(tx);
        let client: SocketAddr = "172.19.0.1:5000".parse().unwrap();
        let from = Address::Ip("192.0.2.1:443".parse().unwrap());
        let mut held = hold(&tunnel, &[0x45; 28], &[7; 64 * 1024]).unwrap();
        assert!(held.quote().is_some());
        assert_eq!(tunnel.stats().udp_buffer, 64 * 1024, "预算用完了");
        assert!(unreachable(&tunnel, &replies, client, from.clone(), held));
        assert_eq!(tunnel.stats().udp_buffer, UNREACHABLE_PAYLOAD);
        assert_eq!(tunnel.stats().udp_buffer_rejects, 0);
        let reply = rx.try_recv().unwrap();
        assert_eq!(reply.kind, ReplyKind::Unreachable);
        assert_eq!(reply.quote(), Some(&[0x45; 28][..]));
        assert_eq!(reply.data().len(), UNREACHABLE_PAYLOAD);
        drop(reply);

        // 没有原包包头（不是 TUN 交来的）、地址不该回应的不发
        held = hold(&tunnel, &[], b"x").unwrap();
        assert!(!unreachable(&tunnel, &replies, client, from.clone(), held));
        held = hold(&tunnel, &[0x45; 28], b"x").unwrap();
        let loopback = "127.0.0.1:5000".parse().unwrap();
        assert!(!unreachable(
            &tunnel,
            &replies,
            loopback,
            from.clone(),
            held
        ));

        // 总限频：这一秒里已经发了 1 个，再发 63 个就到顶
        for _ in 0..63 {
            let held = hold(&tunnel, &[0x45; 28], b"x").unwrap();
            assert!(unreachable(&tunnel, &replies, client, from.clone(), held));
        }
        let held = hold(&tunnel, &[0x45; 28], b"x").unwrap();
        assert!(!unreachable(&tunnel, &replies, client, from, held));
    }

    /// 网络变了（reset）时，等着上游回答的 system-dns 查询结束，占着的预算还回来。
    #[tokio::test]
    async fn reset_ends_pending_system_dns() {
        // 上游收了查询从不回答
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://{}' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}",
            silent.local_addr().unwrap()
        );
        let config = crate::config::Config::parse(&text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let mut session = tunnel.udp_session("in".into());
        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
        query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
        session.submit_dns(addr(), "172.19.0.2:53".parse().unwrap(), &query);
        assert_eq!(
            tunnel.stats().udp_buffer,
            query.len().max(dial::MIN_PACKET_CHARGE)
        );
        assert_eq!(
            tunnel.stats().upload,
            query.len() as u64,
            "system-dns 的查询记进总量"
        );

        // 等查询真的发到上游，再换网
        let mut buf = [0u8; 512];
        tokio::time::timeout(Duration::from_secs(5), silent.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        tunnel.reset();
        tokio::time::timeout(Duration::from_secs(1), async {
            while tunnel.stats().udp_buffer != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("reset 后查询应该结束、还回预算");
        assert!(session.dns.try_join_next().is_some(), "任务已经结束");
    }

    /// UDP flow 进连接表：上行按交出去的字节算，共用通道的下行是未知；请求关闭删掉 flow，下一个包是新记录。
    #[tokio::test]
    async fn udp_flow_is_tracked_and_closable() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = echo.recv_from(&mut buf).await.unwrap();
                echo.send_to(&buf[..n], from).await.unwrap();
            }
        });
        let tunnel = tunnel("");
        let mut session = tunnel.udp_session("in".into());
        let dst = Address::Ip(echo_addr);
        session.submit(addr(), dst.clone(), b"ping");
        let reply = tokio::time::timeout(Duration::from_secs(5), session.recv())
            .await
            .unwrap();
        assert_eq!(reply.data(), b"ping");

        let page = tunnel.connections().read(0, 10, true);
        let flow = page.connections.last().unwrap().clone();
        assert_eq!(
            (flow.phase, flow.upload, flow.download),
            ("active", 4, None)
        );
        let stats = tunnel.stats();
        assert_eq!(stats.udp_channel_sent, 1);
        assert_eq!(stats.udp_channel_received, 1);
        assert_eq!(stats.udp_channel_send_failures, 0);
        assert_eq!(
            (stats.upload, stats.download),
            (4, 4),
            "共用通道的回包分不到 flow，总量里有"
        );
        assert_eq!(flow.chain, ["direct"]);
        assert_eq!(flow.rule.as_deref(), Some("final"));

        assert!(tunnel.connections().close(flow.id));
        // 映射在自己的任务里处理关闭请求；会话要一直有人收，映射才转得动
        let closed = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let page = tunnel.connections().read(page.next, 10, true);
                if let Some(c) = page.connections.iter().find(|c| c.id == flow.id) {
                    return c.clone();
                }
                tokio::select! {
                    _ = session.recv() => {}
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("flow 被删掉");
        assert_eq!(closed.reason, Some(crate::tunnel::Reason::Closed));

        session.submit(addr(), dst, b"again");
        tokio::time::timeout(Duration::from_secs(5), session.recv())
            .await
            .unwrap();
        let active = tunnel.connections().read(0, 10, true).active.unwrap();
        assert_eq!(active.len(), 1);
        assert_ne!(active[0].0, flow.id, "新的 flow 是新记录");
    }

    /// 劫持的 DNS flow 在等上游回答时被关闭：迟到的应答不再交给客户端，关闭记录的字节也不变。
    #[tokio::test]
    async fn closed_dns_flow_drops_late_answer() {
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://{}' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
route: {{ rules: [{{ match: {{ port: 53 }}, action: {{ type: hijack-dns }} }}], final: direct }}",
            upstream.local_addr().unwrap()
        );
        let config = crate::config::Config::parse(&text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let mut session = tunnel.udp_session("in".into());
        let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
        query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
        let dst = Address::Ip("10.0.0.53:53".parse().unwrap());
        session.submit(addr(), dst, &query);

        // 查询到了上游，先不回答
        let mut buf = [0u8; 512];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), upstream.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let id = tunnel.connections().read(0, 10, true).active.unwrap()[0].0;
        assert!(tunnel.connections().close(id));
        // 关闭由映射处理；会话要有人收，映射才转得动
        tokio::time::timeout(Duration::from_secs(1), async {
            while tunnel.connections().read(0, 10, true).active.unwrap().len() == 1 {
                tokio::select! {
                    _ = session.recv() => panic!("还没回答"),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        })
        .await
        .expect("flow 被删掉");

        let mut answer = buf[..n].to_vec();
        answer[2] |= 0x80;
        upstream.send_to(&answer, from).await.unwrap();
        let late = tokio::time::timeout(Duration::from_millis(300), session.recv()).await;
        assert!(late.is_err(), "关闭之后的应答不交给客户端");
        let closed = &tunnel.connections().read(0, 10, true).connections[0];
        assert_eq!(closed.reason, Some(crate::tunnel::Reason::Closed));
        assert_eq!(
            (closed.upload, closed.download),
            (query.len() as u64, Some(0))
        );
    }
}
