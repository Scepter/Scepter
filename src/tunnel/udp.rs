//! UDP：按 flow 路由，按 NAT 映射收发。设计见 docs/architecture.md 第 1 节。
//!
//! 分两层：
//! - **flow**：同一个来源发往同一个目标的一串包，是路由的单位。第一个包决定走哪个出站，
//!   flow 有效期内不变（空闲 [`udp_timeout`](Tunnel::udp_timeout) 后重新路由）。
//! - **NAT 映射**：一个来源的所有 flow。同一个来源经过同一个出站的 flow 共用一个报文通道，
//!   所以不管发往哪个目标，对外都是同一个地址（RFC 4787 的 endpoint-independent mapping；
//!   范围和例外见 docs/architecture.md）；
//!   没联系过的地址发到这个端口的包也照样交给客户端（endpoint-independent filtering）。
//!   两者合起来就是俗称的 full-cone，P2P 打洞、游戏的 NAT 类型检测靠的就是这一点。
//!
//! 入站只负责协议（比如 socks5 的 UDP 包头）和校验客户端；它把收到的包交给 [`UdpSession`]，
//! 再从 [`UdpSession`] 取回包发给客户端。以后 TUN 的协议栈也这样接进来。
//!
//! 映射的任务从不等待回包队列：满了就丢，这样它总能及时处理计时器和其他通道的事。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::{CONNECT_TIMEOUT, Tunnel};
use crate::dial::{self, Packet, PacketRecv, PacketSend};
use crate::outbound::Outbound;
use crate::route::Action;
use crate::session::{Address, Metadata, Network};

/// 没有通道的映射（通常只有劫持的 DNS）多久没有客户端发出的包就结束。
/// 它在外面没有占着端口，没有要保持的 NAT 映射，不必等 [`udp_timeout`](Tunnel::udp_timeout)。
/// TUN 下系统每个 DNS 查询都换一个源端口、各占一个映射，等 5 分钟的话名额很快就满了。
const NO_CHANNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// 每个映射最多排多少个还没处理的包，满了就丢。
const MAPPING_QUEUE: usize = 32;
/// 一个 flow 在路由、等通道建立期间，最多先攒多少个包。
const PENDING: usize = 8;
/// 每个会话最多排多少个还没交给入站的回包。
const REPLY_QUEUE: usize = 64;
/// 每个映射最多记多少个 flow（BT 的 DHT 这类应用一个端口会联系很多目标）。
const MAX_FLOWS: usize = 1024;
/// 每个映射最多同时路由几个新 flow。路由和 direct 解析目标可能要查 DNS，不限的话
/// 一个来源连发很多新目标就能同时发起上千个查询。超出的包丢掉，客户端重发时再路由。
const MAX_ROUTING: usize = 16;
/// 每个映射最多同时回答几个被劫持的 DNS 查询，再多就丢。
const DNS_CONCURRENCY: usize = 4;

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
    /// 预算不够时返回 None，这个包就丢了。
    fn new(budget: &Arc<Semaphore>, data: Vec<u8>) -> Option<Self> {
        let len = u32::try_from(data.len()).ok()?;
        let _budget = budget.clone().try_acquire_many_owned(len).ok()?;
        Some(Held { data, _budget })
    }
}

/// 一组 NAT 映射，归一个入站会话所有（比如一次 socks5 UDP ASSOCIATE）。
/// drop 时它的所有映射、通道一起结束。
pub struct UdpSession {
    tunnel: Arc<Tunnel>,
    inbound: String,
    /// 每个来源一个映射，这里是它的包队列。映射结束后队列会关闭，建新映射时顺手清理。
    mappings: HashMap<SocketAddr, mpsc::Sender<(Address, Held)>>,
    tasks: JoinSet<()>,
    /// 自己留一个发送端，这样 `reply_rx` 永远不会因为没有发送端而结束。
    reply_tx: mpsc::Sender<Reply>,
    reply_rx: mpsc::Receiver<Reply>,
}

impl Tunnel {
    /// `inbound` 是入站的 tag。
    pub fn udp_session(self: &Arc<Self>, inbound: String) -> UdpSession {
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
    pub fn submit(&mut self, source: SocketAddr, dst: Address, payload: Vec<u8>) {
        let Some(payload) = Held::new(&self.tunnel.udp_buffer, payload) else {
            tracing::debug!("UDP 缓冲用完了，丢掉 {source} 的包");
            return;
        };
        let packet = match self.mappings.get(&source) {
            Some(queue) => match queue.try_send((dst, payload)) {
                Ok(()) => return,
                Err(TrySendError::Full(_)) => {
                    tracing::trace!("{source} 的 UDP 队列已满，丢包");
                    return;
                }
                // 这个映射已经结束了（空闲超时），建一个新的
                Err(TrySendError::Closed(packet)) => packet,
            },
            None => (dst, payload),
        };

        let Ok(permit) = self.tunnel.udp_mappings.clone().try_acquire_owned() else {
            tracing::warn!("UDP 映射太多，丢掉 {source} 的包");
            return;
        };
        // 清掉已经结束的映射，表的大小就不会超过活着的映射数
        self.mappings.retain(|_, queue| !queue.is_closed());
        let (queue, rx) = mpsc::channel(MAPPING_QUEUE);
        queue.try_send(packet).expect("新队列不会满");
        self.mappings.insert(source, queue);
        let mapping = Mapping::new(
            self.tunnel.clone(),
            self.inbound.clone(),
            source,
            self.reply_tx.clone(),
        );
        self.tasks.spawn(mapping.run(rx, permit));
    }

    /// 取一个要发回客户端的包。可以在等待中途取消。
    pub async fn recv(&mut self) -> Reply {
        loop {
            tokio::select! {
                Some(reply) = self.reply_rx.recv() => return reply,
                // 顺手回收已结束的映射任务
                Some(_) = self.tasks.join_next() => {}
            }
        }
    }
}

/// 一个来源的 NAT 映射。所有状态只在它自己的任务里改，不用加锁；
/// 路由、建通道、收包、回答 DNS 这些要等待的事放在子任务里，做完了发回一个 [`Event`]。
/// 子任务归映射所有，映射结束（或者被会话取消）时一起取消。
struct Mapping {
    tunnel: Arc<Tunnel>,
    inbound: String,
    source: SocketAddr,
    flows: HashMap<Address, Flow>,
    /// 这个来源经过各个出站的通道，按出站 tag。出站个数是固定的，不会无限增长。
    channels: HashMap<String, Channel>,
    tasks: JoinSet<Event>,
    /// 正在路由的 flow 数。
    routing: usize,
    dns_queries: usize,
    replies: mpsc::Sender<Reply>,
}

struct Flow {
    state: FlowState,
    /// 路由期间、通道建立期间到达的包，先攒着（最多 [`PENDING`] 个）。
    pending: Vec<Held>,
    /// 客户端最后一次发包的时间。
    last_used: Instant,
}

impl Flow {
    fn hold(&mut self, data: Held) {
        if self.pending.len() < PENDING {
            self.pending.push(data);
        }
    }
}

enum FlowState {
    Routing,
    /// 走 `channel` 这个通道，包实际发往 `targets[0]`（direct 已经把域名换成了 IP）。
    /// 其余的是备选，只在本机发不出去时换，见 [`transmit`]。
    Forward {
        channel: String,
        targets: Vec<Address>,
    },
    /// 被劫持的 DNS：每个包都是一个查询。
    Dns,
}

enum Channel {
    /// 正在建立。要用它的 flow 把包攒在自己那里，建好后由 [`flush`] 发出。
    Connecting,
    /// 发送端。接收端在收包任务里（见 [`read`]）。
    Ready(Box<dyn PacketSend>),
}

/// 子任务做完的事。
enum Event {
    Routed {
        dst: Address,
        result: io::Result<Route>,
    },
    Connected {
        channel: String,
        result: io::Result<Packet>,
    },
    /// 通道坏了（比如上游 socks5 关闭了控制连接）。
    Closed { channel: String, error: io::Error },
    /// 一个劫持的 DNS 查询处理完了（应答已经由子任务交给会话）。
    Answered,
}

enum Route {
    Forward {
        outbound: Arc<Outbound>,
        targets: Vec<Address>,
    },
    Dns,
}

impl Mapping {
    fn new(
        tunnel: Arc<Tunnel>,
        inbound: String,
        source: SocketAddr,
        replies: mpsc::Sender<Reply>,
    ) -> Self {
        Mapping {
            tunnel,
            inbound,
            source,
            flows: HashMap::new(),
            channels: HashMap::new(),
            tasks: JoinSet::new(),
            routing: 0,
            dns_queries: 0,
            replies,
        }
    }

    /// `_permit` 是映射的名额，任务结束时还回去。
    async fn run(mut self, mut rx: mpsc::Receiver<(Address, Held)>, _permit: OwnedSemaphorePermit) {
        // 客户端最后一次发包的时间。回包和子任务的事件不续命
        let mut active = Instant::now();
        let idle = tokio::time::sleep(self.idle_timeout());
        tokio::pin!(idle);
        loop {
            tokio::select! {
                packet = rx.recv() => {
                    // 会话关闭了
                    let Some((dst, data)) = packet else { return };
                    self.send(dst, data);
                    active = Instant::now();
                }
                Some(event) = self.tasks.join_next() => {
                    self.handle(event.expect("UDP 子任务不会 panic"));
                }
                () = &mut idle => return,
            }
            // 空闲多久结束取决于有没有通道，处理完包和事件都可能变
            idle.as_mut().reset(active + self.idle_timeout());
        }
    }

    /// 映射空闲多久结束。正在路由、建通道、回答 DNS 时按有通道算，等它们做完再决定。
    fn idle_timeout(&self) -> Duration {
        if self.channels.is_empty() && self.routing == 0 && self.dns_queries == 0 {
            NO_CHANNEL_IDLE_TIMEOUT
        } else {
            self.tunnel.udp_timeout
        }
    }

    /// 客户端发来一个包。
    fn send(&mut self, dst: Address, data: Held) {
        let now = Instant::now();
        let timeout = self.tunnel.udp_timeout;
        // 空闲太久的 flow 重新路由：规则、DNS 可能已经变了。正在路由的不会这么久
        if self
            .flows
            .get(&dst)
            .is_some_and(|flow| now.duration_since(flow.last_used) >= timeout)
        {
            self.flows.remove(&dst);
        }
        let Some(flow) = self.flows.get_mut(&dst) else {
            return self.new_flow(dst, data);
        };
        flow.last_used = now;
        match &mut flow.state {
            FlowState::Routing => flow.hold(data),
            FlowState::Forward { channel, targets } => {
                match self.channels.get_mut(channel.as_str()) {
                    Some(Channel::Ready(conn)) => {
                        transmit(conn.as_mut(), targets, &data.data, self.source)
                    }
                    // 通道还在建立。通道关闭时会一起删掉用它的 flow，正常不会是 None
                    _ => flow.hold(data),
                }
            }
            FlowState::Dns => self.query_dns(dst, data),
        }
    }

    /// 新目标：记下 flow，开始路由。
    fn new_flow(&mut self, dst: Address, data: Held) {
        if self.routing >= MAX_ROUTING {
            tracing::debug!("{} 同时路由的目标太多，丢掉发往 {dst} 的包", self.source);
            return;
        }
        if self.flows.len() >= MAX_FLOWS {
            self.evict();
            if self.flows.len() >= MAX_FLOWS {
                tracing::debug!("{} 联系的目标太多，丢掉发往 {dst} 的包", self.source);
                return;
            }
        }
        let flow = Flow {
            state: FlowState::Routing,
            pending: vec![data],
            last_used: Instant::now(),
        };
        self.flows.insert(dst.clone(), flow);
        self.routing += 1;

        let tunnel = self.tunnel.clone();
        // flow 按原来的目标记，路由可能改写 meta.dst（override），所以单独留一份
        let key = dst.clone();
        let mut meta = Metadata::new(self.inbound.clone(), Network::Udp, self.source, dst);
        self.tasks.spawn(async move {
            // 路由、出站解析目标共用一个时限，和 TCP 一样。建通道另算（见 connect）
            let route = async {
                match tunnel.route(&mut meta).await {
                    Action::Forward(outbound) => {
                        let outbound = outbound.clone();
                        let targets = outbound.packet_targets(&meta, &tunnel.dns).await?;
                        Ok(Route::Forward { outbound, targets })
                    }
                    Action::HijackDns => Ok(Route::Dns),
                }
            };
            let result = tokio::time::timeout(CONNECT_TIMEOUT, route)
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "路由超时")));
            Event::Routed { dst: key, result }
        });
    }

    /// flow 满了：去掉空闲超过 `udp_timeout` 的。
    fn evict(&mut self) {
        let now = Instant::now();
        let timeout = self.tunnel.udp_timeout;
        self.flows
            .retain(|_, flow| now.duration_since(flow.last_used) < timeout);
    }

    /// 回答一个被劫持的 DNS 查询。应答由子任务直接交给会话，回包的发送方是客户端原来的目标。
    fn query_dns(&mut self, dst: Address, query: Held) {
        if self.dns_queries >= DNS_CONCURRENCY {
            tracing::debug!("{} 同时在问的 DNS 查询太多，丢掉一个", self.source);
            return;
        }
        self.dns_queries += 1;
        let tunnel = self.tunnel.clone();
        let inbound = self.inbound.clone();
        let client = self.source;
        let replies = self.replies.clone();
        self.tasks.spawn(async move {
            match tunnel.dns.exchange(&query.data, &inbound).await {
                Ok(answer) => deliver(&replies, &tunnel.udp_buffer, client, dst, answer),
                // 一个查询失败不影响其他查询；客户端自己会重试
                Err(e) => tracing::debug!("{client} 的 DNS 查询失败: {e}"),
            }
            // 查询期间一直占着预算。显式 drop：async 块只用到 query.data 时，
            // 不会捕获整个 query，预算在任务开始前就还回去了
            drop(query);
            Event::Answered
        });
    }

    /// 处理子任务的结果。
    fn handle(&mut self, event: Event) {
        match event {
            Event::Routed { dst, result } => {
                self.routing -= 1;
                // flow 可能在路由期间被清掉了
                let Some(flow) = self.flows.get_mut(&dst) else {
                    return;
                };
                if !matches!(flow.state, FlowState::Routing) {
                    return;
                }
                match result {
                    Ok(Route::Dns) => {
                        flow.state = FlowState::Dns;
                        for query in std::mem::take(&mut flow.pending) {
                            self.query_dns(dst.clone(), query);
                        }
                    }
                    Ok(Route::Forward { outbound, targets }) => {
                        flow.state = FlowState::Forward {
                            channel: outbound.tag.clone(),
                            targets,
                        };
                        match self.channels.get_mut(&outbound.tag) {
                            Some(Channel::Ready(conn)) => flush(flow, conn.as_mut(), self.source),
                            Some(Channel::Connecting) => {}
                            None => self.connect(outbound),
                        }
                    }
                    // 删掉 flow，下一个包会重新路由
                    Err(e) => {
                        tracing::debug!("{} => {dst} 路由失败: {e}", self.source);
                        self.flows.remove(&dst);
                    }
                }
            }
            Event::Connected { channel, result } => match result {
                Ok((mut conn, receiver)) => {
                    let budget = self.tunnel.udp_buffer.clone();
                    let replies = self.replies.clone();
                    let reader = read(channel.clone(), receiver, self.source, budget, replies);
                    self.tasks.spawn(reader);
                    for flow in self.flows.values_mut() {
                        if matches!(&flow.state, FlowState::Forward { channel: c, .. } if *c == channel)
                        {
                            flush(flow, conn.as_mut(), self.source);
                        }
                    }
                    // 建立期间只有通道自己出错才会删掉它，所以这里替换的一定是 Connecting
                    self.channels.insert(channel, Channel::Ready(conn));
                }
                Err(e) => self.close(&channel, e),
            },
            Event::Closed { channel, error } => self.close(&channel, error),
            Event::Answered => self.dns_queries -= 1,
        }
    }

    /// 建立经过 `outbound` 的通道。通道属于整个映射、被很多 flow 共用，
    /// 所以有自己的时限，不算在哪个 flow 的路由时限里。
    fn connect(&mut self, outbound: Arc<Outbound>) {
        self.channels
            .insert(outbound.tag.clone(), Channel::Connecting);
        let tunnel = self.tunnel.clone();
        self.tasks.spawn(async move {
            let result =
                tokio::time::timeout(CONNECT_TIMEOUT, outbound.connect_packet(&tunnel.dns))
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(io::ErrorKind::TimedOut, "建立 UDP 通道超时"))
                    });
            Event::Connected {
                channel: outbound.tag.clone(),
                result,
            }
        });
    }

    /// 通道建不起来或者坏了：删掉它和用它的 flow，之后的包重新路由、重新建通道。
    fn close(&mut self, channel: &str, error: io::Error) {
        tracing::debug!("{} 经过 {channel} 的 UDP 通道关闭: {error}", self.source);
        self.channels.remove(channel);
        self.flows.retain(
            |_, flow| !matches!(&flow.state, FlowState::Forward { channel: c, .. } if c == channel),
        );
    }
}

/// 通道建好了：把 flow 攒着的包发出去。
fn flush(flow: &mut Flow, conn: &mut dyn PacketSend, source: SocketAddr) {
    let FlowState::Forward { targets, .. } = &mut flow.state else {
        return;
    };
    for data in flow.pending.drain(..) {
        transmit(conn, targets, &data.data, source);
    }
}

/// 把 flow 的一个包发往 `targets[0]`。发送失败只丢这一个包：UDP 本来就可能丢包，通道还能继续用。
fn transmit(conn: &mut dyn PacketSend, targets: &mut [Address], data: &[u8], source: SocketAddr) {
    let Err(e) = conn.send_to(data, &targets[0]) else {
        return;
    };
    tracing::debug!("{source} 发往 {} 失败: {e}", targets[0]);
    // 本机发不出去这种协议的包（比如没有 IPv4 网络）：之后换另一种协议的地址。
    // 只轮换不删，网络恢复后还能换回来
    if wrong_family(&e) {
        switch_family(targets);
    }
}

/// 本机发不出这种协议的包：没有这种网络，或者 socket 不支持这种地址。
fn wrong_family(e: &io::Error) -> bool {
    // 地址族不支持在 Rust 里没有对应的 ErrorKind，只能认错误码
    #[cfg(unix)]
    const EAFNOSUPPORT: i32 = libc::EAFNOSUPPORT;
    #[cfg(windows)]
    const EAFNOSUPPORT: i32 = 10047; // WSAEAFNOSUPPORT
    matches!(
        e.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::Unsupported
    ) || e.raw_os_error() == Some(EAFNOSUPPORT)
}

/// 把另一种 IP 协议的下一个地址换到最前面；没有就不变。只轮换不删，以后还能换回来。
fn switch_family(targets: &mut [Address]) {
    let ipv6 = |a: &Address| matches!(a, Address::Ip(addr) if addr.is_ipv6());
    let first = ipv6(&targets[0]);
    if let Some(i) = targets.iter().position(|t| ipv6(t) != first) {
        targets.rotate_left(i);
    }
}

/// 把一个回包交给会话。不等待：队列满了或者预算不够就丢，UDP 本来就可能丢包。
/// 会话已经关闭时也丢掉，映射马上会被取消。
fn deliver(
    replies: &mpsc::Sender<Reply>,
    budget: &Arc<Semaphore>,
    client: SocketAddr,
    from: Address,
    data: Vec<u8>,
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

/// 一直从通道收包，直接交给会话。通道出错时结束。
/// 回包的发送方原样交给客户端：direct 是对方的实际地址，代理是上游包头里的地址。
async fn read(
    channel: String,
    mut conn: Box<dyn PacketRecv>,
    client: SocketAddr,
    budget: Arc<Semaphore>,
    replies: mpsc::Sender<Reply>,
) -> Event {
    let mut buf = vec![0u8; dial::MAX_PACKET];
    loop {
        match conn.recv_from(&mut buf).await {
            Ok((n, from)) => deliver(&replies, &budget, client, from, buf[..n].to_vec()),
            Err(error) => return Event::Closed { channel, error },
        }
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
        let held = Held::new(&budget, vec![0; 8]).unwrap();
        assert!(Held::new(&budget, vec![0; 3]).is_none(), "超出预算");
        assert!(Held::new(&budget, vec![0; 2]).is_some());
        drop(held);
        assert_eq!(budget.available_permits(), 10);
    }

    #[test]
    fn switch_family_rotates() {
        let a = |s: &str| Address::Ip(s.parse().unwrap());
        let mut targets = vec![a("1.1.1.1:53"), a("1.0.0.1:53"), a("[::1]:53")];
        switch_family(&mut targets);
        assert_eq!(targets[0], a("[::1]:53"));
        switch_family(&mut targets);
        assert_eq!(targets[0], a("1.1.1.1:53"), "能换回来");
        let mut single = vec![Address::Domain("example.com".into(), 53)];
        switch_family(&mut single);
        assert_eq!(single.len(), 1);
    }

    #[test]
    fn wrong_family_errors() {
        // 用真实的系统调用拿错误码，不抄常数：IPv4 socket 发往 IPv6 地址
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let e = socket.send_to(b"x", "[::1]:9").unwrap_err();
        assert!(wrong_family(&e), "{e:?}");
        assert!(wrong_family(&io::ErrorKind::NetworkDown.into()));
        assert!(wrong_family(&io::ErrorKind::NetworkUnreachable.into()));
        assert!(!wrong_family(&io::ErrorKind::WouldBlock.into()));
        assert!(!wrong_family(&io::ErrorKind::InvalidInput.into()));
    }

    /// 没有通道、手上也没有事的映射很快结束，其余按配置的 udp-timeout。
    #[test]
    fn idle_timeout() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }
limits: { udp-timeout: 3m }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config).unwrap());
        let (replies, _) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel, "in".into(), addr(), replies);
        assert_eq!(mapping.idle_timeout(), NO_CHANNEL_IDLE_TIMEOUT);

        let configured = Duration::from_secs(3 * 60);
        mapping.dns_queries = 1;
        assert_eq!(mapping.idle_timeout(), configured, "还在回答 DNS");
        mapping.dns_queries = 0;
        mapping.routing = 1;
        assert_eq!(mapping.idle_timeout(), configured, "还在路由");
        mapping.routing = 0;
        mapping
            .channels
            .insert("direct".into(), Channel::Connecting);
        assert_eq!(mapping.idle_timeout(), configured, "有通道");
    }

    /// 回包队列满了就丢，不等待，丢掉的包不占预算。
    #[test]
    fn deliver_never_waits() {
        let budget = Arc::new(Semaphore::new(1024));
        let (tx, mut rx) = mpsc::channel(1);
        let from = Address::Ip(addr());
        deliver(&tx, &budget, addr(), from.clone(), vec![1; 100]);
        deliver(&tx, &budget, addr(), from, vec![2; 100]);
        assert_eq!(budget.available_permits(), 1024 - 100);
        assert_eq!(rx.try_recv().unwrap().data(), [1; 100]);
        assert!(rx.try_recv().is_err());
    }
}
