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
use tokio::task::JoinSet;

use self::mapping::Mapping;
use super::connections::Handle;
use super::{Reject, Tunnel};
use crate::dial::{self, Held};
use crate::dns::Via;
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
        self.data.data()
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
            dns: JoinSet::new(),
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
                    if let Some(payload) = hold(&self.tunnel, payload) {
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
            self.tunnel.reject(Reject::UdpMapping);
            return;
        };
        let Some(payload) = hold(&self.tunnel, payload) else {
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

    /// 交给 Tunnel 一个确定是 DNS 查询的包：`client` 发往 `dst`，由 DNS 模块回答，应答的发送方是 `dst`。
    /// 不建 NAT 映射，不经过路由：用在规则里已经确定要劫持的地址上（TUN 的 `system-dns`）。
    /// 系统每个查询都换一个源端口，走 [`submit`](Self::submit) 的话每个查询都占一个映射名额十秒，
    /// 查询一密，映射名额就被占满，DNS 和其他 UDP 一起断（真机实测）。
    /// 不会等待：同时在答的查询太多（`Tunnel::system_dns_concurrency`）、预算不够时丢掉，客户端会重试。
    pub fn submit_dns(&mut self, client: SocketAddr, dst: SocketAddr, query: &[u8]) {
        if self.dns.len() >= self.tunnel.system_dns_concurrency {
            // 答完了、还没被 recv 回收的不算
            while let Some(done) = self.dns.try_join_next() {
                done.expect("DNS 查询任务不会 panic");
            }
            if self.dns.len() >= self.tunnel.system_dns_concurrency {
                self.tunnel.reject(Reject::SystemDns);
                return;
            }
        }
        let Some(query) = hold(&self.tunnel, query) else {
            return;
        };
        self.tunnel.connections.count_upload(query.data().len());
        let tunnel = self.tunnel.clone();
        let inbound = self.inbound.clone();
        let replies = self.reply_tx.clone();
        // 网络变了（Tunnel::reset）时和映射一样结束：上游查询的 socket 还在旧网卡上
        let reset = tunnel.reset_signal();
        self.dns.spawn(self.tunnel.clone().track(async move {
            tokio::select! {
                () = answer_dns(&tunnel, &inbound, client, Address::Ip(dst), query, &replies, None) => {}
                () = reset => {}
            }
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
                Some(done) = self.dns.join_next() => done.expect("DNS 查询任务不会 panic"),
            }
        }
    }
}

/// 客户端发来的包先拿预算再复制，预算不够时丢掉（记一次拒绝）。
/// 发往出站的包前面留出包头的位置（[`dial::HEADROOM`]），代理协议加包头时不用再挪数据。
fn hold(tunnel: &Tunnel, payload: &[u8]) -> Option<Held> {
    let held = Held::with_headroom(&tunnel.udp_buffer, payload, dial::HEADROOM);
    if held.is_none() {
        tunnel.reject(Reject::UdpBuffer);
    }
    held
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
/// 会话已经关闭时也丢掉，映射马上会被取消。
fn deliver(
    replies: &mpsc::Sender<Reply>,
    tunnel: &Tunnel,
    client: SocketAddr,
    from: Address,
    data: &[u8],
) -> bool {
    let Some(data) = Held::new(&tunnel.udp_buffer, data) else {
        tunnel.reject(Reject::UdpBuffer);
        return false;
    };
    let reply = Reply { client, from, data };
    match replies.try_send(reply) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            tunnel.reject(Reject::UdpReplyQueue);
            false
        }
        Err(TrySendError::Closed(_)) => false,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn addr() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    /// 预算按字节算，包丢掉时还回去。
    #[test]
    fn budget_is_returned() {
        let budget = Arc::new(tokio::sync::Semaphore::new(10));
        let held = Held::new(&budget, &[0; 8]).unwrap();
        assert!(Held::new(&budget, &[0; 3]).is_none(), "超出预算");
        assert!(Held::new(&budget, &[0; 2]).is_some());
        drop(held);
        assert_eq!(budget.available_permits(), 10);
    }

    fn tunnel(extra: &str) -> Arc<Tunnel> {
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

    /// 回包队列满了、预算不够都丢，不等待，丢掉的包不占预算，各记一次拒绝。
    #[test]
    fn deliver_never_waits() {
        let tunnel = tunnel("limits: { udp-buffer: 64KiB }");
        let (tx, mut rx) = mpsc::channel(1);
        let from = Address::Ip(addr());
        deliver(&tx, &tunnel, addr(), from.clone(), &[1; 100]);
        deliver(&tx, &tunnel, addr(), from.clone(), &[2; 100]);
        assert_eq!(tunnel.stats().udp_buffer, 100);
        assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
        assert_eq!(rx.try_recv().unwrap().data(), [1; 100]);
        assert!(rx.try_recv().is_err());

        let (tx, _rx) = mpsc::channel(8);
        deliver(&tx, &tunnel, addr(), from, &[0; 65 * 1024]);
        assert_eq!(tunnel.stats().udp_buffer_rejects, 1);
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
        assert_eq!(tunnel.stats().udp_buffer, query.len());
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
route: {{ rules: [{{ match: {{ port: 53 }}, action: hijack-dns }}], final: direct }}",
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
