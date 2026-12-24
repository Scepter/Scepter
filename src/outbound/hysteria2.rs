//! hysteria2 出站：一条认证过的 QUIC 连接承载这个节点所有的 TCP（每条一个双向流）和 UDP（datagram），
//! 见 docs/design/hysteria2.md。
//!
//! - 连接第一次用时才建（`build` 不起任务），断了（空闲超时、对方关闭、换网）下一次用时重建；
//!   同时来的几个请求只建一条（`connecting` 锁）。
//! - 建连：解析服务器 → 受保护的 UDP socket（可以跳端口、混淆）→ QUIC 握手（BoringSSL，ALPN h3）→
//!   检查 ALPN（证书在握手里已经按 `tls` 认过）→ HTTP/3 认证（`POST /auth`，233 是成功）→ 按服务器的回答选拥塞控制。
//! - 每条连接一个驱动任务（transport/quic/driver.rs）：它独占 QUIC 的状态和 socket，对方的 HTTP/3 控制流（GOAWAY）、
//!   收到的 datagram（按会话分给 UDP 通道）也在它里面直接处理（[`H3`]）。
//! - 换网（[`Runtime::reset`]）时关掉连接，下一次用时重建。
//! - 写了 detour 时 QUIC 的包经下一跳的报文通道发出（docs/design/layers.md 第 8 节）。连接记着自己的 detour 路径，
//!   每个操作按它选出的路径找连接：路径一样的复用，没有就在这条路径上建一条。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll, ready};
use std::time::Duration;

use anyhow::{Context, bail};
use bytes::Bytes;
use quinn_proto::{
    AckDecimationConfig, ClientConfig, ConnectionError, EndpointConfig, MtuDiscoveryConfig,
    StreamId, TransportConfig, VarInt,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::server::{DnsDep, Server, Via, outer_path, packet_picked, target_error};
use super::{Picked, Runtime};
use crate::budget::{Budget, Held, Permit};
use crate::config::{Hysteria2OutboundConfig, LimitsConfig, ObfsConfig, Secret, TlsConfig};
use crate::dial::{self, Dialer, Packet, PacketFuture, PacketRecv, PacketSend, Stream};
use crate::dns::Dns;
use crate::protocol::h3;
use crate::protocol::hysteria2::{
    self as proto, Defrag, MAX_TCP_RESPONSE, SALAMANDER_MIN_KEY, Salamander, TcpResponse, UdpHead,
};
use crate::session::Address;
use crate::transport::quic::driver::{self, DatagramError, OpenError};
use crate::transport::quic::stream::{self as quic_stream, StreamError};
use crate::transport::quic::{cc, crypto, socket};
use crate::transport::tls::Connector;
use crate::transport::tls_config::{self, Scene};

/// ALPN：hysteria2 的服务器是一个 HTTP/3 服务器。
const ALPN: &str = "h3";
/// 端口跳跃的默认间隔和最短间隔。
const DEFAULT_HOP_INTERVAL: Duration = Duration::from_secs(30);
const MIN_HOP_INTERVAL: Duration = Duration::from_secs(5);
/// QUIC 的空闲超时和保活间隔（和协议的参考实现一样）。
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const KEEP_ALIVE: Duration = Duration::from_secs(10);
/// QUIC 包（UDP 载荷）最小 1200 字节；路径 MTU 探测最多探到 1452（以太网 1500 减 IPv6 + UDP 头），混淆时再减盐。
const MIN_MTU: u16 = 1200;
const MAX_MTU: u16 = 1452;
/// 对方最多能开几个单向流：HTTP/3 的控制流和两个 QPACK 流，留点余量。我们不接受对方开的双向流。
const PEER_UNI_STREAMS: u32 = 8;
/// 认证的应答最多读多少字节（几个 HEADERS 帧，padding 最多 2 KiB），读不完就算失败。
const MAX_AUTH_RESPONSE: usize = 64 * 1024;
/// 每个 UDP 通道最多排几个还没取走的回包，满了丢。
const CHANNEL_QUEUE: usize = 64;
/// 收到的 datagram 最多排几个（在 QUIC 连接里），按字节算的上限。
const DATAGRAM_QUEUE_BYTES: usize = 256 * 1024;
/// HTTP/3 的 GOAWAY 帧：服务器不再接受新请求，新的流要换连接。
const FRAME_GOAWAY: u64 = 0x07;

pub struct Hysteria2 {
    tag: String,
    server: Server,
    dialer: Dialer,
    /// 端口跳跃：可以用的端口（含 server 的端口），和间隔。
    hop: Option<(Vec<u16>, Duration)>,
    password: Secret,
    /// 带宽（字节/秒），0 是没写。
    up: u64,
    down: u64,
    obfs: Option<Vec<u8>>,
    udp: bool,
    tls: Arc<Connector>,
    window: u64,
    /// `limits.udp-buffer`：经 detour 时外层的每个 QUIC 包按它复制（纯 TCP 的业务也要用）。
    budget: Budget,
    /// 跳端口经 detour 重开通道时用（下一跳解析自己的服务器）。弱引用：DNS 不归节点管。
    dns: Weak<Dns>,
    /// 连接的登记（一把锁：发布新连接和换网、停止时的清理不会交错）。
    /// 连接自己断了时它的看守任务凭弱引用把它从这里摘掉。
    state: Arc<Mutex<State>>,
    /// 建连时拿着，同一条路径上同时来的请求只建一条。按路径分：一条路径卡在握手时不挡着别的路径建连。
    connecting: Mutex<HashMap<Vec<String>, Weak<tokio::sync::Mutex<()>>>>,
    /// 代次变了（换网、停止）的通知：正在建的连接立刻放弃，不占着建连锁。
    changed: watch::Sender<u64>,
}

#[derive(Default)]
struct State {
    /// 换网、停止时加一：之前开始建的连接建好了也不发布。
    generation: u64,
    /// 停止了（或者实例被 drop）：不再建新连接。
    stopped: bool,
    /// 最近用的连接（可能已经不能开新流了：用之前看 `usable`）。节点只强持有它一条：
    /// 别的路径上的连接只被它上面的流、会话拿着，都结束了就关，不会为每条用过的路径一直保活。
    current: Option<Arc<Conn>>,
    /// 建过的所有还活着的连接（换了新连接后，旧的还有流、会话在用）：换网、停止时都要关掉。
    all: Vec<Weak<Conn>>,
    /// 所有连接的驱动任务（建连中的、在用的、关了正在把关闭发完的）：换网、停止时都让它们限时退出
    /// （[`driver::Task::close_soon`]：正常关要排空约三个 PTO，RTT 大时要好几秒），停止时等它们退出。
    drivers: Vec<driver::Task>,
}

/// 拨号期间拿着连接：拨号失败或被取消（没建成）时关掉它。
struct Dialing {
    quic: driver::Connection,
    /// 建成了（连接归 [`Conn`] 管）。
    done: bool,
}

impl Dialing {
    /// 登记驱动任务（换网、停止时要让它限时退出）。停止之后才开始的拨号马上关。
    fn new(state: &Mutex<State>, quic: &driver::Connection, task: driver::Task) -> Self {
        let mut s = state.lock().unwrap();
        s.drivers.retain(|t| !t.is_finished());
        if s.stopped {
            task.close_soon(VarInt::from_u32(H3_NO_ERROR));
        }
        s.drivers.push(task);
        Dialing {
            quic: quic.clone(),
            done: false,
        }
    }
}

impl Drop for Dialing {
    fn drop(&mut self) {
        if !self.done {
            // 失败或被取消（比如停止时取消了拨号的任务）：关掉，驱动把关闭发完就退出
            self.quic.close(VarInt::from_u32(H3_NO_ERROR));
        }
    }
}

impl Hysteria2 {
    pub fn new(
        config: &Hysteria2OutboundConfig,
        dns: &Arc<Dns>,
        dialer: &Dialer,
        limits: &LimitsConfig,
        budget: &Budget,
    ) -> anyhow::Result<Self> {
        let password = config.password.expose();
        if password.is_empty() {
            bail!("password 不能为空");
        }
        // 放进 HTTP 头：不能有换行等控制字符
        if password.bytes().any(|b| b.is_ascii_control()) {
            bail!("password 不能有控制字符");
        }
        let server = Server::new(
            &config.server,
            config.server_resolver.as_deref(),
            &config.tag,
            dns,
            dialer,
        )?;
        let hop = match (&config.hop_ports, config.hop_interval) {
            (None, Some(_)) => bail!("hop-interval 只有写了 hop-ports 才能写"),
            (None, None) => None,
            (Some(ports), interval) => {
                let mut ports = parse_ports(ports)?;
                if !ports.contains(&server.port()) {
                    ports.push(server.port());
                }
                let interval = interval.unwrap_or(DEFAULT_HOP_INTERVAL);
                if interval < MIN_HOP_INTERVAL {
                    bail!("hop-interval 最短 5s");
                }
                Some((ports, interval))
            }
        };
        let obfs = match &config.obfs {
            None => None,
            Some(ObfsConfig::Salamander { password }) => {
                let password = password.expose();
                if password.len() < SALAMANDER_MIN_KEY {
                    bail!("obfs 的 password 至少 {SALAMANDER_MIN_KEY} 个字节");
                }
                Some(password.as_bytes().to_vec())
            }
        };
        let default = TlsConfig::default();
        let settings = tls_config::settings(
            config.tls.as_ref().unwrap_or(&default),
            Scene::Quic {
                protocol: "hysteria2",
                alpn: ALPN,
            },
        )
        .context("tls")?
        .expect("QUIC 的 TLS 不能关");
        let name = match settings.server_name {
            Some(name) => name.to_owned(),
            None => server.host(),
        };
        let connector = Connector::quic(settings.trust, &name, &[ALPN]).context("tls")?;
        Ok(Hysteria2 {
            tag: config.tag.clone(),
            server,
            dialer: dialer.clone(),
            hop,
            password: config.password.clone(),
            up: config.up.unwrap_or(0),
            down: config.down.unwrap_or(0),
            obfs,
            udp: config.udp,
            tls: Arc::new(connector),
            window: limits.quic_window as u64,
            budget: budget.clone(),
            dns: Arc::downgrade(dns),
            state: Arc::default(),
            connecting: Mutex::default(),
            changed: watch::Sender::new(0),
        })
    }

    pub fn udp(&self) -> bool {
        self.udp
    }

    /// 连这个节点要问的 DNS 服务器（见 [`Node::dns_deps`](super::Node::dns_deps)）。
    pub fn dns_deps(&self) -> Vec<DnsDep> {
        self.server.dns_dep().into_iter().collect()
    }

    /// 经过它连 `dst`：一个新的双向流，写请求、等服务器的回答。`via` 是这次操作选出的 detour 路径。
    pub async fn connect(&self, via: Via<'_>, dst: &Address, dns: &Dns) -> io::Result<Stream> {
        let (conn, fresh) = self.connection(via, dns).await?;
        match self.open_tcp(&conn, dst).await {
            // 等流名额时服务器发了 GOAWAY：请求还没发，换新连接；旧连接不关（上面还有别的流、会话）
            Err(Failure::Goaway) => {
                tracing::debug!("hysteria2 {} 的服务器发了 GOAWAY，换新连接", self.tag);
                self.forget(&conn);
                let (conn, _) = self.connection(via, dns).await?;
                self.open_tcp(&conn, dst).await.map_err(Failure::into_io)
            }
            // 用的是之前的连接、它刚好断了（手机休眠后 NAT 过期），而且请求一个字节都还没交出去：
            // 服务器不可能处理过，换一条新的重试一次，目标不会收到两次
            Err(Failure::Conn(e)) if !fresh => {
                tracing::debug!("hysteria2 {} 的连接断了，重连: {e}", self.tag);
                self.drop_conn(&conn);
                let (conn, _) = self.connection(via, dns).await?;
                self.open_tcp(&conn, dst).await.map_err(Failure::into_io)
            }
            result => result.map_err(Failure::into_io),
        }
    }

    /// 开一个 TCP 流：驱动有名额时开流、同一轮把请求交给 QUIC；之后等服务器的回答。
    async fn open_tcp(&self, conn: &Arc<Conn>, dst: &Address) -> Result<Stream, Failure> {
        let mut request = Vec::with_capacity(512);
        proto::write_tcp_request(&mut request, dst);
        // 名额用完时要等；这期间服务器发了 GOAWAY、连接断了，请求都还没发，可以换连接
        let mut stream = conn
            .quic
            .open_bi(Bytes::from(request), false)
            .await
            .map_err(|e| match e {
                OpenError::Goaway => Failure::Goaway,
                OpenError::Lost(e) => Failure::Conn(lost(&e)),
            })?;
        // 读服务器的回答：可能和目标的第一段数据一起到
        let mut buf = Vec::with_capacity(1024);
        let (ok, message, len) = loop {
            match proto::parse_tcp_response(&buf).map_err(Failure::Stream)? {
                TcpResponse::Done { ok, message, len } => break (ok, message, len),
                TcpResponse::Incomplete => {}
            }
            if buf.len() >= MAX_TCP_RESPONSE {
                return Err(Failure::Stream(invalid("hysteria2 服务器的回答太长")));
            }
            match stream.read_chunk(MAX_TCP_RESPONSE - buf.len()).await {
                Ok(Some(chunk)) => buf.extend_from_slice(&chunk),
                Ok(None) => {
                    return Err(Failure::Stream(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "hysteria2 服务器没回答就关了流",
                    )));
                }
                // 连接断了：请求一个字节都没交给 QUIC 的话（流控挡着），服务器不可能处理过，可以换连接重试；
                // 交出去了就可能已经到了服务器（它可能已经连了目标），只能报错，不能让目标收到两次
                Err(StreamError::ConnectionLost(e)) if !stream.submitted() => {
                    return Err(Failure::Conn(lost(&e)));
                }
                // 请求被流控挡着、一个字节都没发出去时服务器发了 GOAWAY：驱动放弃了这条流，换连接
                Err(StreamError::Goaway) => return Err(Failure::Goaway),
                Err(e) => return Err(Failure::Stream(e.into())),
            }
        };
        if !ok {
            // 服务器连不上目标：标成"下一跳连这个目标失败"（socks 入站按它回复错误码）
            return Err(Failure::Stream(target_error(
                io::ErrorKind::ConnectionRefused,
                format!("hysteria2 服务器连不上 {dst}: {message}"),
            )));
        }
        let rest = Bytes::from(buf).slice(len..);
        Ok(Box::new(TcpStream {
            stream,
            rest,
            closed: false,
            stopped: false,
            _conn: conn.clone(),
        }))
    }

    /// UDP 通道：这条连接上的一个新会话。
    pub async fn connect_packet(
        &self,
        via: Via<'_>,
        dns: &Dns,
        budget: &Budget,
    ) -> io::Result<Packet> {
        let (mut conn, _) = self.connection(via, dns).await?;
        // 刚建好（或者正要用）的连接已经收到 GOAWAY：换一条；换来的也是这样就算了
        for retry in [true, false] {
            if !conn.draining() {
                break;
            }
            self.forget(&conn);
            if !retry {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    format!("hysteria2 {} 的服务器发了 GOAWAY", self.tag),
                ));
            }
            conn = self.connection(via, dns).await?.0;
        }
        if !conn.udp {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("hysteria2 {} 的服务器不支持 UDP", self.tag),
            ));
        }
        if conn.quic.max_datagram_size().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("hysteria2 {} 的服务器不收 QUIC datagram", self.tag),
            ));
        }
        let (tx, rx) = mpsc::channel(CHANNEL_QUEUE);
        let id = {
            let mut sessions = conn.sessions.lock().unwrap();
            if !conn.usable() {
                return Err(closed(&self.tag));
            }
            // 会话 ID 在一条连接里递增，用完 2^32 个之前连接早就重建了；碰上还在用的就跳过
            let mut id = conn.next_session.fetch_add(1, Ordering::Relaxed);
            while sessions.contains_key(&id) {
                id = conn.next_session.fetch_add(1, Ordering::Relaxed);
            }
            sessions.insert(
                id,
                SessionTx {
                    queue: tx,
                    source: None,
                    budget: budget.clone(),
                    defrag: Reassembly::default(),
                },
            );
            id
        };
        let send = UdpSend {
            conn: conn.clone(),
            header: SendHeader {
                session: id,
                ..Default::default()
            },
        };
        let recv = UdpRecv {
            conn,
            session: id,
            queue: rx,
            pending: None,
        };
        Ok((Box::new(send), Box::new(recv)))
    }

    /// 这条 detour 路径上能用的连接，没有就建一条。返回的第二项是不是刚建的。
    async fn connection(&self, via: Via<'_>, dns: &Dns) -> io::Result<(Arc<Conn>, bool)> {
        // 选到末端是 direct 时和不写 detour 一样走本机 socket（outer_path），连接也一样
        let path = outer_path(via).map(Picked::path).unwrap_or_default();
        if let Some(conn) = self.find(&path) {
            return Ok((conn, false));
        }
        let lock = {
            let mut locks = self.connecting.lock().unwrap();
            locks.retain(|_, l| l.strong_count() > 0);
            match locks.get(&path).and_then(Weak::upgrade) {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(tokio::sync::Mutex::new(()));
                    locks.insert(path.clone(), Arc::downgrade(&lock));
                    lock
                }
            }
        };
        let _guard = lock.lock().await;
        // 等锁的时候别人可能已经建好了
        if let Some(conn) = self.find(&path) {
            return Ok((conn, false));
        }
        let mut changed = self.changed.subscribe();
        let generation = {
            let state = self.state.lock().unwrap();
            if state.stopped {
                return Err(closed(&self.tag));
            }
            changed.borrow_and_update();
            state.generation
        };
        let aborted = || {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "网络变了，放弃换网前开始建的 hysteria2 连接",
            )
        };
        let conn = tokio::select! {
            conn = self.dial(via, path, dns) => Arc::new(conn?),
            _ = changed.changed() => return Err(aborted()),
        };
        let mut state = self.state.lock().unwrap();
        if state.generation != generation || state.stopped {
            // 建好时已经换网、停止了：关掉（驱动把关闭发完就退出，停止时也等它）
            drop(state);
            conn.close();
            return Err(aborted());
        }
        // 旧的（断了，服务器发了 GOAWAY，或者是别的路径上的）不主动关：还在用它的流、会话拿着它，
        // 都结束了它才关（Conn 的 drop）
        state.current = Some(conn.clone());
        state.all.retain(|c| c.strong_count() > 0);
        state.all.push(Arc::downgrade(&conn));
        drop(state);
        conn.watch_closed(Arc::downgrade(&self.state));
        Ok((conn, true))
    }

    /// `path` 上还能用的连接：先看最近用的，再找还活着的（别的路径上的连接在流、会话结束前还在，
    /// detour 在两条路径之间来回切换时能接着用）。找到的成为最近用的。
    fn find(&self, path: &[String]) -> Option<Arc<Conn>> {
        let mut state = self.state.lock().unwrap();
        // 断了的不再拿着（看守任务也会摘，这里是兜底）
        if state
            .current
            .as_ref()
            .is_some_and(|c| c.quic.close_reason().is_some())
        {
            state.current = None;
        }
        if let Some(conn) = state
            .current
            .as_ref()
            .filter(|c| c.path == path && c.usable())
        {
            return Some(conn.clone());
        }
        let found = state
            .all
            .iter()
            .filter_map(Weak::upgrade)
            .find(|c| c.path == path && c.usable())?;
        state.current = Some(found.clone());
        Some(found)
    }

    /// 之后的请求不用这条连接（不关它：上面还有流、会话）。
    fn forget(&self, conn: &Arc<Conn>) {
        let mut state = self.state.lock().unwrap();
        if state.current.as_ref().is_some_and(|c| Arc::ptr_eq(c, conn)) {
            state.current = None;
        }
    }

    /// 这条连接断了：之后的请求建新的。
    fn drop_conn(&self, conn: &Arc<Conn>) {
        let mut state = self.state.lock().unwrap();
        if state.current.as_ref().is_some_and(|c| Arc::ptr_eq(c, conn)) {
            state.current = None;
        }
        drop(state);
        conn.close();
    }

    /// 建一条新连接并认证。`path` 是 `via` 的路径键（本机是空的）。
    async fn dial(&self, via: Via<'_>, path: Vec<String>, dns: &Dns) -> io::Result<Conn> {
        // 节点的域名由节点自己解析，经 detour 时交给下一跳的是 IP（docs/design/layers.md 第 2 节）
        let resolved = self.server.resolve(dns).await?;
        let peer = match &self.hop {
            Some((ports, _)) => SocketAddr::new(resolved.ip(), ports[random_index(ports.len())]),
            None => resolved,
        };
        let detour = outer_path(via);
        let outer = match detour {
            None => socket::Outer::Udp(self.server.udp(peer).await?),
            Some(picked) => self.outer(picked, peer, dns).await?,
        };
        let cc = cc::Handle::default();
        let obfs = self.obfs.as_deref().map(Salamander::new);
        let sessions: Arc<Sessions> = Arc::default();
        let config = driver::Config {
            endpoint: EndpointConfig::new(Arc::new(crypto::HmacKey::random())),
            client: self.client_config(&cc),
            server_name: AUTH_SNI_PLACEHOLDER.to_owned(),
            sockets: socket::Sockets::new(outer, peer, obfs, self.budget.counters.clone()),
            limits: quic_stream::Limits::new(self.window),
            hop: self.hop_config(resolved.ip(), detour),
        };
        let (quic, task) = driver::Connection::connect(config, Box::new(H3::new(sessions.clone())))
            .map_err(|e| io::Error::new(e.kind(), format!("hysteria2 {}: {e}", self.tag)))?;
        let mut dialing = Dialing::new(&self.state, &quic, task);
        let alpn = match quic.handshake().await {
            Ok(alpn) => alpn,
            Err(e) => {
                quic.close(VarInt::from_u32(0));
                return Err(quic_error(&self.tag, "握手", e));
            }
        };
        let conn = Conn::new(quic, path, sessions);
        // 握手完成以后、发密码之前，检查 ALPN（证书在握手里已经认过）。
        // 对方的控制流从握手完成起就在驱动里读：它在应答前关掉控制流时连接立刻结束，不用等到超时
        if let Err(e) = self.check_peer(alpn.as_deref()) {
            conn.close();
            return Err(e);
        }
        let auth = match self.authenticate(&conn).await {
            Ok(auth) => auth,
            Err(e) => {
                conn.close();
                return Err(e);
            }
        };
        // 拥塞控制（docs/design/hysteria2.md 第 4 节）：服务器说 auto 就自己探测；
        // 否则按 min(服务器能收的, 我们的上行) 固定速率发，两个都没有就自己探测
        if let Rx::Bps(server_rx) = auth.rx {
            // 服务器不限（0）就按我们的上行；我们没写 up 时是 0，同样自己探测
            let tx = match server_rx {
                0 => self.up,
                rx => rx.min(self.up),
            };
            if tx > 0 {
                cc.use_brutal(tx);
            }
        }
        let mut conn = conn;
        conn.udp = auth.udp && self.udp;
        tracing::debug!(
            "hysteria2 {} 已连上 {peer}{}（UDP {}，{}）",
            self.tag,
            match detour {
                Some(picked) => format!("，经 {picked}"),
                None => String::new(),
            },
            conn.udp,
            match cc.target() {
                0 => "自动探测带宽".to_owned(),
                bps => format!("固定 {} Mbps", bps * 8 / 1_000_000),
            }
        );
        dialing.done = true;
        Ok(conn)
    }

    /// 经 detour 选出的路径开一个发往 `peer` 的报文通道，当作 QUIC 的外层。
    async fn outer(
        &self,
        picked: &Picked,
        peer: SocketAddr,
        dns: &Dns,
    ) -> io::Result<socket::Outer> {
        open_outer(picked, peer, dns, &self.budget)
            .await
            .map_err(|e| {
                io::Error::new(e.kind(), format!("hysteria2 {} 经 {picked}: {e}", self.tag))
            })
    }

    /// 端口跳跃：每次跳经建连时选出的同一条路径（本机 socket，或者经 detour 开新通道）。
    fn hop_config(&self, ip: IpAddr, detour: Option<&Picked>) -> Option<driver::Hop> {
        let (ports, interval) = self.hop.clone()?;
        let dialer = self.dialer.clone();
        let detour = detour.cloned();
        let dns = self.dns.clone();
        let budget = self.budget.clone();
        let tag = self.tag.clone();
        Some(driver::Hop {
            ports,
            interval,
            ip,
            open: Box::new(move |addr| {
                let (dialer, detour, dns, budget, tag) = (
                    dialer.clone(),
                    detour.clone(),
                    dns.clone(),
                    budget.clone(),
                    tag.clone(),
                );
                Box::pin(async move {
                    let opened = match &detour {
                        None => dialer.udp(addr).await.map(socket::Outer::Udp),
                        Some(picked) => match dns.upgrade() {
                            Some(dns) => open_outer(picked, addr, &dns, &budget).await,
                            None => Err(io::Error::new(io::ErrorKind::NotConnected, "内核在停止")),
                        },
                    };
                    opened.map_err(|e| io::Error::new(e.kind(), format!("hysteria2 {tag}: {e}")))
                })
            }),
        })
    }

    fn client_config(&self, cc: &cc::Handle) -> ClientConfig {
        let mut config = ClientConfig::new(Arc::new(crypto::ClientConfig::new(self.tls.clone())));
        let mut transport = TransportConfig::default();
        let window = self.window;
        let stream_window = (window / 4).max(64 * 1024);
        transport
            .max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("30 秒在范围内")))
            .keep_alive_interval(Some(KEEP_ALIVE))
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(PEER_UNI_STREAMS))
            .receive_window(VarInt::try_from(window).unwrap_or(VarInt::MAX))
            .stream_receive_window(VarInt::try_from(stream_window).unwrap_or(VarInt::MAX))
            .send_window(window)
            .datagram_receive_buffer_size(Some(DATAGRAM_QUEUE_BYTES))
            .datagram_send_buffer_size(DATAGRAM_QUEUE_BYTES)
            // 下载时每两个包回一个 ACK，每个 ACK 都是一个单独的包、一次系统调用。服务器不支持 ACK_FREQUENCY，
            // 所以由客户端自己少回：过了起步阶段、每个 RTT 至少收到 20 个包时每十个包回一次，
            // 最多等 RTT 的四分之一（1–5 ms）。包少的流照常每两个包回一次：Brutal 的窗口只有两倍的
            // 带宽时延积，RTT 短、速率低时 ACK 晚了它就停下来等。乱序时照样立刻回，不拖慢对方发现丢包
            .ack_decimation(Some(AckDecimationConfig::default()))
            .congestion_controller_factory(cc.factory());
        let overhead = if self.obfs.is_some() {
            socket::OBFS_OVERHEAD
        } else {
            0
        };
        transport.initial_mtu(MIN_MTU).min_mtu(MIN_MTU);
        let mut mtu = MtuDiscoveryConfig::default();
        mtu.upper_bound(MAX_MTU - overhead);
        transport.mtu_discovery_config(Some(mtu));
        config.transport_config(Arc::new(transport));
        config
    }

    /// 握手完成后检查：服务器选的 ALPN 是 h3。
    fn check_peer(&self, alpn: Option<&[u8]>) -> io::Result<()> {
        if alpn != Some(ALPN.as_bytes()) {
            return Err(invalid_peer(format!(
                "hysteria2 {} 的服务器没有选 ALPN h3",
                self.tag
            )));
        }
        Ok(())
    }

    /// HTTP/3 认证：控制流发 SETTINGS，第一个双向流发 `POST /auth`，读到最终的应答头就判断。
    async fn authenticate(&self, conn: &Conn) -> io::Result<Auth> {
        let fail = |e: &dyn std::fmt::Display| {
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("hysteria2 {} 认证时连接出错: {e}", self.tag),
            )
        };
        // 控制流一直开着（关了是 HTTP/3 的错误）
        let control = conn
            .quic
            .open_uni(Bytes::from(h3::control_stream()))
            .await
            .map_err(|e| fail(&e))?;
        *conn.control.lock().unwrap() = Some(control);

        let rx = self.down.to_string();
        let padding = proto::padding(proto::AUTH_PADDING);
        let padding = String::from_utf8(padding).expect("padding 是 ASCII");
        let block = h3::encode_headers(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", proto::AUTH_HOST),
            (":path", proto::AUTH_PATH),
            ("hysteria-auth", self.password.expose()),
            ("hysteria-cc-rx", &rx),
            ("hysteria-padding", &padding),
        ]);
        let mut request = Vec::with_capacity(block.len() + 8);
        h3::put_frame(&mut request, h3::FRAME_HEADERS, &block);
        // 请求发完就结束发送方向
        let mut stream = conn
            .quic
            .open_bi(Bytes::from(request), true)
            .await
            .map_err(|e| fail(&e))?;

        let mut buf = Vec::new();
        // 一共读了多少（跳过的 1xx、别的帧也算）：服务器一直发中间应答也不能一直占着建连锁
        let mut total = 0usize;
        let headers = loop {
            if let Some((kind, payload, len)) = h3::parse_frame(&buf) {
                if kind == h3::FRAME_HEADERS {
                    let fields = h3::decode_headers(&buf[payload])?;
                    buf.drain(..len);
                    let status = status(&fields)?;
                    // 1xx 是中间的应答，接着等最终的
                    if (100..200).contains(&status) {
                        continue;
                    }
                    break (status, fields);
                }
                // 别的帧（DATA、未知类型）跳过
                buf.drain(..len);
                continue;
            }
            if total >= MAX_AUTH_RESPONSE {
                return Err(invalid_peer(format!(
                    "hysteria2 {} 认证的应答太长",
                    self.tag
                )));
            }
            match stream.read_chunk(MAX_AUTH_RESPONSE - total).await {
                Ok(Some(chunk)) => {
                    total += chunk.len();
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => {
                    return Err(invalid_peer(format!("hysteria2 {} 认证没有应答", self.tag)));
                }
                Err(e) => return Err(fail(&e)),
            }
        };
        // 不读正文（伪装的网站可能一直发）
        stream.stop(VarInt::from_u32(0));
        let (status, fields) = headers;
        if status != proto::AUTH_OK {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("hysteria2 {} 认证失败（HTTP 状态 {status}）", self.tag),
            ));
        }
        let header = |name: &str| {
            fields
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim())
        };
        let udp = header("hysteria-udp").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let rx = match header("hysteria-cc-rx") {
            Some("auto") | None => Rx::Auto,
            Some(v) => Rx::Bps(v.parse().map_err(|_| {
                invalid_peer(format!(
                    "hysteria2 {} 的服务器给的 Hysteria-CC-RX 不对",
                    self.tag
                ))
            })?),
        };
        Ok(Auth { udp, rx })
    }
}

/// quinn-proto 要一个服务器名字，但 SNI 和证书校验名由 [`Connector`] 决定，它不用。
const AUTH_SNI_PLACEHOLDER: &str = "hysteria";

/// 认证的结果。
struct Auth {
    udp: bool,
    rx: Rx,
}

/// 服务器能收多快：`auto`（让客户端自己探测），或者字节/秒（0 是不限）。
enum Rx {
    Auto,
    Bps(u64),
}

fn status(fields: &[(String, String)]) -> io::Result<u16> {
    let mut status = None;
    for (name, value) in fields {
        if name == ":status" {
            if status.is_some() {
                return Err(invalid("HTTP/3 应答有两个 :status"));
            }
            status = Some(
                value
                    .parse::<u16>()
                    .map_err(|_| invalid("HTTP/3 应答的 :status 不对"))?,
            );
        }
    }
    status.ok_or_else(|| invalid("HTTP/3 应答没有 :status"))
}

/// 打开 TCP 流的失败：连接本身坏了、请求还没交出去（换一条连接可以重试），还是这个流的问题。
enum Failure {
    Conn(io::Error),
    Stream(io::Error),
    /// 服务器发了 GOAWAY，请求还没发：换新连接。
    Goaway,
}

impl Failure {
    fn into_io(self) -> io::Error {
        match self {
            Failure::Conn(e) | Failure::Stream(e) => e,
            Failure::Goaway => io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "hysteria2 的服务器发了 GOAWAY",
            ),
        }
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn invalid_peer(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn closed(tag: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!("hysteria2 {tag} 的连接断了"),
    )
}

fn lost(e: &ConnectionError) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        format!("hysteria2 的连接断了: {e}"),
    )
}

/// QUIC 建连失败：超时、证书、被拒绝分开说。
fn quic_error(tag: &str, stage: &str, e: ConnectionError) -> io::Error {
    let kind = match &e {
        ConnectionError::TimedOut => io::ErrorKind::TimedOut,
        ConnectionError::TransportError(_) => io::ErrorKind::InvalidData,
        ConnectionError::ConnectionClosed(_) | ConnectionError::Reset => {
            io::ErrorKind::ConnectionRefused
        }
        _ => io::ErrorKind::ConnectionAborted,
    };
    io::Error::new(kind, format!("hysteria2 {tag} {stage}失败: {e}"))
}

/// 经 `picked` 开一个只发往 `peer` 的报文通道（建连和跳端口共用）。
async fn open_outer(
    picked: &Picked,
    peer: SocketAddr,
    dns: &Dns,
    budget: &Budget,
) -> io::Result<socket::Outer> {
    let packet = packet_picked(picked, Some(peer), peer, dns, budget).await?;
    let (send, recv) = dial::outer(packet, budget.clone());
    Ok(socket::Outer::Channel { send, recv, peer })
}

fn random_index(len: usize) -> usize {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    (u64::from_le_bytes(b) % len as u64) as usize
}

/// `443,8443,20000-50000`：逗号分隔的端口和闭区间。
fn parse_ports(text: &str) -> anyhow::Result<Vec<u16>> {
    // 先记在位图里（重叠的大范围不会展开成很长的临时列表），最后按顺序取出
    let mut set = vec![false; 65536];
    for part in text.split(',').map(str::trim) {
        let parse = |s: &str| {
            s.trim()
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .with_context(|| format!("hop-ports 里的 `{s}` 不是 1 到 65535 的端口"))
        };
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b) = (parse(a)?, parse(b)?);
                if a > b {
                    bail!("hop-ports 里的 `{part}` 前面的端口比后面的大");
                }
                set[usize::from(a)..=usize::from(b)].fill(true);
            }
            None => set[usize::from(parse(part)?)] = true,
        }
    }
    let ports: Vec<u16> = (1..=u16::MAX).filter(|&p| set[usize::from(p)]).collect();
    if ports.is_empty() {
        bail!("hop-ports 是空的");
    }
    Ok(ports)
}

// ---- 连接 ----

/// 一条认证过的连接（驱动任务在 transport/quic/driver.rs）。
struct Conn {
    quic: driver::Connection,
    /// 经过的 detour 路径（[`Picked::path`]），本机直接发是空的。按它找连接。
    path: Vec<String>,
    /// 服务器支持、我们也开了 UDP。
    udp: bool,
    /// HTTP/3 的控制流，开着就行。
    control: Mutex<Option<quic_stream::Stream>>,
    /// UDP 会话（驱动收到 datagram 时按会话 ID 分发，见 [`H3`]）。
    sessions: Arc<Sessions>,
    next_session: AtomicU32,
    /// 分片用的包 ID（整条连接共用，非 0）。
    next_packet: AtomicU16,
    /// 看守任务（连接断了、GOAWAY 了就从节点上摘掉）。
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

type Sessions = Mutex<HashMap<u32, SessionTx>>;

/// 一个 UDP 会话：收包队列、预算、重组状态。
struct SessionTx {
    queue: mpsc::Sender<Received>,
    /// 同一来源的连续回包和分片只解析一次 IP 和端口。
    source: Option<(Vec<u8>, SocketAddr)>,
    budget: Budget,
    defrag: Reassembly,
}

/// 收到的一个 UDP 包，带着它占的 `udp-buffer` 预算。
struct Received {
    data: Bytes,
    from: Address,
    _permit: Permit,
}

/// 一个会话正在拼的包：已经到的分片各自按长度占着 `udp-buffer` 预算（拼完转给整个包），
/// 来源地址要一致（不同来源的包 ID 碰巧相同时不拼到一起）。换了包、来源不对、太大时丢掉没拼完的，预算随之还回去。
#[derive(Default)]
struct Reassembly {
    defrag: Defrag,
    from: Option<Address>,
    permit: Option<Permit>,
    /// 第一片到的时间：拼得太久（丢了一片）就丢掉，还回预算。
    started: Option<Instant>,
}

/// 一个包的分片多久没拼完就丢掉。
const REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(2);

impl Reassembly {
    fn feed(
        &mut self,
        head: &UdpHead<'_>,
        from: &Address,
        data: &[u8],
        budget: &Budget,
    ) -> Option<(Bytes, Permit)> {
        // 拼得太久的先丢掉（定时清理之间到的分片不会拼进过期的包）
        self.expire(Instant::now());
        if self.defrag.active()
            && (!self.defrag.same_packet(head) || self.from.as_ref() != Some(from))
        {
            self.clear();
        }
        if self.defrag.has(head) {
            // 重复的分片
            return None;
        }
        let Some(permit) = budget.try_take(data.len()) else {
            // 这一片收不下，整个包也就拼不成了：已经收的也丢掉
            self.clear();
            return None;
        };
        let whole = self.defrag.feed(head, data);
        if !self.defrag.active() && whole.is_none() {
            // 太大，整个包丢掉了
            self.clear();
            return None;
        }
        match &mut self.permit {
            Some(held) => held.merge(permit),
            None => {
                self.permit = Some(permit);
                self.started = Some(Instant::now());
                self.from = Some(from.clone());
            }
        }
        let whole = whole?;
        self.from = None;
        self.started = None;
        Some((Bytes::from(whole), self.permit.take().expect("至少一片")))
    }

    fn clear(&mut self) {
        self.defrag.clear();
        self.from = None;
        self.permit = None;
        self.started = None;
    }

    /// 拼得太久了就丢掉。
    fn expire(&mut self, now: Instant) {
        if self
            .started
            .is_some_and(|t| now.saturating_duration_since(t) >= REASSEMBLY_TIMEOUT)
        {
            self.clear();
        }
    }
}

impl Conn {
    fn new(quic: driver::Connection, path: Vec<String>, sessions: Arc<Sessions>) -> Self {
        Conn {
            quic,
            path,
            udp: false,
            control: Mutex::new(None),
            sessions,
            next_session: AtomicU32::new(1),
            next_packet: AtomicU16::new(1),
            tasks: Mutex::default(),
        }
    }

    /// 还能用来开新的流、会话。
    fn usable(&self) -> bool {
        self.quic.close_reason().is_none() && !self.draining()
    }

    /// 服务器发了 GOAWAY。
    fn draining(&self) -> bool {
        self.quic.goaway()
    }

    /// 连接断了（对方关闭、空闲超时）或者服务器发了 GOAWAY，就从节点的登记里摘掉：节点之后没人用时，
    /// 它不会一直留着。只拿弱引用，不成环。
    fn watch_closed(self: &Arc<Self>, state: Weak<Mutex<State>>) {
        let mut status = self.quic.status();
        let me = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            // GOAWAY 了也摘：之后不会再用它，最后一条流、会话结束时它就关了（服务器在等我们关）
            let _ = status.wait_for(|s| s.error.is_some() || s.goaway).await;
            let Some(state) = state.upgrade() else {
                return;
            };
            let taken = {
                let mut state = state.lock().unwrap();
                let mine = state
                    .current
                    .as_ref()
                    .is_some_and(|c| Weak::ptr_eq(&Arc::downgrade(c), &me));
                if mine { state.current.take() } else { None }
            };
            // 在锁外 drop（可能是最后一个引用，drop 时关连接、取消任务，包括这一个）
            drop(taken);
        });
        self.tasks.lock().unwrap().push(task);
    }

    /// 关掉连接（驱动把关闭发完就退出、放掉 socket）、取消看守任务（句柄留着，[`shutdown`](Self::shutdown) 要等它们）。
    fn close(&self) {
        self.quic.close(VarInt::from_u32(H3_NO_ERROR));
        for task in self.tasks.lock().unwrap().iter() {
            task.abort();
        }
        self.sessions.lock().unwrap().clear();
    }

    /// 停止：关掉，返回要等的看守任务（驱动任务由节点一起等）。
    fn shutdown(&self) -> Vec<JoinHandle<()>> {
        self.close();
        self.tasks.lock().unwrap().drain(..).collect()
    }

    fn packet_id(&self) -> u16 {
        loop {
            let id = self.next_packet.fetch_add(1, Ordering::Relaxed);
            if id != 0 {
                return id;
            }
        }
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.close();
    }
}

/// HTTP/3 的错误码：H3_NO_ERROR（正常关连接）、H3_CLOSED_CRITICAL_STREAM（控制流被关）。
const H3_NO_ERROR: u32 = 0x100;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x104;

/// 在驱动的任务里直接处理的 HTTP/3 和 UDP 部分（[`driver::Handler`]）：
/// - 对方开的单向流：控制流按帧解析（大的帧边收边跳过），看到 GOAWAY，或者控制流被关掉了（HTTP/3 的错误），
///   都不再在这条连接上开新的请求；别的（QPACK 流、未知类型）读了丢掉；
/// - 收到的 datagram 按会话 ID 分给 UDP 通道，分片的先重组（重组状态在会话上，会话关了就没了）。
struct H3 {
    sessions: Arc<Sessions>,
    uni: HashMap<StreamId, UniReader>,
    /// 有包在重组时，下一次清掉拼得太久的包的时间（没有就不挂计时器）。
    sweep: Option<std::time::Instant>,
}

impl H3 {
    fn new(sessions: Arc<Sessions>) -> Self {
        H3 {
            sessions,
            uni: HashMap::new(),
            sweep: None,
        }
    }
}

impl driver::Handler for H3 {
    fn uni(&mut self, id: StreamId, data: &[u8], end: bool) -> driver::Action {
        let mut action = driver::Action::default();
        let reader = self.uni.entry(id).or_default();
        if reader.feed(data) {
            tracing::debug!("hysteria2 的服务器发了 GOAWAY，新的请求换连接");
            action.goaway = true;
        }
        if end {
            let control = reader.control == Some(true);
            self.uni.remove(&id);
            if control {
                // 控制流是关键流，关了是 HTTP/3 的连接错误（RFC 9114 6.2.1）
                tracing::debug!("hysteria2 的服务器关了 HTTP/3 控制流，关掉连接");
                action.close = Some(VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM));
            }
        }
        action
    }

    fn datagrams(&mut self, batch: &mut Vec<Bytes>) {
        let mut sessions = self.sessions.lock().unwrap();
        let mut reassembling = false;
        for datagram in batch.drain(..) {
            reassembling |= dispatch(&mut sessions, &datagram);
        }
        drop(sessions);
        // 定时清掉拼得太久的包（丢了最后一片、之后又没有新分片的会话，不能一直占着预算）
        if reassembling && self.sweep.is_none() {
            self.sweep = Some(Instant::now().into_std() + REASSEMBLY_TIMEOUT / 4);
        }
    }

    fn deadline(&self) -> Option<std::time::Instant> {
        self.sweep
    }

    fn on_timeout(&mut self, now: std::time::Instant) {
        let mut active = false;
        for tx in self.sessions.lock().unwrap().values_mut() {
            tx.defrag.expire(Instant::from_std(now));
            active |= tx.defrag.defrag.active();
        }
        self.sweep = active.then(|| now + REASSEMBLY_TIMEOUT / 4);
    }

    fn closed(&mut self) {
        // 通道的接收端随即报错
        self.sessions.lock().unwrap().clear();
    }
}

impl SessionTx {
    fn source(&mut self, addr: &[u8]) -> Option<Address> {
        if let Some((raw, ip)) = &self.source
            && raw == addr
        {
            return Some(Address::Ip(*ip));
        }
        let from = Address::parse(std::str::from_utf8(addr).ok()?).ok()?;
        match &from {
            // 只记短的 IP 写法，域名仍按入站能编码的长度校验。
            Address::Ip(ip) if addr.len() <= 64 => {
                let (raw, cached) = self.source.get_or_insert_with(|| (Vec::new(), *ip));
                raw.clear();
                raw.extend_from_slice(addr);
                *cached = *ip;
            }
            Address::Domain(name, _) if name.len() > 255 => return None,
            _ => {}
        }
        Some(from)
    }
}

/// 把一个 datagram 交给它的会话。返回这个会话是不是正在重组（要定时清理）。
fn dispatch(sessions: &mut HashMap<u32, SessionTx>, datagram: &[u8]) -> bool {
    let Some((head, at)) = proto::parse_udp(datagram) else {
        return false;
    };
    let Some(tx) = sessions.get_mut(&head.session) else {
        // 不认识（已经关了）的会话：丢掉
        return false;
    };
    if tx.queue.is_closed() {
        sessions.remove(&head.session);
        return false;
    }
    let Some(from) = tx.source(head.addr) else {
        return false;
    };
    let payload = &datagram[at..];
    let (data, permit) = if head.frags == 1 {
        let Some(permit) = tx.budget.try_take(payload.len()) else {
            return false;
        };
        // 复制出来：切片会拿着整个包的缓冲
        (Bytes::copy_from_slice(payload), permit)
    } else {
        match tx.defrag.feed(&head, &from, payload, &tx.budget) {
            Some(whole) => whole,
            None => return tx.defrag.defrag.active(),
        }
    };
    // 满了丢包（同 UDP）。一个会话满了不影响别的会话，也不影响连接收包
    if let Err(mpsc::error::TrySendError::Full(_)) = tx.queue.try_send(Received {
        data,
        from,
        _permit: permit,
    }) {
        tx.budget.counters.hy2_session_queue_rejects.inc();
    }
    false
}

/// 读对方开的一个单向流：先是流的类型，控制流之后是一个个帧。
#[derive(Default)]
struct UniReader {
    buf: Vec<u8>,
    /// 是不是控制流（还没读到类型是 None）。
    control: Option<bool>,
    /// 当前帧还有多少字节没到（跳过中）。
    skip: usize,
}

impl UniReader {
    /// 喂一段数据，返回里面有没有 GOAWAY。
    fn feed(&mut self, mut data: &[u8]) -> bool {
        if self.control == Some(false) {
            return false;
        }
        let n = self.skip.min(data.len());
        self.skip -= n;
        data = &data[n..];
        self.buf.extend_from_slice(data);
        if self.control.is_none() {
            let Some((kind, n)) = proto::get_varint(&self.buf) else {
                return false;
            };
            self.control = Some(kind == h3::STREAM_CONTROL);
            self.buf.drain(..n);
            if self.control == Some(false) {
                self.buf = Vec::new();
                return false;
            }
        }
        let mut goaway = false;
        while let Some((kind, a)) = proto::get_varint(&self.buf) {
            let Some((len, b)) = proto::get_varint(&self.buf[a..]) else {
                break;
            };
            if kind == FRAME_GOAWAY {
                goaway = true;
            }
            let Ok(len) = usize::try_from(len) else {
                // 放不进内存的帧：不再解析这个流（也不当作控制流被关）
                self.control = Some(false);
                self.buf = Vec::new();
                break;
            };
            let end = a + b;
            if self.buf.len() - end >= len {
                self.buf.drain(..end + len);
            } else {
                // 帧的内容还没收全：不用存，记下还要跳过多少
                self.skip = len - (self.buf.len() - end);
                self.buf.clear();
                break;
            }
        }
        goaway
    }
}

// ---- TCP ----

/// 一个 TCP 连接：QUIC 的双向流。
struct TcpStream {
    stream: quic_stream::Stream,
    /// 流还在时连接不能关（换了新连接后旧的要等它上面的流都结束）。
    _conn: Arc<Conn>,
    /// 和服务器的回答一起读到的目标数据。
    rest: Bytes,
    /// 本地关了写方向（[`AsyncWrite::poll_shutdown`]）：之后已经到了的数据照样交出，读到要等时停止接收、交出 EOF。
    closed: bool,
    /// 已经停止接收（STOP_SENDING），之后读都是 EOF。
    stopped: bool,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stopped {
            return Poll::Ready(Ok(()));
        }
        if !this.rest.is_empty() {
            let n = this.rest.len().min(out.remaining());
            out.put_slice(&this.rest.split_to(n));
            return Poll::Ready(Ok(()));
        }
        let result = this.stream.poll_read(cx, out);
        // 本地关了写方向：已经到了的照样交出（包括已经收到、驱动还没搬过来的），读到要等了就不再收（STOP_SENDING）、
        // 交出 EOF，转发的另一个方向随之结束（见 poll_shutdown）
        if this.closed && result.is_pending() && !this.stream.has_unread() {
            this.stopped = true;
            this.stream.stop(VarInt::from_u32(0));
            return Poll::Ready(Ok(()));
        }
        result
    }
}

impl AsyncWrite for TcpStream {
    /// 返回 `Ok(n)` 时这 n 字节已经交给了连接的发送队列（连接不断就一定发出去）。
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 整条流关掉之后不能再写
        if self.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "已经关了写方向",
            )));
        }
        self.get_mut()
            .stream
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    /// 等写过的数据都交给了 QUIC（不等对方确认）。
    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.get_mut()
            .stream
            .poll_flush(cx)
            .map_err(io::Error::from)
    }

    /// 不做半关闭，整条流关掉（docs/design/hysteria2.md 第 3 节）：写过的数据交完后发 FIN；之后读交出已经到了的数据，
    /// 读到要等时停止接收（STOP_SENDING）、交出 EOF，不等对方。
    /// 协议的参考实现的服务器在任一方向结束时本来就关掉两个方向；只关写方向、一直等下行的话，要等目标先关的连接
    /// （客户端关了、目标还开着 keep-alive）会一直占着连接名额。代价是关了写方向后才回复的服务收不到回复。
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.closed = true;
        // 流已经被对方关了、连接断了时报错，不用管
        let _ = ready!(this.stream.poll_finish(cx));
        Poll::Ready(Ok(()))
    }
}

// ---- UDP ----

struct UdpSend {
    conn: Arc<Conn>,
    header: SendHeader,
}

/// 同一个会话可能发往多个地址，只记上一次的单包头。
#[derive(Default)]
struct SendHeader {
    session: u32,
    target: Option<Address>,
    buf: Vec<u8>,
}

impl SendHeader {
    fn encode(&mut self, to: &Address) -> &[u8] {
        if self.target.as_ref() != Some(to) {
            self.buf.clear();
            let addr = to.to_string();
            let head = UdpHead {
                session: self.session,
                packet: 0,
                frag: 0,
                frags: 1,
                addr: addr.as_bytes(),
            };
            self.buf.reserve(head.len());
            head.write(&mut self.buf);
            self.target = Some(to.clone());
        }
        &self.buf
    }
}

impl PacketSend for UdpSend {
    fn send_to(&mut self, mut packet: Held, to: &Address) -> io::Result<()> {
        let quic = &self.conn.quic;
        let Some(max) = quic.max_datagram_size() else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "对方不收 QUIC datagram",
            ));
        };
        let header = self.header.encode(to);
        // 交给 QUIC 的 datagram 带着包的 `udp-buffer` 预算，在发送队列里也算数，发出或被挤掉时才还
        let result = |sent| match sent {
            Ok(()) => Ok(()),
            Err(DatagramError::Lost(e)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("hysteria2 的连接断了: {e}"),
            )),
            Err(DatagramError::Full) => Err(io::ErrorKind::WouldBlock.into()),
        };
        if header.len() + packet.data().len() <= max {
            packet.prepend(header);
            return result(quic.send_datagram(Bytes::from_owner(HeldBytes(packet))));
        }
        // 放不下就分片（同一个包 ID），放不进 255 片的丢掉。每片复制一份，共同拿着原包的预算
        let data_len = packet.data().len();
        let Some(parts) = proto::split(header.len(), data_len, max) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP 包太大，hysteria2 分片也放不下",
            ));
        };
        let id = self.conn.packet_id();
        let frags = parts.len() as u8;
        let packet = Arc::new(packet);
        let mut fragments = Vec::with_capacity(parts.len());
        for (i, range) in parts.into_iter().enumerate() {
            let mut buf = Vec::with_capacity(header.len() + range.len());
            buf.extend_from_slice(header);
            proto::set_fragment(&mut buf, id, i as u8, frags);
            buf.extend_from_slice(&packet.data()[range]);
            fragments.push(Bytes::from_owner(Fragment {
                buf,
                _packet: packet.clone(),
            }));
        }
        result(quic.send_datagrams(fragments))
    }
}

/// 整个包交给 QUIC（`Bytes` 的底层），预算跟着它。
struct HeldBytes(Held);

impl AsRef<[u8]> for HeldBytes {
    fn as_ref(&self) -> &[u8] {
        self.0.data()
    }
}

/// 一个分片，拿着原包（和它的预算）直到所有分片都发出。
struct Fragment {
    buf: Vec<u8>,
    _packet: Arc<Held>,
}

impl AsRef<[u8]> for Fragment {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

struct UdpRecv {
    conn: Arc<Conn>,
    session: u32,
    queue: mpsc::Receiver<Received>,
    /// `ready` 等到的包，`try_recv` 交出去。
    pending: Option<Received>,
}

impl PacketRecv for UdpRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(async move {
            if self.pending.is_some() {
                return Ok(());
            }
            match self.queue.recv().await {
                Some(received) => {
                    self.pending = Some(received);
                    Ok(())
                }
                None => Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "hysteria2 的连接断了",
                )),
            }
        })
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        let received = match self.pending.take() {
            Some(r) => r,
            None => match self.queue.try_recv() {
                Ok(r) => r,
                Err(mpsc::error::TryRecvError::Empty) => {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "hysteria2 的连接断了",
                    ));
                }
            },
        };
        let len = received.data.len();
        let Some(dst) = buf.get_mut(..len) else {
            // 调用方的缓冲是 64 KiB，重组的包不会超过
            return Ok(None);
        };
        dst.copy_from_slice(&received.data);
        Ok(Some((0..len, received.from)))
    }
}

impl Drop for UdpRecv {
    fn drop(&mut self) {
        // 协议没有关闭会话的消息：只是不再收它的包（服务器那边超时回收）
        self.conn.sessions.lock().unwrap().remove(&self.session);
    }
}

// ---- 运行时 ----

impl Hysteria2 {
    /// 换网、停止：正在建的连接放弃，所有还活着的连接（包括换下来、还有流在用的旧连接）都关掉，
    /// 所有驱动（包括已经在正常关的）都限时退出。`stop`：之后也不再建新连接，返回要等它们退出的驱动任务。
    fn close_all(&self, stop: bool) -> (Vec<Arc<Conn>>, Vec<driver::Task>) {
        let mut state = self.state.lock().unwrap();
        state.generation += 1;
        state.stopped |= stop;
        // 先拿住现在的（往往是最后一个强引用），再升级其余的
        let mut conns: Vec<Arc<Conn>> = state.current.take().into_iter().collect();
        for weak in std::mem::take(&mut state.all) {
            if let Some(conn) = weak.upgrade()
                && !conns.iter().any(|c| Arc::ptr_eq(c, &conn))
            {
                conns.push(conn);
            }
        }
        // 在锁里发通知：订阅方读到的代次和 State 里的一致
        self.changed.send_replace(state.generation);
        for task in &state.drivers {
            task.close_soon(VarInt::from_u32(H3_NO_ERROR));
        }
        let drivers = if stop {
            std::mem::take(&mut state.drivers)
        } else {
            Vec::new()
        };
        (conns, drivers)
    }
}

impl Runtime for Hysteria2 {
    fn reset(&self) {
        for conn in self.close_all(false).0 {
            conn.close();
        }
    }

    fn stop_now(&self) {
        for conn in self.close_all(true).0 {
            conn.close();
        }
    }

    fn shutdown(&self) -> Vec<JoinHandle<()>> {
        let (conns, drivers) = self.close_all(true);
        // 驱动任务（最多再跑 DRAIN_LIMIT 把关闭发完）和看守任务
        let mut tasks: Vec<_> = drivers.into_iter().map(driver::Task::join).collect();
        tasks.extend(conns.iter().flat_map(|conn| conn.shutdown()));
        tasks
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(parse_ports("443").unwrap(), vec![443]);
        assert_eq!(parse_ports("10-12, 443,11").unwrap(), vec![10, 11, 12, 443]);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("12-10").is_err());
        assert!(parse_ports("70000").is_err());
        assert!(parse_ports("").is_err());
        assert!(parse_ports("a-b").is_err());
    }

    /// 重组中的分片占着预算；换包、来源不对、重复都不多占，拼完转给整个包。
    #[test]
    fn reassembly_budget() {
        let budget = Arc::new(crate::budget::ByteBudget::new(10_000));
        let a = Address::parse("1.1.1.1:53").unwrap();
        let b = Address::parse("2.2.2.2:53").unwrap();
        let head = |packet, frag| UdpHead {
            session: 1,
            packet,
            frag,
            frags: 2,
            addr: b"x",
        };
        let mut r = Reassembly::default();
        assert!(r.feed(&head(1, 0), &a, &[0; 1000], &budget).is_none());
        assert_eq!(budget.available(), 9000);
        // 重复的分片
        assert!(r.feed(&head(1, 0), &a, &[0; 1000], &budget).is_none());
        assert_eq!(budget.available(), 9000);
        // 来源不对：丢掉没拼完的，重新开始
        assert!(r.feed(&head(1, 1), &b, &[0; 500], &budget).is_none());
        assert_eq!(budget.available(), 9500);
        // 换了包
        assert!(r.feed(&head(2, 0), &b, &[0; 700], &budget).is_none());
        assert_eq!(budget.available(), 9300);
        let (whole, permit) = r.feed(&head(2, 1), &b, &[1; 300], &budget).unwrap();
        assert_eq!(whole.len(), 1000);
        assert_eq!(budget.available(), 9000);
        drop(permit);
        assert_eq!(budget.available(), 10_000);
        // 丢了最后一片：过期后还回预算
        assert!(r.feed(&head(3, 0), &a, &[0; 400], &budget).is_none());
        assert_eq!(budget.available(), 9600);
        r.expire(Instant::now());
        assert_eq!(budget.available(), 9600);
        r.expire(Instant::now() + REASSEMBLY_TIMEOUT);
        assert_eq!(budget.available(), 10_000);
        // 一片收不下：已经收的也丢掉
        let small = Arc::new(crate::budget::ByteBudget::new(500));
        assert!(r.feed(&head(4, 0), &a, &[0; 400], &small).is_none());
        assert!(r.feed(&head(4, 1), &a, &[0; 400], &small).is_none());
        assert!(!r.defrag.active());
        // 第一片是空的也照样拼
        assert!(r.feed(&head(5, 0), &a, &[], &budget).is_none());
        assert_eq!(
            r.feed(&head(5, 1), &a, &[7; 3], &budget).unwrap().0.len(),
            3
        );
    }

    fn datagram(session: u32, packet: u16, frag: u8, frags: u8, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        UdpHead {
            session,
            packet,
            frag,
            frags,
            addr: b"1.1.1.1:53",
        }
        .write(&mut out);
        out.extend_from_slice(data);
        out
    }

    fn session(budget: &Budget) -> (SessionTx, mpsc::Receiver<Received>) {
        let (tx, rx) = mpsc::channel(CHANNEL_QUEUE);
        (
            SessionTx {
                queue: tx,
                source: None,
                budget: budget.clone(),
                defrag: Reassembly::default(),
            },
            rx,
        )
    }

    #[test]
    fn cached_addresses_follow_each_packet() {
        let mut header = SendHeader {
            session: 7,
            ..Default::default()
        };
        let budget = Arc::new(crate::budget::ByteBudget::new(1024));
        let (mut tx, _rx) = session(&budget);
        for addr in [
            "1.2.3.4:53",
            "1.2.3.4:53",
            "1.2.3.4:54",
            "[::1]:9",
            "a.test:7",
            "1.2.3.4:53",
        ] {
            let dst = Address::parse(addr).unwrap();
            let mut part = header.encode(&dst).to_vec();
            proto::set_fragment(&mut part, 123, 1, 2);
            let (head, _) = proto::parse_udp(&part).unwrap();
            assert_eq!(
                (head.session, head.packet, head.frag, head.frags),
                (7, 123, 1, 2)
            );
            assert_eq!(tx.source(head.addr), Some(dst.clone()));
            let (whole, _) = proto::parse_udp(header.encode(&dst)).unwrap();
            assert_eq!((whole.packet, whole.frag, whole.frags), (0, 0, 1));
            assert_eq!(whole.addr, addr.as_bytes());
            assert_eq!(tx.source(whole.addr), Some(dst));
        }
        assert!(tx.source(b"bad").is_none());
        assert!(tx.source(&[0xff]).is_none());
        assert!(
            tx.source(format!("{}:9", "x".repeat(256)).as_bytes())
                .is_none()
        );
    }

    #[test]
    fn full_session_drops_complete_packets_only() {
        let budget = Arc::new(crate::budget::ByteBudget::new(1 << 20));
        let (tx, rx) = session(&budget);
        let mut sessions = HashMap::from([(1, tx)]);
        let packet = datagram(1, 0, 0, 1, b"x");
        for _ in 0..CHANNEL_QUEUE {
            dispatch(&mut sessions, &packet);
        }
        let count = &budget.counters.hy2_session_queue_rejects;
        assert_eq!(count.get(), 0);
        dispatch(&mut sessions, &packet);
        assert_eq!(count.get(), 1);
        dispatch(&mut sessions, &datagram(1, 1, 0, 2, b"a"));
        assert_eq!(count.get(), 1);
        dispatch(&mut sessions, &datagram(1, 1, 1, 2, b"b"));
        assert_eq!(count.get(), 2);
        drop(rx);
        dispatch(&mut sessions, &packet);
        assert_eq!(count.get(), 2);
        assert_eq!(budget.available(), 1 << 20);
    }

    /// 分片乱序、重复到达都能拼对；不认识的会话、已经关了的会话的包丢掉（关了的会话从表里摘掉），
    /// 关了的会话迟到的包不会交给后来的会话（会话 ID 不重用）。
    #[test]
    fn dispatch_datagrams() {
        let budget = Arc::new(crate::budget::ByteBudget::new(1 << 20));
        let mut sessions = HashMap::new();
        let (tx1, mut rx1) = session(&budget);
        sessions.insert(1, tx1);
        // 三片，乱序、有一片重复
        assert!(dispatch(&mut sessions, &datagram(1, 9, 2, 3, b"ghi")));
        assert!(dispatch(&mut sessions, &datagram(1, 9, 0, 3, b"abc")));
        assert!(dispatch(&mut sessions, &datagram(1, 9, 0, 3, b"abc")));
        assert!(!dispatch(&mut sessions, &datagram(1, 9, 1, 3, b"def")));
        let got = rx1.try_recv().unwrap();
        assert_eq!(&got.data[..], b"abcdefghi");
        assert_eq!(got.from, Address::parse("1.1.1.1:53").unwrap());
        assert!(rx1.try_recv().is_err());
        // 不分片的
        assert!(!dispatch(&mut sessions, &datagram(1, 0, 0, 1, b"x")));
        assert_eq!(&rx1.try_recv().unwrap().data[..], b"x");
        // 不认识的会话
        assert!(!dispatch(&mut sessions, &datagram(7, 0, 0, 1, b"x")));
        // 会话 1 关了（接收端放掉）：它的包丢掉，会话从表里摘掉；新的会话用新的 ID，迟到的包不会给它
        drop(rx1);
        let (tx2, mut rx2) = session(&budget);
        sessions.insert(2, tx2);
        assert!(!dispatch(&mut sessions, &datagram(1, 0, 0, 1, b"late")));
        assert!(!sessions.contains_key(&1));
        assert!(rx2.try_recv().is_err());
        // 坏包
        assert!(!dispatch(&mut sessions, b"\x00\x00"));
    }
}
