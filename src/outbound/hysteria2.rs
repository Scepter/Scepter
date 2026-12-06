//! hysteria2 出站：一条认证过的 QUIC 连接承载这个节点所有的 TCP（每条一个双向流）和 UDP（datagram），
//! 见 docs/design/hysteria2.md。
//!
//! - 连接第一次用时才建（`build` 不起任务），断了（空闲超时、对方关闭、换网）下一次用时重建；
//!   同时来的几个请求只建一条（`connecting` 锁）。
//! - 建连：解析服务器 → 受保护的 UDP socket（可以跳端口、混淆）→ QUIC 握手（BoringSSL，ALPN h3）→
//!   检查证书 pin → HTTP/3 认证（`POST /auth`，233 是成功）→ 按服务器的回答选拥塞控制。
//! - 换网（[`Runtime::reset`]）时关掉连接，下一次用时重建。
//! - 写了 detour 时 QUIC 的包经下一跳的报文通道发出（docs/design/layers.md 第 8 节）。连接记着自己的 detour 路径，
//!   每个操作按它选出的路径找连接：路径一样的复用，没有就在这条路径上建一条。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, bail};
use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, Sleep};

use super::server::{Server, Via, outer_path, packet_picked, target_error};
use super::{Picked, Runtime};
use crate::config::{Hysteria2OutboundConfig, LimitsConfig, ObfsConfig};
use crate::dial::{
    self, Budget, Dialer, Held, Packet, PacketFuture, PacketRecv, PacketSend, Stream,
};
use crate::dns::Dns;
use crate::protocol::h3;
use crate::protocol::hysteria2::{
    self as proto, Defrag, MAX_TCP_RESPONSE, SALAMANDER_MIN_KEY, Salamander, TcpResponse, UdpHead,
};
use crate::session::Address;
use crate::transport::quic::{cc, crypto, socket};
use crate::transport::tls::{Connector, Trust};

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
/// 收到的 datagram 最多排几个（quinn 里），按字节算的上限。
const DATAGRAM_QUEUE_BYTES: usize = 256 * 1024;
/// 本地关了写方向之后，下行多久没有数据就结束（同 ws，docs/design/hysteria2.md 第 3 节）。
const SHUTDOWN_IDLE: Duration = Duration::from_secs(120);
/// 跳端口时开新外层的时限（经 detour 时下一跳可能要握手）。超时就接着用现在的。
const HOP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP/3 的 GOAWAY 帧：服务器不再接受新请求，新的流要换连接。
const FRAME_GOAWAY: u64 = 0x07;

/// 证书 pin：服务器叶子证书的 DER 的 SHA-256。
type Pin32 = [u8; 32];

pub struct Hysteria2 {
    tag: String,
    server: Server,
    dialer: Dialer,
    /// 端口跳跃：可以用的端口（含 server 的端口），和间隔。
    hop: Option<(Vec<u16>, Duration)>,
    password: String,
    /// 带宽（字节/秒），0 是没写。
    up: u64,
    down: u64,
    obfs: Option<Vec<u8>>,
    udp: bool,
    tls: Arc<Connector>,
    pin: Option<Pin32>,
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
    /// 正在握手、认证的 Endpoint（编号，Endpoint）：停止时也要关掉、等它放掉 socket。
    dialing: Vec<(u64, Endpoint)>,
    next_dial: u64,
    /// 关掉的 Endpoint 把关闭发完的任务（拨号失败、被取消、建好时已经换网）：任务拿着 Endpoint，
    /// 排空了就放掉（socket 随之释放）。停止时等它们；换网不动它们。
    closing: Vec<JoinHandle<()>>,
}

impl State {
    /// 让一个关掉的 Endpoint 把关闭发完：起一个拿着它的任务（不在运行时里时只能直接放掉）。
    fn drain(&mut self, endpoint: Endpoint) {
        self.closing.retain(|t| !t.is_finished());
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            self.closing.push(runtime.spawn(wait_idle(endpoint)));
        }
    }
}

/// 拨号期间把 Endpoint 登记在 [`State::dialing`]，拨号结束（成功、失败、被取消）时摘掉。
struct Dialing {
    state: Arc<Mutex<State>>,
    id: u64,
    /// 建成了（Endpoint 归连接管）。
    done: bool,
}

impl Dialing {
    fn new(state: &Arc<Mutex<State>>, endpoint: &Endpoint) -> Self {
        let mut s = state.lock().unwrap();
        s.closing.retain(|t| !t.is_finished());
        let id = s.next_dial;
        s.next_dial += 1;
        s.dialing.push((id, endpoint.clone()));
        Dialing {
            state: state.clone(),
            id,
            done: false,
        }
    }
}

impl Drop for Dialing {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(at) = s.dialing.iter().position(|(id, _)| *id == self.id) else {
            return;
        };
        let (_, endpoint) = s.dialing.swap_remove(at);
        if !self.done {
            // 失败或被取消（比如停止时取消了拨号的任务）：关掉，留着等它把关闭发完
            endpoint.close(VarInt::from_u32(H3_NO_ERROR), b"");
            s.drain(endpoint);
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
        if config.password.is_empty() {
            bail!("password 不能为空");
        }
        // 放进 HTTP 头：不能有换行等控制字符
        if config.password.bytes().any(|b| b.is_ascii_control()) {
            bail!("password 不能有控制字符");
        }
        let server = Server::new(
            &config.server,
            config.server_resolve.as_deref(),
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
                if password.len() < SALAMANDER_MIN_KEY {
                    bail!("obfs 的 password 至少 {SALAMANDER_MIN_KEY} 个字节");
                }
                Some(password.as_bytes().to_vec())
            }
        };
        let tls = config.tls.as_ref();
        let insecure = tls.and_then(|t| t.insecure).unwrap_or(false);
        let certificate = tls.and_then(|t| t.certificate.clone());
        let trust = match (insecure, certificate) {
            (true, Some(_)) => bail!("tls.insecure 和 tls.certificate 不能同时写"),
            (true, None) => Trust::Insecure,
            (false, Some(pem)) => Trust::Pem(pem),
            (false, None) => Trust::Builtin,
        };
        let name = match tls.and_then(|t| t.server_name.clone()) {
            Some(name) => name,
            None => server.host(),
        };
        let connector = Connector::quic(trust, &name, &[ALPN]).context("tls")?;
        let pin = tls
            .and_then(|t| t.pin_sha256.as_deref())
            .map(parse_pin)
            .transpose()?;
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
            pin,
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

    /// 连这个节点要问的 DNS 服务器和它是怎么来的（见 [`Node::dns_deps`](super::Node::dns_deps)）。
    pub fn dns_deps(&self) -> Vec<(String, String)> {
        self.server
            .resolver()
            .map(|(how, tag)| (how.to_owned(), tag.to_owned()))
            .into_iter()
            .collect()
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
            // 用的是之前的连接、它刚好断了（手机休眠后 NAT 过期）：换一条新的重试一次。
            // 请求没有被服务器处理（连接断了），重试不会让目标收到两次
            Err(Failure::Conn(e)) if !fresh => {
                tracing::debug!("hysteria2 {} 的连接断了，重连: {e}", self.tag);
                self.drop_conn(&conn);
                let (conn, _) = self.connection(via, dns).await?;
                self.open_tcp(&conn, dst).await.map_err(Failure::into_io)
            }
            result => result.map_err(Failure::into_io),
        }
    }

    async fn open_tcp(&self, conn: &Arc<Conn>, dst: &Address) -> Result<Stream, Failure> {
        // 流名额用满时 open_bi 要等；这期间服务器发了 GOAWAY 就别在这条连接上开了
        let mut goaway = conn.goaway.subscribe();
        let (mut send, mut recv) = tokio::select! {
            // 两个同时就绪时先看 GOAWAY
            biased;
            _ = goaway.wait_for(|g| *g) => return Err(Failure::Goaway),
            opened = conn.quic.open_bi() => opened.map_err(|e| {
                Failure::Conn(io::Error::new(io::ErrorKind::ConnectionAborted, e.to_string()))
            })?,
        };
        if conn.draining() {
            // 拿到名额的同时 GOAWAY 也到了：还没写请求，不用这个流（drop 时 quinn 直接结束它）
            return Err(Failure::Goaway);
        }
        let mut request = Vec::with_capacity(512);
        proto::write_tcp_request(&mut request, dst);
        // 第一次写也可能要等（连接的发送窗口被别的流用满了）：写出第一个字节之前 GOAWAY 了，就还能换连接
        let written = tokio::select! {
            biased;
            _ = goaway.wait_for(|g| *g) => return Err(Failure::Goaway),
            written = send.write(&request) => written,
        };
        let written = written.map_err(|e| match e {
            quinn::WriteError::ConnectionLost(_) => Failure::Conn(e.into()),
            e => Failure::Stream(e.into()),
        })?;
        send.write_all(&request[written..])
            .await
            .map_err(|e| match e {
                // 连接断了：换一条重试。别的（服务器 STOP_SENDING 了这个流）只是这个流的事
                quinn::WriteError::ConnectionLost(_) => Failure::Conn(e.into()),
                e => Failure::Stream(e.into()),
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
            let chunk = recv
                .read_chunk(MAX_TCP_RESPONSE - buf.len(), true)
                .await
                .map_err(|e| Failure::Stream(e.into()))?;
            match chunk {
                Some(chunk) => buf.extend_from_slice(&chunk.bytes),
                None => {
                    return Err(Failure::Stream(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "hysteria2 服务器没回答就关了流",
                    )));
                }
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
            send,
            recv,
            rest,
            shutdown_idle: None,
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
        if conn.quic.max_datagram_size().is_none_or(|n| n == 0) {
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
                    budget: budget.clone(),
                    defrag: Reassembly::default(),
                },
            );
            id
        };
        let send = UdpSend {
            conn: conn.clone(),
            session: id,
            buf: Vec::new(),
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
            // 建好时已经换网、停止了：关掉，停止时也要等它把关闭发完
            state.drain(conn.endpoint.clone());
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
        let socket = Arc::new(socket::Socket::new(outer, peer, obfs, cc.clone())?);
        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::new(Arc::new(crypto::HmacKey::random())),
            None,
            socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )?;
        let mut dialing = Dialing::new(&self.state, &endpoint);
        let config = self.client_config(&cc);
        let connecting = endpoint
            .connect_with(config, peer, AUTH_SNI_PLACEHOLDER)
            .map_err(|e| io::Error::other(format!("hysteria2 {}: {e}", self.tag)))?;
        let quic = match connecting.await {
            Ok(quic) => quic,
            Err(e) => {
                endpoint.close(VarInt::from_u32(0), b"");
                return Err(quic_error(&self.tag, "握手", e));
            }
        };
        let conn = Conn::new(endpoint, quic, path);
        // 握手完成以后、发密码之前，检查 ALPN 和 pin
        if let Err(e) = self.check_peer(&conn.quic) {
            conn.close();
            return Err(e);
        }
        // 认证期间就开始读对方的控制流：它在应答前关掉控制流时连接立刻结束，不用等到超时
        conn.spawn(accept_uni(conn.quic.clone(), conn.goaway.clone()));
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
        let conn = conn.start(self.hop.clone().map(|(ports, interval)| Hopper {
            ports,
            interval,
            ip: resolved.ip(),
            first: peer.port(),
            dialer: self.dialer.clone(),
            socket,
            detour: detour.cloned(),
            dns: self.dns.clone(),
            budget: self.budget.clone(),
            tag: self.tag.clone(),
        }));
        tracing::debug!(
            "hysteria2 {} 已连上 {peer}{}（UDP {}，{}）",
            self.tag,
            match detour {
                Some(picked) => format!("，经 {picked}"),
                None => String::new(),
            },
            conn.udp,
            match cc.pace() {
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

    fn client_config(&self, cc: &cc::Handle) -> quinn::ClientConfig {
        let mut config =
            quinn::ClientConfig::new(Arc::new(crypto::ClientConfig::new(self.tls.clone())));
        let mut transport = quinn::TransportConfig::default();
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
            .congestion_controller_factory(cc.factory());
        let overhead = if self.obfs.is_some() {
            socket::OBFS_OVERHEAD
        } else {
            0
        };
        transport.initial_mtu(MIN_MTU).min_mtu(MIN_MTU);
        let mut mtu = quinn::MtuDiscoveryConfig::default();
        mtu.upper_bound(MAX_MTU - overhead);
        transport.mtu_discovery_config(Some(mtu));
        config.transport_config(Arc::new(transport));
        config
    }

    /// 握手完成后检查：服务器选的 ALPN 是 h3，证书对得上 pin。
    fn check_peer(&self, quic: &Connection) -> io::Result<()> {
        let alpn = quic
            .handshake_data()
            .and_then(|d| d.downcast::<crypto::HandshakeData>().ok())
            .and_then(|d| d.alpn);
        if alpn.as_deref() != Some(ALPN.as_bytes()) {
            return Err(invalid_peer(format!(
                "hysteria2 {} 的服务器没有选 ALPN h3",
                self.tag
            )));
        }
        if let Some(pin) = &self.pin {
            let der = quic
                .peer_identity()
                .and_then(|id| id.downcast::<Vec<u8>>().ok())
                .ok_or_else(|| invalid_peer(format!("hysteria2 {} 的服务器没有证书", self.tag)))?;
            let digest = boring::hash::hash(boring::hash::MessageDigest::sha256(), &der)
                .map_err(io::Error::other)?;
            if !boring::memcmp::eq(&digest, pin) {
                return Err(invalid_peer(format!(
                    "hysteria2 {} 的服务器证书对不上 pin-sha256",
                    self.tag
                )));
            }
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
        let mut control = conn.quic.open_uni().await.map_err(|e| fail(&e))?;
        control
            .write_all(&h3::control_stream())
            .await
            .map_err(|e| fail(&e))?;
        // 控制流一直开着（关了是 HTTP/3 的错误）
        *conn.control.lock().unwrap() = Some(control);

        let (mut send, mut recv) = conn.quic.open_bi().await.map_err(|e| fail(&e))?;
        let rx = self.down.to_string();
        let padding = proto::padding(proto::AUTH_PADDING);
        let padding = String::from_utf8(padding).expect("padding 是 ASCII");
        let block = h3::encode_headers(&[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", proto::AUTH_HOST),
            (":path", proto::AUTH_PATH),
            ("hysteria-auth", &self.password),
            ("hysteria-cc-rx", &rx),
            ("hysteria-padding", &padding),
        ]);
        let mut request = Vec::with_capacity(block.len() + 8);
        h3::put_frame(&mut request, h3::FRAME_HEADERS, &block);
        send.write_all(&request).await.map_err(|e| fail(&e))?;
        let _ = send.finish();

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
            match recv.read_chunk(MAX_AUTH_RESPONSE - total, true).await {
                Ok(Some(chunk)) => {
                    total += chunk.bytes.len();
                    buf.extend_from_slice(&chunk.bytes);
                }
                Ok(None) => {
                    return Err(invalid_peer(format!("hysteria2 {} 认证没有应答", self.tag)));
                }
                Err(e) => return Err(fail(&e)),
            }
        };
        // 不读正文（伪装的网站可能一直发）
        let _ = recv.stop(VarInt::from_u32(0));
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

/// quinn 要一个服务器名字，但 SNI 和证书校验名由 [`Connector`] 决定，它不用。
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

/// 打开 TCP 流的失败：连接本身坏了（换一条连接可以重试），还是这个流的问题。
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

/// QUIC 建连失败：超时、证书、被拒绝分开说。
fn quic_error(tag: &str, stage: &str, e: quinn::ConnectionError) -> io::Error {
    let kind = match &e {
        quinn::ConnectionError::TimedOut => io::ErrorKind::TimedOut,
        quinn::ConnectionError::TransportError(_) => io::ErrorKind::InvalidData,
        quinn::ConnectionError::ConnectionClosed(_) | quinn::ConnectionError::Reset => {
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

/// `pin-sha256`：64 个十六进制字符，可以用 `:` 或 `-` 分隔。
fn parse_pin(text: &str) -> anyhow::Result<Pin32> {
    let hex: String = text
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' '))
        .collect();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("tls.pin-sha256 要是 SHA-256（64 个十六进制字符，可以用 : 分隔）");
    }
    let mut pin = [0u8; 32];
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("检查过是十六进制");
    }
    Ok(pin)
}

// ---- 连接 ----

/// 一条认证过的连接和它的后台任务。
struct Conn {
    endpoint: Endpoint,
    quic: Connection,
    /// 经过的 detour 路径（[`Picked::path`]），本机直接发是空的。按它找连接。
    path: Vec<String>,
    /// 服务器支持、我们也开了 UDP。
    udp: bool,
    /// HTTP/3 的控制流，开着就行。
    control: Mutex<Option<SendStream>>,
    /// 服务器发了 GOAWAY：已有的流照常，新的请求换连接。
    goaway: Arc<watch::Sender<bool>>,
    sessions: Arc<Mutex<HashMap<u32, SessionTx>>>,
    next_session: AtomicU32,
    /// 分片用的包 ID（整条连接共用，非 0）。
    next_packet: AtomicU16,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

/// 一个 UDP 会话：收包队列、预算、重组状态。
struct SessionTx {
    queue: mpsc::Sender<Received>,
    budget: Budget,
    defrag: Reassembly,
}

/// 收到的一个 UDP 包，带着它占的 `udp-buffer` 预算。
struct Received {
    data: Bytes,
    from: Address,
    _permit: OwnedSemaphorePermit,
}

/// 一个会话正在拼的包：已经到的分片各自按长度占着 `udp-buffer` 预算（拼完转给整个包），
/// 来源地址要一致（不同来源的包 ID 碰巧相同时不拼到一起）。换了包、来源不对、太大时丢掉没拼完的，预算随之还回去。
#[derive(Default)]
struct Reassembly {
    defrag: Defrag,
    from: Option<Address>,
    permits: Vec<OwnedSemaphorePermit>,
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
    ) -> Option<(Bytes, OwnedSemaphorePermit)> {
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
        let Some(permit) = budget.try_acquire(data.len()) else {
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
        if self.started.is_none() {
            self.started = Some(Instant::now());
        }
        self.from = Some(from.clone());
        self.permits.push(permit);
        let whole = whole?;
        let mut permits = std::mem::take(&mut self.permits).into_iter();
        let mut merged = permits.next().expect("至少一片");
        for p in permits {
            merged.merge(p);
        }
        self.from = None;
        self.started = None;
        Some((Bytes::from(whole), merged))
    }

    fn clear(&mut self) {
        self.defrag.clear();
        self.from = None;
        self.permits.clear();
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

/// 端口跳跃要的东西。
struct Hopper {
    ports: Vec<u16>,
    interval: Duration,
    ip: std::net::IpAddr,
    first: u16,
    dialer: Dialer,
    socket: Arc<socket::Socket>,
    /// 建连时选出的 detour 路径：跳端口也经它（一条连接只走一条路径）。
    detour: Option<Picked>,
    dns: Weak<Dns>,
    budget: Budget,
    tag: String,
}

impl Conn {
    fn new(endpoint: Endpoint, quic: Connection, path: Vec<String>) -> Self {
        Conn {
            endpoint,
            quic,
            path,
            udp: false,
            control: Mutex::new(None),
            goaway: Arc::new(watch::Sender::new(false)),
            sessions: Arc::default(),
            next_session: AtomicU32::new(1),
            next_packet: AtomicU16::new(1),
            tasks: Mutex::default(),
        }
    }

    /// 认证完成后起后台任务：收 datagram、端口跳跃（读对方单向流的任务认证前就起了）。
    fn start(self, hop: Option<Hopper>) -> Self {
        if self.udp {
            self.spawn(receive_datagrams(self.quic.clone(), self.sessions.clone()));
        }
        if let Some(hop) = hop {
            self.spawn(hop_ports(hop, self.quic.clone()));
        }
        self
    }

    /// 起一个跟着连接走的后台任务（关连接时取消，停止时等它）。
    fn spawn(&self, task: impl std::future::Future<Output = ()> + Send + 'static) {
        self.tasks.lock().unwrap().push(tokio::spawn(task));
    }

    /// 还能用来开新的流、会话。
    fn usable(&self) -> bool {
        self.quic.close_reason().is_none() && !self.draining()
    }

    /// 服务器发了 GOAWAY。
    fn draining(&self) -> bool {
        *self.goaway.borrow()
    }

    /// 连接断了（对方关闭、空闲超时）或者服务器发了 GOAWAY，就从节点的登记里摘掉：节点之后没人用时，它的 socket、
    /// 发送队列里的包（占着 `udp-buffer` 预算）不会一直留着。只拿弱引用，不成环。
    fn watch_closed(self: &Arc<Self>, state: Weak<Mutex<State>>) {
        let quic = self.quic.clone();
        let me = Arc::downgrade(self);
        let mut goaway = self.goaway.subscribe();
        let task = tokio::spawn(async move {
            // GOAWAY 了也摘：之后不会再用它，最后一条流、会话结束时它就关了（服务器在等我们关）
            tokio::select! {
                _ = quic.closed() => {}
                _ = goaway.wait_for(|g| *g) => {}
            }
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
            // 在锁外 drop（可能是最后一个引用，drop 时关 Endpoint、取消任务，包括这一个）
            drop(taken);
        });
        self.tasks.lock().unwrap().push(task);
    }

    /// 关掉连接和 Endpoint、取消后台任务（句柄留着，[`shutdown`](Self::shutdown) 要等它们）。
    fn close(&self) {
        self.quic.close(VarInt::from_u32(H3_NO_ERROR), b"");
        self.endpoint.close(VarInt::from_u32(H3_NO_ERROR), b"");
        for task in self.tasks.lock().unwrap().iter() {
            task.abort();
        }
        self.sessions.lock().unwrap().clear();
    }

    /// 停止：关掉，返回要等的任务（后台任务，和等 Endpoint 把关闭发完、释放 socket 的任务）。
    fn shutdown(&self) -> Vec<JoinHandle<()>> {
        self.close();
        let mut tasks: Vec<_> = self.tasks.lock().unwrap().drain(..).collect();
        tasks.push(tokio::spawn(wait_idle(self.endpoint.clone())));
        tasks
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

/// 等 Endpoint 把关闭发完、放掉 socket，最多 1 秒。
async fn wait_idle(endpoint: Endpoint) {
    let _ = tokio::time::timeout(Duration::from_secs(1), endpoint.wait_idle()).await;
}

/// HTTP/3 的错误码：H3_NO_ERROR（正常关连接）、H3_CLOSED_CRITICAL_STREAM（控制流被关）。
const H3_NO_ERROR: u32 = 0x100;
const H3_CLOSED_CRITICAL_STREAM: u32 = 0x104;

/// 收 datagram，按会话 ID 分给 UDP 通道；分片的先重组（重组状态在会话上，会话关了就没了）。
/// 连接断了就清掉所有会话（通道的接收端随即报错）。
async fn receive_datagrams(quic: Connection, sessions: Arc<Mutex<HashMap<u32, SessionTx>>>) {
    // 定时清掉拼得太久的包（丢了最后一片、之后又没有新分片的会话，不能一直占着预算）
    let mut sweep = tokio::time::interval(REASSEMBLY_TIMEOUT / 4);
    sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let datagram = tokio::select! {
            datagram = quic.read_datagram() => match datagram {
                Ok(d) => d,
                Err(e) => {
                    tracing::debug!("hysteria2 的 datagram 收不了了: {e}");
                    break;
                }
            },
            _ = sweep.tick() => {
                let now = Instant::now();
                for tx in sessions.lock().unwrap().values_mut() {
                    tx.defrag.expire(now);
                }
                continue;
            }
        };
        let Some((head, at)) = proto::parse_udp(&datagram) else {
            continue;
        };
        // 来源地址要能交给入站（socks5 的域名最长 255 字节）
        let Some(from) = std::str::from_utf8(head.addr)
            .ok()
            .and_then(|a| Address::parse(a).ok())
            .filter(|a| !matches!(a, Address::Domain(name, _) if name.len() > 255))
        else {
            continue;
        };
        let mut sessions = sessions.lock().unwrap();
        let Some(tx) = sessions.get_mut(&head.session) else {
            // 不认识（已经关了）的会话：丢掉
            continue;
        };
        if tx.queue.is_closed() {
            sessions.remove(&head.session);
            continue;
        }
        let payload = &datagram[at..];
        let (data, permit) = if head.frags == 1 {
            let Some(permit) = tx.budget.try_acquire(payload.len()) else {
                continue;
            };
            // 复制出来：切片会拿着整个 datagram 的缓冲
            (Bytes::copy_from_slice(payload), permit)
        } else {
            match tx.defrag.feed(&head, &from, payload, &tx.budget) {
                Some(whole) => whole,
                None => continue,
            }
        };
        // 满了丢包（同 UDP）
        let _ = tx.queue.try_send(Received {
            data,
            from,
            _permit: permit,
        });
    }
    sessions.lock().unwrap().clear();
}

/// 收对方开的单向流：控制流里看有没有 GOAWAY，别的（QPACK 流、未知类型）读了丢掉。
async fn accept_uni(quic: Connection, goaway: Arc<watch::Sender<bool>>) {
    use futures_util::StreamExt;
    // 读各个流的 future 就在这个任务里轮询（不另起任务）：取消这个任务就全停了
    let mut readers = futures_util::stream::FuturesUnordered::new();
    loop {
        tokio::select! {
            stream = quic.accept_uni() => match stream {
                Ok(stream) => readers.push(read_uni(stream, goaway.clone(), quic.clone())),
                Err(_) => return,
            },
            Some(()) = readers.next(), if !readers.is_empty() => {}
        }
    }
}

/// 读一个对方开的单向流。控制流按帧解析（大的帧边读边跳过），看到 GOAWAY，或者控制流被关掉了（HTTP/3 的错误），
/// 都不再在这条连接上开新的请求。
async fn read_uni(mut stream: RecvStream, goaway: Arc<watch::Sender<bool>>, quic: Connection) {
    let mut buf = Vec::new();
    let mut control = None;
    // 当前帧还有多少字节没读到（跳过中）
    let mut skip = 0usize;
    while let Ok(Some(chunk)) = stream.read_chunk(16 * 1024, true).await {
        if control == Some(false) {
            continue;
        }
        let mut data = &chunk.bytes[..];
        let n = skip.min(data.len());
        skip -= n;
        data = &data[n..];
        buf.extend_from_slice(data);
        if control.is_none() {
            let Some((kind, n)) = proto::get_varint(&buf) else {
                continue;
            };
            control = Some(kind == h3::STREAM_CONTROL);
            buf.drain(..n);
            if control == Some(false) {
                buf = Vec::new();
                continue;
            }
        }
        while let Some((kind, a)) = proto::get_varint(&buf) {
            let Some((len, b)) = proto::get_varint(&buf[a..]) else {
                break;
            };
            if kind == FRAME_GOAWAY {
                tracing::debug!("hysteria2 的服务器发了 GOAWAY，新的请求换连接");
                goaway.send_replace(true);
            }
            let Ok(len) = usize::try_from(len) else {
                return;
            };
            let end = a + b;
            if buf.len() - end >= len {
                buf.drain(..end + len);
            } else {
                // 帧的内容还没收全：不用存，记下还要跳过多少
                skip = len - (buf.len() - end);
                buf.clear();
                break;
            }
        }
    }
    if control == Some(true) {
        // 控制流是关键流，关了是 HTTP/3 的连接错误（RFC 9114 6.2.1）
        tracing::debug!("hysteria2 的服务器关了 HTTP/3 控制流，关掉连接");
        quic.close(VarInt::from_u32(H3_CLOSED_CRITICAL_STREAM), b"");
    }
}

/// 端口跳跃：每隔一段时间换一个本地 socket、连到另一个端口（和现在的不同）。
async fn hop_ports(hop: Hopper, quic: Connection) {
    let mut current = hop.first;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(hop.interval) => {}
            _ = quic.closed() => return,
        }
        // 从现在这个以外的端口里挑一个
        let others: Vec<u16> = hop
            .ports
            .iter()
            .copied()
            .filter(|&p| p != current)
            .collect();
        let port = if others.is_empty() {
            current
        } else {
            others[random_index(others.len())]
        };
        let addr = SocketAddr::new(hop.ip, port);
        let opened = tokio::select! {
            opened = tokio::time::timeout(HOP_DIAL_TIMEOUT, hop.open(addr)) => opened
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "超时"))),
            _ = quic.closed() => return,
        };
        match opened {
            Ok(outer) => {
                tracing::trace!("hysteria2 {} 跳到端口 {port}", hop.tag);
                hop.socket.hop(outer);
                current = port;
            }
            // 建不了新的就接着用现在的
            Err(e) => tracing::debug!("hysteria2 {} 端口跳跃建不了外层: {e}", hop.tag),
        }
    }
}

impl Hopper {
    /// 跳到 `addr` 用的新外层：本机 socket，或者经建连时的 detour 路径开一个新通道。
    async fn open(&self, addr: SocketAddr) -> io::Result<socket::Outer> {
        match &self.detour {
            None => Ok(socket::Outer::Udp(self.dialer.udp(addr).await?)),
            Some(picked) => {
                let dns = self
                    .dns
                    .upgrade()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "内核在停止"))?;
                open_outer(picked, addr, &dns, &self.budget).await
            }
        }
    }
}

// ---- TCP ----

/// 一个 TCP 连接：QUIC 的双向流。
struct TcpStream {
    send: SendStream,
    recv: RecvStream,
    /// 流还在时连接不能关（换了新连接后旧的要等它上面的流都结束）。
    _conn: Arc<Conn>,
    /// 和服务器的回答一起读到的目标数据。
    rest: Bytes,
    shutdown_idle: Option<Pin<Box<Sleep>>>,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.rest.is_empty() {
            let n = this.rest.len().min(out.remaining());
            out.put_slice(&this.rest.split_to(n));
            return Poll::Ready(Ok(()));
        }
        let before = out.filled().len();
        let result = Pin::new(&mut this.recv).poll_read(cx, out);
        match &result {
            Poll::Ready(Ok(())) if out.filled().len() > before => {
                if let Some(idle) = &mut this.shutdown_idle {
                    idle.as_mut().reset(Instant::now() + SHUTDOWN_IDLE);
                }
            }
            Poll::Pending => {
                // 本地关了写方向之后，下行太久没数据就结束（见 SHUTDOWN_IDLE）
                if let Some(idle) = &mut this.shutdown_idle
                    && idle.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "关了写方向之后下行太久没有数据",
                    )));
                }
            }
            _ => {}
        }
        result
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 关了写方向（没真的发 FIN）之后不能再写
        if self.shutdown_idle.is_some() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "已经关了写方向",
            )));
        }
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // 写进流就交给 QUIC 发了，没有别的缓冲
        Poll::Ready(Ok(()))
    }

    /// 不发 FIN：协议的参考实现的服务器在任一方向结束时就关掉两个方向，
    /// 发 FIN 会截断目标还没发完的回复（docs/design/hysteria2.md 第 3 节）。流 drop 时才结束（quinn 发 FIN）。
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.shutdown_idle.is_none() {
            this.shutdown_idle = Some(Box::pin(tokio::time::sleep(SHUTDOWN_IDLE)));
        }
        Poll::Ready(Ok(()))
    }
}

// ---- UDP ----

struct UdpSend {
    conn: Arc<Conn>,
    session: u32,
    /// 编头用的缓冲。
    buf: Vec<u8>,
}

impl PacketSend for UdpSend {
    fn send_to(&mut self, mut packet: Held, to: &Address) -> io::Result<()> {
        let quic = &self.conn.quic;
        let max = match quic.max_datagram_size() {
            Some(n) if n > 0 => n,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "对方不收 QUIC datagram",
                ));
            }
        };
        let addr = to.to_string();
        let mut head = UdpHead {
            session: self.session,
            packet: 0,
            frag: 0,
            frags: 1,
            addr: addr.as_bytes(),
        };
        // 交给 quinn 的 datagram 带着包的 `udp-buffer` 预算，在 quinn 的发送队列里也算数，发出或被挤掉时才还
        let send = |datagram: Bytes| match quic.send_datagram(datagram) {
            Ok(()) => Ok(()),
            Err(quinn::SendDatagramError::ConnectionLost(e)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("hysteria2 的连接断了: {e}"),
            )),
            Err(e) => Err(io::Error::other(e.to_string())),
        };
        if head.len() + packet.data().len() <= max {
            // 头原地加在数据前面（空位够时不挪数据），整个包直接交给 quinn
            self.buf.clear();
            head.write(&mut self.buf);
            packet.prepend(&self.buf);
            return send(Bytes::from_owner(HeldBytes(packet)));
        }
        // 放不下就分片（同一个包 ID），放不进 255 片的丢掉。每片复制一份，共同拿着原包的预算
        let data_len = packet.data().len();
        let Some(parts) = proto::split(head.len(), data_len, max) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP 包太大，hysteria2 分片也放不下",
            ));
        };
        head.packet = self.conn.packet_id();
        head.frags = parts.len() as u8;
        let packet = Arc::new(packet);
        for (i, range) in parts.into_iter().enumerate() {
            head.frag = i as u8;
            let mut buf = Vec::with_capacity(head.len() + range.len());
            head.write(&mut buf);
            buf.extend_from_slice(&packet.data()[range]);
            send(Bytes::from_owner(Fragment {
                buf,
                _packet: packet.clone(),
            }))?;
        }
        Ok(())
    }
}

/// 整个包交给 quinn（`Bytes` 的底层），预算跟着它。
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
    /// 换网、停止：正在建的连接放弃，所有还活着的连接（包括换下来、还有流在用的旧连接）都关掉。
    /// `stop`：之后也不再建新连接。
    fn close_all(&self, stop: bool) -> (Vec<Arc<Conn>>, Vec<Endpoint>, Vec<JoinHandle<()>>) {
        let mut dialing = Vec::new();
        let mut closing = Vec::new();
        let conns = {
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
            for (_, endpoint) in &state.dialing {
                endpoint.close(VarInt::from_u32(H3_NO_ERROR), b"");
            }
            dialing.extend(state.dialing.iter().map(|(_, e)| e.clone()));
            if stop {
                closing.append(&mut state.closing);
            }
            conns
        };
        (conns, dialing, closing)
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
        let (conns, dialing, closing) = self.close_all(true);
        let mut tasks: Vec<_> = conns.iter().flat_map(|conn| conn.shutdown()).collect();
        tasks.extend(closing);
        // 还在握手、认证的：Endpoint 已经关了，等它把关闭发完、放掉 socket
        for endpoint in dialing {
            tasks.push(tokio::spawn(wait_idle(endpoint)));
        }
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
        let sem = Arc::new(tokio::sync::Semaphore::new(10_000));
        let budget = Budget::new(sem.clone(), || {});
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
        assert_eq!(sem.available_permits(), 9000);
        // 重复的分片
        assert!(r.feed(&head(1, 0), &a, &[0; 1000], &budget).is_none());
        assert_eq!(sem.available_permits(), 9000);
        // 来源不对：丢掉没拼完的，重新开始
        assert!(r.feed(&head(1, 1), &b, &[0; 500], &budget).is_none());
        assert_eq!(sem.available_permits(), 9500);
        // 换了包
        assert!(r.feed(&head(2, 0), &b, &[0; 700], &budget).is_none());
        assert_eq!(sem.available_permits(), 9300);
        let (whole, permit) = r.feed(&head(2, 1), &b, &[1; 300], &budget).unwrap();
        assert_eq!(whole.len(), 1000);
        assert_eq!(sem.available_permits(), 9000);
        drop(permit);
        assert_eq!(sem.available_permits(), 10_000);
        // 丢了最后一片：过期后还回预算
        assert!(r.feed(&head(3, 0), &a, &[0; 400], &budget).is_none());
        assert_eq!(sem.available_permits(), 9600);
        r.expire(Instant::now());
        assert_eq!(sem.available_permits(), 9600);
        r.expire(Instant::now() + REASSEMBLY_TIMEOUT);
        assert_eq!(sem.available_permits(), 10_000);
        // 一片收不下：已经收的也丢掉
        let small = Budget::new(Arc::new(tokio::sync::Semaphore::new(500)), || {});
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

    #[test]
    fn pin() {
        let hex = "aa".repeat(32);
        assert_eq!(parse_pin(&hex).unwrap(), [0xaa; 32]);
        let colon = vec!["AB"; 32].join(":");
        assert_eq!(parse_pin(&colon).unwrap(), [0xab; 32]);
        assert!(parse_pin("abcd").is_err());
        assert!(parse_pin(&"zz".repeat(32)).is_err());
    }
}
