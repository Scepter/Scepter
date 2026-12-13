//! 一条 QUIC 连接的驱动：一个任务独占 quinn-proto 的 `Endpoint` 和 `Connection`、下面的 socket（[`Sockets`]）、
//! 计时器，对方开的单向流和收到的 datagram 也在这个任务里直接交给上层（[`Handler`]），见 docs/design/hysteria2.md。
//!
//! 应用这边只拿着 [`Connection`]（开流、发 datagram、关连接）和 [`Stream`]：它们不碰 quinn-proto 的状态，
//! 只往各自的队列里放东西、通知驱动（[`Shared`] 的待办名单）。逐包、逐流的数据路径上没有整条连接的锁；
//! 待办名单的锁只在"这条流有事了"（同一条流在名单里最多一次）、开流、发 datagram、关连接时拿一下。
//!
//! 一轮驱动：
//! 1. 处理到期的计时器；
//! 2. 收包（现在的外层和跳端口前的外层轮流，一轮最多 [`RECV_BATCH`] 个），直接交给 `Endpoint` 和 `Connection`；
//! 3. 处理协议事件（流可读、可写、被对方停止、开流名额、连接断了……）和 `Endpoint` 的事件；
//!    对方单向流上的数据交给 [`Handler`]（HTTP/3 的控制流里有没有 GOAWAY）。可写了的流在这之后再交
//!    （同时到的 GOAWAY 优先），最久没交过数据的先交：连接的发送窗口满着时，腾出的空间轮流给各条流；
//! 4. 处理应用提交的：关连接、流上写的数据和结束、放弃、停止接收、datagram、开流（有名额才开；GOAWAY 先于名额）；
//! 5. 把收到的流数据搬进各流的接收队列（有界预读，见 [`stream`]），收到的 datagram 交给 [`Handler`]；
//! 6. 发包：上次没发出去的先发，再一个个取 `poll_transmit` 发出（一轮最多 [`SEND_BATCH`] 个）。
//!    socket 满了就留着已经组好的包等可写，不重新组包（组包时 quinn-proto 已经记了发送时间和在途字节）；
//! 7. 统一唤醒这一轮有进展的流（一条流一轮最多一次）；
//! 8. 设下一次的计时器；还有活没干完（收发到了上限）就马上再来一轮，否则等事件。
//!
//! 关连接（应用要关、对方关了、空闲超时）以后马上拒绝新的提交、叫醒所有等着的，接着把关闭发完
//! （quinn-proto 的 closing/draining：RFC 9000 10.2 的约三个 PTO，迟到的包照样回 CONNECTION_CLOSE），
//! 然后退出、放掉 socket。实例停止、换网时（[`Task::close_soon`]）最多再跑 [`DRAIN_LIMIT`]。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn_proto::{
    ClientConfig, ConnectionError, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    Event, FinishError, ReadError, Side, StreamEvent, StreamId, TransportError, TransportErrorCode,
    VarInt, WriteError,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::Sleep;

use super::crypto::HandshakeData;
use super::socket::{self, Outer, Sockets};
use super::stream::{self, Limits, RecvEnd, Stream, StreamError};
use crate::udp_stats::UdpCounters;

/// 一轮最多收多少个包、发多少个包，之后让出（别的任务、别的连接也有机会跑），马上再来。
const RECV_BATCH: usize = 32;
const SEND_BATCH: usize = 32;
/// 在途数据以外最多再排 512 KiB，够驱动连续发十批。长 RTT 仍可用满配置的窗口。
const SEND_AHEAD: u64 = 512 * 1024;
/// 一轮最多交给上层多少个收到的 datagram。
const DATAGRAM_BATCH: usize = 64;
/// 应用交来、驱动还没取走的 datagram 最多占多少字节，满了丢新的（同 UDP）。
const DATAGRAM_QUEUE: usize = 256 * 1024;
/// 实例停止、换网时（[`Task::close_soon`]）连接最多再跑多久把关闭发完。平时按 RFC 9000 10.2 排空约三个 PTO
/// （quinn-proto 的计时器），路径的 RTT 大时要好几秒；停止、换网时不能被断了网的连接拖住。
pub const DRAIN_LIMIT: Duration = Duration::from_secs(1);
/// 跳端口时开新外层的时限（经 detour 时下一跳可能要握手）。超时就接着用现在的。
const HOP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// 组好的包等了这么久才发出去就记一笔（它的 RTT 样本会偏大）。
const LONG_WAIT: Duration = Duration::from_millis(10);

/// 建一条连接要的。
pub struct Config {
    pub endpoint: EndpointConfig,
    pub client: ClientConfig,
    /// quinn-proto 要一个服务器名字（证书怎么校验由加密后端自己定）。
    pub server_name: String,
    pub sockets: Sockets,
    pub limits: Limits,
    pub hop: Option<Hop>,
}

/// 端口跳跃：每隔一段时间换一个连到另一个端口（和现在的不同）的外层。
pub struct Hop {
    /// 可以用的端口（含第一次连的）。
    pub ports: Vec<u16>,
    pub interval: Duration,
    pub ip: IpAddr,
    /// 开一个连到 `addr` 的新外层：本机 socket，或者经建连时的 detour 路径开新通道。
    pub open: Box<dyn Fn(SocketAddr) -> HopFuture + Send + Sync>,
}

pub type HopFuture = Pin<Box<dyn Future<Output = io::Result<Outer>> + Send>>;

/// 驱动在自己的任务里直接调用的上层协议（hysteria2 的 HTTP/3 控制流、UDP 会话）。都不能等待。
pub trait Handler: Send + 'static {
    /// 对方开的单向流 `id` 上按顺序又到了 `data`（可以是空的）。`end` 是流到头了（FIN 或 RESET），之后不会再调。
    fn uni(&mut self, id: StreamId, data: &[u8], end: bool) -> Action;
    /// 收到的一批 datagram，处理完清空。
    fn datagrams(&mut self, batch: &mut Vec<Bytes>);
    /// 下一次要调 [`on_timeout`](Self::on_timeout) 的时间。
    fn deadline(&self) -> Option<Instant>;
    fn on_timeout(&mut self, now: Instant);
    /// 连接断了，之后不会再有数据。
    fn closed(&mut self);
}

/// [`Handler`] 要驱动做的。
#[derive(Default)]
pub struct Action {
    /// 对方不再接受新的请求（HTTP/3 的 GOAWAY）：还在等名额的开流失败，之后的也不开。
    pub goaway: bool,
    /// 关掉连接，带应用的错误码。
    pub close: Option<VarInt>,
}

impl Action {
    fn merge(&mut self, other: Action) {
        self.goaway |= other.goaway;
        self.close = self.close.or(other.close);
    }
}

/// 连接的状态，应用可以等它变化。
#[derive(Clone, Default)]
pub struct Status {
    /// 握手完成了。
    pub connected: bool,
    /// 握手协商出的 ALPN。
    pub alpn: Option<Vec<u8>>,
    /// 对方发了 GOAWAY。
    pub goaway: bool,
    /// 连接断了（或者在关）。
    pub error: Option<ConnectionError>,
}

/// 开流失败。两种都是流还没开、开流时要发的数据一个字节都没交出去：调用方可以换一条连接重试。
#[derive(Clone, Debug)]
pub enum OpenError {
    /// 对方发了 GOAWAY。
    Goaway,
    /// 连接断了。
    Lost(ConnectionError),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Goaway => f.write_str("服务器不再接受新的请求（GOAWAY）"),
            OpenError::Lost(e) => write!(f, "连接断了: {e}"),
        }
    }
}

/// 发 datagram 失败（这个包丢了）。
#[derive(Clone, Debug)]
pub enum DatagramError {
    Lost(ConnectionError),
    /// 驱动还没取走的太多了。
    Full,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 协议用的时间：tokio 的时钟（测试里可以暂停）。
fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

// ---- 应用和驱动共享的 ----

/// 应用和驱动共享的状态。
pub(crate) struct Shared {
    counters: Arc<UdpCounters>,
    inbox: Mutex<Inbox>,
    status: watch::Sender<Status>,
    /// 所有流的接收队列合起来占的额度（字节数加每块的开销，见 [`Limits::prefetch`]）。
    prefetched: AtomicUsize,
    /// 现在能发的 datagram 最大多少（0 是不能发）。路径 MTU 变了驱动会更新，连接断了以后不再变。
    max_datagram: AtomicUsize,
    /// 应用拿着的 [`Connection`] 个数（每条流也拿着一个）：都放掉了连接就关。
    handles: AtomicUsize,
    limits: Limits,
}

/// 应用交给驱动的东西。
#[derive(Default)]
struct Inbox {
    /// 有事要驱动做的流（同一条最多一次，见 stream 模块）。
    streams: Vec<Arc<stream::Shared>>,
    opens: Vec<Arc<Open>>,
    datagrams: VecDeque<Bytes>,
    datagram_bytes: usize,
    burst: Burst,
    /// 要关连接（错误码）。
    close: Option<VarInt>,
    /// 关了以后最多再跑 [`DRAIN_LIMIT`]（[`Task::close_soon`]）。
    hurry: bool,
    /// 连接断了：不再接受提交。
    error: Option<ConnectionError>,
    /// 驱动在等（每轮取走待办时登记）。
    waker: Option<Waker>,
}

impl Inbox {
    fn take_datagrams(&mut self, batch: &mut VecDeque<Bytes>, receiving: bool) {
        self.burst.drained(receiving);
        std::mem::swap(&mut self.datagrams, batch);
        self.datagram_bytes = 0;
    }
}

/// 两次取队列时都有回包要处理，上行又各交来至少一轮的包，才暂时缩短发送队列。
/// 只看业务 datagram。单向上传收到的 ACK 不会触发，单次突发也照常接收。
#[derive(Default)]
struct Burst {
    offered: usize,
    full: Option<Instant>,
    until: Option<Instant>,
}

impl Burst {
    // 暂时只排半轮，保留完整分片组。无积压时不读时钟。
    fn admit(&mut self, queued: usize) -> bool {
        self.offered = self.offered.saturating_add(1);
        if queued >= SEND_BATCH / 2
            && let Some(until) = self.until
        {
            if now() < until {
                return false;
            }
            self.until = None;
        }
        true
    }

    fn drained(&mut self, receiving: bool) {
        let offered = std::mem::take(&mut self.offered);
        if receiving && offered >= SEND_BATCH {
            let at = now();
            // 一毫秒内两次积压，收紧五毫秒。恢复不用定时器。
            if self
                .full
                .is_some_and(|last| at.saturating_duration_since(last) <= Duration::from_millis(1))
            {
                self.until = Some(at + Duration::from_millis(5));
            }
            self.full = Some(at);
        }
    }
}

impl Shared {
    fn inbox(&self) -> MutexGuard<'_, Inbox> {
        lock(&self.inbox)
    }

    /// 放进待办（在锁外唤醒驱动）。
    fn submit(&self, f: impl FnOnce(&mut Inbox)) {
        let mut inbox = self.inbox();
        f(&mut inbox);
        let waker = inbox.waker.take();
        drop(inbox);
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn close(&self, code: VarInt) {
        self.submit(|inbox| {
            if inbox.error.is_none() {
                inbox.close.get_or_insert(code);
            }
        });
    }
}

/// 一个开流请求：驱动有名额时开流、把开流时带的数据交给 quinn-proto，结果放在这里。
pub(crate) struct Open {
    dir: Dir,
    data: Bytes,
    fin: bool,
    state: Mutex<OpenState>,
}

enum OpenState {
    Waiting(Option<Waker>),
    Done(Result<Arc<stream::Shared>, OpenError>),
    /// 结果被取走了，或者调用方不要了。
    Closed,
}

impl Open {
    /// 驱动给出结果（调用方已经不要了就什么都不做，返回 false）。
    fn complete(
        &self,
        result: Result<Arc<stream::Shared>, OpenError>,
        wakers: &mut Vec<Waker>,
    ) -> bool {
        let mut st = lock(&self.state);
        let OpenState::Waiting(waker) = &mut *st else {
            return false;
        };
        wakers.extend(waker.take());
        *st = OpenState::Done(result);
        true
    }
}

// ---- 应用的句柄 ----

/// 一条 QUIC 连接在应用这边的句柄，可以克隆。所有句柄（包括流）都放掉时连接就关了。
pub struct Connection {
    shared: Arc<Shared>,
}

impl Clone for Connection {
    fn clone(&self) -> Self {
        self.shared.handles.fetch_add(1, Ordering::Relaxed);
        Connection {
            shared: self.shared.clone(),
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if self.shared.handles.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.shared.close(VarInt::from_u32(0));
        }
    }
}

impl Connection {
    /// 开始建连：起驱动的任务（在里面握手），返回句柄和任务（关了、排空了它就结束）。
    pub fn connect(config: Config, handler: Box<dyn Handler>) -> io::Result<(Connection, Task)> {
        let peer = config.sockets.peer();
        let mut endpoint = Endpoint::new(
            Arc::new(config.endpoint),
            None,
            config.sockets.dont_fragment(),
            None,
        );
        let (ch, conn) = endpoint
            .connect(now(), config.client, peer, &config.server_name)
            .map_err(|e| io::Error::other(format!("QUIC 建连失败: {e}")))?;
        let shared = Arc::new(Shared {
            counters: config.sockets.counters.clone(),
            inbox: Mutex::default(),
            status: watch::Sender::new(Status::default()),
            prefetched: AtomicUsize::new(0),
            max_datagram: AtomicUsize::new(0),
            handles: AtomicUsize::new(1),
            limits: config.limits,
        });
        let driver = Driver {
            shared: shared.clone(),
            endpoint,
            conn,
            ch,
            sockets: config.sockets,
            handler,
            streams: HashMap::new(),
            uni: Vec::new(),
            uni_readable: Vec::new(),
            opens: [VecDeque::new(), VecDeque::new()],
            readable: Vec::new(),
            moving: Vec::new(),
            writable: Vec::new(),
            handed_seq: 0,
            notified: Vec::new(),
            datagrams: VecDeque::new(),
            wakers: Vec::new(),
            chunks: Vec::new(),
            batch: Vec::new(),
            tx: Vec::new(),
            pending: None,
            response: Vec::new(),
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            timer_at: None,
            hop: config.hop.map(|cfg| HopState {
                current: peer.port(),
                next: None,
                dialing: None,
                cfg,
            }),
            error: None,
            connected: false,
            goaway: false,
            datagrams_pending: false,
            deadline: None,
            dead: false,
            max_datagram: 0,
        };
        let task = Task {
            join: tokio::spawn(driver.run()),
            shared: Arc::downgrade(&shared),
        };
        Ok((Connection { shared }, task))
    }

    /// 等握手完成，返回协商出的 ALPN。握手失败返回原因。
    pub async fn handshake(&self) -> Result<Option<Vec<u8>>, ConnectionError> {
        let mut status = self.shared.status.subscribe();
        let status = status
            .wait_for(|s| s.connected || s.error.is_some())
            .await
            .expect("发送端在 Shared 里，一直活着");
        if status.connected {
            return Ok(status.alpn.clone());
        }
        Err(status.error.clone().expect("等到了错误"))
    }

    /// 开一个双向流，`data` 是马上要发的（比如请求），`fin` 是发完就结束发送方向。
    /// 名额用完时等对方给；对方发了 GOAWAY、连接断了都返回错误（这时 `data` 一个字节都没交出去）。
    pub fn open_bi(&self, data: Bytes, fin: bool) -> Opening<'_> {
        self.open(Dir::Bi, data, fin)
    }

    /// 开一个单向流（只能写），`data` 是马上要发的。
    pub fn open_uni(&self, data: Bytes) -> Opening<'_> {
        self.open(Dir::Uni, data, false)
    }

    fn open(&self, dir: Dir, data: Bytes, fin: bool) -> Opening<'_> {
        let open = Arc::new(Open {
            dir,
            data,
            fin,
            state: Mutex::new(OpenState::Waiting(None)),
        });
        let mut lost = None;
        self.shared.submit(|inbox| match &inbox.error {
            Some(e) => lost = Some(e.clone()),
            None => inbox.opens.push(open.clone()),
        });
        if let Some(e) = lost {
            *lock(&open.state) = OpenState::Done(Err(OpenError::Lost(e)));
        }
        Opening { conn: self, open }
    }

    /// 关掉连接（马上：等着的操作都失败，之后的提交也失败），驱动接着把关闭发完再退出。
    pub fn close(&self, code: VarInt) {
        self.shared.close(code);
    }

    /// 连接断了的原因，还没断是 None。
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.shared.status.borrow().error.clone()
    }

    /// 对方发了 GOAWAY。
    pub fn goaway(&self) -> bool {
        self.shared.status.borrow().goaway
    }

    /// 订阅连接状态的变化。
    pub fn status(&self) -> watch::Receiver<Status> {
        self.shared.status.subscribe()
    }

    /// 现在能发的 datagram 最大多少字节，不能发（对方不收、还没握手完）是 None。
    /// 连接断了以后还是断之前的值：这时发由 [`send_datagram`](Self::send_datagram) 报连接断了。
    pub fn max_datagram_size(&self) -> Option<usize> {
        match self.shared.max_datagram.load(Ordering::Relaxed) {
            0 => None,
            n => Some(n),
        }
    }

    /// 发一个 datagram（交给驱动，不等待）。驱动发的时候放不下了（路径 MTU 刚变小）就丢掉。
    pub fn send_datagram(&self, data: Bytes) -> Result<(), DatagramError> {
        self.send_datagrams([data])
    }

    /// 一个 UDP 包的所有片一起入队。队列满时不留发不完整的前几片。
    pub fn send_datagrams(
        &self,
        data: impl AsRef<[Bytes]> + IntoIterator<Item = Bytes>,
    ) -> Result<(), DatagramError> {
        let bytes: usize = data.as_ref().iter().map(Bytes::len).sum();
        let mut inbox = self.shared.inbox();
        if let Some(e) = &inbox.error {
            return Err(DatagramError::Lost(e.clone()));
        }
        let queued = inbox.datagrams.len();
        if bytes > DATAGRAM_QUEUE - inbox.datagram_bytes {
            self.shared
                .counters
                .hy2_datagram_queue_rejects
                .add(data.as_ref().len());
            return Err(DatagramError::Full);
        }
        if !inbox.burst.admit(queued) {
            self.shared
                .counters
                .hy2_datagram_pressure_rejects
                .add(data.as_ref().len());
            return Err(DatagramError::Full);
        }
        inbox.datagram_bytes += bytes;
        inbox.datagrams.extend(data);
        let waker = inbox.waker.take();
        drop(inbox);
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(())
    }

    pub(super) fn limits(&self) -> Limits {
        self.shared.limits
    }

    /// 流有事了（stream 模块保证同一条流在名单里最多一次）。
    pub(super) fn notify(&self, stream: Arc<stream::Shared>) {
        self.shared.submit(|inbox| {
            // 连接断了：流已经被驱动设成出错了，不用再做什么
            if inbox.error.is_none() {
                inbox.streams.push(stream);
            }
        });
    }

    /// 应用读走（或丢掉）了占 `n` 额度的预读的数据。
    pub(super) fn prefetch_release(&self, n: usize) {
        if n > 0 {
            self.shared.prefetched.fetch_sub(n, Ordering::Relaxed);
        }
    }
}

/// [`Connection::open_bi`] 等的 future。取消（drop）时：还在等名额就撤回；已经开好了就放弃这条流（RESET）。
pub struct Opening<'a> {
    conn: &'a Connection,
    open: Arc<Open>,
}

impl Future for Opening<'_> {
    type Output = Result<Stream, OpenError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut st = lock(&self.open.state);
        match &mut *st {
            OpenState::Waiting(waker) => {
                match waker {
                    Some(w) if w.will_wake(cx.waker()) => {}
                    slot => *slot = Some(cx.waker().clone()),
                }
                Poll::Pending
            }
            OpenState::Done(_) => {
                let OpenState::Done(result) = std::mem::replace(&mut *st, OpenState::Closed) else {
                    unreachable!()
                };
                drop(st);
                Poll::Ready(result.map(|shared| Stream::new(shared, self.conn.clone())))
            }
            OpenState::Closed => panic!("Opening 完成后又被 poll"),
        }
    }
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        let state = std::mem::replace(&mut *lock(&self.open.state), OpenState::Closed);
        if let OpenState::Done(Ok(shared)) = state {
            // 开好了、调用方没取走：开流时带的数据可能已经交出去了，放弃这条流
            let mut stream = Stream::new(shared, self.conn.clone());
            stream.reset(VarInt::from_u32(0));
        }
    }
}

/// 一条连接的驱动任务：等它退出；实例停止、换网时让它限时退出（[`close_soon`](Self::close_soon)）。
/// 它不算连接的句柄，拿着它不拦着没人用的连接关掉。
pub struct Task {
    join: JoinHandle<()>,
    shared: Weak<Shared>,
}

impl Task {
    /// 关掉连接（还没关的话），之后最多再跑 [`DRAIN_LIMIT`] 把关闭发完就退出；已经在正常关、正在排空的也一样。
    /// 实例停止、换网时用：不能被断了网（或者 RTT 很大）的连接拖住。
    pub fn close_soon(&self, code: VarInt) {
        if let Some(shared) = self.shared.upgrade() {
            shared.submit(|inbox| {
                if inbox.error.is_none() {
                    inbox.close.get_or_insert(code);
                }
                inbox.hurry = true;
            });
        }
    }

    pub fn is_finished(&self) -> bool {
        self.join.is_finished()
    }

    /// 等它退出。
    pub fn join(self) -> JoinHandle<()> {
        self.join
    }
}

// ---- 驱动 ----

struct Driver {
    shared: Arc<Shared>,
    endpoint: Endpoint,
    conn: quinn_proto::Connection,
    ch: ConnectionHandle,
    sockets: Sockets,
    handler: Box<dyn Handler>,
    /// 本地开的流。
    streams: HashMap<StreamId, Entry>,
    /// 对方开的单向流（数据交给 handler），和这一轮要读的。
    uni: Vec<StreamId>,
    uni_readable: Vec<StreamId>,
    /// 等名额的开流（按方向）。
    opens: [VecDeque<Arc<Open>>; 2],
    /// quinn-proto 里有数据要搬的流（去重标志是 `Entry::readable`），和正在处理的那一批。
    readable: Vec<StreamId>,
    moving: Vec<StreamId>,
    /// quinn-proto 有空间了的流（去重标志是 `Entry::writable`），见 `service_writable`。
    writable: Vec<StreamId>,
    /// 交给 quinn-proto 数据的次数，给 `Entry::served` 编号。
    handed_seq: u64,
    /// 从待办名单取来的流和 datagram（和名单里的交换，容量留着重用）。
    notified: Vec<Arc<stream::Shared>>,
    datagrams: VecDeque<Bytes>,
    /// 这一轮要叫醒的。
    wakers: Vec<Waker>,
    /// 搬运用的临时块。
    chunks: Vec<Bytes>,
    /// 收到的 datagram，攒一批交给 handler。
    batch: Vec<Bytes>,
    /// 组包的缓冲；`pending` 是里面组好了、还没发完的一批。
    tx: Vec<u8>,
    pending: Option<Batch>,
    /// quinn-proto 直接要回的包（无状态重置一类）。
    response: Vec<u8>,
    timer: Pin<Box<Sleep>>,
    timer_at: Option<Instant>,
    hop: Option<HopState>,
    /// 连接断了（或在关）的原因：不再接受提交，只把关闭发完。
    error: Option<ConnectionError>,
    connected: bool,
    goaway: bool,
    /// quinn-proto 里还有收到的 datagram 没交给 handler。
    datagrams_pending: bool,
    /// 最晚什么时候退出（[`Task::close_soon`] 设的）。
    deadline: Option<Instant>,
    /// 外层坏了：没法再收发，马上退出。
    dead: bool,
    /// 上次告诉应用的 datagram 上限。
    max_datagram: usize,
}

/// `poll_transmit` 组好的一批（一个或几个同样大小的段，最后一段可以短）。
struct Batch {
    len: usize,
    segment: usize,
    /// 已经发了多少字节（整段）。
    sent: usize,
    /// 组包的时间。
    built: Instant,
}

/// 驱动记着的一条本地开的流。
struct Entry {
    shared: Arc<stream::Shared>,
    /// 在 `readable` 名单里。
    readable: bool,
    /// 在 `writable` 名单里。
    writable: bool,
    /// 上一次交给 quinn-proto 数据时的序号（`Driver::handed_seq`），没交过是 0：可写的流按它轮流交。
    served: u64,
    /// 接收方向在 quinn-proto 里已经结束了（读到了结尾或 RESET，或者停止了）。本地开的单向流一开始就是。
    rx_done: bool,
}

struct HopState {
    cfg: Hop,
    /// 现在连的端口。
    current: u16,
    /// 下一次跳的时间（握手完成后才开始）。
    next: Option<Instant>,
    /// 正在开的新外层：future、时限、端口。
    dialing: Option<(HopFuture, Instant, u16)>,
}

impl HopState {
    /// 从现在这个以外的端口里随机挑一个（只有一个端口时就是它）。
    fn pick(&self) -> u16 {
        let ports = &self.cfg.ports;
        let current = ports.iter().position(|&p| p == self.current);
        let others = ports.len() - usize::from(current.is_some());
        if others == 0 {
            return self.current;
        }
        let mut b = [0u8; 8];
        let _ = getrandom::fill(&mut b);
        let mut i = (u64::from_le_bytes(b) % others as u64) as usize;
        if current.is_some_and(|c| i >= c) {
            i += 1;
        }
        ports[i]
    }
}

impl Driver {
    async fn run(mut self) {
        std::future::poll_fn(|cx| self.poll(cx)).await;
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut more = false;
        self.on_timers(now());
        match self.recv(cx) {
            Ok(m) => more |= m,
            Err(e) => {
                // 现在的外层坏了：连接没法再收发，跟着结束
                self.lose_outer(e);
                return Poll::Ready(());
            }
        }
        // 收包后在途量可能变了。在取可写事件前调整，原来被挡住的流这一轮就能拿到额度。
        self.conn.limit_send_ahead(SEND_AHEAD);
        self.handle_events();
        // 对方单向流（GOAWAY）先于交数据：同一轮里到的 GOAWAY 和新的信用，GOAWAY 优先（没交出去的请求放弃）
        self.read_uni();
        // 先于应用新交来的：被挡着的流先轮到
        self.service_writable();
        self.take_inbox(cx);
        self.open_pending();
        self.move_readable();
        more |= self.dispatch_datagrams();
        more |= self.transmit(cx);
        more |= self.poll_hop(cx);
        // 这一轮后面的步骤给 Endpoint 的事件（比如要新的连接 ID）：处理掉，要发的下一轮发
        more |= self.endpoint_events();
        self.publish();
        for waker in self.wakers.drain(..) {
            waker.wake();
        }
        let now = now();
        if self.dead || self.conn.is_drained() || self.deadline.is_some_and(|d| now >= d) {
            return Poll::Ready(());
        }
        more |= self.arm_timer(cx, now);
        if more {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    /// 到期的协议计时器、上层的计时器。
    fn on_timers(&mut self, now: Instant) {
        if self.conn.poll_timeout().is_some_and(|t| t <= now) {
            self.conn.handle_timeout(now);
        }
        if self.handler.deadline().is_some_and(|t| t <= now) {
            self.handler.on_timeout(now);
        }
    }

    /// 收包，直接交给 quinn-proto。返回 true 是到了一轮的上限（可能还有）。外层坏了返回错误。
    fn recv(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        // 这一批收到的包用同一个时间（批量收的包本来就是一起到的，取早一点不会让 RTT 样本偏大）
        let now = now();
        let peer = self.sockets.peer();
        let mut received = 0;
        while received < RECV_BATCH {
            let (mut data, stride) = match self.sockets.poll_recv(cx) {
                Poll::Ready(Ok(datagram)) => datagram,
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => return Ok(false),
            };
            // 批量收到的是几个同样大小的包（最后一个可以短）：拆开一个个交
            while !data.is_empty() {
                let packet = if data.len() > stride {
                    data.split_to(stride)
                } else {
                    std::mem::take(&mut data)
                };
                received += 1;
                self.handle(now, peer, packet);
            }
        }
        Ok(true)
    }

    /// 收到的一个包交给 `Endpoint`，是这条连接的就交给 `Connection`。
    fn handle(&mut self, now: Instant, peer: SocketAddr, packet: bytes::BytesMut) {
        self.response.clear();
        match self
            .endpoint
            .handle(now, peer, None, None, packet, &mut self.response)
        {
            Some(DatagramEvent::ConnectionEvent(_, event)) => self.conn.handle_event(event),
            Some(DatagramEvent::Response(transmit)) => {
                self.sockets.send_now(&self.response[..transmit.size]);
            }
            // 客户端的 Endpoint 没有服务端设置，不会有新连接
            Some(DatagramEvent::NewConnection(incoming)) => self.endpoint.ignore(incoming),
            None => {}
        }
    }

    /// `Connection` 给 `Endpoint` 的事件（要新的连接 ID、对方退役了连接 ID、无状态重置的令牌、排空了），
    /// `Endpoint` 回给 `Connection` 的事件。返回 true 是处理了（可能有要发的）。
    fn endpoint_events(&mut self) -> bool {
        let mut any = false;
        while let Some(event) = self.conn.poll_endpoint_events() {
            any = true;
            if let Some(event) = self.endpoint.handle_event(self.ch, event) {
                self.conn.handle_event(event);
            }
        }
        any
    }

    /// `Endpoint` 的事件和给应用的事件。
    fn handle_events(&mut self) {
        self.endpoint_events();
        while let Some(event) = self.conn.poll() {
            match event {
                Event::HandshakeDataReady | Event::DatagramsUnblocked => {}
                Event::Connected => self.on_connected(),
                Event::ConnectionLost { reason } => self.fail(reason),
                Event::DatagramReceived => self.datagrams_pending = true,
                Event::Stream(StreamEvent::Readable { id }) => self.on_readable(id),
                // quinn-proto 有空间了：记下，事件处理完再交（见 service_writable）
                Event::Stream(StreamEvent::Writable { id }) => self.on_writable(id),
                Event::Stream(StreamEvent::Stopped { id, error_code }) => {
                    self.on_stopped(id, error_code);
                }
                Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                    while let Some(id) = self.conn.streams().accept(Dir::Uni) {
                        self.uni.push(id);
                        self.uni_readable.push(id);
                    }
                }
                // 对方能开的双向流名额是 0；有名额了在 open_pending 里开
                Event::Stream(StreamEvent::Opened { dir: Dir::Bi })
                | Event::Stream(StreamEvent::Available { .. })
                | Event::Stream(StreamEvent::Finished { .. }) => {}
            }
        }
    }

    fn on_connected(&mut self) {
        self.connected = true;
        let alpn = self
            .conn
            .crypto_session()
            .handshake_data()
            .and_then(|d| d.downcast::<HandshakeData>().ok())
            .and_then(|d| d.alpn);
        self.shared.status.send_modify(|s| {
            s.connected = true;
            s.alpn = alpn;
        });
        if let Some(hop) = &mut self.hop {
            hop.next = Some(now() + hop.cfg.interval);
        }
    }

    fn on_readable(&mut self, id: StreamId) {
        if id.initiator() == Side::Server {
            if id.dir() == Dir::Uni && !self.uni_readable.contains(&id) {
                self.uni_readable.push(id);
            }
            return;
        }
        if let Some(entry) = self.streams.get_mut(&id)
            && !entry.readable
            && !entry.rx_done
        {
            entry.readable = true;
            self.readable.push(id);
        }
    }

    fn on_writable(&mut self, id: StreamId) {
        if let Some(entry) = self.streams.get_mut(&id)
            && !entry.writable
        {
            entry.writable = true;
            self.writable.push(id);
        }
    }

    /// 交 quinn-proto 有空间了的流的数据：最久没交过数据的先交。
    ///
    /// 连接的发送窗口满着时（上行比应用写得慢），被挡住的流都在 quinn-proto 的一个名单里，
    /// 有空间时它在 `poll` 里把它们全报成可写——前提是报的过程中没有人写（写了空间就又没了，剩下的不再报）。
    /// 所以事件处理完再交，按上次交出数据的先后排：每次腾出的一点空间轮流给各条流。
    /// quinn-proto 的名单是后进先出，在事件里直接交的话空间总是给最后被挡住的那条，别的几乎不动。
    ///
    /// 报成可写的流这时都还有自己的额度，所以一条流有数据却一个字节都没交出去，就是连接的额度用完了：
    /// 剩下的不用再取出它们的数据、放回去，交一个空的给 quinn-proto，它照样记下这条流在等，有空间时再报
    /// （空的交得进去说明其实还有空间，就照常交）。
    fn service_writable(&mut self) {
        let mut ids = std::mem::take(&mut self.writable);
        ids.sort_unstable_by_key(|id| (self.streams.get(id).map_or(0, |e| e.served), *id));
        let mut exhausted = false;
        for id in ids.drain(..) {
            let Some(entry) = self.streams.get_mut(&id) else {
                continue;
            };
            entry.writable = false;
            if exhausted && self.conn.send_stream(id).write_chunks(&mut []).is_err() {
                continue;
            }
            exhausted = self.service(id);
        }
        self.writable = ids;
    }

    /// 对方不再收这条流（STOP_SENDING）：没交出去的数据丢掉，写的一方报错；按 RFC 9000 3.5 回 RESET_STREAM。
    fn on_stopped(&mut self, id: StreamId, code: VarInt) {
        let Some(entry) = self.streams.get(&id) else {
            return;
        };
        let shared = entry.shared.clone();
        // 已经发完、对方都确认了的流 quinn-proto 已经忘了，不用回
        let _ = self.conn.send_stream(id).reset(code);
        self.chunks.clear();
        shared.tx_done(
            &mut self.chunks,
            0,
            true,
            Some(StreamError::Stopped(code)),
            self.shared.limits.send,
            &mut self.wakers,
        );
        self.forget_if_done(id);
    }

    /// 读对方开的单向流，交给 handler。
    fn read_uni(&mut self) {
        while let Some(id) = self.uni_readable.pop() {
            let mut action = Action::default();
            let mut end = false;
            match self.conn.recv_stream(id).read(true) {
                Ok(mut chunks) => {
                    loop {
                        match chunks.next(usize::MAX) {
                            Ok(Some(chunk)) => {
                                action.merge(self.handler.uni(id, &chunk.bytes, false));
                            }
                            Ok(None) | Err(ReadError::Reset(_)) => {
                                end = true;
                                break;
                            }
                            Err(ReadError::Blocked) => break,
                        }
                    }
                    let _ = chunks.finalize();
                }
                // 已经结束、忘掉了
                Err(_) => continue,
            }
            if end && let Some(at) = self.uni.iter().position(|&u| u == id) {
                self.uni.swap_remove(at);
                action.merge(self.handler.uni(id, &[], true));
            }
            self.apply(action);
        }
    }

    fn apply(&mut self, action: Action) {
        if action.goaway && !self.goaway {
            self.goaway = true;
            self.shared.status.send_modify(|s| s.goaway = true);
            // 等名额的开流都失败：请求还没发，调用方可以换连接
            for open in self.opens.iter_mut().flat_map(|q| q.drain(..)) {
                open.complete(Err(OpenError::Goaway), &mut self.wakers);
            }
            // 开了流、但请求一个字节都还没交出去（流控挡着）的也放弃：服务器不会处理它了，调用方换连接。
            // 两个方向都关掉（对方要是因为 STREAM_DATA_BLOCKED 知道了这条流，它也能收回名额）。
            // 只放弃双向流：请求在双向流上；本地开的单向流是 HTTP/3 的控制流一类，GOAWAY 不管它们，
            // 关了控制流反而是连接错误（它也没有接收方向可停）
            let wakers = &mut self.wakers;
            let abandoned: Vec<StreamId> = self
                .streams
                .iter()
                .filter(|(id, _)| id.dir() == Dir::Bi)
                .filter_map(|(id, e)| e.shared.abandon_unsent(wakers).then_some(*id))
                .collect();
            for id in abandoned {
                let _ = self.conn.send_stream(id).reset(VarInt::from_u32(0));
                let _ = self.conn.recv_stream(id).stop(VarInt::from_u32(0));
                self.streams.remove(&id);
            }
        }
        if let Some(code) = action.close {
            self.close(code);
        }
    }

    /// 取走应用提交的东西（先登记 waker 再取：取完之后的提交一定会叫醒驱动）。
    fn take_inbox(&mut self, cx: &mut Context<'_>) {
        let (opens, close, hurry) = {
            let mut inbox = self.shared.inbox();
            match &inbox.waker {
                Some(w) if w.will_wake(cx.waker()) => {}
                _ => inbox.waker = Some(cx.waker().clone()),
            }
            std::mem::swap(&mut inbox.streams, &mut self.notified);
            inbox.take_datagrams(&mut self.datagrams, self.datagrams_pending);
            (
                std::mem::take(&mut inbox.opens),
                inbox.close.take(),
                std::mem::take(&mut inbox.hurry),
            )
        };
        if let Some(code) = close {
            self.close(code);
        }
        if hurry {
            let limit = now() + DRAIN_LIMIT;
            self.deadline = Some(self.deadline.map_or(limit, |d| d.min(limit)));
        }
        for open in opens {
            let queue = &mut self.opens[open.dir as usize];
            queue.push_back(open);
        }
        let mut notified = std::mem::take(&mut self.notified);
        for stream in notified.drain(..) {
            self.service(stream.id);
        }
        self.notified = notified;
        if self.error.is_some() {
            self.datagrams.clear();
            return;
        }
        if !self.datagrams.is_empty() {
            self.shared
                .counters
                .hy2_datagrams_submitted
                .add(self.datagrams.len());
        }
        while let Some(data) = self.datagrams.pop_front() {
            // 放不下了（路径 MTU 刚变小，应用按旧的上限切的）就丢掉；之后的包应用按新的上限切
            match self.conn.datagrams().send_with_evictions(data) {
                Ok(0) => {}
                Ok(n) => self.shared.counters.hy2_datagram_evictions.add(n),
                Err(e) => {
                    self.shared.counters.hy2_datagram_send_failures.inc();
                    tracing::trace!("QUIC datagram 发不了: {e}");
                }
            }
        }
    }

    /// 有名额就开等着的流（GOAWAY 已经在这之前处理了：同一轮里先到的 GOAWAY 优先）。
    fn open_pending(&mut self) {
        for dir in [Dir::Bi, Dir::Uni] {
            while let Some(open) = self.opens[dir as usize].front().cloned() {
                if !self.try_open(&open) {
                    break;
                }
                self.opens[dir as usize].pop_front();
            }
        }
    }

    /// 开流：有名额就开、交出开流时带的数据，返回 true；没名额返回 false（请求留着等）。
    fn try_open(&mut self, open: &Arc<Open>) -> bool {
        let mut st = lock(&open.state);
        let OpenState::Waiting(waker) = &mut *st else {
            // 调用方不要了
            return true;
        };
        let result = if let Some(e) = &self.error {
            Err(OpenError::Lost(e.clone()))
        } else if self.goaway {
            Err(OpenError::Goaway)
        } else {
            let Some(id) = self.conn.streams().open(open.dir) else {
                return false;
            };
            let shared = stream::Shared::new(id, open.data.clone(), open.fin, open.dir == Dir::Bi);
            self.streams.insert(
                id,
                Entry {
                    shared: shared.clone(),
                    readable: false,
                    writable: false,
                    served: 0,
                    rx_done: open.dir == Dir::Uni,
                },
            );
            Ok(shared)
        };
        let id = result.as_ref().ok().map(|s| s.id);
        self.wakers.extend(waker.take());
        *st = OpenState::Done(result);
        drop(st);
        // 开流时带的数据马上交给 quinn-proto
        if let Some(id) = id {
            self.service(id);
        }
        true
    }

    /// 处理一条流上应用要做的事（写的数据、结束、放弃、停止接收、drop），quinn-proto 那边可写了也走这里。
    /// 返回 true 是这条流有数据，却一个字节都没交出去就被 quinn-proto 挡住了。
    fn service(&mut self, id: StreamId) -> bool {
        let Some(entry) = self.streams.get(&id) else {
            return false;
        };
        let shared = entry.shared.clone();
        let work = shared.take_work(&mut self.chunks);
        let limit = self.shared.limits.send;

        // 发送方向
        let mut handed = 0;
        let mut blocked = false;
        let mut fin_sent = false;
        let mut error = None;
        if let Some(code) = work.reset {
            // 已经结束、确认完的流 quinn-proto 已经忘了，不用再放弃
            let _ = self.conn.send_stream(id).reset(code);
            self.chunks.clear();
            error = Some(StreamError::Closed);
        } else if self.error.is_none() {
            (handed, blocked, error) = self.write(id);
            if handed > 0 {
                self.handed_seq += 1;
                if let Some(entry) = self.streams.get_mut(&id) {
                    entry.served = self.handed_seq;
                }
            }
            if error.is_none() && self.chunks.is_empty() && work.fin {
                match self.conn.send_stream(id).finish() {
                    Ok(()) | Err(FinishError::ClosedStream) => fin_sent = true,
                    // 对方不收了：按 RFC 9000 3.5 回 RESET_STREAM
                    Err(FinishError::Stopped(code)) => {
                        let _ = self.conn.send_stream(id).reset(code);
                        error = Some(StreamError::Stopped(code));
                    }
                }
            }
        }
        shared.tx_done(
            &mut self.chunks,
            handed,
            fin_sent,
            error,
            limit,
            &mut self.wakers,
        );

        // 接收方向
        let entry = self.streams.get_mut(&id).expect("上面查过");
        if let Some(code) = work.stop {
            if !entry.rx_done {
                entry.rx_done = true;
                // 没读的数据丢掉、还信用，对方收到 STOP_SENDING（已经收完的流不用发）
                let _ = self.conn.recv_stream(id).stop(code);
            }
            let dropped = shared.rx_stopped();
            self.prefetch_release(dropped);
        } else if !entry.rx_done && (work.limited || entry.readable) {
            self.move_rx(id, false);
        }
        if work.dropped {
            self.forget_if_done(id);
        }
        blocked && handed == 0
    }

    /// 把 `self.chunks` 交给 quinn-proto，交出去的从里面去掉（交了一部分的块留下没交的部分）。
    /// 返回交了多少字节、是不是被挡住了（quinn-proto 记下了这条流在等），和之后写都要报的错
    /// （对方 STOP_SENDING 时已经按 RFC 9000 3.5 回了 RESET_STREAM）。
    fn write(&mut self, id: StreamId) -> (usize, bool, Option<StreamError>) {
        let mut handed = 0;
        let mut done = 0;
        let mut send = self.conn.send_stream(id);
        let mut blocked = false;
        let mut error = None;
        while done < self.chunks.len() {
            match send.write_chunks(&mut self.chunks[done..]) {
                Ok(written) => {
                    handed += written.bytes;
                    done += written.chunks;
                    if written.bytes == 0 && written.chunks == 0 {
                        break;
                    }
                }
                // quinn-proto 记下了这条流在等，有空间时给 Writable
                Err(WriteError::Blocked) => {
                    blocked = true;
                    break;
                }
                Err(WriteError::Stopped(code)) => {
                    let _ = send.reset(code);
                    error = Some(StreamError::Stopped(code));
                    break;
                }
                Err(WriteError::ClosedStream) => {
                    error = Some(StreamError::Closed);
                    break;
                }
            }
        }
        self.chunks.drain(..done);
        (handed, blocked, error)
    }

    /// 这一轮收到了数据的流：搬进接收队列。
    fn move_readable(&mut self) {
        std::mem::swap(&mut self.readable, &mut self.moving);
        let mut moving = std::mem::take(&mut self.moving);
        for id in moving.drain(..) {
            if let Some(entry) = self.streams.get_mut(&id) {
                entry.readable = false;
                self.move_rx(id, false);
            }
        }
        self.moving = moving;
    }

    /// 把 quinn-proto 里这条流收到的数据搬进它的接收队列。平时受预读额度的限制（见 stream 模块），
    /// `all` 时全搬（连接断了：数据已经在内存里，搬过来不多占，读的一方先读完它们再看到错误）。
    fn move_rx(&mut self, id: StreamId, all: bool) {
        let Some(entry) = self.streams.get_mut(&id) else {
            return;
        };
        if entry.rx_done {
            return;
        }
        let shared = entry.shared.clone();
        let limits = self.shared.limits;
        let allowed = if all {
            usize::MAX
        } else {
            let Some((room, waiting)) = shared.rx_begin(limits.recv) else {
                return;
            };
            let used = self.shared.prefetched.load(Ordering::Relaxed);
            let left = limits.prefetch.saturating_sub(used);
            // 读的一方在等：合计的额度用完了也保底搬一小块，别的流的预读不会让它饿死
            room.min(if waiting {
                left.max(limits.grant())
            } else {
                left
            })
        };
        // 搬来的占了多少额度：每块的字节数加 CHUNK_COST（见 stream 模块）
        let mut cost = 0;
        let mut end = None;
        let mut limited = false;
        if allowed <= stream::CHUNK_COST {
            limited = true;
        } else {
            match self.conn.recv_stream(id).read(true) {
                Ok(mut chunks) => {
                    loop {
                        // 下一块连同它的开销要放得下
                        let max = allowed.saturating_sub(cost + stream::CHUNK_COST);
                        if max == 0 {
                            limited = true;
                            break;
                        }
                        match chunks.next(max) {
                            Ok(Some(chunk)) => {
                                cost += chunk.bytes.len() + stream::CHUNK_COST;
                                // 短的块复制出来：包里别的帧早就交出去了，不为它拿着整块收包缓冲
                                self.chunks.push(if chunk.bytes.len() < socket::COPY_BELOW {
                                    Bytes::copy_from_slice(&chunk.bytes)
                                } else {
                                    chunk.bytes
                                });
                            }
                            Ok(None) => {
                                end = Some(RecvEnd::Fin);
                                break;
                            }
                            Err(ReadError::Blocked) => break,
                            Err(ReadError::Reset(code)) => {
                                end = Some(RecvEnd::Error(StreamError::Reset(code)));
                                break;
                            }
                        }
                    }
                    // 读走的字节在这里还信用（MAX_STREAM_DATA、MAX_DATA 在这一轮发出去）
                    let _ = chunks.finalize();
                }
                // quinn-proto 里已经没有这条流的接收状态了：不会再有数据
                Err(_) => end = Some(RecvEnd::Error(StreamError::Closed)),
            }
        }
        if end.is_some() {
            entry.rx_done = true;
        }
        self.shared.prefetched.fetch_add(cost, Ordering::Relaxed);
        let dropped = shared.rx_push(&mut self.chunks, cost, limited, end, &mut self.wakers);
        self.prefetch_release(dropped);
    }

    fn prefetch_release(&self, n: usize) {
        if n > 0 {
            self.shared.prefetched.fetch_sub(n, Ordering::Relaxed);
        }
    }

    /// 应用已经放掉、两个方向都做完了的流就忘掉。
    fn forget_if_done(&mut self, id: StreamId) {
        if self.streams.get(&id).is_some_and(|e| e.shared.finished()) {
            self.streams.remove(&id);
        }
    }

    /// 收到的 datagram 一批批交给 handler。返回 true 是还有没交的（到了一轮的上限）。
    fn dispatch_datagrams(&mut self) -> bool {
        if !self.datagrams_pending {
            return false;
        }
        for _ in 0..DATAGRAM_BATCH {
            match self.conn.datagrams().recv() {
                Some(datagram) => self.batch.push(datagram),
                None => {
                    self.datagrams_pending = false;
                    break;
                }
            }
        }
        if !self.batch.is_empty() {
            self.shared
                .counters
                .hy2_datagrams_received
                .add(self.batch.len());
            self.handler.datagrams(&mut self.batch);
            self.batch.clear();
        }
        self.datagrams_pending
    }

    /// 发包。返回 true 是到了一轮的上限（可能还有）。
    fn transmit(&mut self, cx: &mut Context<'_>) -> bool {
        let now = now();
        if let Some(mut pending) = self.pending.take() {
            pending.sent = self.send(cx, &pending);
            if pending.sent < pending.len {
                self.pending = Some(pending);
                return false;
            }
            let waited = now.saturating_duration_since(pending.built);
            if waited > LONG_WAIT {
                // 组包时 quinn-proto 记下的发送时间早了这么多：这些包的 RTT 样本会偏大
                tracing::trace!("QUIC 的包组好后等了 {waited:?} 才发出去");
            }
        }
        let segments = self.sockets.max_segments();
        let mut datagrams = 0;
        while datagrams < SEND_BATCH {
            self.tx.clear();
            let Some(transmit) =
                self.conn
                    .poll_transmit(now, segments.min(SEND_BATCH - datagrams), &mut self.tx)
            else {
                return false;
            };
            let segment = transmit.segment_size.unwrap_or(transmit.size);
            datagrams += transmit.size.div_ceil(segment);
            let mut batch = Batch {
                len: transmit.size,
                segment,
                sent: 0,
                built: now,
            };
            batch.sent = self.send(cx, &batch);
            if batch.sent < batch.len {
                // 留着组好的包（没发的那几段），等可写再发，不重新组包
                self.pending = Some(batch);
                return false;
            }
        }
        true
    }

    /// 发 `self.tx` 里这一批还没发的段。返回发到了哪里：没发完是 socket 满了，要等可写。
    /// 单个包的错误当作发出去了丢在路上（QUIC 自己会重传）。pacing（包括 Brutal 的速率）在 quinn-proto 里，组包时就卡住了。
    fn send(&mut self, cx: &mut Context<'_>, batch: &Batch) -> usize {
        let rest = &self.tx[batch.sent..batch.len];
        batch.sent + self.sockets.send_segments(cx, rest, batch.segment)
    }

    /// 跳端口（握手完成后、连接还在时）。返回 true 是要马上再来一轮。
    fn poll_hop(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(hop) = &mut self.hop else {
            return false;
        };
        if self.error.is_some() {
            hop.dialing = None;
            return false;
        }
        let now = now();
        if hop.dialing.is_none() {
            if hop.next.is_none_or(|t| now < t) {
                return false;
            }
            let port = hop.pick();
            let future = (hop.cfg.open)(SocketAddr::new(hop.cfg.ip, port));
            hop.dialing = Some((future, now + HOP_DIAL_TIMEOUT, port));
        }
        let (future, deadline, port) = hop.dialing.as_mut().expect("上面放进去了");
        let result = match future.as_mut().poll(cx) {
            Poll::Ready(result) => result,
            Poll::Pending if now < *deadline => return false,
            Poll::Pending => Err(io::Error::new(io::ErrorKind::TimedOut, "超时")),
        };
        let port = *port;
        hop.dialing = None;
        hop.next = Some(now + hop.cfg.interval);
        match result {
            Ok(outer) => {
                tracing::trace!("QUIC 连接跳到端口 {port}");
                self.sockets.hop(outer);
                hop.current = port;
                // 新外层要登记可读
                true
            }
            // 建不了新的就接着用现在的
            Err(e) => {
                tracing::debug!("端口跳跃建不了外层: {e}");
                false
            }
        }
    }

    /// 告诉应用现在的 datagram 上限（路径 MTU 变了会变）。
    fn publish(&mut self) {
        if !self.connected || self.error.is_some() {
            return;
        }
        let max = self.conn.datagrams().max_size().unwrap_or(0);
        if max != self.max_datagram {
            self.max_datagram = max;
            self.shared.max_datagram.store(max, Ordering::Relaxed);
        }
    }

    /// 设下一次的计时器。已经到期了返回 true（马上再来一轮）。
    fn arm_timer(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let hop = self.hop.as_ref().and_then(|h| match &h.dialing {
            Some((_, deadline, _)) => Some(*deadline),
            None => h.next,
        });
        let next = [
            self.conn.poll_timeout(),
            self.handler.deadline(),
            self.deadline,
            hop.filter(|_| self.error.is_none()),
        ]
        .into_iter()
        .flatten()
        .min();
        let Some(at) = next else {
            self.timer_at = None;
            return false;
        };
        if at <= now {
            return true;
        }
        if self.timer_at != Some(at) {
            self.timer
                .as_mut()
                .reset(tokio::time::Instant::from_std(at));
            self.timer_at = Some(at);
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            self.timer_at = None;
            return true;
        }
        false
    }

    /// 关连接：发 CONNECTION_CLOSE，等着的都失败，接着把关闭发完（见模块说明）。
    fn close(&mut self, code: VarInt) {
        if self.error.is_some() {
            return;
        }
        self.conn.close(now(), code, Bytes::new());
        self.fail(ConnectionError::LocallyClosed);
    }

    /// 现在的外层坏了：不能再收发，连接马上结束。
    fn lose_outer(&mut self, e: io::Error) {
        tracing::debug!("QUIC 连接的外层坏了: {e}");
        self.fail(ConnectionError::TransportError(TransportError {
            code: TransportErrorCode::INTERNAL_ERROR,
            frame: None,
            reason: format!("外层断了: {e}"),
        }));
        self.dead = true;
    }

    /// 连接断了（或者在关）：不再接受提交；等着开流的失败；已经到了的流数据照样交给读的一方，之后报错；写的一方报错。
    fn fail(&mut self, error: ConnectionError) {
        if self.error.is_some() {
            return;
        }
        tracing::debug!("QUIC 连接结束: {error}");
        self.error = Some(error.clone());
        let (opens, datagrams, notified) = {
            let mut inbox = self.shared.inbox();
            inbox.error = Some(error.clone());
            inbox.datagram_bytes = 0;
            (
                std::mem::take(&mut inbox.opens),
                std::mem::take(&mut inbox.datagrams),
                std::mem::take(&mut inbox.streams),
            )
        };
        // datagram 带着的预算在这里还回去
        drop((datagrams, notified));
        self.datagrams.clear();
        let pending = self.opens.iter_mut().flat_map(|q| q.drain(..));
        for open in opens.into_iter().chain(pending) {
            open.complete(Err(OpenError::Lost(error.clone())), &mut self.wakers);
        }
        let ids: Vec<StreamId> = self.streams.keys().copied().collect();
        for id in ids {
            self.move_rx(id, true);
        }
        let lost = StreamError::ConnectionLost(error.clone());
        for (_, entry) in self.streams.drain() {
            entry.shared.fail(&lost, &mut self.wakers);
        }
        self.readable.clear();
        self.writable.clear();
        self.handler.closed();
        self.shared.status.send_modify(|s| s.error = Some(error));
    }
}

impl Drop for Driver {
    /// 正常结束（关闭发完了、外层坏了），或者任务被取消（运行时关了）：等着的都要失败、叫醒。
    fn drop(&mut self) {
        self.fail(ConnectionError::LocallyClosed);
        for waker in self.wakers.drain(..) {
            waker.wake();
        }
    }
}

#[cfg(test)]
impl Connection {
    /// 测试用：没有驱动的连接，测试自己扮演驱动（直接改共享状态）。
    pub(super) fn detached(limits: Limits) -> Self {
        Connection {
            shared: Arc::new(Shared {
                counters: Arc::default(),
                inbox: Mutex::default(),
                status: watch::Sender::new(Status::default()),
                prefetched: AtomicUsize::new(0),
                max_datagram: AtomicUsize::new(0),
                handles: AtomicUsize::new(1),
                limits,
            }),
        }
    }

    pub(super) fn counters(&self) -> &UdpCounters {
        &self.shared.counters
    }

    /// 测试用：取走待办名单里的流。
    pub(super) fn take_notified(&self) -> Vec<Arc<stream::Shared>> {
        std::mem::take(&mut self.shared.inbox().streams)
    }

    /// 测试用：所有流的接收队列合起来占的额度。
    pub(super) fn prefetched(&self) -> usize {
        self.shared.prefetched.load(Ordering::Relaxed)
    }

    /// 测试用：记一笔预读（扮演驱动搬数据）。
    pub(super) fn prefetch_add(&self, n: usize) {
        self.shared.prefetched.fetch_add(n, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod datagram_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn only_repeated_duplex_bursts_reduce_admission() {
        let conn = Connection::detached(Limits::new(4 << 20));
        let send = || conn.send_datagram(Bytes::from_static(b"packet"));
        let full = |receiving| {
            for _ in 0..SEND_BATCH {
                send().unwrap();
            }
            conn.shared
                .inbox()
                .take_datagrams(&mut VecDeque::new(), receiving);
        };
        // 单向突发、相隔很久的双向突发都照常接收。
        full(false);
        full(false);
        full(true);
        tokio::time::advance(Duration::from_millis(2)).await;
        full(true);
        full(true);
        for _ in 0..SEND_BATCH / 2 {
            send().unwrap();
        }
        assert!(matches!(send(), Err(DatagramError::Full)));
        assert_eq!(conn.counters().hy2_datagram_pressure_rejects.get(), 1);
        assert_eq!(conn.counters().hy2_datagram_queue_rejects.get(), 0);

        // 不是一片一片地拦。一个大包独占一批时，最后一片也能入队。
        let mut batch = VecDeque::new();
        conn.shared.inbox().take_datagrams(&mut batch, true);
        assert_eq!(batch.len(), SEND_BATCH / 2);
        let fragments = vec![Bytes::from_static(&[7; 1000]); 64];
        conn.send_datagrams(fragments).unwrap();
        assert_eq!(conn.shared.inbox().datagrams.len(), 64);
        assert!(matches!(send(), Err(DatagramError::Full)));
        tokio::time::advance(Duration::from_millis(5)).await;
        send().unwrap();
        assert_eq!(conn.shared.inbox().datagrams.len(), 65);
    }

    #[test]
    fn full_queue_rejects_all_fragments() {
        let conn = Connection::detached(Limits::new(4 << 20));
        conn.send_datagram(Bytes::from(vec![0; DATAGRAM_QUEUE - 1]))
            .unwrap();
        let parts = [Bytes::from_static(b"a"), Bytes::from_static(b"b")];
        assert!(matches!(
            conn.send_datagrams(parts),
            Err(DatagramError::Full)
        ));
        assert_eq!(conn.counters().hy2_datagram_queue_rejects.get(), 2);
        assert_eq!(conn.counters().hy2_datagram_pressure_rejects.get(), 0);
        let queue = conn.shared.inbox();
        assert_eq!(queue.datagrams.len(), 1);
        assert_eq!(queue.datagram_bytes, DATAGRAM_QUEUE - 1);
    }
}
