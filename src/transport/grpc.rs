//! gRPC 传输层的客户端：一条 HTTP/2 连接上开很多个双向流，每个流当成一条字节流用（docs/design/grpc.md）。
//!
//! 服务端是一个只有 `Tun` 方法的 gRPC 服务，两个方向都是一串 `message Hunk { bytes data = 1; }`；
//! 每条消息前面有 5 字节的 gRPC 消息头。消息的边界没有含义，只是把字节流切成块。
//!
//! - 一条连接（[`Conn`]）一个驱动任务：HTTP/2 的收发都在它里面，流只和它交换数据块。怎么共享、什么时候新建
//!   由上面的连接池决定（outbound/grpc.rs）。
//! - 写：写进来的数据编成一个消息交给 HTTP/2 就返回；每个流攒到 [`Windows::send`] 字节还没写进底层，
//!   就等它写出去。flush 等到交出去的都写进了底层（TLS）。所以写完、flush 过的流可以直接 drop；没 flush 就 drop 的
//!   流会被 RST_STREAM，没发的丢掉。
//! - 读：消息的载荷按顺序原样交出，不按消息聚合。应答头等到第一次读才检查：很多服务端要等有数据要发时才发应答头，
//!   先等它的话，等客户端先说话的协议就互相等住了。
//! - 关闭写方向（`poll_shutdown`）是 END_STREAM，对方还能接着发（真的半关闭，和 WebSocket 不同）。

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use futures_util::task::AtomicWaker;
use h2::client::{Connection, ResponseFuture, SendRequest};
use h2::{FlowControl, Ping, PingPong, Reason, RecvStream, SendStream};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, Version};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::{Instant, Sleep};

/// 每个 HTTP/2 DATA 帧最多带多少字节（协议的默认上限，对方多半不会调大）。
const FRAME: usize = 16 * 1024;
/// HTTP/2 的帧头。
const FRAME_HEAD: usize = 9;
/// 一个消息最多带多少数据，和转发缓冲（`limits.relay-buffer`，2 的幂）对齐：切得比它小一点的话，每次写都多出
/// 一个几字节的小消息。HTTP/2 自己把它切成 DATA 帧。
const MAX_HUNK: usize = 4 * FRAME;
/// 连接的写合并缓冲：HTTP/2 每帧分两次写（帧头和载荷），攒到一起再写进 TLS。
const GATHER: usize = 4 * (FRAME + FRAME_HEAD);

/// 多久没收到对方任何字节以后，再开新的流之前先用 PING 确认连接还活着。
const QUIET: Duration = Duration::from_secs(15);
/// 开流之前的确认最多等多久，等不到就当它断了、换一条新连接。
const VERIFY: Duration = Duration::from_secs(3);
/// 发了数据以后多久没收到任何字节就发 PING，再等 [`PING_WAIT`] 还没有就断开。
const ANSWER: Duration = Duration::from_secs(15);
const PING_WAIT: Duration = Duration::from_secs(10);
/// 一个流都没有以后，连接再留多久。
pub const IDLE: Duration = Duration::from_secs(90);

/// 没人用了的连接（换掉的）最多再留多久，把最后的数据和关闭发完。
const LINGER: Duration = Duration::from_secs(5);

/// 含睡眠的时钟。加一天：有的平台从进程启动算起，测试里把"上次"设成 0 时要显得很久以前。
fn now_ms() -> u64 {
    crate::clock::continuous_ms().unwrap_or_default() + 24 * 3600 * 1000
}

impl Windows {
    /// 已经有 `n` 条连接时，下一条的窗口：每多一条减半，最小 256 KiB。对方只让每条连接开很少的流时连接会很多，
    /// 每条都给满的话，应用读得慢时一共能占的内存没有边（iOS 整个扩展只有约 50 MB）。
    pub fn for_nth(self, n: usize) -> Windows {
        const MIN: u32 = 256 * 1024;
        let shrink = |window: u32, min: u32| (window >> n.min(31)).max(min).min(window);
        Windows {
            stream: shrink(self.stream, MIN / 4),
            connection: shrink(self.connection, MIN),
            send: self.send,
        }
    }
}

/// 请求的设置，build 时检查好、拼好，每个流用同一份。
pub struct Request {
    uri: Uri,
    headers: HeaderMap,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 头的值可能是令牌，只打印名字
        let names: Vec<&str> = self.headers.keys().map(HeaderName::as_str).collect();
        f.debug_struct("Request")
            .field("path", &self.uri.path())
            .field("host", &self.uri.authority().map(|a| a.as_str()))
            .field("headers", &names)
            .finish()
    }
}

impl Request {
    /// `tls`：下面有没有 TLS（`:scheme` 是 https 还是 http）。`path` 以 `/` 开头。
    /// `headers` 盖掉默认的 `User-Agent`。出错时不带头的值。
    pub fn new(
        tls: bool,
        host: &str,
        path: &str,
        headers: &[(String, String)],
    ) -> anyhow::Result<Self> {
        let uri = Uri::builder()
            .scheme(if tls { "https" } else { "http" })
            .authority(host)
            .path_and_query(path)
            .build()
            .map_err(|e| anyhow::anyhow!("host 或 service-name 不合法: {e}"))?;
        let mut map = HeaderMap::new();
        map.insert("content-type", HeaderValue::from_static("application/grpc"));
        // 协议规定要有，用来发现不支持 trailers 的中间代理
        map.insert("te", HeaderValue::from_static("trailers"));
        map.insert("user-agent", HeaderValue::from_static(USER_AGENT));
        for (name, value) in headers {
            let key = HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| anyhow::anyhow!("请求头的名字 `{name}` 不合法"))?;
            let mut value = HeaderValue::from_str(value)
                .map_err(|_| anyhow::anyhow!("请求头 `{name}` 的值不合法"))?;
            // 不进 HPACK 的动态表，也不出现在 Debug 里
            value.set_sensitive(true);
            map.insert(key, value);
        }
        Ok(Request { uri, headers: map })
    }

    #[cfg(test)]
    pub fn uri(&self) -> &Uri {
        &self.uri
    }

    fn build(&self) -> http::Request<()> {
        let mut request = http::Request::new(());
        *request.method_mut() = Method::POST;
        *request.version_mut() = Version::HTTP_2;
        *request.uri_mut() = self.uri.clone();
        *request.headers_mut() = self.headers.clone();
        request
    }
}

const USER_AGENT: &str = concat!("grpc-rust-scepter/", env!("CARGO_PKG_VERSION"));

/// 缓冲多少数据。
#[derive(Clone, Copy, Debug)]
pub struct Windows {
    /// 接收窗口：每个流、整条连接最多收下多少应用还没读走的数据。
    pub stream: u32,
    pub connection: u32,
    /// 每个流交给 HTTP/2、还没写进底层的数据到了这么多就不再接受写（所以最多攒它加上一个消息）。
    pub send: usize,
}

// ---- 连接 ----

/// 一条 HTTP/2 连接。最后一个引用（连接池的、流的）没了，HTTP/2 就把剩下的发完、正常关掉。
pub struct Conn {
    requests: SendRequest<Chunk>,
    shared: Arc<Shared>,
    /// 连上的服务器地址。
    peer: SocketAddr,
    started: Instant,
}

/// 连接的句柄、流和驱动任务共用的状态。
struct Shared {
    state: Mutex<State>,
    meter: Arc<Meter>,
    /// 叫醒驱动任务：有事要它做（发 PING、关连接、流数变了）。
    driver: AtomicWaker,
    /// 要驱动发一个 PING（开流之前的确认）。
    verify: AtomicBool,
    /// 收到了对方的字节，或者连接结束了。
    heard: Notify,
    /// 连接的接收窗口。
    window: usize,
    send: usize,
}

struct State {
    /// 正在用的流。
    streams: usize,
    /// 从什么时候起一个流都没有。
    idle: Instant,
    /// 同上，含睡眠的时钟：醒来时计时器还没到点，复用之前按它判断。
    idle_ms: u64,
    /// 不再开新的流：空闲太久、被关掉、出错了。
    closed: bool,
    /// 关掉：驱动任务马上退出。
    stop: bool,
    /// 收到了应答头的流的接收窗口，看它们一共占着多少（[`Conn::congested`]）。
    flows: HashMap<u64, FlowControl>,
    next: u64,
}

/// 底层收发的计数，看连接还有没有动静。
struct Meter {
    /// 从底层读到过几次。
    received: AtomicU64,
    /// 流交给 HTTP/2 过几次数据（窗口更新这类协议自己发的不算：不是在等回答）。
    asked: AtomicU64,
    /// 驱动已经在计时等回音了（不用每次写都叫醒它）。
    timing: AtomicBool,
    /// 有 PING 还没收到应答。HTTP/2 层同时只能有一个。
    pinging: AtomicBool,
    /// 上次发 PING 以后，服务端在流上发过东西。没有的话不再发：gRPC 服务端把没有数据来往时的 PING
    /// 当成滥用，几次就断开连接（too_many_pings）。
    answered: AtomicBool,
    /// 最近一次收到字节的时间（[`crate::clock`]，睡眠时也走），毫秒。
    last: AtomicU64,
}

impl Conn {
    /// 在 `stream`（TLS，或者裸的）上开始 HTTP/2，返回连接和它的驱动（要放进任务里跑）。不等对方的 SETTINGS：第一个流不多等一个往返。
    pub async fn start<S>(
        stream: S,
        peer: SocketAddr,
        windows: Windows,
    ) -> io::Result<(Self, impl Future<Output = ()> + Send + 'static)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let meter = Arc::new(Meter {
            received: AtomicU64::new(0),
            asked: AtomicU64::new(0),
            timing: AtomicBool::new(false),
            pinging: AtomicBool::new(false),
            answered: AtomicBool::new(true),
            last: AtomicU64::new(now_ms()),
        });
        let io = Gather {
            inner: stream,
            buf: Vec::new(),
            pos: 0,
            meter: meter.clone(),
        };
        let (requests, mut h2) = h2::client::Builder::new()
            .enable_push(false)
            .initial_window_size(windows.stream)
            .initial_connection_window_size(windows.connection)
            // 收到对方的 SETTINGS 之前只开一个流，别的等它（见 settled）：不知道允许几个
            .initial_max_send_streams(1)
            // 应答头和 trailers 只有几个字段
            .max_header_list_size(16 * 1024)
            .handshake::<_, Chunk>(io)
            .await
            .map_err(into_io)?;
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                streams: 0,
                idle: Instant::now(),
                idle_ms: now_ms(),
                closed: false,
                stop: false,
                flows: HashMap::new(),
                next: 0,
            }),
            meter,
            driver: AtomicWaker::new(),
            verify: AtomicBool::new(false),
            heard: Notify::new(),
            window: windows.connection as usize,
            send: windows.send,
        });
        let ping = h2.ping_pong().expect("只取一次");
        let driver = Driver {
            h2,
            ping,
            shared: shared.clone(),
            received: 0,
            asked: 0,
            waiting: None,
            pinged: None,
            timer: Box::pin(tokio::time::sleep(IDLE)),
        };
        Ok((
            Conn {
                requests,
                shared,
                peer,
                started: Instant::now(),
            },
            driver,
        ))
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// 现在有几个流。
    pub fn streams(&self) -> usize {
        self.shared.state.lock().unwrap().streams
    }

    /// 还能不能开新的流：没关、没出错、对方没发 GOAWAY，流数没到对方允许的上限（也不超过 `max`）。
    pub fn usable(&self, max: usize) -> bool {
        let streams = {
            let state = self.shared.state.lock().unwrap();
            let idle = Duration::from_millis(now_ms().saturating_sub(state.idle_ms));
            if state.closed || (state.streams == 0 && idle >= IDLE) {
                return false;
            }
            state.streams
        };
        streams < max.min(self.requests.current_max_send_streams()) && self.alive()
    }

    /// HTTP/2 层面还能发新请求（没有连接错误，没收到 GOAWAY）。
    fn alive(&self) -> bool {
        let mut requests = self.requests.clone();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // 没有排队中的请求时马上返回：只查连接的状态
        matches!(requests.poll_ready(&mut cx), Poll::Ready(Ok(())))
    }

    /// 不读数据的流占着大半个连接窗口，新的流多半也收不到数据。
    pub fn congested(&self) -> bool {
        let state = self.shared.state.lock().unwrap();
        let used: usize = state.flows.values().map(FlowControl::used_capacity).sum();
        used >= self.shared.window / 4 * 3
    }

    /// 刚建好、还没收到过对方的任何字节（最先来的就是它的 SETTINGS，之后才知道能开几个流），值得等一下。
    pub fn settling(&self) -> bool {
        !self.closed()
            && self.shared.meter.received.load(Ordering::Relaxed) == 0
            && self.started.elapsed() < VERIFY
    }

    /// 等到不再是 [`settling`](Self::settling)。从建好算起最多 [`VERIFY`]，谁来等、等几次都一样。
    pub async fn settled(&self) {
        let heard = self.shared.heard.notified();
        tokio::pin!(heard);
        heard.as_mut().enable();
        if self.settling() {
            let _ = tokio::time::timeout_at(self.started + VERIFY, heard).await;
        }
    }

    /// 不再开新的流了。
    pub fn closed(&self) -> bool {
        self.shared.state.lock().unwrap().closed
    }

    /// 很久没收到对方的字节了：开流之前先确认一下（[`verify`](Self::verify)）。
    pub fn quiet(&self) -> bool {
        let last = self.shared.meter.last.load(Ordering::Relaxed);
        now_ms().saturating_sub(last) >= QUIET.as_millis() as u64
    }

    /// 发一个 PING，等对方有任何回音。返回连接是不是还活着；不能发 PING（见 [`Meter::answered`]）时也算不活：
    /// 换一条新连接最稳妥。
    pub async fn verify(&self) -> bool {
        let heard = self.shared.heard.notified();
        tokio::pin!(heard);
        // 先登记再要 PING，不会漏掉回音
        heard.as_mut().enable();
        if !self.quiet() {
            return true;
        }
        let meter = &self.shared.meter;
        // 已经有一个 PING 在等了就跟着等
        if !meter.answered.load(Ordering::Acquire) && !meter.pinging.load(Ordering::Acquire) {
            return false;
        }
        self.shared.verify.store(true, Ordering::Release);
        self.shared.driver.wake();
        tokio::time::timeout(VERIFY, heard).await.is_ok() && !self.quiet()
    }

    /// 开一个流；名额（对方允许的和 `max` 里小的那个）刚被别人占满了是 `None`：超出的话 HTTP/2 会让请求排队，
    /// 要等别的流结束。出错时请求没有发出去，可以换一条连接重试。
    pub fn open(self: &Arc<Self>, request: &Request, max: usize) -> io::Result<Option<GrpcStream>> {
        let id = {
            let mut state = self.shared.state.lock().unwrap();
            if state.closed {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "gRPC 连接已经关了",
                ));
            }
            // 检查和占名额在同一把锁里
            if state.streams >= max.min(self.requests.current_max_send_streams()) {
                return Ok(None);
            }
            state.streams += 1;
            state.next += 1;
            state.next
        };
        // 从这里起由它把流数还回去
        let slot = Slot {
            conn: self.clone(),
            id,
        };
        let (response, send) = self
            .requests
            .clone()
            .send_request(request.build(), false)
            .map_err(into_io)?;
        slot.asked();
        Ok(Some(GrpcStream {
            send,
            recv: Recv::Head(response),
            decoder: Decoder::default(),
            chunk: Bytes::new(),
            held: 0,
            sent: Arc::default(),
            finished: false,
            slot,
        }))
    }

    /// 不再开新的流，也马上断开：上面的流都报错。
    pub fn close(&self) {
        let mut state = self.shared.state.lock().unwrap();
        state.closed = true;
        state.stop = true;
        drop(state);
        self.shared.driver.wake();
    }

    /// 不再开新的流；已有的照常用完。
    pub fn retire(&self) {
        self.shared.state.lock().unwrap().closed = true;
        self.shared.driver.wake();
    }
}

/// 占着连接上的一个流，drop 时还回去。
struct Slot {
    conn: Arc<Conn>,
    id: u64,
}

impl Slot {
    /// 服务端在流上发了东西。
    fn answered(&self) {
        let meter = &self.conn.shared.meter;
        meter.answered.store(true, Ordering::Relaxed);
    }

    /// 流交了数据给 HTTP/2。对方不给窗口时 HTTP/2 只排队、不叫醒驱动，等回音的计时要自己叫它开始。
    fn asked(&self) {
        let shared = &self.conn.shared;
        shared.meter.asked.fetch_add(1, Ordering::SeqCst);
        if !shared.meter.timing.load(Ordering::SeqCst) {
            shared.driver.wake();
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let shared = &self.conn.shared;
        let mut state = shared.state.lock().unwrap();
        // 它也算流的一个引用，最后放掉时流才真的结束。那时要拿 HTTP/2 的锁，所以在锁外放
        let flow = state.flows.remove(&self.id);
        state.streams -= 1;
        let last = state.streams == 0;
        if last {
            state.idle = Instant::now();
            state.idle_ms = now_ms();
        }
        drop(state);
        drop(flow);
        if last {
            // 重新算什么时候该关
            shared.driver.wake();
        }
    }
}

/// 驱动任务：推动 HTTP/2 的收发，发现连接死了、空闲太久了就结束。结束（drop）时底层断开，上面的流都报错。
struct Driver<S> {
    h2: Connection<Gather<S>, Chunk>,
    ping: PingPong,
    shared: Arc<Shared>,
    /// 上次看到的 [`Meter::received`]、[`Meter::asked`]。
    received: u64,
    asked: u64,
    /// 从什么时候起发了数据、还没有任何回音。
    waiting: Option<Instant>,
    /// 发了 PING，等回音。
    pinged: Option<Instant>,
    timer: Pin<Box<Sleep>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Future for Driver<S> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = &mut *self;
        this.shared.driver.register(cx.waker());
        loop {
            if this.shared.state.lock().unwrap().stop {
                return Poll::Ready(());
            }
            match Pin::new(&mut this.h2).poll(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(()),
                Poll::Ready(Err(e)) => {
                    tracing::debug!("gRPC 连接断了: {e}");
                    return Poll::Ready(());
                }
                Poll::Pending => {}
            }
            // 收下回应，不然不能再发下一个 PING
            if this.ping.poll_pong(cx).is_ready() {
                this.shared.meter.pinging.store(false, Ordering::Release);
            }
            this.observe();
            match this.deadline() {
                Err(()) => return Poll::Ready(()),
                Ok(Next::Again) => continue,
                Ok(Next::Sleep(until)) => {
                    if this.timer.deadline() != until {
                        this.timer.as_mut().reset(until);
                    }
                    if this.timer.as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}

enum Next {
    /// 刚交了一个 PING 给 HTTP/2，再推一次把它发出去。
    Again,
    Sleep(Instant),
}

impl<S> Driver<S> {
    /// 记下这一轮有没有收到、有没有新发的。
    fn observe(&mut self) {
        let meter = &self.shared.meter;
        let received = meter.received.load(Ordering::Relaxed);
        if received != self.received {
            self.received = received;
            self.waiting = None;
            self.pinged = None;
            meter.timing.store(false, Ordering::SeqCst);
            self.shared.verify.store(false, Ordering::Release);
            self.shared.heard.notify_waiters();
        }
        // 放在后面：同一轮里又收又发时分不清先后，当作还没有回音，最多多发一个 PING。
        // 先清 timing 再读 asked，和 Slot::asked 的顺序相反，不会两边都漏掉
        let asked = meter.asked.load(Ordering::SeqCst);
        if asked != self.asked {
            self.asked = asked;
            self.waiting.get_or_insert_with(Instant::now);
            meter.timing.store(true, Ordering::SeqCst);
        }
    }

    /// 接下来做什么；`Err` 是该结束了。
    fn deadline(&mut self) -> Result<Next, ()> {
        let now = Instant::now();
        let verify = self.shared.verify.load(Ordering::Acquire);
        if let Some(at) = self.pinged {
            if now >= at + PING_WAIT {
                tracing::debug!("gRPC 连接没有回应 PING，断开");
                return Err(());
            }
        } else {
            let late = self.waiting.is_some_and(|at| now >= at + ANSWER);
            let meter = &self.shared.meter;
            if verify || late {
                if meter.pinging.load(Ordering::Acquire) {
                    // 之前的 PING 一直没有应答（期间收到过别的）：接着等它
                    self.pinged = Some(now);
                } else if meter.answered.load(Ordering::Relaxed)
                    && self.ping.send_ping(Ping::opaque()).is_ok()
                {
                    // 先说有 PING 在等，再说不能再发：verify 不会看到两样都没有
                    meter.pinging.store(true, Ordering::Release);
                    meter.answered.store(false, Ordering::Release);
                    self.pinged = Some(now);
                    return Ok(Next::Again);
                }
            }
            if late && self.pinged.is_none() {
                // 不能再发 PING：等下一次写重新计时
                self.waiting = None;
                meter.timing.store(false, Ordering::SeqCst);
                // 清零之前刚好有新的写：它看到还在计时，没有叫醒
                if meter.asked.load(Ordering::SeqCst) != self.asked {
                    return Ok(Next::Again);
                }
            }
        }
        let mut until = match (self.pinged, self.waiting) {
            (Some(at), _) => at + PING_WAIT,
            (None, Some(at)) => at + ANSWER,
            // 没有要等的：睡久一点，有事会被叫醒
            (None, None) => now + Duration::from_secs(24 * 3600),
        };
        let mut state = self.shared.state.lock().unwrap();
        if state.streams == 0 {
            let close = state.idle + if state.closed { LINGER } else { IDLE };
            if now >= close {
                state.closed = true;
                return Err(());
            }
            until = until.min(close);
        }
        Ok(Next::Sleep(until))
    }
}

impl<S> Drop for Driver<S> {
    fn drop(&mut self) {
        self.shared.state.lock().unwrap().closed = true;
        self.shared.heard.notify_waiters();
    }
}

/// HTTP/2 和 TLS 之间的一层：写先攒着，满了或者 flush 时一次写下去；顺便数收到了几次。
struct Gather<S> {
    inner: S,
    buf: Vec<u8>,
    /// `buf[pos..]` 还没写下去。
    pos: usize,
    meter: Arc<Meter>,
}

impl<S: AsyncWrite + Unpin> Gather<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pos < self.buf.len() {
            match ready!(Pin::new(&mut self.inner).poll_write(cx, &self.buf[self.pos..]))? {
                0 => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                n => self.pos += n,
            }
        }
        self.buf.clear();
        self.pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Gather<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        if buf.filled().len() > before {
            this.meter.received.fetch_add(1, Ordering::Relaxed);
            this.meter.last.store(now_ms(), Ordering::Relaxed);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Gather<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[io::IoSlice::new(data)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let len: usize = bufs.iter().map(|b| b.len()).sum();
        if !this.buf.is_empty() && (this.pos > 0 || this.buf.len() + len > GATHER) {
            ready!(this.poll_drain(cx))?;
        }
        for buf in bufs {
            this.buf.extend_from_slice(buf);
        }
        Poll::Ready(Ok(len))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---- 流 ----

/// 一个流交给 HTTP/2 的一块数据。HTTP/2 写完它、或者因为流被重置丢掉它时，从 [`Sent`] 里减掉。
struct Chunk {
    data: Bytes,
    len: usize,
    sent: Arc<Sent>,
}

/// 交给了 HTTP/2、还没写进底层的数据。
#[derive(Default)]
struct Sent {
    /// 字节数，每块多算 [`CHUNK_COST`]。END_STREAM 的空块也因此等得到。
    pending: AtomicUsize,
    /// 有数据没写出去就被 HTTP/2 丢掉了。
    lost: AtomicBool,
    waker: AtomicWaker,
}

/// 见 [`Chunk::new`]。
const CHUNK_COST: usize = 256;

impl Chunk {
    fn new(data: Bytes, sent: &Arc<Sent>) -> Self {
        // 每块在 HTTP/2 里另有几百字节的簿记，也算上：很多很小的写不能无限排队
        let len = data.len() + CHUNK_COST;
        sent.pending.fetch_add(len, Ordering::AcqRel);
        Chunk {
            data,
            len,
            sent: sent.clone(),
        }
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        // 写完的一个字节都不剩
        if self.data.has_remaining() {
            self.sent.lost.store(true, Ordering::Release);
        }
        self.sent.pending.fetch_sub(self.len, Ordering::AcqRel);
        self.sent.waker.wake();
    }
}

impl Buf for Chunk {
    fn remaining(&self) -> usize {
        self.data.len()
    }
    fn chunk(&self) -> &[u8] {
        &self.data
    }
    fn advance(&mut self, n: usize) {
        self.data.advance(n);
    }
}

impl Sent {
    /// 等到还没写出去的不超过 `max` 字节。
    fn poll_below(&self, cx: &mut Context<'_>, max: usize) -> Poll<()> {
        if self.pending.load(Ordering::Acquire) <= max {
            return Poll::Ready(());
        }
        self.waker.register(cx.waker());
        // 登记之前可能刚好写完
        if self.pending.load(Ordering::Acquire) <= max {
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

/// 一个 `Tun` 流，当字节流用。读和写在同一个任务里（同 ws）。
pub struct GrpcStream {
    send: SendStream<Chunk>,
    recv: Recv,
    decoder: Decoder,
    /// 收到的 DATA 帧里还没处理的。
    chunk: Bytes,
    /// `chunk` 占着多少接收窗口，处理完了还回去。
    held: usize,
    sent: Arc<Sent>,
    /// 写方向关了。
    finished: bool,
    slot: Slot,
}

enum Recv {
    /// 等应答头。
    Head(ResponseFuture),
    Body(RecvStream),
    /// 数据收完了，等 trailers。
    Trailers(RecvStream),
    /// 正常结束。
    End,
    /// 出过错，再读还是它。
    Failed(io::ErrorKind, String),
}

impl GrpcStream {
    /// 连接上的服务器地址。
    pub fn peer(&self) -> SocketAddr {
        self.slot.conn.peer()
    }

    /// 写不进去时说清楚原因：对方重置了流，还是连接断了。
    fn write_error(&mut self, cx: &mut Context<'_>) -> io::Error {
        match self.send.poll_reset(cx) {
            Poll::Ready(Ok(reason)) => reset_error(reason),
            Poll::Ready(Err(e)) => into_io(e),
            Poll::Pending => io::ErrorKind::BrokenPipe.into(),
        }
    }

    /// 等交出去的都写进了连接的缓冲。
    fn poll_sent(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.sent.poll_below(cx, 0));
        // 块也可能是流被重置、连接断了时丢掉的，不是写出去的
        Poll::Ready(match self.send.poll_reset(cx) {
            // 对方已经完整地应答完了，不要剩下的请求（RFC 9113 8.1）：数据都发出去了，关写方向时就不算错
            Poll::Ready(Ok(Reason::NO_ERROR))
                if self.finished && !self.sent.lost.load(Ordering::Acquire) =>
            {
                Ok(())
            }
            Poll::Ready(Ok(reason)) => Err(reset_error(reason)),
            Poll::Ready(Err(e)) => Err(into_io(e)),
            Poll::Pending => Ok(()),
        })
    }

    fn poll_next(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        loop {
            if !self.chunk.is_empty() {
                let n = self.decoder.feed(&mut self.chunk)?;
                let n = n.min(buf.remaining()).min(self.chunk.len());
                if n > 0 {
                    buf.put_slice(&self.chunk[..n]);
                    self.chunk.advance(n);
                    self.decoder.take(n);
                }
                if self.chunk.is_empty() {
                    self.chunk = Bytes::new();
                    if let Recv::Body(body) = &mut self.recv {
                        // 流已经关了时没什么可还
                        let _ = body.flow_control().release_capacity(self.held);
                    }
                    self.held = 0;
                }
                if n > 0 {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            match &mut self.recv {
                Recv::Head(response) => {
                    let response = ready!(Pin::new(response).poll(cx)).map_err(into_io)?;
                    self.slot.answered();
                    check_head(&response)?;
                    let mut body = response.into_body();
                    let flow = body.flow_control().clone();
                    let mut state = self.slot.conn.shared.state.lock().unwrap();
                    state.flows.insert(self.slot.id, flow);
                    drop(state);
                    self.recv = Recv::Body(body);
                }
                Recv::Body(body) => match ready!(body.poll_data(cx)) {
                    Some(data) => {
                        self.chunk = data.map_err(into_io)?;
                        self.held = self.chunk.len();
                        self.slot.answered();
                    }
                    None => {
                        let Recv::Body(body) = std::mem::replace(&mut self.recv, Recv::End) else {
                            unreachable!()
                        };
                        self.recv = Recv::Trailers(body);
                    }
                },
                Recv::Trailers(body) => {
                    let trailers = ready!(body.poll_trailers(cx)).map_err(into_io)?;
                    // 有的服务端不发 trailers，直接结束；发了就要是成功的
                    if let Some(trailers) = trailers {
                        check_status(&trailers)?;
                    }
                    if !self.decoder.at_boundary() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "gRPC 流在消息中间结束了",
                        )));
                    }
                    self.recv = Recv::End;
                }
                Recv::End => return Poll::Ready(Ok(())),
                Recv::Failed(kind, msg) => {
                    return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
                }
            }
        }
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let result = ready!(this.poll_next(cx, buf));
        if let Err(e) = &result
            && !matches!(this.recv, Recv::Failed(..))
        {
            if let Recv::Body(body) = &mut this.recv {
                // 取出来没处理完的也要还，流可能还要过一会儿才 drop
                let _ = body.flow_control().release_capacity(this.held);
            }
            this.held = 0;
            this.recv = Recv::Failed(e.kind(), e.to_string());
            this.chunk = Bytes::new();
            // 不要剩下的了
            this.send.send_reset(Reason::CANCEL);
        }
        Poll::Ready(result)
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 流被重置、连接断了时，没发的块都会被丢掉，这里也就等到了
        let limit = this.slot.conn.shared.send;
        ready!(this.sent.poll_below(cx, limit - 1));
        // 不超过上限，攒的总量就不超过它的两倍
        let n = data.len().min(MAX_HUNK).min(limit);
        let chunk = Chunk::new(encode(&data[..n]), &this.sent);
        if this.send.send_data(chunk, false).is_err() {
            return Poll::Ready(Err(this.write_error(cx)));
        }
        this.slot.asked();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.poll_sent(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.finished {
            this.finished = true;
            // 出错是流已经被重置、连接断了：下面会报
            let _ = this
                .send
                .send_data(Chunk::new(Bytes::new(), &this.sent), true);
        }
        this.poll_sent(cx)
    }
}

/// 应答头：200、是 gRPC、没有带着错误结束。
fn check_head(response: &http::Response<RecvStream>) -> io::Result<()> {
    let status = response.status();
    if status != http::StatusCode::OK {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("gRPC 服务端返回 HTTP {status}（检查 service-name 和 host）"),
        ));
    }
    let grpc = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        // 可以带参数；application/grpc-web、+json 是别的格式
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("application/grpc")
                || v.eq_ignore_ascii_case("application/grpc+proto")
        });
    if !grpc {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "对方的应答不是 gRPC（检查 service-name 和 host）",
        ));
    }
    // 没有数据就失败时，状态直接在应答头里；平常没有
    match response.headers().contains_key("grpc-status") {
        true => check_status(response.headers()),
        false => Ok(()),
    }
}

/// 要有 `grpc-status`，而且都是 0。
fn check_status(headers: &HeaderMap) -> io::Result<()> {
    let mut all = headers.get_all("grpc-status").iter();
    let Some(status) = all.next() else {
        return Err(invalid("gRPC 服务端结束时没有给状态"));
    };
    let status = all.find(|s| *s != "0").unwrap_or(status);
    if status == "0" {
        return Ok(());
    }
    let text = |v: Option<&HeaderValue>| {
        let v = v.map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        // 对方给的文字：限长，不让它往日志里写控制字符
        v.unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect::<String>()
    };
    Err(io::Error::new(
        io::ErrorKind::ConnectionReset,
        format!(
            "gRPC 服务端报错 {}: {}",
            text(Some(status)),
            text(headers.get("grpc-message"))
        ),
    ))
}

fn reset_error(reason: Reason) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionReset,
        format!("gRPC 流被对方重置: {reason}"),
    )
}

fn into_io(e: h2::Error) -> io::Error {
    if e.is_io() {
        return e.into_io().expect("是 IO 错误");
    }
    let kind = if e.is_reset() {
        io::ErrorKind::ConnectionReset
    } else {
        io::ErrorKind::ConnectionAborted
    };
    io::Error::new(kind, format!("gRPC: {e}"))
}

// ---- 消息的编解码 ----

/// 把一段数据编成一个消息：消息头 + `Hunk { data }`。
fn encode(data: &[u8]) -> Bytes {
    let mut varint = [0u8; 10];
    let mut n = 0;
    let mut rest = data.len();
    loop {
        varint[n] = (rest & 0x7f) as u8;
        rest >>= 7;
        n += 1;
        if rest == 0 {
            break;
        }
        varint[n - 1] |= 0x80;
    }
    let mut out = BytesMut::with_capacity(5 + 1 + n + data.len());
    out.extend_from_slice(&[0]);
    out.extend_from_slice(&((1 + n + data.len()) as u32).to_be_bytes());
    out.extend_from_slice(&[TAG_DATA]);
    out.extend_from_slice(&varint[..n]);
    out.extend_from_slice(data);
    out.freeze()
}

/// 字段 1、长度分隔。
const TAG_DATA: u8 = 0x0a;

/// 一边收一边解，不攒整个消息。消息头、标签、长度都可能被 DATA 帧切开。
/// 不认识的字段跳过；`data` 出现几次就依次接上。
#[derive(Default)]
struct Decoder {
    step: Step,
    /// 当前消息还有多少字节没处理。
    message: u64,
    /// 正在读的定长头、varint。
    acc: u64,
    count: u32,
}

#[derive(Default, Clone, Copy, PartialEq, Debug)]
enum Step {
    /// 消息头的 5 个字节。
    #[default]
    Head,
    Tag,
    /// 长度，之后是数据（`true`）或者要跳过的字段。
    Len(bool),
    Varint,
    /// 数据，还有多少。
    Data(u64),
    Skip(u64),
}

impl Decoder {
    /// 处理到数据为止：返回 `buf` 开头有多少字节是数据（0 是都处理完了，要更多）。
    fn feed(&mut self, buf: &mut Bytes) -> io::Result<usize> {
        loop {
            // 消息里没有剩下的了：下一个消息
            if self.message == 0 && self.step == Step::Tag {
                if self.count != 0 {
                    return Err(invalid("gRPC 消息在字段标签中间结束"));
                }
                self.step = Step::Head;
            }
            if buf.is_empty() {
                return Ok(0);
            }
            match self.step {
                Step::Data(0) | Step::Skip(0) => self.step = Step::Tag,
                Step::Data(left) => return Ok(left.min(buf.len() as u64) as usize),
                Step::Skip(left) => {
                    let n = left.min(buf.len() as u64);
                    buf.advance(n as usize);
                    self.message -= n;
                    self.step = Step::Skip(left - n);
                }
                Step::Head => {
                    let b = buf.get_u8();
                    if self.count == 0 && b != 0 {
                        return Err(invalid("gRPC 消息是压缩的，没有协商过压缩"));
                    }
                    self.acc = self.acc << 8 | u64::from(b);
                    self.count += 1;
                    if self.count == 5 {
                        self.message = self.acc;
                        self.reset(Step::Tag);
                    }
                }
                Step::Tag => {
                    let Some(tag) = self.varint(buf)? else {
                        continue;
                    };
                    let step = match (tag >> 3, tag & 7) {
                        (n, _) if n == 0 || n >= 1 << 29 => {
                            return Err(invalid("gRPC 消息的字段编号不对"));
                        }
                        (_, 0) => Step::Varint,
                        (_, 1) => self.skip(8)?,
                        (1, 2) => Step::Len(true),
                        (_, 2) => Step::Len(false),
                        (_, 5) => self.skip(4)?,
                        _ => return Err(invalid("gRPC 消息的字段类型不对")),
                    };
                    self.reset(step);
                }
                Step::Varint => {
                    if self.varint(buf)?.is_some() {
                        self.reset(Step::Tag);
                    }
                }
                Step::Len(data) => {
                    let Some(len) = self.varint(buf)? else {
                        continue;
                    };
                    let step = self.skip(len)?;
                    self.reset(if data { Step::Data(len) } else { step });
                }
            }
        }
    }

    /// 取走了 `n` 字节数据。
    fn take(&mut self, n: usize) {
        if let Step::Data(left) = &mut self.step {
            *left -= n as u64;
            self.message -= n as u64;
        }
    }

    fn reset(&mut self, step: Step) {
        self.step = step;
        self.acc = 0;
        self.count = 0;
    }

    fn skip(&self, len: u64) -> io::Result<Step> {
        if len > self.message {
            return Err(invalid("gRPC 消息的字段比消息还长"));
        }
        Ok(Step::Skip(len))
    }

    /// 读一个字节的 varint；读完整了返回它。
    fn varint(&mut self, buf: &mut Bytes) -> io::Result<Option<u64>> {
        if self.message == 0 {
            return Err(invalid("gRPC 消息被截断"));
        }
        let b = buf.get_u8();
        self.message -= 1;
        if self.count == 9 && b > 1 {
            return Err(invalid("gRPC 消息里的数字太长"));
        }
        self.acc |= u64::from(b & 0x7f) << (7 * self.count);
        self.count += 1;
        Ok((b & 0x80 == 0).then_some(self.acc))
    }

    /// 正好在两个消息之间。
    fn at_boundary(&self) -> bool {
        match self.step {
            Step::Head => self.count == 0,
            Step::Tag | Step::Data(0) | Step::Skip(0) => self.message == 0 && self.count == 0,
            _ => false,
        }
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn decode(wire: &[u8], step: usize) -> io::Result<(Vec<u8>, bool)> {
        let mut decoder = Decoder::default();
        let mut out = Vec::new();
        for part in wire.chunks(step) {
            let mut buf = Bytes::copy_from_slice(part);
            loop {
                let n = decoder.feed(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                buf.advance(n);
                decoder.take(n);
            }
        }
        Ok((out, decoder.at_boundary()))
    }

    fn message(body: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn encode_shape() {
        assert_eq!(&encode(b"abc")[..], b"\0\0\0\0\x05\x0a\x03abc");
        let big = encode(&[7; MAX_HUNK]);
        assert_eq!(big.len(), MAX_HUNK + 9);
        assert_eq!(&big[..9], [0, 0, 1, 0, 4, 0x0a, 0x80, 0x80, 0x04]);
    }

    #[test]
    fn decode_split_anywhere() {
        let mut wire = Vec::new();
        let mut want = Vec::new();
        for len in [0usize, 1, 127, 128, 300, 20_000] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            wire.extend_from_slice(&encode(&data));
            want.extend_from_slice(&data);
        }
        // 空消息（默认值的字段不编码）；不认识的字段；data 出现两次
        wire.extend(message(&[]));
        wire.extend(message(
            b"\x10\x96\x01\x0a\x01A\x1a\x02zz\x25abcd\x31abcdefgh",
        ));
        wire.extend(message(b"\x0a\x01B\x0a\x00\x0a\x01C"));
        want.extend_from_slice(b"ABC");
        for step in [1, 2, 3, 7, 1000, wire.len()] {
            assert_eq!(decode(&wire, step).unwrap(), (want.clone(), true), "{step}");
        }
        // 切在任何不是消息边界的地方都看得出来
        let one = message(b"\x10\x01\x0a\x03abc\x10\x01");
        for end in 1..one.len() {
            assert!(!decode(&one[..end], 1).unwrap().1, "{end}");
        }
    }

    #[test]
    fn decode_rejects() {
        for bad in [
            &b"\x01\0\0\0\x02\x0a\x00"[..],
            // 字段比消息长；长度的 varint 被消息截断；varint 太长
            &message(b"\x0a\x05ab"),
            &[message(b"\x0a\x80"), message(b"")].concat(),
            &message(&[0x0a, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1]),
            // 消息在标签中间结束，后面还有正常的消息；字段编号 0；组
            &[message(&[0x80; 5]), encode(b"x").to_vec()].concat(),
            &message(b"\x02\x00"),
            &message(b"\x0b"),
        ] {
            assert!(decode(bad, 1).is_err(), "{bad:?}");
        }
    }

    const WINDOWS: Windows = Windows {
        stream: 1 << 20,
        connection: 4 << 20,
        send: 16 << 10,
    };

    fn request() -> Request {
        Request::new(true, "a.test", "/S/Tun", &[]).unwrap()
    }

    type Server = h2::server::Connection<tokio::io::DuplexStream, Bytes>;

    async fn pair() -> (Arc<Conn>, tokio::task::JoinHandle<()>, Server) {
        let (near, far) = tokio::io::duplex(1 << 20);
        let peer = "127.0.0.1:1".parse().unwrap();
        // 前言由驱动发出去，所以先起驱动
        let (conn, driver) = Conn::start(near, peer, WINDOWS).await.unwrap();
        let driver = tokio::spawn(driver);
        let server = h2::server::handshake(far).await.unwrap();
        (Arc::new(conn), driver, server)
    }

    /// 接受一个流，之后让服务端的连接在后台继续跑。
    async fn accept(mut server: Server) -> (h2::RecvStream, h2::server::SendResponse<Bytes>) {
        let (request, respond) = server.accept().await.unwrap().unwrap();
        tokio::spawn(async move { while server.accept().await.is_some() {} });
        (request.into_body(), respond)
    }

    fn grpc_head() -> http::Response<()> {
        let head = http::Response::builder().header("content-type", "application/grpc+proto");
        head.body(()).unwrap()
    }

    #[tokio::test]
    async fn end_of_stream() {
        // （最后发什么，读到的结果）：没有 trailers、成功、失败、消息中间断
        for case in ["none", "ok", "error", "cut", "reset", "bad"] {
            let (conn, _driver, server) = pair().await;
            let mut stream = conn.open(&request(), 9).unwrap().unwrap();
            stream.write_all(b"hi").await.unwrap();
            stream.flush().await.unwrap();
            let (_body, mut respond) = accept(server).await;
            let mut send = respond.send_response(grpc_head(), false).unwrap();
            let mut data = encode(b"data");
            if case == "cut" {
                data.truncate(8);
            } else if case == "bad" {
                data = Bytes::from_static(b"\x01\0\0\0\x05junk!");
            }
            send.send_data(data, matches!(case, "none" | "cut"))
                .unwrap();
            let mut trailers = HeaderMap::new();
            match case {
                "ok" => trailers.insert("grpc-status", HeaderValue::from_static("0")),
                "error" => trailers.insert("grpc-status", HeaderValue::from_static("14")),
                _ => None,
            };
            if !trailers.is_empty() {
                send.send_trailers(trailers).unwrap();
            }
            if case == "reset" {
                tokio::time::sleep(Duration::from_millis(50)).await;
                send.send_reset(Reason::INTERNAL_ERROR);
            }
            let mut got = Vec::new();
            let result = stream.read_to_end(&mut got).await;
            assert_eq!(result.is_ok(), matches!(case, "none" | "ok"), "{case}");
            if case == "bad" {
                // 取出来的窗口还了，不等流 drop
                let state = conn.shared.state.lock().unwrap();
                let used: usize = state.flows.values().map(FlowControl::used_capacity).sum();
                assert_eq!(used, 0);
            } else if case != "reset" {
                assert_eq!(got, &b"data"[..if case == "cut" { 1 } else { 4 }]);
            }
            // 再读还是一样的结果
            assert_eq!(stream.read(&mut [0; 4]).await.is_ok(), result.is_ok());
        }
    }

    /// 对方不给窗口：写到上限就等，flush 不会提前返回；流被重置时等着的写报错，不卡住。
    #[tokio::test]
    async fn backpressure_and_reset() {
        let (conn, _driver, server) = pair().await;
        let mut stream = conn.open(&request(), 9).unwrap().unwrap();
        stream.write_all(b"x").await.unwrap();
        let (_body, mut respond) = accept(server).await;
        // 默认窗口 64 KiB，服务端不还
        let mut total = 0;
        let wait = Duration::from_millis(100);
        while let Ok(n) = tokio::time::timeout(wait, stream.write(&[0; 65536])).await {
            total += n.unwrap();
        }
        assert!(total <= 65535 + 2 * WINDOWS.send, "{total}");
        assert!(tokio::time::timeout(wait, stream.flush()).await.is_err());
        respond.send_reset(Reason::CANCEL);
        let e = tokio::time::timeout(Duration::from_secs(2), stream.write(&[0; 10]))
            .await
            .expect("写卡住了")
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    }

    /// flush 过的数据，马上 drop 流也不会丢。
    #[tokio::test]
    async fn flushed_data_survives_drop() {
        let (conn, _driver, server) = pair().await;
        let mut stream = conn.open(&request(), 9).unwrap().unwrap();
        stream.write_all(&[5; 30_000]).await.unwrap();
        let (_, (mut body, _respond)) = tokio::join!(
            async {
                stream.flush().await.unwrap();
                drop(stream);
                drop(conn);
            },
            accept(server)
        );
        let mut got = 0;
        while let Some(Ok(data)) = body.data().await {
            got += data.len();
        }
        // 按 WINDOWS.send 分成两个消息
        let rest = encode(&[5; 30_000 - (16 << 10)]);
        assert_eq!(got, encode(&[5; 16 << 10]).len() + rest.len());
    }

    /// 没有流 90 秒后关；期间开过流就重新算。
    #[tokio::test(start_paused = true)]
    async fn idle_close() {
        let (conn, driver, server) = pair().await;
        tokio::spawn(async move {
            let mut server = server;
            while server.accept().await.is_some() {}
        });
        tokio::time::sleep(IDLE - Duration::from_secs(5)).await;
        assert!(conn.usable(1));
        let stream = conn.open(&request(), 9).unwrap().unwrap();
        assert!(!conn.usable(1));
        assert!(conn.open(&request(), 1).unwrap().is_none());
        assert!(conn.usable(2));
        tokio::time::sleep(Duration::from_secs(10)).await;
        drop(stream);
        tokio::time::sleep(IDLE - Duration::from_secs(5)).await;
        assert!(conn.usable(1));
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(!conn.usable(1));
        assert!(conn.open(&request(), 9).is_err());
        driver.await.unwrap();
    }

    /// 很久没动静：对方还在，PING 有回音，接着用；对方不在了，几秒内看出来。
    #[tokio::test(start_paused = true)]
    async fn verify_quiet_connection() {
        let (conn, _driver, mut server) = pair().await;
        assert!(!conn.quiet());
        let gone = tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(1), server.accept()).await;
            server
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        conn.shared.meter.last.store(0, Ordering::Relaxed);
        assert!(conn.quiet());
        assert!(conn.verify().await);
        assert!(!conn.quiet());
        // 服务端从这里起不再收发
        let _server = gone.await.unwrap();
        conn.shared.meter.last.store(0, Ordering::Relaxed);
        // 上次 PING 以后没有流的数据：不再发 PING，直接当作不能用
        assert!(!conn.verify().await);
        conn.shared.meter.answered.store(true, Ordering::Relaxed);
        let start = Instant::now();
        assert!(!conn.verify().await);
        assert!(start.elapsed() <= VERIFY + Duration::from_millis(10));
    }

    /// 对方不给发送窗口、驱动睡着时写的数据：HTTP/2 不会叫醒驱动，保活照样要开始计时。
    #[tokio::test(start_paused = true)]
    async fn dead_while_window_is_zero() {
        let (conn, driver, server) = pair().await;
        let mut stream = conn.open(&request(), 9).unwrap().unwrap();
        stream.write_all(b"x").await.unwrap();
        let stop = Arc::new(Notify::new());
        let stopped = stop.clone();
        let frozen = tokio::spawn(async move {
            let mut server = server;
            let mut streams = Vec::new();
            loop {
                tokio::select! {
                    stream = server.accept() => streams.push(stream),
                    _ = stopped.notified() => break,
                }
            }
            (server, streams)
        });
        // 默认窗口 64 KiB：写满它，之后的写只在排队；等到都安静下来（期间的 PING 有应答）
        let filled = async { while stream.write(&[0; 16384]).await.is_ok() {} };
        assert!(
            tokio::time::timeout(Duration::from_secs(1), filled)
                .await
                .is_err()
        );
        tokio::time::sleep(Duration::from_secs(40)).await;
        assert!(!driver.is_finished());
        // 第一个流留着：它占满的窗口不还
        let _full = stream;
        let mut stream = conn.open(&request(), 9).unwrap().unwrap();
        conn.shared.meter.answered.store(true, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(20)).await;
        stop.notify_one();
        let _frozen = frozen.await.unwrap();
        conn.shared.meter.answered.store(true, Ordering::Relaxed);
        let start = Instant::now();
        // 整条连接的窗口已经用完
        stream.write_all(b"queued").await.unwrap();
        let e = stream.flush().await.unwrap_err();
        assert!(
            start.elapsed() <= ANSWER + PING_WAIT + Duration::from_secs(1),
            "{e}"
        );
    }

    /// 排着队没发出去的数据被对方的重置丢掉了：关写方向不能说成功。
    #[tokio::test]
    async fn shutdown_reports_dropped_data() {
        // NO_ERROR 也一样：它只说明对方不要了，不说明都发出去了
        for reason in [Reason::CANCEL, Reason::NO_ERROR] {
            let (conn, _driver, server) = pair().await;
            let mut stream = conn.open(&request(), 9).unwrap().unwrap();
            stream.write_all(b"x").await.unwrap();
            let (_body, mut respond) = accept(server).await;
            let wait = Duration::from_millis(50);
            while tokio::time::timeout(wait, stream.write(&[0; 16384]))
                .await
                .is_ok()
            {}
            let reset = async {
                tokio::time::sleep(wait).await;
                respond.send_reset(reason);
            };
            let (done, ()) = tokio::join!(stream.shutdown(), reset);
            assert!(done.is_err());
            assert!(stream.flush().await.is_err());
        }
        // 数据都发出去了，对方应答完、说不要剩下的：关写方向是成功的
        let (conn, _driver, server) = pair().await;
        let mut stream = conn.open(&request(), 9).unwrap().unwrap();
        stream.write_all(b"x").await.unwrap();
        stream.flush().await.unwrap();
        let (_body, mut respond) = accept(server).await;
        let mut send = respond.send_response(grpc_head(), false).unwrap();
        send.send_data(encode(b"bye"), true).unwrap();
        // 等应答发出去：reset 会清掉还在排队的
        tokio::time::sleep(Duration::from_millis(50)).await;
        respond.send_reset(Reason::NO_ERROR);
        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"bye");
        tokio::time::sleep(Duration::from_millis(50)).await;
        stream.shutdown().await.unwrap();
    }

    /// 应答头和 trailers 的检查。
    #[test]
    fn response_checks() {
        let status = |values: &[&'static str]| {
            let mut headers = HeaderMap::new();
            for v in values {
                headers.append("grpc-status", HeaderValue::from_static(v));
            }
            check_status(&headers).is_ok()
        };
        assert!(status(&["0"]));
        assert!(status(&["0", "0"]));
        assert!(!status(&[]));
        assert!(!status(&["0", "14"]));
        assert!(!status(&["14"]));
    }

    /// 发了数据一直没有回音：PING，再没有回音就断开，流报错。
    #[tokio::test(start_paused = true)]
    async fn dead_connection_is_closed() {
        let (conn, driver, _server) = pair().await;
        let mut stream = conn.open(&request(), 9).unwrap().unwrap();
        stream.write_all(b"hello").await.unwrap();
        let start = Instant::now();
        assert!(stream.read(&mut [0; 1]).await.is_err());
        assert!(start.elapsed() <= ANSWER + PING_WAIT + Duration::from_secs(1));
        driver.await.unwrap();
        assert!(!conn.usable(1));
    }
}
