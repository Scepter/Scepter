//! WireGuard 上的用户态 TCP（docs/design/endpoint.md B1b）。socks、direct 入站、需要先嗅探的 TUN TCP、
//! TCP DNS 和健康检查用它在隧道里建连接。首包就能判给端点的 TUN TCP 走包级直通（inbound/tun/through.rs）。
//!
//! 每个运行中的端点一个 smoltcp 接口（只有 TCP），第一次用时才建：
//! - 设备是两个队列：隧道交回来的内层包进收包队列，smoltcp 要发的包出发送队列、由驱动任务加密发出去。
//! - 驱动任务在有包进来、有连接读写、到了 smoltcp 要的时间（或者在关的连接的期限）时推一次接口，
//!   都没有就一直睡，不定时醒。隧道交回来的包一次取一批
//!   （最多 [`BATCH`] 个）再推：推一次要把所有连接过一遍，一批只推一次，同一条连接收到的几段也只回一个确认。
//! - 每条连接一个 smoltcp socket，收发缓冲建连时按栈里的连接数定（[`buffer_size`]）：连接少时给大的，
//!   窗口缩放跟着生效，单条连接不被窗口卡住吞吐；连接越多新连接的越小，所有连接加起来有界。
//!   对外是 [`WgStream`]（`AsyncRead` + `AsyncWrite`），读写时唤醒驱动。
//! - 连接 drop 时正常关闭（FIN），[`CLOSE_WAIT`] 内没关完就 RST，关完了删掉 socket、还回端口。
//!   [`WgStream::reset`] 直接 RST。RST 发出去了才删（发送队列满时最多再等 [`RST_WAIT`]）。
//!   在关的连接还占着收发缓冲，条数有硬上限（[`WireGuard::tcp_closing`]），满了最早进来的那条直接删掉，
//!   端口晚一点还（[`Inner::evict`]）：对端之后发来的包还进协议栈，收到 RST。
//!
//! 端点停止（换网、内核停止）时驱动任务被取消，在关的连接马上删掉，还开着的连接读写报错。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{Run, TcpReturn, WireGuard};

/// 每条连接的收发缓冲最小多大（栈里连接多时新连接拿到的）。
const MIN_BUFFER: usize = 32 << 10;
/// 栈里的 socket 少于这么多时，新连接的收发缓冲给最大的（[`WireGuard::tcp_buffer`]），之后 socket 数每翻一倍减半。
const FULL_SIZE_SOCKETS: usize = 4;
/// 连接 drop 后最多等多久正常关完，过了就 RST。
const CLOSE_WAIT: Duration = Duration::from_secs(30);
/// 收发队列最多几个包（满了丢，TCP 会重传）。
const QUEUE: usize = 512;
/// 驱动一次最多取几个隧道交回来的包，再推一次接口。
const BATCH: usize = 64;
/// 发送队列用完后留着多大的缓冲（字节）下一轮接着用，多出来的还回去：一阵突发之后不一直占着。
const OUTBOX_KEEP: usize = 64 << 10;
/// 发出去的数据多久没被确认就放弃这条连接（对端没了、隧道断了）。
const SOCKET_TIMEOUT: Duration = Duration::from_secs(120);
/// 空闲多久发一次 TCP 保活（配合上面的超时发现对端没了）。
const KEEPALIVE: Duration = Duration::from_secs(60);
/// RST 发不出去（发送队列一直满）时最多再留这么久，过了不等，直接删。
const RST_WAIT: Duration = Duration::from_secs(5);

/// 一个端点的用户态 TCP，见模块说明。
pub struct Stack {
    inner: Mutex<Inner>,
    /// 驱动退出了（端点停止、换网）：连接都已中止，读写报错。
    dead: std::sync::atomic::AtomicBool,
    /// 有连接读写了：驱动推一次接口。
    wake: Notify,
    /// 隧道交回来的内层 TCP 包（按本地端口分派给这里）。
    tx: TcpReturn,
    /// 协议栈属于哪次运行：包只经这次运行发，运行结束后不会发进之后新启动的运行。
    run: Run,
    /// 协议栈的时间从这里起算（单调时钟）。smoltcp 自己的 `Instant::now()` 读系统墙上时间，
    /// 系统时间一调，重传、超时、保活的计时全乱。
    epoch: Instant,
    /// 每条连接的收发缓冲最大多大（[`WireGuard::tcp_buffer`]）。
    max_buffer: usize,
    /// 在关的连接最多几条（[`WireGuard::tcp_closing`]）。
    max_closing: usize,
    /// 正在建、还没加进协议栈的 socket 有几个（[`Stack::new_socket`]）。缓冲按栈里已有的 socket 数分档、在锁外分配：
    /// 几条连接同时建时，不把别的正在建的算进去，大家都按"栈里还没几个"拿到最大的缓冲。
    creating: std::sync::atomic::AtomicUsize,
    /// 驱动推了几次接口（测试看空闲时醒没醒）。
    #[cfg(test)]
    polls: std::sync::atomic::AtomicU64,
}

struct Inner {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: Queues,
    /// socket → 端点分的本地端口。
    ports: HashMap<SocketHandle, u16>,
    /// 已经 drop、在关闭的连接。
    closing: HashMap<SocketHandle, Closing>,
    /// 被挤掉的在关连接（[`Inner::evict`]）的本地端口和什么时候还给端点，按时间排，驱动到时候还。
    evicted: VecDeque<(Instant, u16)>,
    /// 交给协议栈监听过的端口（驱动退出时还回去）。
    listen_ports: std::collections::HashSet<u16>,
}

/// 一条在关的连接。
struct Closing {
    /// 什么时候开始关的：满了先挤掉最早的。
    since: Instant,
    /// 最多等到什么时候（之后 RST）。
    until: Instant,
}

impl Inner {
    /// 新来一条在关的连接（`handle`，最多等到 `until`）。已经有 `max` 条时先把最早开始关的那条直接删掉
    /// （[`evict`](Self::evict)）：不等它关完、也不等 RST 发出去，缓冲马上还回去。
    fn start_closing(&mut self, handle: SocketHandle, until: Instant, max: usize) {
        if self.closing.len() >= max
            && let Some(oldest) = self
                .closing
                .iter()
                .min_by_key(|(_, c)| c.since)
                .map(|(h, _)| *h)
        {
            self.evict(oldest);
        }
        let since = Instant::now();
        self.closing.insert(handle, Closing { since, until });
    }

    /// 删掉一条在关的连接：socket 和缓冲马上没了，端口过 [`CLOSE_WAIT`] 才由驱动还给端点（drop 里拿不到端点）。
    /// 对端不知道连接没了（FIN 可能都还没发出去），这期间它再发来的包（数据、FIN 的重传）照样分派到协议栈，
    /// 协议栈找不到连接，回 RST；端口马上还的话这些包在分派时就被丢掉，对端只能等自己重传到超时。
    /// 留和在关的连接最多等的一样久：对端的重传退避到几十秒以内都还赶得上。
    fn evict(&mut self, handle: SocketHandle) {
        self.closing.remove(&handle);
        self.sockets.remove(handle);
        if let Some(port) = self.ports.remove(&handle) {
            self.evicted.push_back((Instant::now() + CLOSE_WAIT, port));
        }
    }
}

/// smoltcp 的设备：两个队列。
struct Queues {
    rx: VecDeque<Vec<u8>>,
    tx: Outbox,
    mtu: usize,
}

/// smoltcp 要发的包：一个接一个放在同一块缓冲里，不每个包分配一次。驱动推完接口拿走它、换一个空的进去，
/// 发完清空了下一轮再换回来，缓冲一直复用。
#[derive(Default)]
struct Outbox {
    data: Vec<u8>,
    /// 每个包在 `data` 里结束的位置。
    ends: Vec<usize>,
}

impl Outbox {
    fn len(&self) -> usize {
        self.ends.len()
    }

    /// 放进一个 `len` 字节的包，`fill` 写它的内容。
    fn push<R>(&mut self, len: usize, fill: impl FnOnce(&mut [u8]) -> R) -> R {
        let start = self.data.len();
        self.data.resize(start + len, 0);
        let result = fill(&mut self.data[start..]);
        self.ends.push(self.data.len());
        result
    }

    fn packets(&self) -> impl Iterator<Item = &[u8]> {
        let starts = std::iter::once(0).chain(self.ends.iter().copied());
        starts
            .zip(&self.ends)
            .map(|(start, &end)| &self.data[start..end])
    }

    /// 清空（发完了）。突发时长大的缓冲缩回 [`OUTBOX_KEEP`]。
    fn clear(&mut self) {
        self.data.clear();
        self.ends.clear();
        self.data.shrink_to(OUTBOX_KEEP);
    }
}

impl Stack {
    /// 在 `run` 这次运行上建一个接口（本端地址是端点的地址），起驱动任务，返回它和驱动任务。
    pub fn start(wg: &Arc<WireGuard>, run: Run) -> (Arc<Stack>, JoinHandle<()>) {
        let mut device = Queues {
            rx: VecDeque::new(),
            tx: Outbox::default(),
            mtu: wg.mtu(),
        };
        let mut config = Config::new(HardwareAddress::Ip);
        let mut seed = [0u8; 8];
        let _ = getrandom::fill(&mut seed);
        config.random_seed = u64::from_le_bytes(seed);
        let epoch = Instant::now();
        let mut iface = Interface::new(config, &mut device, since(epoch));
        iface.update_ip_addrs(|addrs| {
            for local in [
                wg.local_for(IpAddr::V4([0, 0, 0, 0].into())),
                wg.local_for(IpAddr::V6([0; 16].into())),
            ]
            .into_iter()
            .flatten()
            {
                let prefix = if local.is_ipv4() { 32 } else { 128 };
                let _ = addrs.push(IpCidr::new(IpAddress::from(local), prefix));
            }
        });
        let (tx, rx) = mpsc::channel(QUEUE);
        let stack = Arc::new(Stack {
            inner: Mutex::new(Inner {
                iface,
                sockets: SocketSet::new(Vec::new()),
                device,
                ports: HashMap::new(),
                closing: HashMap::new(),
                evicted: VecDeque::new(),
                listen_ports: Default::default(),
            }),
            dead: std::sync::atomic::AtomicBool::new(false),
            wake: Notify::new(),
            tx,
            run,
            epoch,
            max_buffer: wg.tcp_buffer(),
            max_closing: wg.tcp_closing(),
            creating: Default::default(),
            #[cfg(test)]
            polls: Default::default(),
        });
        // 守卫在任务外建好再交进去：驱动在第一次运行前就被取消时也会标成停止、还端口
        let guard = DriverGuard {
            stack: stack.clone(),
            wg: Arc::downgrade(wg),
        };
        let driver = tokio::spawn(drive(guard, rx));
        (stack, driver)
    }

    fn is_dead(&self) -> bool {
        self.dead.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 新建一个 socket，收发缓冲按栈里现在的 socket 数定（[`buffer_size`]），别的正在建的也算上。缓冲在锁外分配：
    /// 分配器复用旧的大块时 calloc 要把整块清零。返回的 [`Creating`] 在 socket 加进协议栈时（同一把锁下）或者放弃时丢掉。
    fn new_socket(&self) -> (tcp::Socket<'static>, Creating<'_>) {
        // 数和记上自己在同一把锁下：加进协议栈也在锁下，不会有一个 socket 两头都没数到
        let sockets = {
            let inner = self.lock();
            inner.sockets.iter().count()
                + self
                    .creating
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        };
        let creating = Creating(&self.creating);
        (new_socket(buffer_size(sockets, self.max_buffer)), creating)
    }

    /// 在隧道里连 `remote`：等到连上（或者被拒绝）。调用方限时。
    pub async fn connect(
        self: &Arc<Self>,
        wg: &Arc<WireGuard>,
        remote: SocketAddr,
    ) -> io::Result<WgStream> {
        let local = wg.local_for(remote.ip()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("WireGuard {} 没有这种 IP 的地址", wg.tag()),
            )
        })?;
        let port = wg.open_tcp(self.tx.clone(), remote)?;
        let (mut socket, creating) = self.new_socket();
        let handle = {
            let mut inner = self.lock();
            // 停止和加 socket 在同一把锁下判断：驱动的守卫已经清过了的话，这个端口和 socket 没人管
            if self.is_dead() {
                drop(inner);
                wg.close_tcp(port, &self.tx);
                return Err(aborted());
            }
            let Inner { iface, sockets, .. } = &mut *inner;
            let connected = socket.connect(
                iface.context(),
                IpEndpoint::new(remote.ip().into(), remote.port()),
                IpListenEndpoint {
                    addr: Some(local.into()),
                    port,
                },
            );
            if let Err(e) = connected {
                wg.close_tcp(port, &self.tx);
                return Err(io::Error::other(format!(
                    "WireGuard 里连 {remote} 失败: {e}"
                )));
            }
            let handle = sockets.add(socket);
            drop(creating);
            inner.ports.insert(handle, port);
            handle
        };
        self.wake.notify_one();
        let stream = WgStream {
            stack: self.clone(),
            handle,
            fin_seen: false,
            reset: false,
        };
        std::future::poll_fn(|cx| stream.poll_established(cx)).await?;
        Ok(stream)
    }
}

impl Stack {
    /// 在 `local:port` 上开一个监听的 socket（对端主动连过来，inbound/endpoint.rs）。同一个端口可以有多个在监听的。
    /// 返回的 `WgStream` 拿着这个监听的 socket：没连上就被丢掉（任务取消）时跟着关掉，不留在协议栈里。
    pub fn listen(
        self: &Arc<Self>,
        wg: &WireGuard,
        local: IpAddr,
        port: u16,
    ) -> io::Result<WgStream> {
        let (mut socket, creating) = self.new_socket();
        socket
            .listen(IpListenEndpoint {
                addr: Some(local.into()),
                port,
            })
            .map_err(|e| io::Error::other(format!("监听 {local}:{port} 失败: {e}")))?;
        // 停止、登记端口、加 socket 在同一把锁下：不会在已经停了的栈上加一个没人推的 socket
        let mut inner = self.lock();
        if self.is_dead() {
            return Err(aborted());
        }
        // 端口交给协议栈（已经交过的不用再交）
        if !inner.listen_ports.contains(&port) {
            if !wg.listen_tcp(port, self.tx.clone()) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("端口 {port} 被占着"),
                ));
            }
            inner.listen_ports.insert(port);
        }
        let handle = inner.sockets.add(socket);
        drop(creating);
        drop(inner);
        Ok(WgStream {
            stack: self.clone(),
            handle,
            fin_seen: false,
            reset: false,
        })
    }

    /// 交一个内层包给协议栈（对端主动连过来的第一个 SYN）。
    pub fn deliver(&self, packet: Vec<u8>) {
        let mut inner = self.lock();
        if inner.device.rx.len() < QUEUE {
            inner.device.rx.push_back(packet);
        }
        drop(inner);
        self.wake.notify_one();
    }

    /// 等监听的 socket 连上，返回连接和对端的地址。连不上（被 RST 了）时返回错误。
    pub async fn accepted(
        self: &Arc<Self>,
        stream: WgStream,
    ) -> io::Result<(WgStream, SocketAddr)> {
        let handle = stream.handle;
        std::future::poll_fn(|cx| {
            if self.is_dead() {
                return Poll::Ready(());
            }
            let mut inner = self.lock();
            let socket = inner.sockets.get_mut::<tcp::Socket>(handle);
            match socket.state() {
                tcp::State::Listen | tcp::State::SynReceived => {
                    socket.register_send_waker(cx.waker());
                    Poll::Pending
                }
                _ => Poll::Ready(()),
            }
        })
        .await;
        std::future::poll_fn(|cx| stream.poll_established(cx)).await?;
        let remote = self
            .lock()
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .remote_endpoint()
            .ok_or_else(|| io::Error::other("连接没有对端地址"))?;
        Ok((stream, SocketAddr::new(remote.addr.into(), remote.port)))
    }
}

/// 一个正在建的 socket，[`Stack::creating`] 里算着它：加进协议栈或者放弃时丢掉。
struct Creating<'a>(&'a std::sync::atomic::AtomicUsize);

impl Drop for Creating<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// 新连接的收发缓冲各多大：栈里已经有 `sockets` 个 socket（连着的、在监听的、在关的都占着缓冲）。
/// 少于 [`FULL_SIZE_SOCKETS`] 个时给 `max`，之后 socket 数每翻一倍减半，不小于 [`MIN_BUFFER`]。
///
/// 缓冲就是窗口，单条连接的吞吐不超过 窗口 / RTT，可 smoltcp 的缓冲建好就不能再变：给大了，并发多时内存跟着连接数涨
/// （下载过的连接整个接收环都会被写到）；给小了，单条连接在真实链路上很慢。按建连时的连接数定，同时只有几条连接时
/// 每条都有大窗口，并发多时所有连接的缓冲加起来比每条都给 [`MIN_BUFFER`] 时多不了多少
/// （`max` 是 1 MiB 时每个栈每个方向多约 10 MiB，见 docs/design/endpoint.md 第 5 节）。
fn buffer_size(sockets: usize, max: usize) -> usize {
    let halvings = match sockets / FULL_SIZE_SOCKETS {
        0 => 0,
        n => n.ilog2() + 1,
    };
    max.checked_shr(halvings).unwrap_or(0).max(MIN_BUFFER)
}

/// 一个 TCP socket：收发缓冲各 `buffer`，不攒小包（代理的流要的是延迟），有超时和保活。
/// 拥塞控制用 CUBIC：外层 UDP 不管拥塞，不限住在途量的话，窗口多大就一次灌多少进隧道。
fn new_socket(buffer: usize) -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; buffer]),
        tcp::SocketBuffer::new(vec![0; buffer]),
    );
    socket.set_congestion_control(tcp::CongestionControl::Cubic);
    socket.set_nagle_enabled(false);
    socket.set_ack_delay(Some(smoltcp::time::Duration::from_millis(1)));
    socket.set_timeout(Some(smoltcp::time::Duration::from_secs(
        SOCKET_TIMEOUT.as_secs(),
    )));
    socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(
        KEEPALIVE.as_secs(),
    )));
    socket
}

/// 驱动退出时（正常返回或者被取消）：标成停止，删掉在关的连接，中止还开着的（唤醒等它们的读写），还回所有端口。
struct DriverGuard {
    stack: Arc<Stack>,
    wg: Weak<WireGuard>,
}

impl Drop for DriverGuard {
    fn drop(&mut self) {
        self.stack
            .dead
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let mut inner = self.stack.lock();
        let Inner {
            sockets, closing, ..
        } = &mut *inner;
        // 在关的连接没有 WgStream 了，以后也没有驱动来推：直接删掉，缓冲马上还。
        // 栈本身可能还被拿着一阵（还没退出的连接），不能等它整个释放
        for (handle, _) in closing.drain() {
            sockets.remove(handle);
        }
        // 还开着的中止，等它们的读写醒来报错；WgStream 丢掉时删掉
        let handles: Vec<SocketHandle> = sockets.iter().map(|(h, _)| h).collect();
        for handle in handles {
            sockets.get_mut::<tcp::Socket>(handle).abort();
        }
        let mut ports: Vec<u16> = inner.ports.drain().map(|(_, p)| p).collect();
        ports.extend(inner.evicted.drain(..).map(|(_, port)| port));
        ports.extend(inner.listen_ports.drain());
        drop(inner);
        if let Some(wg) = self.wg.upgrade() {
            for port in ports {
                wg.close_tcp(port, &self.stack.tx);
            }
        }
    }
}

/// 驱动任务：推接口，把要发的包加密发出去，清掉关完的连接。
async fn drive(guard: DriverGuard, mut rx: mpsc::Receiver<(u64, u16, Vec<u8>)>) {
    let (stack, wg) = (guard.stack.clone(), guard.wg.clone());
    // 隧道交回来的一批包；推完接口后要发的包（和设备的发送队列轮换）
    let mut received = Vec::with_capacity(BATCH);
    let mut out = Outbox::default();
    // 一直用这一个计时器，每轮改时间；不用醒的时候不等它
    let sleep = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(sleep);
    loop {
        #[cfg(test)]
        stack
            .polls
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (wake_at, released) = {
            let mut inner = stack.lock();
            let now = since(stack.epoch);
            let Inner {
                iface,
                sockets,
                device,
                ports,
                closing,
                evicted,
                ..
            } = &mut *inner;
            for (_, _, packet) in received.drain(..) {
                if device.rx.len() < QUEUE {
                    device.rx.push_back(packet);
                }
            }
            iface.poll(now, device, sockets);
            // 关完了的删掉；关太久的 RST（下一次推的时候发出去，发出去了再删掉）
            let deadline = Instant::now();
            let mut released = Vec::new();
            closing.retain(|&handle, c| {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                // abort 之后 smoltcp 发出 RST 才忘掉对端；发送队列满了这一轮没发出去的，留到下一轮
                let rst_pending =
                    socket.state() == tcp::State::Closed && socket.remote_endpoint().is_some();
                let done = matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait);
                if done && !(rst_pending && deadline < c.until + RST_WAIT) {
                    sockets.remove(handle);
                    if let Some(port) = ports.remove(&handle) {
                        released.push(port);
                    }
                    return false;
                }
                if deadline >= c.until {
                    socket.abort();
                }
                true
            });
            // 被挤掉的连接的端口到时候还
            while let Some(&(at, port)) = evicted.front()
                && at <= deadline
            {
                evicted.pop_front();
                released.push(port);
            }
            // 上一轮发完清空的换进去，这一轮要发的换出来
            std::mem::swap(&mut device.tx, &mut out);
            // 下一次什么时候推：smoltcp 要的时间（重传、确认、保活……），在关的连接的期限（到了 RST，
            // RST 一直发不出去的再等 RST_WAIT），被挤掉的连接还端口的时间。都没有（栈里没有要计时的 socket）就不定时醒
            let smoltcp = iface.poll_at(now, sockets).map(|at| {
                stack.epoch + Duration::from_micros(u64::try_from(at.total_micros()).unwrap_or(0))
            });
            let closing = closing
                .values()
                .map(|c| {
                    if deadline < c.until {
                        c.until
                    } else {
                        c.until + RST_WAIT
                    }
                })
                .min();
            let evicted = evicted.front().map(|&(at, _)| at);
            (
                smoltcp.into_iter().chain(closing).chain(evicted).min(),
                released,
            )
        };
        let Some(wg) = wg.upgrade() else {
            return;
        };
        for port in released {
            wg.close_tcp(port, &stack.tx);
        }
        for packet in out.packets() {
            if let Err(e) = stack.run.send_ip(packet) {
                tracing::trace!("WireGuard 的 TCP 包发不出去: {e}");
            }
        }
        out.clear();
        drop(wg);
        if let Some(at) = wake_at {
            sleep.as_mut().reset(at);
        }
        tokio::select! {
            n = rx.recv_many(&mut received, BATCH) => if n == 0 { return },
            () = stack.wake.notified() => {}
            () = &mut sleep, if wake_at.is_some() => {}
        }
    }
}

/// 隧道里的一条 TCP 连接。
pub struct WgStream {
    stack: Arc<Stack>,
    handle: SocketHandle,
    /// 见过对方的 FIN（区分正常 EOF 和被重置）。
    fin_seen: bool,
    /// 关闭时发 RST 而不是 FIN（[`WgStream::reset`]）。
    reset: bool,
}

impl WgStream {
    /// 发送缓冲里还没被对端确认的字节数。
    pub fn unsent(&self) -> usize {
        let inner = self.stack.lock();
        if self.stack.is_dead() {
            return 0;
        }
        inner.sockets.get::<tcp::Socket>(self.handle).send_queue()
    }

    /// 发 RST 关闭（系统 TCP 的零 linger 关闭）：对端看到连接被重置，不是正常结束。
    pub fn reset(mut self) {
        self.reset = true;
    }

    fn poll_established(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.stack.is_dead() {
            return Poll::Ready(Err(aborted()));
        }
        let mut inner = self.stack.lock();
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        match socket.state() {
            // 连上后对端马上关了写方向（数据 + FIN）也算连上：缓冲里的数据还要读
            tcp::State::Established | tcp::State::CloseWait => Poll::Ready(Ok(())),
            tcp::State::Closed | tcp::State::TimeWait | tcp::State::Closing => Poll::Ready(Err(
                io::Error::new(io::ErrorKind::ConnectionRefused, "隧道里的连接被拒绝"),
            )),
            _ => {
                socket.register_send_waker(cx.waker());
                Poll::Pending
            }
        }
    }
}

impl AsyncRead for WgStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stack.is_dead() {
            return Poll::Ready(Err(aborted()));
        }
        let mut inner = this.stack.lock();
        let socket = inner.sockets.get_mut::<tcp::Socket>(this.handle);
        if matches!(
            socket.state(),
            tcp::State::CloseWait
                | tcp::State::LastAck
                | tcp::State::Closing
                | tcp::State::TimeWait
        ) {
            this.fin_seen = true;
        }
        if socket.can_recv() {
            // 读之前窗口已经不到一半：读完窗口可能翻倍，smoltcp 这时要发窗口更新（对端可能正停着等它），
            // 让驱动推一次。窗口还大的时候不用：确认里本来就带着窗口，推一次只是白白把所有连接过一遍
            let window_was_small = socket.recv_queue() * 2 > socket.recv_capacity();
            let n = socket
                .recv_slice(buf.initialize_unfilled())
                .map_err(|e| io::Error::other(e.to_string()))?;
            buf.advance(n);
            drop(inner);
            if window_was_small {
                this.stack.wake.notify_one();
            }
            return Poll::Ready(Ok(()));
        }
        if !socket.may_recv() {
            // 对方关了写方向：EOF；没见过对方的 FIN 就没了的是被重置了（截断的响应不能当正常结束）
            if socket.state() == tcp::State::Closed && !this.fin_seen {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "隧道里的连接被重置",
                )));
            }
            return Poll::Ready(Ok(()));
        }
        socket.register_recv_waker(cx.waker());
        Poll::Pending
    }
}

impl AsyncWrite for WgStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.stack.is_dead() {
            return Poll::Ready(Err(aborted()));
        }
        let mut inner = this.stack.lock();
        let socket = inner.sockets.get_mut::<tcp::Socket>(this.handle);
        if !socket.may_send() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "隧道里的连接已经关了",
            )));
        }
        if socket.can_send() {
            let n = socket
                .send_slice(data)
                .map_err(|e| io::Error::other(e.to_string()))?;
            drop(inner);
            this.stack.wake.notify_one();
            return Poll::Ready(Ok(n));
        }
        socket.register_send_waker(cx.waker());
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.stack.is_dead() {
            return Poll::Ready(Err(aborted()));
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.stack.is_dead() {
            return Poll::Ready(Err(aborted()));
        }
        let mut inner = this.stack.lock();
        let socket = inner.sockets.get_mut::<tcp::Socket>(this.handle);
        // 对方的 FIN 已经到了、还没读到：记下来。关了之后对方一确认就是 Closed，读的时候分不出是不是被重置
        if socket.state() == tcp::State::CloseWait {
            this.fin_seen = true;
        }
        socket.close();
        drop(inner);
        this.stack.wake.notify_one();
        Poll::Ready(Ok(()))
    }
}

impl Drop for WgStream {
    fn drop(&mut self) {
        let mut inner = self.stack.lock();
        // 栈停了：没有驱动来清，直接删（端口守卫已经还了），不留着缓冲
        if self.stack.is_dead() {
            inner.sockets.remove(self.handle);
            inner.closing.remove(&self.handle);
            return;
        }
        let socket = inner.sockets.get_mut::<tcp::Socket>(self.handle);
        let until = if self.reset {
            // 驱动下一次发出 RST、清掉
            socket.abort();
            Instant::now()
        } else {
            socket.close();
            Instant::now() + CLOSE_WAIT
        };
        inner.start_closing(self.handle, until, self.stack.max_closing);
        drop(inner);
        self.stack.wake.notify_one();
    }
}

impl Device for Queues {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(
        &mut self,
        _timestamp: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((Rx(packet), Tx(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        (self.tx.len() < QUEUE).then_some(Tx(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct Rx(Vec<u8>);

impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

struct Tx<'a>(&'a mut Outbox);

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.0.push(len, f)
    }
}

/// 协议栈的时间：从 `epoch` 起过了多久。
fn since(epoch: Instant) -> smoltcp::time::Instant {
    let elapsed = epoch.elapsed();
    smoltcp::time::Instant::from_micros(i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX))
}

fn aborted() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "WireGuard 停了（换网或者停止）",
    )
}

#[cfg(test)]
mod tests;
