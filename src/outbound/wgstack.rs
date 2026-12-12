//! WireGuard 上的用户态 TCP（docs/design/endpoint.md B1b）：socks、direct 入站这类字节流来源、经它的 TCP DNS、
//! 健康检查要在隧道里建 TCP 连接，内核得自己当 TCP 的一端。TUN 的 TCP 不走这里（包级直通，inbound/tun/through.rs）。
//!
//! 每个运行中的端点一个 smoltcp 接口（只有 TCP），第一次用时才建：
//! - 设备是两个队列：隧道交回来的内层包进收包队列，smoltcp 要发的包出发送队列、由驱动任务加密发出去。
//! - 驱动任务在有包进来、有连接读写、到了 smoltcp 要的时间时推一次接口。
//! - 每条连接一个 smoltcp socket，收发缓冲各 [`BUFFER`]（受限环境下的连接数由 `tcp-connections` 管）。
//!   对外是 [`WgStream`]（`AsyncRead` + `AsyncWrite`），读写时唤醒驱动。
//! - 连接 drop 时正常关闭（FIN），[`CLOSE_WAIT`] 内没关完就 RST，关完了删掉 socket、还回端口。
//!   [`WgStream::reset`] 直接 RST。RST 发出去了才删（发送队列满时最多再等 [`RST_WAIT`]）。
//!
//! 端点停止（换网、内核停止）时驱动任务被取消、接口丢掉，还开着的连接读写报错。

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

use super::wireguard::{TcpReturn, WireGuard};

/// 每条连接的收发缓冲各多大。
const BUFFER: usize = 32 * 1024;
/// 连接 drop 后最多等多久正常关完，过了就 RST。
const CLOSE_WAIT: Duration = Duration::from_secs(30);
/// 收发队列最多几个包（满了丢，TCP 会重传）。
const QUEUE: usize = 512;
/// 驱动最多隔多久推一次（smoltcp 没说要更早时）。
const MAX_DELAY: Duration = Duration::from_secs(1);
/// 发出去的数据多久没被确认就放弃这条连接（对端没了、隧道断了）。
const SOCKET_TIMEOUT: Duration = Duration::from_secs(120);
/// 空闲多久发一次 TCP 保活（配合上面的超时发现对端没了）。
const KEEPALIVE: Duration = Duration::from_secs(60);
/// 在关闭的连接最多几条，满了 RST 最早的。
const MAX_CLOSING: usize = 256;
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
    /// 协议栈的时间从这里起算（单调时钟）。smoltcp 自己的 `Instant::now()` 读系统墙上时间，
    /// 系统时间一调，重传、超时、保活的计时全乱。
    epoch: Instant,
}

struct Inner {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: Queues,
    /// socket → 端点分的本地端口。
    ports: HashMap<SocketHandle, u16>,
    /// 已经 drop、在关闭的连接，和最多等到什么时候。
    closing: HashMap<SocketHandle, Instant>,
    /// 交给协议栈监听过的端口（驱动退出时还回去）。
    listen_ports: std::collections::HashSet<u16>,
}

/// smoltcp 的设备：两个队列。
struct Queues {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
}

impl Stack {
    /// 建一个接口（本端地址是端点的地址），起驱动任务，返回它和驱动任务。
    pub fn start(wg: &Arc<WireGuard>) -> (Arc<Stack>, JoinHandle<()>) {
        let mut device = Queues {
            rx: VecDeque::new(),
            tx: Vec::new(),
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
                listen_ports: Default::default(),
            }),
            dead: std::sync::atomic::AtomicBool::new(false),
            wake: Notify::new(),
            tx,
            epoch,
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
        let handle = {
            let mut inner = self.lock();
            // 停止和加 socket 在同一把锁下判断：驱动的守卫已经清过了的话，这个端口和 socket 没人管
            if self.is_dead() {
                drop(inner);
                wg.close_tcp(port, &self.tx);
                return Err(aborted());
            }
            let mut socket = new_socket();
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
    /// 在 `local:port` 上开一个监听的 socket（对端主动连过来，wgaccept.rs）。同一个端口可以有多个在监听的。
    /// 返回的 `WgStream` 拿着这个监听的 socket：没连上就被丢掉（任务取消）时跟着关掉，不留在协议栈里。
    pub fn listen(
        self: &Arc<Self>,
        wg: &WireGuard,
        local: IpAddr,
        port: u16,
    ) -> io::Result<WgStream> {
        let mut socket = new_socket();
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

/// 一个 TCP socket：收发缓冲各 [`BUFFER`]，不攒小包（代理的流要的是延迟），有超时和保活。
/// 拥塞控制用 CUBIC：外层 UDP 不管拥塞，不限住在途量的话，窗口多大就一次灌多少进隧道。
fn new_socket() -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; BUFFER]),
        tcp::SocketBuffer::new(vec![0; BUFFER]),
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

/// 驱动退出时（正常返回或者被取消）：标成停止、中止所有连接（唤醒等它们的读写）、还回所有端口。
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
        let handles: Vec<SocketHandle> = inner.sockets.iter().map(|(h, _)| h).collect();
        for handle in handles {
            inner.sockets.get_mut::<tcp::Socket>(handle).abort();
        }
        let mut ports: Vec<u16> = inner.ports.drain().map(|(_, p)| p).collect();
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
    loop {
        let (out, delay, released) = {
            let mut inner = stack.lock();
            let now = since(stack.epoch);
            let Inner {
                iface,
                sockets,
                device,
                ports,
                closing,
                ..
            } = &mut *inner;
            iface.poll(now, device, sockets);
            // 关完了的删掉；关太久的 RST（下一次推的时候发出去，发出去了再删掉）
            let deadline = Instant::now();
            let mut released = Vec::new();
            closing.retain(|&handle, until| {
                let socket = sockets.get_mut::<tcp::Socket>(handle);
                // abort 之后 smoltcp 发出 RST 才忘掉对端；发送队列满了这一轮没发出去的，留到下一轮
                let rst_pending =
                    socket.state() == tcp::State::Closed && socket.remote_endpoint().is_some();
                let done = matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait);
                if done && !(rst_pending && deadline < *until + RST_WAIT) {
                    sockets.remove(handle);
                    if let Some(port) = ports.remove(&handle) {
                        released.push(port);
                    }
                    return false;
                }
                if deadline >= *until {
                    socket.abort();
                }
                true
            });
            let out = std::mem::take(&mut device.tx);
            let delay = iface
                .poll_delay(now, sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(MAX_DELAY)
                .min(MAX_DELAY);
            (out, delay, released)
        };
        let Some(wg) = wg.upgrade() else {
            return;
        };
        for port in released {
            wg.close_tcp(port, &stack.tx);
        }
        for packet in &out {
            if let Err(e) = wg.send_ip(packet) {
                tracing::trace!("WireGuard 的 TCP 包发不出去: {e}");
            }
        }
        drop(wg);
        tokio::select! {
            packet = rx.recv() => {
                let Some((_, _, packet)) = packet else { return };
                let mut inner = stack.lock();
                if inner.device.rx.len() < QUEUE {
                    inner.device.rx.push_back(packet);
                }
            }
            () = stack.wake.notified() => {}
            () = tokio::time::sleep(delay) => {}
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
            let n = socket
                .recv_slice(buf.initialize_unfilled())
                .map_err(|e| io::Error::other(e.to_string()))?;
            buf.advance(n);
            drop(inner);
            // 腾出了接收窗口：让驱动发窗口更新
            this.stack.wake.notify_one();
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
        if self.reset {
            // 驱动下一次发出 RST、清掉
            inner.sockets.get_mut::<tcp::Socket>(self.handle).abort();
            inner.closing.insert(self.handle, Instant::now());
            drop(inner);
            self.stack.wake.notify_one();
            return;
        }
        inner.sockets.get_mut::<tcp::Socket>(self.handle).close();
        // 在关闭的太多了：RST 最早的（驱动下一次清掉）
        if inner.closing.len() >= MAX_CLOSING
            && let Some(oldest) = inner
                .closing
                .iter()
                .min_by_key(|(_, t)| **t)
                .map(|(h, _)| *h)
        {
            inner.sockets.get_mut::<tcp::Socket>(oldest).abort();
            inner.closing.insert(oldest, Instant::now());
        }
        inner
            .closing
            .insert(self.handle, Instant::now() + CLOSE_WAIT);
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

struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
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
mod tests {
    use std::net::Ipv4Addr;

    use etherparse::{PacketBuilder, TcpOptionElement};

    use super::*;
    use crate::inbound::tun::packet;

    const LOCAL: [u8; 4] = [10, 0, 0, 2];
    const REMOTE: [u8; 4] = [10, 0, 0, 1];
    const MSS: u16 = 1380;

    /// 一个接口上一条连出去的连接，测试自己当远端：不经过隧道，直接读写设备的两个队列。
    struct Remote {
        iface: Interface,
        sockets: SocketSet<'static>,
        device: Queues,
        handle: SocketHandle,
        now: smoltcp::time::Instant,
        /// 本端的端口。
        port: u16,
        /// 远端的下一个序号。
        seq: u32,
    }

    impl Remote {
        /// 连上：远端回 SYN-ACK，通告 65535 << 8（约 16 MiB）的窗口，远大于本端的发送缓冲。
        fn connect() -> Remote {
            let mut device = Queues {
                rx: VecDeque::new(),
                tx: Vec::new(),
                mtu: 1420,
            };
            let now = smoltcp::time::Instant::from_millis(0);
            let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut device, now);
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::new(IpAddress::from(Ipv4Addr::from(LOCAL)), 32));
            });
            let mut sockets = SocketSet::new(Vec::new());
            let mut socket = new_socket();
            socket
                .connect(
                    iface.context(),
                    IpEndpoint::new(IpAddress::from(Ipv4Addr::from(REMOTE)), 80),
                    IpListenEndpoint {
                        addr: Some(IpAddress::from(Ipv4Addr::from(LOCAL))),
                        port: 40000,
                    },
                )
                .unwrap();
            let handle = sockets.add(socket);
            let mut remote = Remote {
                iface,
                sockets,
                device,
                handle,
                now,
                port: 40000,
                seq: 7000,
            };
            let syn = remote.poll().pop().expect("SYN");
            let p = packet::parse(&syn).unwrap();
            assert!(p.is_pure_syn(&syn));
            let mut syn_ack = Vec::new();
            PacketBuilder::ipv4(REMOTE, LOCAL, 64)
                .tcp(80, remote.port, remote.seq, 65535)
                .syn()
                .ack(p.tcp_next_seq(&syn))
                .options(&[
                    TcpOptionElement::MaximumSegmentSize(MSS),
                    TcpOptionElement::WindowScale(8),
                ])
                .unwrap()
                .write(&mut syn_ack, &[])
                .unwrap();
            remote.seq += 1;
            remote.device.rx.push_back(syn_ack);
            remote.poll();
            assert_eq!(remote.socket().state(), tcp::State::Established);
            remote
        }

        fn socket(&mut self) -> &mut tcp::Socket<'static> {
            self.sockets.get_mut::<tcp::Socket>(self.handle)
        }

        /// 推一次接口，返回本端发出的包。
        fn poll(&mut self) -> Vec<Vec<u8>> {
            self.iface
                .poll(self.now, &mut self.device, &mut self.sockets);
            std::mem::take(&mut self.device.tx)
        }

        /// 远端确认到 `ack`。
        fn ack(&mut self, ack: u32) {
            let mut packet = Vec::new();
            PacketBuilder::ipv4(REMOTE, LOCAL, 64)
                .tcp(80, self.port, self.seq, 65535)
                .ack(ack)
                .write(&mut packet, &[])
                .unwrap();
            self.device.rx.push_back(packet);
        }
    }

    /// 发出的数据段：（起始序号，载荷长度）。
    fn segments(packets: &[Vec<u8>]) -> Vec<(u32, usize)> {
        packets
            .iter()
            .filter_map(|packet| {
                let p = packet::parse(packet)?;
                let len = p.tcp_payload_len(packet);
                (len > 0).then(|| (p.tcp_seq(packet), len))
            })
            .collect()
    }

    /// 拥塞控制限住在途量：对端通告的窗口很大、发送缓冲是满的，对端不确认时只发初始拥塞窗口那么多，
    /// 等到重传计时器之前不再多发；每确认一轮，下一轮最多翻倍（慢启动），不是一下子把缓冲全灌出去。
    #[test]
    fn congestion_window_bounds_flight() {
        let mut remote = Remote::connect();
        let data = vec![7u8; BUFFER];
        assert_eq!(remote.socket().send_slice(&data).unwrap(), BUFFER);
        let first = segments(&remote.poll());
        let flight: usize = first.iter().map(|s| s.1).sum();
        assert!(flight > 0, "要发出数据");
        assert!(
            flight <= 4 * usize::from(MSS),
            "对端不确认时在途 {flight} 字节，超过了初始拥塞窗口"
        );
        // 没到重传时间，也没有确认：不多发
        remote.now += smoltcp::time::Duration::from_millis(200);
        assert!(segments(&remote.poll()).is_empty(), "没有确认时不能再发");

        // 确认一轮发一轮：在途量随确认增长，但每轮最多翻倍
        let mut acked = first[0].0;
        let mut last = flight;
        for _ in 0..3 {
            acked = acked.wrapping_add(u32::try_from(last).unwrap());
            remote.ack(acked);
            let sent: usize = segments(&remote.poll()).iter().map(|s| s.1).sum();
            assert!(sent > 0, "确认后接着发");
            assert!(sent <= 2 * last, "慢启动每轮最多翻倍: {last} → {sent}");
            last = sent;
        }
        assert!(last < BUFFER / 2, "几轮之后还远没把缓冲灌完");
    }
}
