//! QUIC 连接下面的 UDP socket（quinn 的 `AsyncUdpSocket`），见 docs/design/hysteria2.md：
//! - 受保护的 socket（[`Dialer::udp`](crate::dial::Dialer::udp)，不被 TUN 吸回来），连接到服务器；
//!   或者经 detour 时下一跳的报文通道（[`dial::outer`]，docs/design/layers.md 第 8 节）；
//! - 端口跳跃：[`Socket::hop`] 换一个新的本地 socket、连到新的端口，旧的留着收一会儿在途的包。
//!   quinn 只看到一个不变的对端地址，换端口对它是透明的；
//! - Salamander 混淆：发出前混淆、收到后解开；
//! - Brutal 的 pacing：按 [`cc::Handle::pace`] 的速率放行（quinn 自己的 pacer 按窗口放行，Brutal 下会快一倍）。
//!   很小的包（纯 ACK 一类）不受限：上行限得很低、下行很快时，ACK 被卡住会拖慢下行。

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::{Interest, ReadBuf};
use tokio::net::UdpSocket;
use tokio::time::{Instant, Sleep};

use super::cc;
use crate::dial::{self, OuterRecv, OuterSend};
use crate::protocol::hysteria2::{SALT_LEN, Salamander};

/// 发 QUIC 包的一个外层：本机 socket（已经 connect 到服务器的某个端口），或者经 detour 的报文通道（发往 `peer`）。
pub enum Outer {
    Udp(UdpSocket),
    Channel {
        send: OuterSend,
        recv: OuterRecv,
        peer: SocketAddr,
    },
}

/// [`Outer`] 装进 [`Socket`] 以后的样子（两端可以分别加锁：发在 quinn 的各个任务里，收只在 endpoint 的驱动里）。
#[derive(Clone)]
enum Lower {
    Udp(Arc<UdpSocket>),
    Channel(Arc<Channel>),
}

struct Channel {
    send: Mutex<OuterSend>,
    recv: Mutex<OuterRecv>,
    /// 这个通道发往的服务器地址：收到的包来源要是它。
    peer: SocketAddr,
}

impl From<Outer> for Lower {
    fn from(outer: Outer) -> Self {
        match outer {
            Outer::Udp(socket) => Lower::Udp(Arc::new(socket)),
            Outer::Channel { send, recv, peer } => Lower::Channel(Arc::new(Channel {
                send: Mutex::new(send),
                recv: Mutex::new(recv),
                peer,
            })),
        }
    }
}

impl Lower {
    fn same(&self, other: &Lower) -> bool {
        match (self, other) {
            (Lower::Udp(a), Lower::Udp(b)) => Arc::ptr_eq(a, b),
            (Lower::Channel(a), Lower::Channel(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// pacing 一次最多放行多少：速率 × 2ms，至少 10 个包（和 quinn 的 pacer 一样的量级）。
const BURST_INTERVAL: Duration = Duration::from_millis(2);
const MIN_BURST_PACKETS: u64 = 10;
const BURST_PACKET: u64 = 1500;
/// 不超过这么大的包不受 pacing 限制（也不扣额度）：纯 ACK、PING 这类控制包。
/// 加密后的包分不出内容，按大小近似（数据包一般都大得多）。
const SMALL_PACKET: usize = 128;

pub struct Socket {
    /// quinn 看到的对端地址（第一次连上的那个），收到的包都说是它发来的。
    peer: SocketAddr,
    local: SocketAddr,
    /// 设上了"不分片"（DF）：quinn 只在这时探测路径 MTU，否则一直用 1200 字节的包。
    dont_fragment: bool,
    obfs: Option<Salamander>,
    cc: cc::Handle,
    state: Mutex<State>,
}

struct State {
    /// 现在发包用的外层（socket 已经 connect 到服务器的某个端口）。
    current: Lower,
    /// 上一次跳跃前的外层：还在途的回包从它收。
    previous: Option<Lower>,
    /// 收包的任务等在旧的 socket 上时，跳跃后要叫醒它去等新的。
    recv_waker: Option<Waker>,
    bucket: Bucket,
    /// 上一个包因为 pacing 没发出去时它要多少额度，quinn 等可写时按它算要等多久。
    blocked: Option<u64>,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socket")
            .field("peer", &self.peer)
            .field("obfs", &self.obfs.is_some())
            .finish_non_exhaustive()
    }
}

impl Socket {
    /// `peer` 是 quinn 看到的服务器地址（第一次连上的那个）。本机 socket 已经 connect 到它。
    /// 经 detour 时不设"不分片"：中间还有别的协议的包头，quinn 不探测路径 MTU，一直用 1200 字节的包。
    pub fn new(
        outer: Outer,
        peer: SocketAddr,
        obfs: Option<Salamander>,
        cc: cc::Handle,
    ) -> io::Result<Self> {
        let (local, dont_fragment) = match &outer {
            Outer::Udp(socket) => (
                socket.local_addr()?,
                set_dont_fragment(socket, peer.is_ipv6()),
            ),
            // quinn 按本地地址的地址族决定怎么写对端地址：和服务器同一族的通配地址
            Outer::Channel { .. } => {
                let any: std::net::IpAddr = if peer.is_ipv6() {
                    std::net::Ipv6Addr::UNSPECIFIED.into()
                } else {
                    std::net::Ipv4Addr::UNSPECIFIED.into()
                };
                (SocketAddr::new(any, 0), false)
            }
        };
        Ok(Socket {
            peer,
            local,
            dont_fragment,
            obfs,
            cc,
            state: Mutex::new(State {
                current: outer.into(),
                previous: None,
                recv_waker: None,
                bucket: Bucket::default(),
                blocked: None,
            }),
        })
    }

    /// 端口跳跃：之后从 `outer`（连到新的端口）发；上一个留着收包，再上一个关掉。
    pub fn hop(&self, outer: Outer) {
        if let Outer::Udp(socket) = &outer
            && self.dont_fragment
        {
            set_dont_fragment(socket, self.peer.is_ipv6());
        }
        let mut state = self.lock();
        let old = std::mem::replace(&mut state.current, outer.into());
        state.previous = Some(old);
        if let Some(waker) = state.recv_waker.take() {
            waker.wake();
        }
    }

    /// 现在的外层连到的服务器地址（测试用）。
    #[cfg(test)]
    pub fn target(&self) -> io::Result<SocketAddr> {
        match &self.state.lock().unwrap().current {
            Lower::Udp(socket) => socket.peer_addr(),
            Lower::Channel(channel) => Ok(channel.peer),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Socket {
    /// 从本机 socket 收一个包进 `buf`，返回长度。要丢掉的包（解不开的混淆包、ICMP 报的不可达）跳过接着收。
    fn recv_udp(
        &self,
        socket: &UdpSocket,
        cx: &mut Context,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            // Some(长度)：收到一个包；None：收到一个要丢掉的包
            let received = match &self.obfs {
                None => recv(socket, cx, buf).map_ok(Some),
                // 混淆的包比 QUIC 包多 8 字节的盐：先收进大的缓冲，解开后再放进 quinn 的
                Some(obfs) => dial::with_scratch(|scratch| {
                    let n = match recv(socket, cx, scratch) {
                        Poll::Ready(Ok(n)) => n,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    };
                    Poll::Ready(Ok(open(obfs, &mut scratch[..n], buf)))
                }),
            };
            return match received {
                Poll::Ready(Ok(Some(n))) => Poll::Ready(Ok(n)),
                Poll::Ready(Ok(None)) => continue,
                // 对方（或跳到的端口）不可达的 ICMP：connect 过的 UDP socket 会在收包时报出来，
                // 只说明之前某个包没送到，不是 socket 坏了
                Poll::Ready(Err(e))
                    if dial::udp_reset(&e) || e.kind() == io::ErrorKind::ConnectionRefused =>
                {
                    continue;
                }
                other => other.map_ok(|n| n.unwrap_or(0)),
            };
        }
    }

    /// 从 detour 的报文通道收一个包。来源不是这个通道发往的服务器的丢掉（同 socks5 中继经 detour 的核对）。
    /// 通道断了返回 `BrokenPipe`：现在的外层断了，quinn 的 endpoint 驱动随之结束，连接立刻报错。
    /// 暂时没有包一定返回 `Pending`（quinn 只忽略 `ConnectionReset`，别的错误都会结束驱动）。
    fn recv_channel(
        &self,
        channel: &Channel,
        cx: &mut Context,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut recv = channel.recv.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..dial::READ_BATCH {
            let received = dial::with_scratch(|scratch| {
                let (range, from) = match recv.poll_recv(cx, scratch) {
                    Poll::Ready(Ok(received)) => received,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                };
                if from != channel.peer {
                    tracing::trace!(
                        "丢掉 detour 通道上不是服务器 {} 发来的包（{from}）",
                        channel.peer
                    );
                    return Poll::Ready(Ok(None));
                }
                let packet = &mut scratch[range];
                Poll::Ready(Ok(match &self.obfs {
                    None => buf.get_mut(..packet.len()).map(|dst| {
                        dst.copy_from_slice(packet);
                        packet.len()
                    }),
                    Some(obfs) => open(obfs, packet, buf),
                }))
            });
            match received {
                Poll::Ready(Ok(Some(n))) => return Poll::Ready(Ok(n)),
                Poll::Ready(Ok(None)) => continue,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// 解开混淆的包，放进 quinn 的缓冲 `dst`，返回长度。太短、解不开、放不下的是 None（丢掉）。
fn open(obfs: &Salamander, packet: &mut [u8], dst: &mut [u8]) -> Option<usize> {
    let range = obfs.open(packet)?;
    let dst = dst.get_mut(..range.len())?;
    dst.copy_from_slice(&packet[range]);
    Some(dst.len())
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Poller {
            socket: self,
            sleep: None,
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let len = transmit.contents.len();
        let socket = {
            let mut state = self.lock();
            if len > SMALL_PACKET
                && !state
                    .bucket
                    .take(self.cc.pace(), len as u64, Instant::now())
            {
                state.blocked = Some(len as u64);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            state.blocked = None;
            state.current.clone()
        };
        let socket = match socket {
            Lower::Udp(socket) => socket,
            Lower::Channel(channel) => {
                // 经 detour：交给下一跳就算发出去了。预算不够、下一跳的队列满了都当作丢在路上（QUIC 自己会重传），
                // 不能回 WouldBlock：通道没有"可写"的通知，quinn 会一直等下去
                let mut send = channel.send.lock().unwrap_or_else(|e| e.into_inner());
                let sent = match &self.obfs {
                    None => send.send(transmit.contents, channel.peer),
                    Some(obfs) => SEAL.with_borrow_mut(|buf| {
                        obfs.seal(transmit.contents, buf);
                        send.send(buf, channel.peer)
                    }),
                };
                if let Err(e) = sent {
                    tracing::trace!("QUIC 的包经 detour 发不出去: {e}");
                }
                return Ok(());
            }
        };
        // 系统调用包在 try_io 里：它返回 WouldBlock 时 tokio 清掉可写状态，quinn 接着等 poll_writable 才会真的等
        let sent = match &self.obfs {
            None => socket.try_io(Interest::WRITABLE, || {
                socket2::SockRef::from(&*socket).send(transmit.contents)
            }),
            Some(obfs) => SEAL.with_borrow_mut(|buf| {
                obfs.seal(transmit.contents, buf);
                socket.try_io(Interest::WRITABLE, || {
                    socket2::SockRef::from(&*socket).send(buf)
                })
            }),
        };
        match sent {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // 没发出去：额度还回去
                if len > SMALL_PACKET {
                    self.lock().bucket.refund(len as u64);
                }
                Err(e)
            }
            // 别的错误（网络不可达、对方拒绝）当作发出去了丢在路上：QUIC 自己会重传、超时
            Err(e) => {
                tracing::trace!("QUIC 的 UDP 包发不出去: {e}");
                Ok(())
            }
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (current, previous) = {
            let mut state = self.lock();
            state.recv_waker = Some(cx.waker().clone());
            (state.current.clone(), state.previous.clone())
        };
        let buf = &mut bufs[0];
        for lower in std::iter::once(&current).chain(previous.as_ref()) {
            let is_current = lower.same(&current);
            let received = match lower {
                Lower::Udp(socket) => self.recv_udp(socket, cx, buf),
                Lower::Channel(channel) => self.recv_channel(channel, cx, buf),
            };
            match received {
                Poll::Ready(Ok(len)) => {
                    meta[0] = RecvMeta {
                        addr: self.peer,
                        len,
                        stride: len,
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                // 现在的外层坏了：连接跟着结束。按此刻的 current 核对（快照之后可能刚跳了端口，坏的已经是旧的）
                Poll::Ready(Err(e)) => {
                    let mut state = self.lock();
                    if is_current && state.current.same(lower) {
                        return Poll::Ready(Err(e));
                    }
                    // 旧的外层坏了不影响现在的：不再收它（还是它的话）
                    tracing::trace!("端口跳跃前的外层收包出错: {e}");
                    if state.previous.as_ref().is_some_and(|p| p.same(lower)) {
                        state.previous = None;
                    }
                }
                Poll::Pending => {}
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn may_fragment(&self) -> bool {
        !self.dont_fragment
    }
}

/// 收一个包进 `buf`，返回长度。
fn recv(socket: &UdpSocket, cx: &mut Context, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut read = ReadBuf::new(buf);
    match socket.poll_recv(cx, &mut read) {
        Poll::Ready(Ok(())) => Poll::Ready(Ok(read.filled().len())),
        Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        Poll::Pending => Poll::Pending,
    }
}

/// 给 socket 设上"不分片"（IPv4 的 DF、IPv6 不在本机分片），让 quinn 能探测路径 MTU。设不上返回 false。
fn set_dont_fragment(socket: &UdpSocket, v6: bool) -> bool {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let (level, name, value) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)
    } else {
        (libc::IPPROTO_IP, libc::IP_DONTFRAG, 1)
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (level, name, value) = if v6 {
        (
            libc::IPPROTO_IPV6,
            libc::IPV6_MTU_DISCOVER,
            libc::IPV6_PMTUDISC_PROBE,
        )
    } else {
        (
            libc::IPPROTO_IP,
            libc::IP_MTU_DISCOVER,
            libc::IP_PMTUDISC_PROBE,
        )
    };
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android"
    ))]
    {
        use std::os::fd::AsRawFd;
        let value: libc::c_int = value;
        // SAFETY: 有效的 fd，选项值是 c_int
        let r = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if r != 0 {
            tracing::debug!("UDP socket 设不上不分片: {}", io::Error::last_os_error());
        }
        r == 0
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        let _ = (socket, v6);
        false
    }
}

thread_local! {
    /// 混淆后的包：每个线程一块，发完就不用了（同 dial::with_scratch 的道理）。
    static SEAL: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// 混淆多占的字节（盐）。quinn 的 MTU 要扣掉它。
pub const OBFS_OVERHEAD: u16 = SALT_LEN as u16;

/// quinn 等 socket 可写时用的。
struct Poller {
    socket: Arc<Socket>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl fmt::Debug for Poller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Poller").finish_non_exhaustive()
    }
}

impl UdpPoller for Poller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let this = &mut *self;
        // 上一个包被 pacing 挡住了：先等额度够它
        let (wait, current) = {
            let mut state = this.socket.lock();
            let wait = match state.blocked {
                Some(need) => {
                    let now = Instant::now();
                    state
                        .bucket
                        .wait(this.socket.cc.pace(), need, now)
                        .map(|d| now + d)
                }
                None => None,
            };
            (wait, state.current.clone())
        };
        if let Some(at) = wait {
            let sleep = this
                .sleep
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
            sleep.as_mut().reset(at);
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
        }
        match current {
            Lower::Udp(socket) => socket.poll_send_ready(cx),
            // 报文通道不等待（满了就丢），没有可写的通知
            Lower::Channel(_) => Poll::Ready(Ok(())),
        }
    }
}

/// pacing 的令牌桶（字节，留着小数：频繁地取不会把零头丢掉）。速率是 0 时不限。
#[derive(Default)]
struct Bucket {
    tokens: f64,
    last: Option<Instant>,
}

impl Bucket {
    fn capacity(rate: u64) -> f64 {
        let burst = rate as f64 * BURST_INTERVAL.as_secs_f64();
        burst.max((MIN_BURST_PACKETS * BURST_PACKET) as f64)
    }

    fn refill(&mut self, rate: u64, now: Instant) {
        let cap = Self::capacity(rate);
        self.tokens = match self.last {
            None => cap,
            Some(last) => {
                let elapsed = now.saturating_duration_since(last).as_secs_f64();
                (self.tokens + rate as f64 * elapsed).min(cap)
            }
        };
        self.last = Some(now);
    }

    /// 有 `len` 字节的额度就扣掉，返回 true。
    fn take(&mut self, rate: u64, len: u64, now: Instant) -> bool {
        if rate == 0 {
            return true;
        }
        self.refill(rate, now);
        if self.tokens < len as f64 {
            return false;
        }
        self.tokens -= len as f64;
        true
    }

    fn refund(&mut self, len: u64) {
        self.tokens += len as f64;
    }

    /// 还要等多久才够 `need` 字节，不用等是 None。
    fn wait(&mut self, rate: u64, need: u64, now: Instant) -> Option<Duration> {
        if rate == 0 {
            return None;
        }
        self.refill(rate, now);
        let missing = need as f64 - self.tokens;
        (missing > 0.0).then(|| Duration::from_secs_f64(missing / rate as f64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_paces() {
        let mut b = Bucket::default();
        let t = Instant::now();
        // 不限速
        assert!(b.take(0, 1 << 30, t));
        assert_eq!(b.wait(0, 1500, t), None);
        // 1 MB/s：开始有一个突发（10 个包）的额度
        let rate = 1_000_000;
        let cap = Bucket::capacity(rate);
        assert_eq!(cap, 15000.0);
        let mut sent = 0;
        while b.take(rate, 1500, t) {
            sent += 1500;
        }
        assert_eq!(sent as f64, cap);
        let close =
            |d: Duration, us: u64| d.abs_diff(Duration::from_micros(us)) < Duration::from_micros(2);
        assert!(close(b.wait(rate, 1500, t).unwrap(), 1500));
        // 小的包要等得短
        assert!(close(b.wait(rate, 100, t).unwrap(), 100));
        // 过 1.5ms 刚好够一个包
        let later = t + Duration::from_micros(1500);
        assert!(b.take(rate, 1500, later));
        assert!(!b.take(rate, 1500, later));
        // 零头不丢：每 1µs 取一次，1501µs 后照样够一个包
        let mut now = later;
        for _ in 0..1000 {
            now += Duration::from_micros(1);
            assert!(!b.take(rate, 1500, now));
        }
        assert!(b.take(rate, 1500, later + Duration::from_micros(1501)));
        // 额度不超过突发上限
        let much_later = t + Duration::from_secs(10);
        assert_eq!(b.wait(rate, 1500, much_later), None);
        let mut sent = 0;
        while b.take(rate, 1500, much_later) {
            sent += 1500;
        }
        assert_eq!(sent as f64, cap);
    }

    #[tokio::test]
    async fn hop_and_obfs() {
        let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = server_a.local_addr().unwrap();
        let b = server_b.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(a).await.unwrap();
        let socket = Arc::new(
            Socket::new(
                Outer::Udp(client),
                a,
                Some(Salamander::new(b"pass")),
                cc::Handle::default(),
            )
            .unwrap(),
        );
        // 同 quinn：先等可写再发（刚建的 socket 在 tokio 里还没有可写状态）
        let mut poller = socket.clone().create_io_poller();
        let mut send = async |data: &[u8]| {
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx))
                .await
                .unwrap();
            socket
                .try_send(&Transmit {
                    destination: a,
                    ecn: None,
                    contents: data,
                    segment_size: None,
                    src_ip: None,
                })
                .unwrap()
        };
        send(b"hello").await;
        let mut buf = [0u8; 64];
        let (n, from) = server_a.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 5 + SALT_LEN);
        let obfs = Salamander::new(b"pass");
        let r = obfs.open(&mut buf[..n]).unwrap();
        assert_eq!(&buf[r], b"hello");

        // 跳到 b：之后从新的 socket 发往 b；a 回给旧 socket 的包照样收到
        let next = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        next.connect(b).await.unwrap();
        socket.hop(Outer::Udp(next));
        assert_eq!(socket.target().unwrap(), b);
        send(b"world").await;
        let (n, _) = server_b.recv_from(&mut buf).await.unwrap();
        let r = obfs.open(&mut buf[..n]).unwrap();
        assert_eq!(&buf[r], b"world");

        let mut sealed = Vec::new();
        obfs.seal(b"late", &mut sealed);
        server_a.send_to(&sealed, from).await.unwrap();
        let mut rbuf = [0u8; 64];
        let mut meta = [RecvMeta::default()];
        let n = std::future::poll_fn(|cx| {
            let mut bufs = [IoSliceMut::new(&mut rbuf)];
            socket.poll_recv(cx, &mut bufs, &mut meta)
        })
        .await
        .unwrap();
        assert_eq!(n, 1);
        assert_eq!(meta[0].addr, a);
        assert_eq!(&rbuf[..meta[0].len], b"late");
    }
}
