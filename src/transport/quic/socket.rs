//! QUIC 连接下面的 UDP 收发，由连接的驱动（[`super::driver`]）独占，见 docs/design/hysteria2.md：
//! - 外层是受保护的 socket（[`Dialer::udp`](crate::dial::Dialer::udp)，不被 TUN 吸回来，已经 connect 到服务器），
//!   或者经 detour 时下一跳的报文通道（[`dial::outer`]，docs/design/layers.md 第 8 节）；
//! - 端口跳跃：[`Sockets::hop`] 换上连到新端口的外层，旧的留着收在途的包。两个都有包时轮流收，旧的不会被新的饿死。
//!   quinn-proto 只看到一个不变的对端地址，换端口对它是透明的；
//! - Salamander 混淆：发出前混淆、收到后原地解开；
//! - 错误分两种：已经 connect 的 socket 收到 ICMP 报错（对方端口不可达、主机或网络不可达）只说明之前某个包没送到，
//!   当作丢了一个包；socket 本身失效、detour 的通道断了才是外层坏了（[`Sockets::poll_recv`] 返回错误）。
//!
//! 现在每次收发一个包（iOS 只能这样）。批量收发（Linux 的 GSO/GRO、macOS 的 sendmsg_x）以后加在这一层：
//! 驱动一轮里收一批、发一批，接口不用变。

use std::io;
use std::net::SocketAddr;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, BytesMut};
use tokio::net::UdpSocket;
use tokio::time::Instant;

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

/// 混淆多占的字节（盐）。QUIC 的 MTU 要扣掉它。
pub const OBFS_OVERHEAD: u16 = SALT_LEN as u16;

/// 收包缓冲多大：对方的 QUIC 包不超过我们在传输参数里给的 1472 字节（`max_udp_payload_size` 的默认值），
/// 混淆时再加盐。每个包一块，直接交给 quinn-proto（流的数据就是这块缓冲的切片，不再复制）；
/// 取 1536 是分配器本来就会给的大小，大小和实际收到的包差不多，quinn-proto 按包长记的内存不会差太多。
const RECV_BUFFER: usize = 1536;

/// 一个外层一次最多连着处理多少个要丢掉的包（ICMP 报错、解不开的混淆包、来源不对的包），满了先让出。
const MAX_DISCARDS: usize = 16;

/// 驱动独占的收发：现在的外层和跳端口前的外层。
pub struct Sockets {
    /// quinn-proto 看到的对端地址（第一次连上的那个），收到的包都说是它发来的。
    peer: SocketAddr,
    /// 本机 socket 设上了"不分片"：quinn-proto 只在这时探测路径 MTU，否则一直用 1200 字节的包。
    dont_fragment: bool,
    obfs: Option<Salamander>,
    current: Lower,
    /// 上一次跳端口前的外层：还在途的回包从它收。
    previous: Option<Lower>,
    /// 下一个包先从旧的外层收（两个都有包时轮流）。
    previous_first: bool,
    /// 收包缓冲：上一次没用上的留着下次用。
    spare: Option<BytesMut>,
    /// 混淆后的包（发送用）。
    sealed: Vec<u8>,
}

enum Lower {
    Udp(UdpSocket),
    Channel {
        send: OuterSend,
        recv: OuterRecv,
        /// 这个通道发往的服务器地址：收到的包来源要是它。
        peer: SocketAddr,
    },
}

impl From<Outer> for Lower {
    fn from(outer: Outer) -> Self {
        match outer {
            Outer::Udp(socket) => Lower::Udp(socket),
            Outer::Channel { send, recv, peer } => Lower::Channel { send, recv, peer },
        }
    }
}

/// 一个外层这次收包的结果。
enum Received {
    Packet(BytesMut),
    /// 没有包了（已经登记了可读的唤醒）。
    Empty,
    /// 连着丢了很多包，先让出（调用方要自己安排下一轮）。
    Busy,
}

impl Sockets {
    /// `peer` 是 quinn-proto 看到的服务器地址（第一次连上的那个）。本机 socket 已经 connect 到它。
    /// 经 detour 时不设"不分片"：中间还有别的协议的包头，不探测路径 MTU，一直用 1200 字节的包。
    pub fn new(outer: Outer, peer: SocketAddr, obfs: Option<Salamander>) -> Self {
        let dont_fragment = match &outer {
            Outer::Udp(socket) => set_dont_fragment(socket, peer.is_ipv6()),
            Outer::Channel { .. } => false,
        };
        Sockets {
            peer,
            dont_fragment,
            obfs,
            current: outer.into(),
            previous: None,
            previous_first: false,
            spare: None,
            sealed: Vec::new(),
        }
    }

    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// 能探测路径 MTU（包不会被分片）。
    pub fn dont_fragment(&self) -> bool {
        self.dont_fragment
    }

    /// 端口跳跃：之后从 `outer`（连到新的端口）发；上一个留着收包，再上一个关掉。
    /// 还没发出去的包（驱动手里的）之后从新的外层发，不会发两次。
    pub fn hop(&mut self, outer: Outer) {
        if let Outer::Udp(socket) = &outer
            && self.dont_fragment
        {
            set_dont_fragment(socket, self.peer.is_ipv6());
        }
        let old = std::mem::replace(&mut self.current, outer.into());
        self.previous = Some(old);
        self.previous_first = true;
    }

    /// 现在的外层连到的服务器地址（测试用）。
    #[cfg(test)]
    pub fn target(&self) -> io::Result<SocketAddr> {
        match &self.current {
            Lower::Udp(socket) => socket.peer_addr(),
            Lower::Channel { peer, .. } => Ok(*peer),
        }
    }

    /// 一次最多发几个包（交给 `poll_transmit`，同样大小的几段一起发）。现在每次一个；
    /// 以后 Linux 的 GSO、macOS 的 sendmsg_x 在这里报更大的数，驱动和 [`poll_send`](Self::poll_send) 的调用方式不变。
    pub fn max_segments(&self) -> usize {
        1
    }

    /// 收一个数据报（已经解开混淆）和它里面每个包的长度（批量收的时候是几个同样大小的包，现在总是一个）。
    /// 两个外层都有包时轮流收。都没有包时返回 `Pending`，两个都登记了可读的唤醒；
    /// 连着丢了很多包时也返回 `Pending`，但已经安排了马上再来。
    /// 现在的外层坏了返回错误（连接跟着结束）；旧的坏了只是不再收它。
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<(BytesMut, usize)>> {
        let mut busy = false;
        for previous in [self.previous_first, !self.previous_first] {
            if previous && self.previous.is_none() {
                continue;
            }
            match self.recv_from(cx, previous) {
                Ok(Received::Packet(packet)) => {
                    // 下一个包先看另一个外层
                    self.previous_first = !previous && self.previous.is_some();
                    let stride = packet.len().max(1);
                    return Poll::Ready(Ok((packet, stride)));
                }
                Ok(Received::Empty) => {}
                Ok(Received::Busy) => busy = true,
                Err(e) if previous => {
                    tracing::trace!("端口跳跃前的外层收包出错，不再收它: {e}");
                    self.previous = None;
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        if busy {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn recv_from(&mut self, cx: &mut Context<'_>, previous: bool) -> io::Result<Received> {
        let lower = if previous {
            self.previous.as_mut().expect("调用方看过")
        } else {
            &mut self.current
        };
        let obfs = self.obfs.as_ref();
        for _ in 0..MAX_DISCARDS {
            let packet = match lower {
                Lower::Udp(socket) => {
                    let buf = self
                        .spare
                        .get_or_insert_with(|| BytesMut::with_capacity(RECV_BUFFER));
                    match recv_udp(socket, cx, buf)? {
                        Some(()) => self.spare.take().expect("刚收进去"),
                        None => return Ok(Received::Empty),
                    }
                }
                Lower::Channel { recv, peer, .. } => match recv_channel(recv, *peer, cx)? {
                    Some(Some(packet)) => packet,
                    Some(None) => continue,
                    None => return Ok(Received::Empty),
                },
            };
            match open(obfs, packet) {
                Some(packet) => return Ok(Received::Packet(packet)),
                None => continue,
            }
        }
        Ok(Received::Busy)
    }

    /// 发一个包（混淆在这里做）。发出去了，或者当作丢在路上了（单个包的错误：QUIC 自己会重传），返回 `Ready`；
    /// socket 的发送缓冲满了返回 `Pending`（已经登记了可写的唤醒），包还在调用方手里，之后重发同一个。
    /// detour 的通道没有"可写"的通知，交给下一跳就算发出去了（下一跳的队列满了、预算不够都当作丢了）。
    pub fn poll_send(&mut self, cx: &mut Context<'_>, packet: &[u8]) -> Poll<()> {
        match &mut self.current {
            Lower::Udp(socket) => loop {
                match socket.poll_send_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    // 只在运行时要关时才会出错：这个包就丢了
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Ready(Ok(())) => {}
                }
                let data = seal(self.obfs.as_ref(), packet, &mut self.sealed);
                match socket.try_send(data) {
                    Ok(_) => return Poll::Ready(()),
                    // tokio 清掉了可写状态，再等一次（真的不可写时会登记唤醒）
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    // 别的错误（网络不可达、对方拒绝、包太大）当作发出去了丢在路上
                    Err(e) => {
                        tracing::trace!("QUIC 的 UDP 包发不出去: {e}");
                        return Poll::Ready(());
                    }
                }
            },
            Lower::Channel { send, peer, .. } => {
                let data = seal(self.obfs.as_ref(), packet, &mut self.sealed);
                if let Err(e) = send.send(data, *peer) {
                    tracing::trace!("QUIC 的包经 detour 发不出去: {e}");
                }
                Poll::Ready(())
            }
        }
    }

    /// 立刻发一个包，发不出去就算了（quinn-proto 的无状态应答一类：不值得排队）。
    pub fn send_now(&mut self, packet: &[u8]) {
        let data = seal(self.obfs.as_ref(), packet, &mut self.sealed);
        let sent = match &mut self.current {
            Lower::Udp(socket) => dial::udp_send_now(socket, data, None),
            Lower::Channel { send, peer, .. } => send.send(data, *peer),
        };
        if let Err(e) = sent {
            tracing::trace!("QUIC 的应答包发不出去: {e}");
        }
    }
}

/// 混淆（没开混淆时原样返回）。
fn seal<'a>(obfs: Option<&Salamander>, packet: &'a [u8], out: &'a mut Vec<u8>) -> &'a [u8] {
    match obfs {
        None => packet,
        Some(obfs) => {
            obfs.seal(packet, out);
            out
        }
    }
}

/// 原地解开混淆（去掉盐）。太短的包返回 None（丢掉）。
fn open(obfs: Option<&Salamander>, mut packet: BytesMut) -> Option<BytesMut> {
    let Some(obfs) = obfs else {
        return Some(packet);
    };
    let range = obfs.open(&mut packet)?;
    packet.truncate(range.end);
    // 只挪起点，不分配（split_to 会把缓冲转成共享的，多一次分配）
    packet.advance(range.start);
    Some(packet)
}

/// 从本机 socket 收一个包进 `buf`（空的，有容量）：`Some(())` 收到了，`None` 没有包了（已经登记了唤醒）。
/// ICMP 报错（之前某个包没送到）当作没收到、接着收；socket 本身坏了返回错误。
fn recv_udp(
    socket: &UdpSocket,
    cx: &mut Context<'_>,
    buf: &mut BytesMut,
) -> io::Result<Option<()>> {
    for _ in 0..MAX_DISCARDS {
        match socket.poll_recv_ready(cx) {
            Poll::Pending => return Ok(None),
            Poll::Ready(Err(e)) => return Err(e),
            Poll::Ready(Ok(())) => {}
        }
        match socket.try_recv_buf(buf) {
            Ok(_) => return Ok(Some(())),
            // tokio 清掉了可读状态：回去登记唤醒
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if transient(&e) => {
                tracing::trace!("QUIC 的 socket 报了一个包没送到: {e}");
                buf.clear();
            }
            Err(e) => return Err(e),
        }
    }
    // 连着报了很多错：让出，马上再来
    cx.waker().wake_by_ref();
    Ok(None)
}

/// 从 detour 的报文通道收一个包：`Some(Some(包))`，`Some(None)` 是要丢掉的包（来源不是服务器），
/// `None` 是没有包了（已经登记了唤醒）。通道断了返回 `BrokenPipe`。
fn recv_channel(
    recv: &mut OuterRecv,
    peer: SocketAddr,
    cx: &mut Context<'_>,
) -> io::Result<Option<Option<BytesMut>>> {
    dial::with_scratch(|scratch| match recv.poll_recv(cx, scratch) {
        Poll::Pending => Ok(None),
        Poll::Ready(Err(e)) => Err(e),
        Poll::Ready(Ok((range, from))) => {
            if from != peer {
                tracing::trace!("丢掉 detour 通道上不是服务器 {peer} 发来的包（{from}）");
                return Ok(Some(None));
            }
            let mut packet = BytesMut::with_capacity(range.len());
            packet.put_slice(&scratch[range]);
            Ok(Some(Some(packet)))
        }
    })
}

/// 已经 connect 的 UDP socket 收包时报的这些错都来自对方或路径发回的 ICMP，只说明之前某个包没送到，socket 还能用。
/// 每个 ICMP 只报一次，报过就清掉了，不会一直报（收的一方还限了一次连着处理多少个）。
fn transient(e: &io::Error) -> bool {
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        return [libc::EHOSTDOWN, libc::EMSGSIZE].contains(&code);
    }
    false
}

/// 给 socket 设上"不分片"（IPv4 的 DF、IPv6 不在本机分片），让 quinn-proto 能探测路径 MTU。设不上返回 false。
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

// ---- Brutal 的 pacing ----

/// pacing 一次最多放行多少：速率 × 2ms，至少 10 个包（和 quinn-proto 的 pacer 一样的量级）。
const BURST_INTERVAL: Duration = Duration::from_millis(2);
const MIN_BURST_PACKETS: u64 = 10;
const BURST_PACKET: u64 = 1500;
/// 不超过这么大的包不受 pacing 限制（也不扣额度）：纯 ACK、PING 这类控制包。
/// 加密后的包分不出内容，按大小近似（数据包一般都大得多）。
pub const SMALL_PACKET: usize = 128;

/// Brutal 的 pacing（[`cc::Handle::pace`](super::cc::Handle::pace) 给的速率）：quinn-proto 的 pacer 按"窗口 / RTT"放行，
/// Brutal 下会快一倍，所以驱动发包前按这个令牌桶卡（字节，留着小数：频繁地取不会把零头丢掉）。速率是 0 时不限。
#[derive(Default)]
pub struct Bucket {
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
    pub fn take(&mut self, rate: u64, len: u64, now: Instant) -> bool {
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

    /// 扣了额度的包没发出去（socket 满了）：额度还回去。
    pub fn refund(&mut self, len: u64) {
        self.tokens += len as f64;
    }

    /// 还要等多久才够 `need` 字节，不用等是 None。
    pub fn wait(&mut self, rate: u64, need: u64, now: Instant) -> Option<Duration> {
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
    use std::future::poll_fn;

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

    async fn send(sockets: &mut Sockets, data: &[u8]) {
        poll_fn(|cx| sockets.poll_send(cx, data)).await
    }

    async fn recv(sockets: &mut Sockets) -> io::Result<BytesMut> {
        poll_fn(|cx| sockets.poll_recv(cx))
            .await
            .map(|(packet, _)| packet)
    }

    #[tokio::test]
    async fn hop_and_obfs() {
        let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = server_a.local_addr().unwrap();
        let b = server_b.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(a).await.unwrap();
        let mut sockets = Sockets::new(Outer::Udp(client), a, Some(Salamander::new(b"pass")));
        send(&mut sockets, b"hello").await;
        let mut buf = [0u8; 64];
        let (n, from) = server_a.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 5 + SALT_LEN);
        let obfs = Salamander::new(b"pass");
        let r = obfs.open(&mut buf[..n]).unwrap();
        assert_eq!(&buf[r], b"hello");

        // 跳到 b：之后从新的 socket 发往 b；a 回给旧 socket 的包照样收到
        let next = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        next.connect(b).await.unwrap();
        sockets.hop(Outer::Udp(next));
        assert_eq!(sockets.target().unwrap(), b);
        send(&mut sockets, b"world").await;
        let (n, _) = server_b.recv_from(&mut buf).await.unwrap();
        let r = obfs.open(&mut buf[..n]).unwrap();
        assert_eq!(&buf[r], b"world");

        let mut sealed = Vec::new();
        obfs.seal(b"late", &mut sealed);
        server_a.send_to(&sealed, from).await.unwrap();
        assert_eq!(&recv(&mut sockets).await.unwrap()[..], b"late");
        // 解不开的（太短）丢掉，不影响后面的
        server_a.send_to(&[1, 2, 3], from).await.unwrap();
        obfs.seal(b"after", &mut sealed);
        server_a.send_to(&sealed, from).await.unwrap();
        assert_eq!(&recv(&mut sockets).await.unwrap()[..], b"after");
    }

    /// 新的外层一直有包时，旧的外层里的包照样轮得到（两个轮流收）。
    #[tokio::test]
    async fn previous_not_starved() {
        let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = server_a.local_addr().unwrap();
        let b = server_b.local_addr().unwrap();
        let old = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        old.connect(a).await.unwrap();
        let old_addr = old.local_addr().unwrap();
        let mut sockets = Sockets::new(Outer::Udp(old), a, None);
        let next = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        next.connect(b).await.unwrap();
        let next_addr = next.local_addr().unwrap();
        sockets.hop(Outer::Udp(next));
        for i in 0..20u8 {
            server_b.send_to(&[b'n', i], next_addr).await.unwrap();
        }
        for i in 0..3u8 {
            server_a.send_to(&[b'o', i], old_addr).await.unwrap();
        }
        // 等包都到了 socket 里
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut first = Vec::new();
        for _ in 0..6 {
            first.push(recv(&mut sockets).await.unwrap()[0]);
        }
        assert_eq!(first.iter().filter(|&&c| c == b'o').count(), 3, "{first:?}");
    }

    /// 连到一个没人听的端口：ICMP 端口不可达只当丢了一个包，socket 照样能收后面的包。
    #[tokio::test]
    async fn icmp_errors_are_transient() {
        let closed = {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap()
        };
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(closed).await.unwrap();
        let mut sockets = Sockets::new(Outer::Udp(client), closed, None);
        for _ in 0..5 {
            send(&mut sockets, b"x").await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        // 没有包可收，也不报错
        let got = tokio::time::timeout(Duration::from_millis(100), recv(&mut sockets)).await;
        assert!(got.is_err(), "{got:?}");
    }
}
