//! QUIC 连接下面的 UDP 收发，由连接的驱动（[`super::driver`]）独占，见 docs/design/hysteria2.md：
//! - 外层是受保护的 socket（[`Dialer::udp`](crate::dial::Dialer::udp)，不被 TUN 吸回来，已经 connect 到服务器），
//!   或者经 detour 时下一跳的报文通道（[`dial::outer`]，docs/design/layers.md 第 8 节）；
//! - 端口跳跃：[`Sockets::hop`] 换上连到新端口的外层，旧的留着收在途的包。两个都有包时轮流收，旧的不会被新的饿死。
//!   quinn-proto 只看到一个不变的对端地址，换端口对它是透明的；
//! - Salamander 混淆：发出前混淆、收到后原地解开；
//! - 错误分两种：已经 connect 的 socket 收到 ICMP 报错（对方端口不可达、主机或网络不可达）只说明之前某个包没送到，
//!   当作丢了一个包；socket 本身失效、detour 的通道断了才是外层坏了（[`Sockets::poll_recv`] 返回错误）。
//!
//! macOS 可把 quinn-proto 交来的几段一起发，其他平台和混淆、detour 照旧逐包收发。

#[cfg(target_os = "macos")]
mod batch;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, BytesMut};
use tokio::net::UdpSocket;

use crate::dial::{self, OuterRecv, OuterSend};
use crate::protocol::hysteria2::{SALT_LEN, Salamander};
use crate::udp_stats::UdpCounters;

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
/// 混淆时再加盐。每个包收进一块，长的包连缓冲直接交给 quinn-proto（流的数据就是这块缓冲的切片，不再复制），
/// 短的见 [`COPY_BELOW`]。取 1536 是分配器本来就会给的大小。
pub(super) const RECV_BUFFER: usize = 1536;

/// 比这短的数据复制一份正好大小的，不拿着整块收包缓冲：收到的短包（ACK 一类），搬进流的接收队列的短块（见 driver）。
/// 这样一块数据钉住的缓冲最多是它的两倍（一个包一块缓冲时；以后批量收包把几个包收进一块缓冲，要重新考虑）。
/// quinn-proto 按包长记它拿着的内存，据此决定什么时候整理收到的乱序数据，短包要是拿着整块缓冲，
/// 它记的比实际少得多（30 字节的包占着 1536 字节）。复制的都是短的，花不了多少；收包缓冲留着收下一个包，
/// 分配次数和不复制一样。
pub(super) const COPY_BELOW: usize = RECV_BUFFER / 2;

/// 一个外层一次最多连着处理多少个要丢掉的包（ICMP 报错、解不开的混淆包、来源不对的包），满了先让出。
const MAX_DISCARDS: usize = 16;

/// 驱动独占的收发：现在的外层和跳端口前的外层。
pub struct Sockets {
    pub(super) counters: Arc<UdpCounters>,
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
    #[cfg(target_os = "macos")]
    batch_send: bool,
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
    pub fn new(
        outer: Outer,
        peer: SocketAddr,
        obfs: Option<Salamander>,
        counters: Arc<UdpCounters>,
    ) -> Self {
        let dont_fragment = match &outer {
            Outer::Udp(socket) => set_dont_fragment(socket, peer.is_ipv6()),
            Outer::Channel { .. } => false,
        };
        Sockets {
            counters,
            peer,
            dont_fragment,
            obfs,
            current: outer.into(),
            previous: None,
            previous_first: false,
            spare: None,
            sealed: Vec::new(),
            #[cfg(target_os = "macos")]
            batch_send: batch::available(),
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

    /// 只合并已有的包，不等下一段。混淆按包处理，detour 没有批量发送接口。
    pub fn max_segments(&self) -> usize {
        #[cfg(target_os = "macos")]
        if self.batch_send && self.obfs.is_none() && matches!(self.current, Lower::Udp(_)) {
            return batch::MAX;
        }
        1
    }

    /// 交出尽可能多的完整报文，最后一段可以短。没发完时由驱动保留剩下的段。
    pub(super) fn send_segments(
        &mut self,
        cx: &mut Context<'_>,
        mut data: &[u8],
        segment: usize,
    ) -> usize {
        let len = data.len();
        while !data.is_empty() {
            #[cfg(target_os = "macos")]
            if data.len() > segment {
                match self.poll_batch(cx, data, segment) {
                    Poll::Ready(Some(n)) => {
                        data = &data[n..];
                        continue;
                    }
                    Poll::Ready(None) => {}
                    Poll::Pending => break,
                }
            }
            let end = segment.min(data.len());
            if self.poll_send(cx, &data[..end]).is_pending() {
                break;
            }
            data = &data[end..];
        }
        len - data.len()
    }

    /// 批量提交成功返回发出的字节数。系统不支持、没有进展或报错时交给逐包路径处理。
    #[cfg(target_os = "macos")]
    fn poll_batch(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        segment: usize,
    ) -> Poll<Option<usize>> {
        if !self.batch_send || self.obfs.is_some() {
            return Poll::Ready(None);
        }
        let Lower::Udp(socket) = &self.current else {
            return Poll::Ready(None);
        };
        loop {
            match socket.poll_send_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(_)) => return Poll::Ready(None),
                Poll::Ready(Ok(())) => {}
            }
            match socket.try_io(tokio::io::Interest::WRITABLE, || {
                batch::send(socket, data, segment)
            }) {
                Ok(n) if n > 0 => {
                    self.counters.outer_sent.add(n);
                    return Poll::Ready(Some((n * segment).min(data.len())));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                _ => {
                    self.batch_send = false;
                    return Poll::Ready(None);
                }
            }
        }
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
                        // 短包复制出来，收包缓冲留着下次用（见 COPY_BELOW）
                        Some(()) if buf.len() < COPY_BELOW => {
                            let packet = BytesMut::from(&buf[..]);
                            buf.clear();
                            packet
                        }
                        Some(()) => self.spare.take().expect("刚收进去"),
                        None => return Ok(Received::Empty),
                    }
                }
                Lower::Channel { recv, peer, .. } => match recv_channel(recv, *peer, cx)? {
                    Some(Some(packet)) => packet,
                    Some(None) => {
                        self.counters.outer_received.inc();
                        continue;
                    }
                    None => return Ok(Received::Empty),
                },
            };
            self.counters.outer_received.inc();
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
        let sent = match &mut self.current {
            Lower::Udp(socket) => loop {
                match socket.poll_send_ready(cx) {
                    Poll::Pending => return Poll::Pending,
                    // 只在运行时要关时才会出错：这个包就丢了
                    Poll::Ready(Err(e)) => break Err(e),
                    Poll::Ready(Ok(())) => {}
                }
                let data = seal(self.obfs.as_ref(), packet, &mut self.sealed);
                match socket.try_send(data) {
                    Ok(n) if n == data.len() => break Ok(()),
                    Ok(_) => break Err(io::ErrorKind::WriteZero.into()),
                    // tokio 清掉了可写状态，再等一次（真的不可写时会登记唤醒）
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    // 别的错误（网络不可达、对方拒绝、包太大）当作发出去了丢在路上
                    Err(e) => break Err(e),
                }
            },
            Lower::Channel { send, peer, .. } => {
                let data = seal(self.obfs.as_ref(), packet, &mut self.sealed);
                send.send(data, *peer)
            }
        };
        self.counters.outer_send(sent.is_ok());
        if let Err(e) = sent {
            tracing::trace!("QUIC 的包发不出去: {e}");
        }
        Poll::Ready(())
    }

    /// 立刻发一个包，发不出去就算了（quinn-proto 的无状态应答一类：不值得排队）。
    pub fn send_now(&mut self, packet: &[u8]) {
        let data = seal(self.obfs.as_ref(), packet, &mut self.sealed);
        let sent = match &mut self.current {
            Lower::Udp(socket) => dial::udp_send_now(socket, data, None),
            Lower::Channel { send, peer, .. } => send.send(data, *peer),
        };
        self.counters.outer_send(sent.is_ok());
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

#[cfg(test)]
mod tests {
    use std::future::poll_fn;
    use std::time::Duration;

    use super::*;

    async fn send(sockets: &mut Sockets, data: &[u8]) {
        poll_fn(|cx| sockets.poll_send(cx, data)).await
    }

    async fn recv(sockets: &mut Sockets) -> io::Result<BytesMut> {
        poll_fn(|cx| sockets.poll_recv(cx))
            .await
            .map(|(packet, _)| packet)
    }

    /// 一次提交放不下所有段，续发从准确的字节位置开始，短尾段不补齐。
    #[tokio::test]
    async fn partial_batch_and_short_tail() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(addr).await.unwrap();
        let mut sockets = Sockets::new(Outer::Udp(socket), addr, None, Arc::default());
        let data: Vec<u8> = (0..35).collect();
        let mut offset = 0;
        #[cfg(target_os = "macos")]
        if sockets.max_segments() > 1 {
            offset = poll_fn(|cx| sockets.poll_batch(cx, &data, 3))
                .await
                .unwrap_or(0);
            assert!(offset < data.len());
            assert_eq!(offset % 3, 0);
            assert_eq!(sockets.counters.outer_sent.get(), (offset / 3) as u64);
            // 模拟批量发送不可用，走逐包回退。
            sockets.batch_send = false;
        }
        poll_fn(|cx| {
            offset += sockets.send_segments(cx, &data[offset..], 3);
            if offset == data.len() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        assert_eq!(sockets.counters.outer_sent.get(), 12);
        assert_eq!(sockets.counters.outer_send_failures.get(), 0);
        for expected in data.chunks(3) {
            let mut buf = [0; 8];
            let n = tokio::time::timeout(Duration::from_secs(2), server.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], expected);
        }
    }

    #[tokio::test]
    async fn hop_and_obfs() {
        let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = server_a.local_addr().unwrap();
        let b = server_b.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(a).await.unwrap();
        let mut sockets = Sockets::new(
            Outer::Udp(client),
            a,
            Some(Salamander::new(b"pass")),
            Arc::default(),
        );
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
        assert_eq!(sockets.counters.outer_received.get(), 3);
        assert_eq!(sockets.counters.outer_sent.get(), 2);
        assert_eq!(sockets.counters.outer_send_failures.get(), 0);
    }

    #[tokio::test]
    async fn outer_send_failure() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        let mut sockets = Sockets::new(Outer::Udp(client), addr, None, Arc::default());
        let big = vec![0; dial::MAX_PACKET];
        send(&mut sockets, &big).await;
        assert_eq!(sockets.counters.outer_send_failures.get(), 1);
        sockets.send_now(&big);
        assert_eq!(sockets.counters.outer_send_failures.get(), 2);
        assert_eq!(sockets.counters.outer_sent.get(), 0);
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
        let mut sockets = Sockets::new(Outer::Udp(old), a, None, Arc::default());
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

    /// 短的包（ACK 一类）复制一份正好大小的交出去，收包缓冲留着收下一个；长的包直接交出收包缓冲。
    #[tokio::test]
    async fn short_packets_get_exact_buffers() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();
        let to = client.local_addr().unwrap();
        let mut sockets = Sockets::new(Outer::Udp(client), addr, None, Arc::default());
        server.send_to(&[1; 40], to).await.unwrap();
        server.send_to(&[2; 1400], to).await.unwrap();
        let short = recv(&mut sockets).await.unwrap();
        assert_eq!(&short[..], &[1; 40]);
        assert_eq!(short.capacity(), 40, "短的包拿着整块收包缓冲");
        let long = recv(&mut sockets).await.unwrap();
        assert_eq!(&long[..], &[2; 1400]);
        assert!(long.capacity() >= RECV_BUFFER / 2);
    }

    /// 连到一个没人听的端口：ICMP 端口不可达只当丢了一个包，socket 照样能收后面的包。
    /// 这里只造得出端口不可达；别的错误码怎么分见 [`transient_error_codes`]。
    #[tokio::test]
    async fn icmp_errors_are_transient() {
        let closed = {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap()
        };
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(closed).await.unwrap();
        let mut sockets = Sockets::new(Outer::Udp(client), closed, None, Arc::default());
        for _ in 0..5 {
            send(&mut sockets, b"x").await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        // 没有包可收，也不报错
        let got = tokio::time::timeout(Duration::from_millis(100), recv(&mut sockets)).await;
        assert!(got.is_err(), "{got:?}");
    }

    /// 已经 connect 的 socket 收包时报的 ICMP 一类错误（端口、主机、网络不可达，网络断了，包太大）
    /// 只算之前某个包没送到；socket 本身的错误才算外层坏了。
    #[cfg(unix)]
    #[test]
    fn transient_error_codes() {
        for code in [
            libc::ECONNREFUSED,
            libc::ECONNRESET,
            libc::EHOSTUNREACH,
            libc::ENETUNREACH,
            libc::ENETDOWN,
            libc::EHOSTDOWN,
            libc::EMSGSIZE,
        ] {
            let e = io::Error::from_raw_os_error(code);
            assert!(transient(&e), "{e} 应当只算丢了一个包");
        }
        for code in [libc::EBADF, libc::ENOTSOCK, libc::EINVAL, libc::ENOTCONN] {
            let e = io::Error::from_raw_os_error(code);
            assert!(!transient(&e), "{e} 是 socket 坏了");
        }
    }
}
