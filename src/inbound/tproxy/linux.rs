//! 透明 socket：监听、收包、伪造源地址发回包。

use std::collections::{HashMap, HashSet};
use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::net::{IpAddr, SocketAddr, UdpSocket as StdUdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use socket2::{Domain, SockAddr, SockAddrStorage, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::Instant;

use super::orig;
use crate::dial;
use crate::inbound::{ACCEPT_ERROR_DELAY, Throttle};
use crate::platform::SOCKET_MARK;
use crate::session::{Address, Metadata, Network};
use crate::tunnel::{Reply, ReplyKind, Tunnel};
use crate::udp_stats::UdpCounters;

/// 回包 socket 最多缓存多少个（每个占一个 fd）。实际上限还按进程能开的 fd 数算，见 [`reply_capacity`]。
const REPLY_SOCKETS: usize = 4096;
/// 回包 socket 建不起来时至少隔多久告警一次。
const REPLY_ERROR_WARN: Duration = Duration::from_secs(10);
/// 本机地址的快照多久重新读一次。
const LOCAL_ADDRS_TTL: Duration = Duration::from_secs(5);
/// 回包 socket 建不起来的源地址，多久之后再试。
const FAILED_RETRY: Duration = Duration::from_secs(1);
/// 最多记多少个建不起来的源地址，满了清空。
const FAILED_SOURCES: usize = 1024;

pub struct Listener {
    tcp: TcpListener,
    udp: UdpSocket,
}

/// 在同一个地址上打开透明的 TCP 监听和 UDP socket。
///
/// 监听 socket 和回包 socket 都打上内核自己 socket 的标记（[`SOCKET_MARK`]）：accept 出来的连接继承监听的标记，
/// 回给客户端的包（包括 SYN-ACK）不会在 OUTPUT 上又被接管、被策略路由送回 lo。不打的话，
/// 开着 `tcp_fwmark_accept` 的系统上，连接会继承 SYN 上的接管标记，回包直接被送回本机。
pub async fn bind(tag: &str, listen: SocketAddr) -> anyhow::Result<Listener> {
    let tcp = transparent(listen, Type::STREAM)
        .and_then(|socket| {
            socket.bind(&listen.into())?;
            socket.listen(1024)?;
            TcpListener::from_std(socket.into())
        })
        .map_err(permission)
        .with_context(|| format!("入站 {tag} 监听 TCP {listen} 失败"))?;
    let listen = tcp.local_addr()?;
    let udp = transparent(listen, Type::DGRAM)
        .and_then(|socket| {
            recv_orig_dst(&socket, listen)?;
            socket.bind(&listen.into())?;
            UdpSocket::from_std(socket.into())
        })
        .map_err(permission)
        .with_context(|| format!("入站 {tag} 监听 UDP {listen} 失败"))?;
    dial::configure_udp(&udp);
    tracing::info!("入站 {tag} 透明代理监听 {listen}（TCP 和 UDP）");
    Ok(Listener { tcp, udp })
}

/// 没有权限时说清楚要什么。
fn permission(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::PermissionDenied {
        io::Error::new(
            e.kind(),
            format!("{e}（透明代理要 root，或者 CAP_NET_ADMIN 加 CAP_NET_BIND_SERVICE）"),
        )
    } else {
        e
    }
}

/// 透明 socket：能接受发往别的地址的连接、包，能绑定不是本机的地址。还没绑定。
fn transparent(addr: SocketAddr, ty: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(addr), ty, None)?;
    socket.set_cloexec(true)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_ip_transparent_v6(true)?;
        // 通配地址同时收 IPv4（双栈），不看系统的 bindv6only；绑定具体地址的只收 IPv6
        socket.set_only_v6(!addr.ip().is_unspecified())?;
    } else {
        socket.set_ip_transparent_v4(true)?;
    }
    socket.set_mark(SOCKET_MARK)?;
    Ok(socket)
}

/// 收包时带上原目标。双栈 socket 收 IPv4 包时报的是 IPv4 的那种，两种都要开。
fn recv_orig_dst(socket: &Socket, addr: SocketAddr) -> io::Result<()> {
    setsockopt_on(socket, libc::SOL_IP, libc::IP_RECVORIGDSTADDR)?;
    if addr.is_ipv6() {
        setsockopt_on(socket, libc::SOL_IPV6, libc::IPV6_RECVORIGDSTADDR)?;
    }
    Ok(())
}

fn setsockopt_on(socket: &Socket, level: i32, name: i32) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: fd 有效，选项值是一个 c_int，长度和指针对得上
    let ret = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&on as *const libc::c_int).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub async fn serve(tag: Arc<str>, listener: Listener, tunnel: Arc<Tunnel>) -> anyhow::Result<()> {
    let listen = listener.tcp.local_addr()?;
    let tcp = super::super::serve_tcp(&tag, listener.tcp, tunnel.shared(), |stream, peer| {
        handle(stream, peer, listen.port(), tag.clone(), tunnel.clone())
    });
    let udp = serve_udp(&tag, listener.udp, &tunnel);
    tokio::try_join!(tcp, udp).map(|_| ())
}

async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    port: u16,
    tag: Arc<str>,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    // TPROXY 不改包头：连接的本地地址就是客户端原来连的地址
    let local = orig::canonical(stream.local_addr()?);
    if scoped(local) {
        anyhow::bail!("{peer} 连的是带 scope 的地址 {local}，不转发");
    }
    // 直接连监听端口本身的（不是经 TPROXY 来的）：没有"原来的目标"，不转发。端口对上时才读本机地址
    if local.port() == port && to_listener(local, port, &LocalAddrs::new()) {
        anyhow::bail!("{peer} 直接连了透明代理的监听端口 {local}，不转发");
    }
    let dst = Address::from_ip(local.ip(), local.port());
    let meta = Metadata::new(tag, Network::Tcp, orig::canonical(peer), dst);
    super::super::relay_tcp(&tunnel, meta, &mut stream).await
}

/// 所有客户端共用一个 UdpSession，每个来源一个映射；回包按发送方经 [`ReplySockets`] 发出。
async fn serve_udp(tag: &Arc<str>, socket: UdpSocket, tunnel: &Arc<Tunnel>) -> anyhow::Result<()> {
    let port = socket.local_addr()?.port();
    let mut session = tunnel.udp_session(tag.clone());
    let counters = tunnel.shared().udp_counters();
    let mut locals = LocalAddrs::new();
    let mut replies = ReplySockets::new(tunnel.udp_timeout());
    let fd = socket.as_raw_fd();
    loop {
        // 本机地址变了（换网、加了 VPN）：已经绑在新的本机地址上的回包 socket 马上关掉
        if locals.refresh_if_stale() {
            replies.forget_local(&locals);
        }
        // 两个方向各处理一批，原因同 socks 入站
        let mut readable = false;
        tokio::select! {
            reply = session.recv() => replies.send(reply, &locals, counters),
            ready = socket.readable() => {
                if let Err(e) = ready {
                    tracing::warn!("入站 {tag} 收 UDP 包失败: {e}");
                    tokio::time::sleep(ACCEPT_ERROR_DELAY).await;
                    continue;
                }
                readable = true;
            }
            // 空闲时也关掉过期的回包 socket，不等下一个回包
            _ = tokio::time::sleep_until(replies.next_sweep()) => {
                replies.sweep(Instant::now());
                continue;
            }
            // 空闲时也按时重读本机地址（回到循环开头读）
            _ = tokio::time::sleep_until(locals.next_refresh()) => continue,
        }
        session.drain_replies(dial::READ_BATCH, |reply| {
            replies.send(reply, &locals, counters)
        });
        if !readable && !dial::recv_ready(&socket) {
            continue;
        }
        let mut received = Ok(0);
        for i in 0..dial::READ_BATCH {
            let got = dial::with_scratch(|buf| {
                socket
                    .try_io(Interest::READABLE, || recv_orig(fd, buf))
                    .map(|packet| {
                        counters.tproxy_received.inc();
                        let Some(dst) = packet.dst else {
                            // 包或者控制消息被截断、没有原目标：不知道发往哪，不能猜（比如当成监听地址）
                            counters.tproxy_invalid.inc();
                            return;
                        };
                        let dst = orig::canonical(dst);
                        let source = orig::canonical(packet.source);
                        if dst.is_ipv4() != source.is_ipv4()
                            || scoped(dst)
                            || to_listener(dst, port, &locals)
                        {
                            // 直接发到监听端口的、地址种类对不上的、目标带 scope 的
                            counters.tproxy_invalid.inc();
                            return;
                        }
                        session.submit(
                            source,
                            Address::from_ip(dst.ip(), dst.port()),
                            &buf[..packet.len],
                        );
                    })
            });
            match got {
                Ok(()) => received = Ok(i + 1),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if dial::udp_reset(&e) => received = Ok(i + 1),
                Err(e) => {
                    received = Err(e);
                    break;
                }
            }
        }
        match received {
            // 收满一批可能还有：让出一次，socket 一直可读时也不霸占这个线程
            Ok(n) if n == dial::READ_BATCH => tokio::task::yield_now().await,
            Ok(_) => {}
            // 和接受 TCP 连接出错一样，不让整个入站退出
            Err(e) => {
                tracing::warn!("入站 {tag} 收 UDP 包失败: {e}");
                tokio::time::sleep(ACCEPT_ERROR_DELAY).await;
            }
        }
    }
}

/// 收到的一个包。
struct Packet {
    len: usize,
    source: SocketAddr,
    /// 原目标。没有原目标控制消息、包或者控制消息被截断时是 None。
    dst: Option<SocketAddr>,
}

/// 目标是带 scope 的 IPv6 地址（链路本地）：路由、出站用的地址表示不了 scope，不转发。
/// 自动规则本来就不接管链路本地地址，只有手动规则才会送来。
fn scoped(dst: SocketAddr) -> bool {
    matches!(dst, SocketAddr::V6(v6) if v6.scope_id() != 0)
}

/// 发往本机、发到监听端口本身的（不是经 TPROXY 来的）：本机地址、回环、未指定、组播、广播。
/// 不能只看端口：远端服务也可能就用这个端口。
fn to_listener(dst: SocketAddr, port: u16, locals: &LocalAddrs) -> bool {
    let ip = dst.ip();
    let special = match ip {
        IpAddr::V4(v4) => v4.is_broadcast(),
        IpAddr::V6(_) => false,
    };
    dst.port() == port
        && (special
            || ip.is_loopback()
            || ip.is_unspecified()
            || ip.is_multicast()
            || locals.contains(ip))
}

/// 收一个包（不等待）。
fn recv_orig(fd: RawFd, buf: &mut [u8]) -> io::Result<Packet> {
    let mut source = SockAddrStorage::zeroed();
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // 放得下两条原目标控制消息（sockaddr_in6 的那条最长），按 cmsghdr 的要求对齐
    let mut control = [0u64; 16];
    // SAFETY: 全零的 msghdr 是合法的值
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_namelen = source.size_of();
    // SAFETY: sockaddr_storage 放得下任何地址，指针在这个函数里一直有效
    msg.msg_name =
        unsafe { source.view_as::<libc::sockaddr_storage>() as *mut libc::sockaddr_storage }.cast();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;
    // SAFETY: msg 里的指针都指向这个函数里活着的缓冲，长度对得上
    let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: 内核填好了 source，长度是 msg_namelen
    let source = unsafe { SockAddr::new(source, msg.msg_namelen) }
        .as_socket()
        .ok_or_else(|| io::Error::other("收到的包没有 IP 来源地址"))?;
    let mut packet = Packet {
        len: n as usize,
        source,
        dst: None,
    };
    // 包或者控制消息被截断：不解析，当成没有原目标（调用方丢掉）
    let control_len = msg.msg_controllen as usize;
    if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || control_len > size_of_val(&control)
    {
        return Ok(packet);
    }
    let start = control.as_ptr() as usize;
    let end = start + control_len;
    // SAFETY: 按 CMSG_* 遍历内核填好的控制消息。每条在用之前检查：头和数据都在 control 的
    // [0, msg_controllen) 里面，所以切片不会越界
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let at = cmsg as usize;
            let len = (*cmsg).cmsg_len as usize;
            let data = libc::CMSG_DATA(cmsg);
            let header = data as usize - at;
            if len < header || at > end || len > end - at {
                break;
            }
            let bytes = std::slice::from_raw_parts(data, len - header);
            if let Some(addr) = orig::parse((*cmsg).cmsg_level, (*cmsg).cmsg_type, bytes) {
                packet.dst = Some(addr);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok(packet)
}

/// 本机网卡上的地址（含定向广播地址）的快照，过一会儿重新读。读失败时留着上一份；
/// 一次都没读到时什么地址都按本机地址算（宁可丢回包，也不冒险绑在本机服务的地址上）。
struct LocalAddrs {
    addrs: Option<HashSet<IpAddr>>,
    at: Instant,
    errors: Throttle,
}

impl LocalAddrs {
    fn new() -> Self {
        let mut locals = LocalAddrs {
            addrs: None,
            at: Instant::now(),
            errors: Throttle::new(REPLY_ERROR_WARN),
        };
        locals.refresh();
        locals
    }

    /// 重新读，读到了返回 true。
    fn refresh(&mut self) -> bool {
        self.at = Instant::now();
        match read_local_addrs() {
            Ok(addrs) => {
                self.addrs = Some(addrs);
                true
            }
            Err(e) => {
                if let Some(more) = self.errors.hit(self.at) {
                    tracing::warn!("读本机地址失败: {e}{}", Throttle::since_last(more));
                }
                false
            }
        }
    }

    /// 快照旧了就重新读，读到了新快照返回 true。
    fn refresh_if_stale(&mut self) -> bool {
        self.at.elapsed() >= LOCAL_ADDRS_TTL && self.refresh()
    }

    /// 下次该重读的时间。
    fn next_refresh(&self) -> Instant {
        self.at + LOCAL_ADDRS_TTL
    }

    fn contains(&self, ip: IpAddr) -> bool {
        self.addrs
            .as_ref()
            .is_none_or(|addrs| addrs.contains(&ip.to_canonical()))
    }
}

fn read_local_addrs() -> io::Result<HashSet<IpAddr>> {
    let mut addrs = HashSet::new();
    for interface in getifaddrs::getifaddrs()? {
        let address = &interface.address;
        addrs.extend(address.ip_addr().map(|ip| ip.to_canonical()));
        if interface
            .flags
            .contains(getifaddrs::InterfaceFlags::BROADCAST)
            && let getifaddrs::Address::V4(a) = address
        {
            addrs.extend(a.associated_address.map(IpAddr::V4));
        }
    }
    Ok(addrs)
}

/// 回包的源地址能不能伪造：要是一个普通的单播远端地址。本机地址绝对不行：
/// 回包 socket 绑在本机服务的地址端口上，会抢走发给那个服务的包。
fn spoofable(from: SocketAddr, locals: &LocalAddrs) -> bool {
    let ip = from.ip();
    let special = match ip {
        IpAddr::V4(v4) => v4.is_broadcast() || v4.is_multicast() || v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_multicast() || v6.is_loopback() || v6.is_unicast_link_local(),
    };
    from.port() != 0 && !ip.is_unspecified() && !special && !locals.contains(ip)
}

/// 发回包用的透明 socket，按发送方（客户端看到的对端地址）缓存，所有客户端共用。只有 UDP 收发循环用它，不用加锁。
///
/// 不 connect：内核的 TPROXY 先按包的四元组找"已连接、绑定具体地址"的 UDP socket，找不到时按规则里写的
/// 回环地址找监听的；不连接的回包 socket 不会抢走客户端之后发往同一个地址的包，那些包照常进监听 socket。
struct ReplySockets {
    sockets: HashMap<SocketAddr, Cached>,
    /// 最多缓存几个。
    capacity: usize,
    /// 多久没用就关掉（和 UDP 映射的超时一样）。
    idle: Duration,
    /// 上次清理过期 socket 的时间。
    swept: Instant,
    /// 最近建不起来的源地址，到期之前不再试（本机有程序独占了 53 端口时，不为每个回包都做一遍系统调用）。
    failed: HashMap<SocketAddr, Instant>,
    errors: Throttle,
}

struct Cached {
    socket: StdUdpSocket,
    used: Instant,
}

impl ReplySockets {
    fn new(idle: Duration) -> Self {
        ReplySockets {
            sockets: HashMap::new(),
            capacity: reply_capacity(),
            idle,
            swept: Instant::now(),
            failed: HashMap::new(),
            errors: Throttle::new(REPLY_ERROR_WARN),
        }
    }

    /// 关掉绑在（现在是）本机地址上的 socket：会抢走发给本机服务的包。
    fn forget_local(&mut self, locals: &LocalAddrs) {
        self.sockets.retain(|from, _| !locals.contains(from.ip()));
    }

    /// 下次该清理的时间。
    fn next_sweep(&self) -> Instant {
        self.swept + self.idle
    }

    fn sweep(&mut self, now: Instant) {
        self.swept = now;
        let idle = self.idle;
        self.sockets
            .retain(|_, c| now.duration_since(c.used) < idle);
        self.failed.retain(|_, until| *until > now);
    }

    /// 发回一个回包。普通 socket 上没法回 ICMP（`Unreachable` 忽略，同 direct 入站）。
    fn send(&mut self, reply: Reply, locals: &LocalAddrs, counters: &UdpCounters) {
        if reply.kind != ReplyKind::Data {
            return;
        }
        // 上游 socks5 回包的地址是域名，或者和客户端不是同一种 IP 时，伪造不出这个源地址，只能丢
        let from = match &reply.from {
            Address::Ip(from) if from.is_ipv4() == reply.client.is_ipv4() => *from,
            _ => {
                counters.client_send(false);
                tracing::debug!(
                    "回包的发送方 {} 没法发给 {}，丢掉",
                    reply.from,
                    reply.client
                );
                return;
            }
        };
        if !spoofable(from, locals) {
            counters.client_send(false);
            counters.tproxy_invalid.inc();
            tracing::debug!("回包的发送方 {from} 不能当源地址（本机、回环、组播……），丢掉");
            return;
        }
        let now = Instant::now();
        let Some(socket) = self.get(from, now) else {
            counters.client_send(false);
            return;
        };
        // 发送缓冲满了就丢，单个包发失败（包括之前的包引起的 ICMP 错误报在这次）也只丢这一个
        let sent = match SockRef::from(socket).send_to(reply.data(), &reply.client.into()) {
            Ok(n) => n == reply.data().len(),
            Err(e) => {
                tracing::debug!("从 {from} 发回 {} 失败: {e}", reply.client);
                false
            }
        };
        counters.client_send(sent);
    }

    /// 绑定到 `from` 的 socket，没有就建一个。建不起来返回 None（已限频记日志）。
    fn get(&mut self, from: SocketAddr, now: Instant) -> Option<&StdUdpSocket> {
        if !self.sockets.contains_key(&from) {
            if self.failed.get(&from).is_some_and(|until| *until > now) {
                return None;
            }
            if self.sockets.len() >= self.capacity {
                self.evict(1);
            }
            let socket = match open_reply(from) {
                Ok(socket) => socket,
                // fd 用完了：关掉一半最久没用的，再试一次
                Err(e) if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) => {
                    self.evict(self.sockets.len().div_ceil(2));
                    match open_reply(from) {
                        Ok(socket) => socket,
                        Err(e) => return self.failed(from, e, now),
                    }
                }
                Err(e) => return self.failed(from, e, now),
            };
            self.sockets.insert(from, Cached { socket, used: now });
        }
        let cached = self.sockets.get_mut(&from)?;
        cached.used = now;
        Some(&cached.socket)
    }

    fn failed(&mut self, from: SocketAddr, e: io::Error, now: Instant) -> Option<&StdUdpSocket> {
        if self.failed.len() >= FAILED_SOURCES {
            self.failed.clear();
        }
        self.failed.insert(from, now + FAILED_RETRY);
        if let Some(more) = self.errors.hit(now) {
            let hint = match e.raw_os_error() {
                Some(libc::EACCES | libc::EPERM) => "（绑定低端口要 root 或 CAP_NET_BIND_SERVICE）",
                Some(libc::EADDRINUSE) => "（本机有程序独占了这个端口）",
                _ => "",
            };
            tracing::warn!(
                "建立发回包的 socket（源地址 {from}）失败: {e}{hint}{}",
                Throttle::since_last(more)
            );
        }
        None
    }

    /// 关掉最久没用的 `n` 个。一个的时候扫一遍，多个的时候排一次序。
    fn evict(&mut self, n: usize) {
        if n == 1 {
            let oldest = self
                .sockets
                .iter()
                .min_by_key(|(_, c)| c.used)
                .map(|(a, _)| *a);
            if let Some(oldest) = oldest {
                self.sockets.remove(&oldest);
            }
            return;
        }
        let mut by_age: Vec<_> = self.sockets.iter().map(|(a, c)| (c.used, *a)).collect();
        by_age.sort_unstable();
        for (_, from) in by_age.into_iter().take(n) {
            self.sockets.remove(&from);
        }
    }
}

/// 绑定到 `from` 的回包 socket。
fn open_reply(from: SocketAddr) -> io::Result<StdUdpSocket> {
    let socket = transparent(from, Type::DGRAM)?;
    socket.bind(&from.into())?;
    Ok(socket.into())
}

/// 每个入站的回包 socket 最多缓存几个：不超过 [`REPLY_SOCKETS`]，也不超过进程能开的 fd 数的四分之一
/// （别的连接还要用）。
fn reply_capacity() -> usize {
    // SAFETY: 全零的 rlimit 是合法的值，getrlimit 只写它
    let mut limit: libc::rlimit = unsafe { zeroed() };
    let soft = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        usize::try_from(limit.rlim_cur).unwrap_or(usize::MAX)
    } else {
        1024
    };
    (soft / 4).clamp(1, REPLY_SOCKETS)
}
