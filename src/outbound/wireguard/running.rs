//! 一次运行：外层 socket（或 detour 的报文通道）、每个对端的会话，收包和计时器任务。换网、停止时整个丢掉。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet as Noise, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipnet::IpNet;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::WireGuard;
use super::dispatch::{Inbox, Shared};
use super::stack::Stack;
use crate::dial;
use crate::dial::OuterSend;
use crate::outbound::ping::would_block;
use crate::udp_stats::UdpCounters;

/// 计时器多久推一次（boringtun 建议 100-250 毫秒）。
const TIMER_TICK: Duration = Duration::from_millis(250);

/// 外层 WireGuard 包比内层多多少字节（头 16 + 认证标签 16，再留点余量给握手包）。
pub(super) const OVERHEAD: usize = 32;

/// 一次运行：外层 socket、各对端的会话、收包和计时器任务。
pub(super) struct Running {
    pub(super) outer: Outer,
    pub(super) counters: Arc<UdpCounters>,
    /// 外层经过的 detour 路径（[`Picked::path`](crate::outbound::Picked::path)），没写 detour 是空的。业务按它核对自己选出的路径。
    pub(super) path: Vec<String>,
    pub(super) peers: Vec<Peer>,
    /// 对端公钥 → 下标：对端主动握手时认人（不挨个试）。
    pub(super) by_key: HashMap<[u8; 32], usize>,
    /// 本端密钥（认对端主动握手里的公钥用）。
    pub(super) private: StaticSecret,
    pub(super) public: PublicKey,
    /// 所有握手包先过它（MAC1；负载高时验 MAC2、回 cookie），整个运行共用一个，计时器每秒清零。
    /// 各对端的 `Tunn` 共用另一个永不算负载的，只为让它内部的第二次校验只验 MAC1、不再计数。
    pub(super) limiter: Arc<RateLimiter>,
    /// 内层包最大多大（补齐长度时不超过它）。
    pub(super) mtu: usize,
    pub(super) tasks: Mutex<Vec<JoinHandle<()>>>,
    /// 收包出了致命错误：下一次用时重新启动。
    pub(super) dead: AtomicBool,
    /// 非 TUN 来源的 TCP 用的用户态协议栈（wireguard/stack.rs），第一次用时才建，随这次运行一起结束。
    pub(super) stack: Mutex<Option<Arc<Stack>>>,
}

/// 一次运行（[`WireGuard::prepare_for`] 核对过路径的那一次）。已经选定在这次运行上的数据路径（TUN 直通的连接、
/// 用户态协议栈、UDP 通道）都经它发包：运行结束（换网、停止、外层断了）以后发不出去，不会悄悄发进之后新启动的运行
/// （那次运行的 detour 路径可能不一样，连接表、回环检查都没按它判断过）。只拿弱引用，不让结束的运行一直占着 socket。
#[derive(Clone)]
pub struct Run(pub(super) Weak<Running>);

impl Run {
    /// 经这次运行发一个内层 IP 包（已经是本端地址发出的）。运行已经结束时返回错误。
    pub fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        self.running()?.send_ip(packet)
    }

    /// 这次运行还在。
    pub fn is_alive(&self) -> bool {
        self.running().is_ok()
    }

    /// 一次已经结束的运行（测试里不起端点用协议栈）。
    #[cfg(test)]
    pub(crate) fn ended() -> Run {
        Run(Weak::new())
    }

    pub(super) fn running(&self) -> io::Result<Arc<Running>> {
        self.0
            .upgrade()
            .filter(|r| !r.dead.load(Ordering::Relaxed))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    "WireGuard 的这次运行已经结束（换网、停止或者外层断了）",
                )
            })
    }
}

/// 外层的发送端：本机 socket，或者经 detour 的报文通道。
pub(super) enum Outer {
    /// `dual_stack`：IPv6 的双栈 socket，发往 IPv4 要写成映射地址。
    Udp {
        socket: Arc<UdpSocket>,
        dual_stack: bool,
    },
    Channel(Mutex<OuterSend>),
}

pub(super) struct Peer {
    /// 会话。只在加解密、推计时器时拿着，发包（系统调用）的时候不拿：加密进线程自己的缓冲（[`SEAL`]）再发。
    pub(super) session: Mutex<Tunn>,
    /// 对端的外层地址：启动时解析好的，认证通过的包从别的地址来时跟过去（对端换了网络）。
    /// 没写 `server` 的对端连过来之前是 None。
    pub(super) addr: Mutex<Option<SocketAddr>>,
    pub(super) allowed: Vec<IpNet>,
}

impl Peer {
    fn addr(&self) -> io::Result<SocketAddr> {
        self.addr
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "对端还没连过来"))
    }

    fn set_addr(&self, addr: SocketAddr) {
        *self.addr.lock().unwrap_or_else(|e| e.into_inner()) = Some(addr);
    }
}

/// 见 [`SEAL`]。
#[derive(Default)]
pub(super) struct Seal {
    /// 补零后的明文（短包补到 16 字节的倍数）。
    pad: Vec<u8>,
    /// 加密后的外层包。
    out: Vec<u8>,
}

thread_local! {
    /// 加密用的缓冲，每个线程一份：在对端会话的锁里补零、加密进来，放了锁再发。用时整个取出来、用完放回去：
    /// 外层经另一个 WireGuard 端点 detour 时发送会嵌套，嵌套的那一层拿到的是空的，自己分配。
    static SEAL: std::cell::RefCell<Seal> = std::cell::RefCell::default();
}

impl Running {
    /// 停掉收包、计时器任务，返回它们。
    pub(super) fn abort(&self) -> Vec<JoinHandle<()>> {
        self.dead.store(true, Ordering::Relaxed);
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for task in &tasks {
            task.abort();
        }
        tasks
    }

    /// 选对端（目标 IP 最长前缀），加密，发出去。
    pub(super) fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        let dst = destination(packet)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "不是 IP 包"))?;
        let peer = self.owner(dst).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                format!("没有对端承载 {dst}"),
            )
        })?;
        let peer = &self.peers[peer];
        // 先看有没有地址：没写 server、还没连过来的对端，包不要排进会话（发不出去还报成功）
        let to = peer.addr()?;
        let mut seal = SEAL.take();
        let sent = self.seal_and_send(peer, packet, to, &mut seal);
        SEAL.set(seal);
        sent
    }

    /// 补零、加密进 `seal`，放了会话的锁再发出去。
    fn seal_and_send(
        &self,
        peer: &Peer,
        packet: &[u8],
        to: SocketAddr,
        seal: &mut Seal,
    ) -> io::Result<()> {
        let Seal { pad, out } = seal;
        // 明文补零到 16 字节的倍数（WireGuard 白皮书 5.4.6），不暴露内层包长。
        // 不超过 MTU；接收方按 IP 头里的长度截掉。超过 MTU 的（调用方该拦住的）原样发
        let n = packet.len();
        let padded = if n < self.mtu {
            n.div_ceil(16).saturating_mul(16).min(self.mtu)
        } else {
            n
        };
        let input: &[u8] = if padded > n {
            pad.clear();
            pad.extend_from_slice(packet);
            pad.resize(padded, 0);
            pad
        } else {
            packet
        };
        if out.len() < input.len() + OVERHEAD + 128 {
            out.resize(input.len() + OVERHEAD + 128, 0);
        }
        // 只在加密时拿着会话的锁（结果借用的是 out）：发出去的时候收包任务能接着解这个对端的包
        let sealed = peer
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .encapsulate(input, out);
        match sealed {
            TunnResult::WriteToNetwork(data) => self.send_outer(data, to),
            // 还在握手：包已经排进 Tunn 自己的队列，握手完成后发
            TunnResult::Done => Ok(()),
            TunnResult::Err(e) => Err(io::Error::other(format!("WireGuard 加密失败: {e:?}"))),
            TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => Ok(()),
        }
    }

    /// 在所有对端的 allowed-ips 里按最长前缀找 `ip` 的对端。
    fn owner(&self, ip: IpAddr) -> Option<usize> {
        self.peers
            .iter()
            .enumerate()
            .flat_map(|(i, p)| p.allowed.iter().map(move |net| (i, net)))
            .filter(|(_, net)| net.contains(&ip))
            .max_by_key(|(_, net)| net.prefix_len())
            .map(|(i, _)| i)
    }

    pub(super) fn send_outer(&self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        let sent = self.try_send_outer(data, to);
        self.counters.outer_send(sent.is_ok());
        sent
    }

    fn try_send_outer(&self, data: &[u8], to: SocketAddr) -> io::Result<()> {
        let (socket, dual_stack) = match &self.outer {
            Outer::Udp { socket, dual_stack } => (socket, *dual_stack),
            Outer::Channel(send) => {
                let sent = send
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .send(data, to);
                return match sent {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(would_block(
                        "WireGuard 的外层经 detour 发不出去（队列或缓冲满了）",
                    )),
                    other => other,
                };
            }
        };
        let to = match to.ip() {
            IpAddr::V4(ip) if dual_stack => {
                SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), to.port())
            }
            _ => to,
        };
        match dial::udp_send_now(socket, data, Some(to)) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                Err(would_block("WireGuard 的 socket 发送缓冲满了"))
            }
            other => other,
        }
    }
}

/// 收包任务：解密，把内层包分给它的去处。
pub(super) async fn receive(
    running: Arc<Running>,
    mut inbox: Inbox,
    wg: Weak<WireGuard>,
    shared: Arc<Shared>,
    local_v4: Option<Ipv4Addr>,
    local_v6: Option<Ipv6Addr>,
    mtu: usize,
) {
    let mut datagram = vec![0u8; dial::MAX_PACKET];
    let mut out = vec![0u8; dial::MAX_PACKET];
    let mut batch = 0;
    loop {
        // 报文通道一直有包时 recv 不会让出：收满一批让出一次，别的任务也有机会跑
        batch += 1;
        if batch == dial::READ_BATCH {
            batch = 0;
            tokio::task::yield_now().await;
        }
        let received = match &mut inbox {
            Inbox::Udp(socket) => match socket.recv_from(&mut datagram).await {
                Ok((n, from)) => Ok((0..n, from)),
                Err(e) if dial::udp_reset(&e) => continue,
                Err(e) => Err(e),
            },
            Inbox::Channel(recv) => recv.recv(&mut datagram).await,
        };
        let (range, from) = match received {
            Ok(received) => received,
            Err(e) => {
                // 外层坏了（detour 断开、socket 出错）：整次运行作废，UDP 通道一起关掉，下一次用时重新选路、重新握手
                tracing::debug!("WireGuard 收包失败: {e}");
                running.dead.store(true, Ordering::Relaxed);
                if let Some(wg) = wg.upgrade() {
                    // 会取消这个任务自己：放到最后，之后马上返回
                    wg.invalidate(Some(&running));
                }
                return;
            }
        };
        running.counters.outer_received.inc();
        // 双栈 socket 收到的 IPv4 是映射地址，换回来；原生 IPv6 保留整个地址（链路本地的 scope_id）
        let from = match from {
            SocketAddr::V6(v6) if let Some(v4) = v6.ip().to_ipv4_mapped() => {
                SocketAddr::new(IpAddr::V4(v4), v6.port())
            }
            other => other,
        };
        let datagram = &datagram[range];
        // 所有包先过共用的限速器：握手包验 MAC1，负载高时验 MAC2、没有就要求 cookie（回给完整的来源地址）
        let parsed = match running
            .limiter
            .verify_packet(Some(from.ip()), datagram, &mut out)
        {
            Ok(parsed) => parsed,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                let _ = running.send_outer(cookie, from);
                continue;
            }
            Err(_) => {
                running.counters.wg_decrypt_failures.inc();
                continue;
            }
        };
        let is_data = matches!(parsed, Noise::PacketData(_));
        // 握手回应、cookie、数据包里有接收方的编号：boringtun 用（对端下标 << 8）当基数，直接找到对端；
        // 对端主动的握手没有，解出它的静态公钥认人（不挨个对端试：每个对端会各自回 cookie）
        let index = match parsed {
            Noise::HandshakeInit(init) => {
                parse_handshake_anon(&running.private, &running.public, &init)
                    .ok()
                    .and_then(|half| running.by_key.get(&half.peer_static_public).copied())
            }
            Noise::HandshakeResponse(p) => Some((p.receiver_idx >> 8) as usize),
            Noise::PacketCookieReply(p) => Some((p.receiver_idx >> 8) as usize),
            Noise::PacketData(p) => Some((p.receiver_idx >> 8) as usize),
        };
        let Some((i, peer)) = index.and_then(|i| Some((i, running.peers.get(i)?))) else {
            running.counters.wg_decrypt_failures.inc();
            continue;
        };
        // 只在解密时拿着会话的锁（结果借用的是 out）：回包、分派的时候不拿
        let opened = peer
            .session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .decapsulate(Some(from.ip()), datagram, &mut out);
        let (packet, local) = match opened {
            TunnResult::Err(_) => {
                running.counters.wg_decrypt_failures.inc();
                continue;
            }
            TunnResult::Done => {
                // 认证过的空包（保活）：对端换了地址也跟过去
                if is_data {
                    peer.set_addr(from);
                }
                continue;
            }
            TunnResult::WriteToNetwork(reply) => {
                // 回的是 cookie（各对端共用的内层限速器永不算负载，理论上不会）：只回它，不改地址、不发排着的包
                let cookie = matches!(
                    Tunn::parse_incoming_packet(reply),
                    Ok(Noise::PacketCookieReply(_))
                );
                let _ = running.send_outer(reply, from);
                if cookie {
                    continue;
                }
                // 握手完成后排着的包要接着发：一次取一个，取的时候拿锁，发的时候不拿
                loop {
                    let queued = peer
                        .session
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .decapsulate(None, &[], &mut out);
                    let TunnResult::WriteToNetwork(queued) = queued else {
                        break;
                    };
                    let _ = running.send_outer(queued, from);
                }
                peer.set_addr(from);
                continue;
            }
            TunnResult::WriteToTunnelV4(packet, src) => {
                (packet, (IpAddr::V4(src), local_v4.map(IpAddr::V4)))
            }
            TunnResult::WriteToTunnelV6(packet, src) => {
                (packet, (IpAddr::V6(src), local_v6.map(IpAddr::V6)))
            }
        };
        // 认证通过：对端换了地址就跟过去
        peer.set_addr(from);
        let (src, local) = local;
        // 内层源地址要属于认证了这个包的对端；超过 MTU 的不收
        if running.owner(src) == Some(i) && packet.len() <= mtu {
            shared.dispatch(packet, local);
        } else {
            running.counters.wg_filtered.inc();
        }
    }
}

/// 计时器任务：重新握手、保活。运行坏了（收包出错、被停掉）就退出。
pub(super) async fn timers(running: Arc<Running>) {
    let mut out = vec![0u8; 256];
    let mut tick = tokio::time::interval(TIMER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        if running.dead.load(Ordering::Relaxed) {
            return;
        }
        // 共用的限速器不归哪个 Tunn 管，自己清零（满 1 秒才真清）
        running.limiter.reset_count();
        for peer in &running.peers {
            // 会话过期（很久没有新的密钥交换）不用管：下一个包会重新握手。发的时候不拿着会话的锁
            let due = peer
                .session
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .update_timers(&mut out);
            if let TunnResult::WriteToNetwork(packet) = due
                && let Ok(addr) = peer.addr()
            {
                let _ = running.send_outer(packet, addr);
            }
        }
    }
}

/// 内层包的目标 IP。
/// IP 头里写的长度超过实际长度的（截断了的）不算：补零后长度检查会被骗过去。
fn destination(packet: &[u8]) -> Option<IpAddr> {
    let declared = |at: usize, base: usize| {
        base + usize::from(u16::from_be_bytes([packet[at], packet[at + 1]]))
    };
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 && declared(2, 0) <= packet.len() => {
            Some(IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?))
        }
        6 if packet.len() >= 40 && declared(4, 40) <= packet.len() => {
            Some(IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?))
        }
        _ => None,
    }
}
