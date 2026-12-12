//! TUN 的 TCP 直通 WireGuard（docs/design/endpoint.md 第 5 节）：SYN 判给 WireGuard 节点的连接不交给系统协议栈，
//! 客户端的包改写地址后直接加密发出，回包改回来写回网卡。客户端和远端还是同一条 TCP，内核只记转发状态，
//! 不需要用户态协议栈（iOS 上省下每条连接两份收发缓冲）。
//!
//! - 去程：源地址换成端点的内层地址 + 端点分的本地端口，目标换成真实地址（fake-ip 解析出的 IP、override 后的）。
//!   回程：反过来，源换回客户端连的地址（假 IP 时还是假 IP），目标换回客户端。校验和增量更新。
//! - 带 SYN 的包（客户端的 SYN、远端的 SYN-ACK）把 MSS 压到隧道 MTU 能放下的大小，双方按它切段；
//!   客户端的包还是超过隧道 MTU 时回 ICMP Fragmentation Needed / Packet Too Big，让它按路径 MTU 重发。
//! - 状态只看标志位：远端回了 SYN-ACK、客户端也确认了才算建立（客户端发完 SYN 就不见了的还算握手中，受半开上限）；
//!   两边都发过 FIN 后每个包续一次收尾期（迟到的包、重传的 FIN 还能过去）；任一边发了 RST 也进收尾，
//!   但之后两边还在正常收发的话说明那个 RST 不在接收窗口里、被对方丢了，撤销收尾。
//!   握手从第一个 SYN 起算超时，建立后空闲太久结束。
//! - 每条连接绑在判决时核对过路径的那次 WireGuard 运行上（[`Run`]）：运行结束（换网、外层断了）后它的包发不出去，
//!   也不会发进之后新启动的运行；下一次清理时给客户端发 RST 结束它，客户端重连时按新的运行重新判。
//! - 中途结束（宿主关闭、空闲、握手超时、换网、运行结束）时给两边各发一个 RST：序号用对方最近确认到的位置
//!   （对方发的包里最大的 ACK），这样 RST 落在对方的接收窗口里（RFC 5961）。握手期间给客户端回 RST|ACK。
//! - 每条连接占一个 `tcp-connections` 名额；握手没完成的另有上限。fake-ip 的映射有流量时续期。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tokio::time::Instant;

use super::nat::Flow;
use super::packet::{self, Packet};
use crate::dns::Lease;
use crate::outbound::WireGuard;
use crate::outbound::wireguard::Run;
use crate::tunnel::{Reason, Registration};

/// 握手（从第一个 SYN 起）最多等多久。
const HANDSHAKE: Duration = Duration::from_secs(30);
/// 建立了的连接多久没有包就结束（客户端一般开着 keepalive，比这个短）。
const IDLE: Duration = Duration::from_secs(30 * 60);
/// 两边都发过 FIN、或者有一边 RST 了之后再留多久。
const CLOSING: Duration = Duration::from_secs(10);
/// fake-ip 的映射隔多久续一次期。
const LEASE_KEEP_ALIVE: Duration = Duration::from_secs(10);
/// 握手没完成的连接最多几条（每条占一个 TCP 名额，不能让一阵 SYN 占满）。
const MAX_HALF_OPEN: usize = 256;
/// WireGuard 交回来的包最多排多少个。
const QUEUE: usize = 256;

/// 一条直通的连接。
struct Conn {
    wg: Arc<WireGuard>,
    /// 判决时核对过路径的那次运行，包只经它发。
    run: Run,
    /// 端点给的本地端口。
    port: u16,
    /// 内层的本端地址（端点地址 + 端口）。
    local: SocketAddr,
    /// 真实的远端。
    remote: SocketAddr,
    /// 客户端连的地址（回程的源地址）。
    original: SocketAddr,
    client: SocketAddr,
    conn: Registration,
    _permit: OwnedSemaphorePermit,
    lease: Option<Lease>,
    kept: Instant,
    created: Instant,
    last: Instant,
    /// 客户端 SYN 的初始序号：同一个四元组上 ISN 不同的 SYN 是新连接。
    isn: u32,
    /// 远端回过 SYN-ACK。
    synack: bool,
    established: bool,
    fin_client: bool,
    fin_remote: bool,
    closing: Option<Instant>,
    /// 收尾是 RST 引起的（之后还有正常的包就撤销）。
    reset: bool,
    /// 客户端确认到的位置（它发的包里最大的 ACK）：给它发 RST 用的序号。
    client_ack: Option<u32>,
    /// 远端确认到的位置：给远端发 RST 用的序号。
    remote_ack: Option<u32>,
    /// 客户端 SYN 之后的下一个序号：握手期间给客户端回 RST|ACK 用的确认号。
    syn_next: u32,
}

/// 一块网卡的直通连接，归 TUN 的收包循环（judge.rs）所有。
pub struct Through {
    flows: HashMap<Flow, Conn>,
    /// （端点编号，本地端口）→ 连接。
    by_port: HashMap<(u64, u16), Flow>,
    tx: mpsc::Sender<(u64, u16, Vec<u8>)>,
    rx: mpsc::Receiver<(u64, u16, Vec<u8>)>,
    /// 握手没完成的有几条。
    half_open: usize,
}

/// 新建一条直通要的东西。
pub struct Open {
    pub wg: Arc<WireGuard>,
    /// 判决时准备好、核对过路径的那次运行（[`WireGuard::prepare_for`]）。
    pub run: Run,
    pub remote: SocketAddr,
    pub conn: Registration,
    pub permit: OwnedSemaphorePermit,
    pub lease: Option<Lease>,
}

/// 客户端的一个包怎么处理。
pub enum Client {
    /// 直通处理了（发进隧道，或者丢掉）。
    Done,
    /// 写这个包回网卡（超过隧道 MTU 时的 ICMP）。
    Reply(Vec<u8>),
    /// 不是直通的（或者旧连接让位给同一个四元组上的新连接）：照常判。
    NotMine,
}

impl Through {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        Through {
            flows: HashMap::new(),
            by_port: HashMap::new(),
            tx,
            rx,
            half_open: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// 握手没完成的太多了，不能再开。
    pub fn half_open_full(&self) -> bool {
        self.half_open >= MAX_HALF_OPEN
    }

    /// 新建一条直通，并把它的第一个包（客户端的 SYN，`syn`）发出去。失败时连接表已经关账。
    /// 返回要写回网卡的包（SYN 带的数据超过隧道 MTU 时的 ICMP）。
    pub fn open(&mut self, flow: Flow, open: Open, syn: &mut [u8]) -> Option<Vec<u8>> {
        let Open {
            wg,
            run,
            remote,
            mut conn,
            permit,
            lease,
        } = open;
        let Some(p) = packet::parse(syn) else {
            conn.fail(&"SYN 坏了");
            return None;
        };
        // 判 SYN 的条件保证这时表里没有它；万一有，先清掉旧的，免得覆盖后端口和半开计数还不回去
        self.remove(flow, Reason::Done);
        let Some(local_ip) = wg.local_for(remote.ip()) else {
            conn.fail(&format!("WireGuard {} 没有这种 IP 的地址", wg.tag()));
            return None;
        };
        let port = match wg.open_tcp(self.tx.clone(), remote) {
            Ok(port) => port,
            Err(e) => {
                conn.fail(&e);
                return None;
            }
        };
        let now = Instant::now();
        // 预置结束原因：被悄悄丢掉时不记成正常结束
        conn.fail(&"直通的连接被取消");
        self.by_port.insert((wg.id(), port), flow);
        self.half_open += 1;
        self.flows.insert(
            flow,
            Conn {
                wg,
                run,
                port,
                local: SocketAddr::new(local_ip, port),
                remote,
                original: flow.dst,
                client: flow.client,
                conn,
                _permit: permit,
                lease,
                kept: now,
                created: now,
                last: now,
                isn: p.tcp_seq(syn),
                synack: false,
                established: false,
                fin_client: false,
                fin_remote: false,
                closing: None,
                reset: false,
                client_ack: None,
                remote_ack: None,
                syn_next: p.tcp_next_seq(syn),
            },
        );
        match self.client(flow, syn, &p) {
            Client::Reply(icmp) => Some(icmp),
            _ => None,
        }
    }

    /// 客户端的一个包：是直通的就改写、发进隧道。
    pub fn client(&mut self, flow: Flow, buf: &mut [u8], p: &Packet) -> Client {
        let Some(c) = self.flows.get_mut(&flow) else {
            return Client::NotMine;
        };
        let flags = p.tcp_flags(buf);
        // 同一个四元组来了 ISN 不同的新 SYN（旧的在收尾，或者握手没完成、客户端放弃后用同一个端口重连）：
        // 旧的让位，照常判新连接
        if p.is_pure_syn(buf) && p.tcp_seq(buf) != c.isn && (c.closing.is_some() || !c.established)
        {
            self.remove(flow, Reason::Done);
            return Client::NotMine;
        }
        let now = Instant::now();
        c.last = now;
        if flags & 0x10 != 0 {
            c.client_ack = Some(later(c.client_ack, p.tcp_ack(buf)));
        }
        let payload = p.tcp_payload_len(buf);
        let mtu = c.wg.mtu();
        if p.len > mtu {
            // 隧道放不下：告诉客户端路径 MTU（它按这个重发），不悄悄丢
            return match packet::too_big(&buf[..p.len], mtu) {
                Some(icmp) => Client::Reply(icmp),
                None => Client::Done,
            };
        }
        p.rewrite_tcp(buf, c.local, c.remote);
        p.clamp_mss(buf, mss(mtu, c.remote));
        match c.run.send_ip(&buf[..p.len]) {
            Ok(()) => c.conn.handle().upload(payload),
            Err(e) => tracing::debug!("{} → {} 发进 WireGuard 失败: {e}", flow.client, flow.dst),
        }
        // 客户端确认了远端的 SYN-ACK：建立
        if c.synack && !c.established && flags & 0x16 == 0x10 {
            c.established = true;
            self.half_open -= 1;
            c.conn.handle().established(true);
            c.conn.end(Reason::Done);
        }
        c.track(flags, true, now);
        Client::Done
    }

    /// 等 WireGuard 交回来的下一个包。可以在等待中途取消。
    pub async fn next(&mut self) -> (u64, u16, Vec<u8>) {
        self.rx.recv().await.expect("自己留着发送端，不会关")
    }

    /// 远端的一个包（WireGuard `endpoint` 交回来的，本地端口 `port`）：改回给客户端的样子，返回要写回网卡的包。
    pub fn remote(&mut self, endpoint: u64, port: u16, mut packet: Vec<u8>) -> Option<Vec<u8>> {
        let flow = *self.by_port.get(&(endpoint, port))?;
        let c = self.flows.get_mut(&flow)?;
        // 隧道后面的路径 MTU 错误：换回客户端的样子交给它，不动连接的状态（不算活动、不算流量、不改收尾）
        if let Some((mtu, quote)) = packet::path_mtu_error(&packet) {
            return too_big_for_client(c, &packet[quote], mtu);
        }
        let p = packet::parse(&packet)?;
        if p.src != c.remote || p.dst != c.local {
            return None;
        }
        let flags = p.tcp_flags(&packet);
        let now = Instant::now();
        c.last = now;
        if flags & 0x10 != 0 {
            c.remote_ack = Some(later(c.remote_ack, p.tcp_ack(&packet)));
        }
        if let Some(lease) = &c.lease
            && now.duration_since(c.kept) >= LEASE_KEEP_ALIVE
        {
            lease.keep_alive();
            c.kept = now;
        }
        let payload = p.tcp_payload_len(&packet);
        p.rewrite_tcp(&mut packet, c.original, c.client);
        // 远端的 SYN-ACK 也压 MSS：客户端发过去的段同样要能放进隧道
        p.clamp_mss(&mut packet, mss(c.wg.mtu(), c.remote));
        c.conn.handle().download(payload);
        if flags & 0x12 == 0x12 {
            c.synack = true;
        }
        if flags & 0x04 != 0 && !c.established {
            c.conn.fail(&"被远端拒绝");
        }
        c.track(flags, false, now);
        Some(packet)
    }

    /// 清掉收尾完的、握手超时的、空闲太久的、被宿主关闭的、运行已经结束的连接；返回要写回网卡的 RST。
    pub fn expire(&mut self, now: Instant) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        // 运行结束了（外层断了、被停掉）：这条连接的包再也发不出去，也不能发进之后新启动的运行，给客户端 RST
        let ended: Vec<Flow> = self
            .flows
            .iter()
            .filter(|(_, c)| !c.run.is_alive())
            .map(|(flow, _)| *flow)
            .collect();
        for flow in ended {
            out.extend(self.abort(flow));
            if let Some(mut c) = self.take(flow) {
                c.conn
                    .fail(&"WireGuard 的这次运行结束了（外层断了或者停止）");
            }
        }
        let done: Vec<(Flow, Reason)> = self
            .flows
            .iter()
            .filter_map(|(flow, c)| {
                let reason = if c
                    .closing
                    .is_some_and(|at| now.duration_since(at) >= CLOSING)
                {
                    Reason::Done
                } else if c.closing.is_some() {
                    return None;
                } else if c.conn.handle().close_requested() {
                    Reason::Closed
                } else if !c.established && now.duration_since(c.created) >= HANDSHAKE {
                    Reason::Error
                } else if now.duration_since(c.last) >= IDLE {
                    Reason::Idle
                } else {
                    return None;
                };
                Some((*flow, reason))
            })
            .collect();
        for (flow, reason) in done {
            if reason != Reason::Done {
                out.extend(self.abort(flow));
            }
            self.remove(flow, reason);
        }
        out
    }

    /// 网络变了：所有连接结束（客户端重连时按新网络重新判），给客户端发 RST（隧道已经停了，远端那边发不出去）。
    pub fn reset(&mut self) -> Vec<Vec<u8>> {
        let flows: Vec<Flow> = self.flows.keys().copied().collect();
        let mut out = Vec::new();
        for flow in flows {
            out.extend(self.abort(flow));
            self.remove(flow, Reason::NetworkChanged);
        }
        out
    }

    /// 中途结束一条连接：给远端发 RST（经隧道），返回给客户端的 RST。
    fn abort(&mut self, flow: Flow) -> Option<Vec<u8>> {
        let c = self.flows.get(&flow)?;
        if let Some(seq) = c.remote_ack
            && let Some(rst) = packet::tcp_rst_seq(c.local, c.remote, seq)
        {
            let _ = c.run.send_ip(&rst);
        }
        match c.client_ack {
            Some(seq) => packet::tcp_rst_seq(c.original, c.client, seq),
            // 握手期间客户端还没确认过什么：回 RST|ACK，确认它的 SYN
            None => packet::tcp_rst(c.original, c.client, c.syn_next),
        }
    }

    fn remove(&mut self, flow: Flow, reason: Reason) {
        let Some(mut c) = self.take(flow) else {
            return;
        };
        match reason {
            Reason::Error => c.conn.fail(&"握手没完成"),
            Reason::Done if !c.established => {}
            reason => c.conn.end(reason),
        }
    }
}

impl Through {
    /// 从表里摘掉一条连接：还端口、改半开计数。连接表的记录跟着返回的连接结束，结束原因由调用方写。
    fn take(&mut self, flow: Flow) -> Option<Conn> {
        let c = self.flows.remove(&flow)?;
        if !c.established {
            self.half_open -= 1;
        }
        self.by_port.remove(&(c.wg.id(), c.port));
        c.wg.close_tcp(c.port, &self.tx);
        Some(c)
    }
}

impl Conn {
    /// 一个包经过（`from_client`：客户端发的）：更新收尾状态。
    fn track(&mut self, flags: u8, from_client: bool, now: Instant) {
        if flags & 0x04 != 0 {
            if self.closing.is_none() {
                self.closing = Some(now);
                self.reset = true;
            }
            return;
        }
        // RST 之后还有正常的包：那个 RST 被对方丢了（不在接收窗口里），连接还活着。
        // 真被 RST 了的一边再收到包会再回 RST，重新进收尾
        if self.reset {
            self.reset = false;
            self.closing = None;
        }
        if flags & 0x01 != 0 {
            if from_client {
                self.fin_client = true;
            } else {
                self.fin_remote = true;
            }
        }
        // 两边都 FIN 了：每个包续一次，重传的数据、FIN 还能过去
        if self.fin_client && self.fin_remote {
            self.closing = Some(now);
        }
    }
}

impl Drop for Through {
    /// TUN 入站结束：还回端点的端口。
    fn drop(&mut self) {
        for c in self.flows.values() {
            c.wg.close_tcp(c.port, &self.tx);
        }
    }
}

/// 隧道里来的路径 MTU 错误（引用的是 `c.local → c.remote` 的包）换成给客户端的：引用改成 `c.client → c.original`，
/// 由 `c.original` 发给客户端。MTU 不合理的（IPv4 小于 68、IPv6 小于 1280、不小于原包长）丢掉；IPv4 的 0（老路由器）原样给，
/// 客户端自己回退。客户端的包和内层包一样长（直通只改地址），MTU 不用换算，只是不超过隧道的 MTU。
fn too_big_for_client(c: &Conn, quote: &[u8], mtu: u32) -> Option<Vec<u8>> {
    let quoted = packet::quoted_tcp(quote)?;
    if quoted.src != c.local || quoted.dst != c.remote {
        return None;
    }
    let len = u32::try_from(quoted.len).unwrap_or(u32::MAX);
    let floor = if c.remote.is_ipv4() { 68 } else { 1280 };
    let mtu = match mtu {
        0 if c.remote.is_ipv4() => 0,
        mtu if mtu < floor || mtu >= len => return None,
        mtu => mtu.min(u32::try_from(c.wg.mtu()).unwrap_or(u32::MAX)),
    };
    let mut quote = quote.to_vec();
    quoted.rewrite(&mut quote, c.client, c.original);
    packet::too_big_quoting(c.original.ip(), c.client.ip(), &quote, mtu)
}

/// 两个序号里靠后的（按回绕比较）。
fn later(current: Option<u32>, new: u32) -> u32 {
    match current {
        Some(current) if (new.wrapping_sub(current) as i32) < 0 => current,
        _ => new,
    }
}

/// 经过 MTU 是 `mtu` 的隧道时 TCP 的 MSS：减去 IP 头和 TCP 头（MSS 本来就不含选项，发送方自己扣）。
fn mss(mtu: usize, remote: SocketAddr) -> u16 {
    let headers = if remote.is_ipv4() { 40 } else { 60 };
    u16::try_from(mtu.saturating_sub(headers)).unwrap_or(u16::MAX)
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;
    use tokio::sync::Semaphore;

    use super::*;
    use crate::config::Config;
    use crate::outbound::Via;
    use crate::outbound::ping::EchoBackend;
    use crate::outbound::wireguard::fake;
    use crate::session::{Address, Metadata, Network};

    /// 直通的连接绑在判决时那次运行上：运行作废（换网、外层断了）后又有人启动了新的运行，这条连接的包不能发进
    /// 新的运行（它的 detour 路径可能不一样，没检查过）；下一次清理给客户端 RST，连接表记成出错结束。
    #[tokio::test]
    async fn flow_stays_on_its_run() {
        let mut peer = fake::Peer::new().await;
        let config = Config::parse(&format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{}route: {{ final: wg }}",
            fake::endpoint(peer.addr())
        ))
        .unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let wg = tunnel.endpoints().pop().unwrap();
        let run = wg.prepare_for(Via::Local, tunnel.dns()).await.unwrap();
        let client: SocketAddr = "172.19.0.2:8000".parse().unwrap();
        let dst: SocketAddr = "10.77.0.9:80".parse().unwrap();
        let flow = Flow { client, dst };
        let tcp = |seq: u32, syn: bool| {
            let mut builder =
                PacketBuilder::ipv4([172, 19, 0, 2], [10, 77, 0, 9], 64).tcp(8000, 80, seq, 65535);
            builder = if syn { builder.syn() } else { builder.ack(1) };
            let mut packet = Vec::new();
            builder.write(&mut packet, &[]).unwrap();
            packet
        };
        let mut through = Through::new();
        let meta = Metadata::new("tun".into(), Network::Tcp, client, Address::Ip(dst));
        let open = Open {
            wg: wg.clone(),
            run,
            remote: dst,
            conn: tunnel.open_record(&meta),
            permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            lease: None,
        };
        let mut syn = tcp(100, true);
        assert!(through.open(flow, open, &mut syn).is_none());
        let first = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        assert!(packet::parse(&first).unwrap().is_pure_syn(&first));

        // 这次运行作废，之后又准备了一次（别的连接要用）：现在是新的运行
        wg.reset();
        wg.prepare(tunnel.dns()).await.unwrap();
        let mut ack = tcp(101, false);
        let p = packet::parse(&ack).unwrap();
        assert!(matches!(through.client(flow, &mut ack, &p), Client::Done));
        assert!(
            tokio::time::timeout(Duration::from_millis(300), peer.recv())
                .await
                .is_err(),
            "旧连接的包发进了新的运行"
        );

        let rsts = through.expire(Instant::now());
        assert_eq!(rsts.len(), 1);
        let p = packet::parse(&rsts[0]).unwrap();
        assert!(p.is_rst(&rsts[0]));
        assert_eq!((p.src, p.dst), (dst, client), "RST 发给客户端");
        assert!(through.is_empty());
        let records = tunnel.connections().read(0, 64, false).connections;
        let record = records.iter().find(|c| c.network == Network::Tcp).unwrap();
        assert_eq!(record.reason, Some(Reason::Error));
        assert!(
            record
                .error
                .as_deref()
                .is_some_and(|e| e.contains("运行结束")),
            "{record:?}"
        );
        for task in wg.shutdown() {
            let _ = task.await;
        }
    }
}
