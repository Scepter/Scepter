//! TUN 的 TCP 在 SYN 上路由（docs/design/icmp.md 第 6 节、docs/design/reject.md 第 4 节）。
//!
//! 以前 SYN 直接改写交给系统协议栈，accept 之后才路由，被拒绝的客户端看到的是"连上后马上被重置"。
//! 现在新连接的 SYN 先路由：
//! - 拒绝：`default` 直接回 RST，`drop` 吞掉 SYN，客户端在建连阶段就失败 / 超时，不占 TCP 名额；
//! - 交给出站（或劫持成 DNS）：分转换端口、把 SYN 改写给系统协议栈，路由结果放进交接表（[`Handoff`]），
//!   accept 后直接用它拨号，不再路由、不再选节点（load-balance 的 pick 会推进轮转，只能选一次）；
//! - 路由失败：回 RST。
//!
//! **同步快路径**：路由的 future 建好后先就地 poll 一次。目标是 IP、fake-ip 反查在内存、没碰到要等 DNS 的规则时
//! 它当场就完成，不暂存 SYN、不起任务。还要等（DNS）的，把**同一个** future 放进任务里接着跑，SYN 暂存，
//! 期间客户端重传的 SYN 换掉暂存的，不重新路由。future 本身就是续判的状态，不会重复 pick、不会重读模式。
//!
//! **哪些 SYN 要判**：纯 SYN（没有 ACK、RST），而且这个连接的转换没被监听接受着、也不在交接表里。
//! 转换在连接结束后还要隔离一段时间（[`nat`](super::nat)），同一个四元组重连时 SYN 落在旧转换上，也要判。
//! 只有判决通过的 SYN 能分转换端口；端口用完时回 RST。
//!
//! 连接表的记录归这里持有（暂存期间、交接期间），任务被取消、换网、过期时按实际情况关账。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, Sleep};

use super::super::Throttle;
use super::nat::Flow;
use super::through::{Client, Open, Through};
use super::{Side, Stack};
use crate::dns::Lease;
use crate::mode::Mode;
use crate::outbound::WireGuard;
use crate::packet::{self, Packet};
use crate::route::{Basis, RejectMethod};
use crate::session::{Address, Metadata, Network};
use crate::tunnel::{CONNECT_TIMEOUT, Live, Reason, Registration, Reject, Target, Tunnel};

/// 同时等判决的 SYN 最多几个，满了丢掉新的（客户端约 1 秒后重传）。
const MAX_PENDING: usize = 512;
/// 暂存的 SYN 最多占多少字节（按实际长度算）。
const MAX_PENDING_BYTES: usize = 1 << 20;
/// 交接表最多几条，满了不再交给系统栈（丢掉 SYN）。
const MAX_HANDOFF: usize = 1024;
/// 交接条目最多等多久 accept：本机的握手是亚毫秒级的，等不到多半是客户端放弃了。
const HANDOFF_WAIT: Duration = Duration::from_secs(5);
/// 拒绝的结果最多记几个。
const MAX_REJECTED: usize = 1024;
/// `default` 的拒绝记多久：客户端收到 RST 就不再重传了，只是挡一下在路上的重传。
const REJECT_TTL: Duration = Duration::from_secs(3);
/// `drop` 的拒绝记多久：客户端会按退避重传 SYN 大约 75 秒（Linux 默认 6 次），期间不重新路由、不重复计数。
const DROP_TTL: Duration = Duration::from_secs(75);
/// 同一个连接最多隔多久回一次 RST。
const RST_INTERVAL: Duration = Duration::from_secs(1);
/// 有待清理的东西时多久扫一次（过期的交接、拒绝结果）。
const SWEEP: Duration = Duration::from_secs(1);
/// 转换端口用完的告警至少隔多久一次。
const EXHAUSTED_WARN: Duration = Duration::from_secs(10);

/// 路由已经做完、等 accept 的连接：转换端口 → 路由结果。TUN 的收包循环放进去，监听接受连接时取走。
#[derive(Default)]
pub struct Handoff {
    entries: Mutex<HashMap<(bool, u16), Routed>>,
}

/// 一条路由完、还没 accept 的连接。
pub struct Routed {
    /// 判它的那份配置，拨号、转发接着用：重载以后 `target` 在新的配置里对不上。
    pub tunnel: Arc<Tunnel>,
    pub meta: Metadata,
    pub conn: Registration,
    pub target: Target,
    /// 路由开始时定的期限：路由和拨号共用（[`CONNECT_TIMEOUT`]）。
    pub deadline: Instant,
    /// 交接条目到这时还没被取走就作废。
    expires: Instant,
}

impl Handoff {
    /// 监听接受了 `port`（`v6` 那张转换表）上的连接：取走它的路由结果。过了期限的自己作废（关账成"握手没完成"），
    /// 不靠后台的清理赶在 accept 之前把它删掉。
    pub fn take(&self, v6: bool, port: u16) -> Option<Routed> {
        let mut routed = self.lock().remove(&(v6, port))?;
        if routed.expires <= Instant::now() {
            routed.conn.fail(&"握手没完成");
            return None;
        }
        Some(routed)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(bool, u16), Routed>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 收包循环对这个包要做的。
pub enum Out {
    /// 丢掉。
    Drop,
    /// 包已经原地改写好了，写回网卡。
    Write,
    /// 写这个新包（RST，或者暂存的 SYN 改写好了）。
    Packet(Vec<u8>),
}

/// 一个等判决的 SYN。
struct Pending {
    epoch: u64,
    conn: Registration,
    /// 最新的那个 SYN（重传的换掉旧的）。
    syn: Vec<u8>,
    isn: u32,
    basis: Basis,
    /// 路由开始时定的期限。
    deadline: Instant,
    task: AbortHandle,
}

/// 一个被拒绝的连接。
struct Rejected {
    method: RejectMethod,
    /// 被拒绝的那次握手的初始序号：一样的是重传，不一样的是新连接（重新判、重新记）。
    isn: u32,
    until: Instant,
    /// 判决的依据，变了就不算数，见 [`Basis`]。
    basis: Basis,
    lease: Option<Lease>,
    last_rst: Option<Instant>,
}

/// 判决：交给系统栈的（出站、劫持、拒绝），或者直通 WireGuard（端点，真实的远端地址）。
enum Decision {
    Target(Target),
    Through(Arc<WireGuard>, crate::outbound::wireguard::Run, SocketAddr),
}

type Routing = Pin<Box<dyn Future<Output = (Metadata, io::Result<Decision>)> + Send>>;

/// 一块网卡的 SYN 判决，归 TUN 的收包循环所有。
pub struct Judge {
    /// 现在的配置，和它被换掉的通知。
    tunnel: Arc<Tunnel>,
    tunnels: watch::Receiver<Arc<Tunnel>>,
    inbound: Arc<str>,
    pending: HashMap<Flow, Pending>,
    pending_bytes: usize,
    next_epoch: u64,
    /// 还在等 DNS 的路由：（连接，代号，路由后的元数据，结果）。
    tasks: JoinSet<(Flow, u64, Metadata, io::Result<Decision>)>,
    /// 路由任务 → 它判的连接和代号（任务崩了时找回 pending；代号对不上的是同一个连接后来的判决，不动）。
    task_flows: HashMap<tokio::task::Id, (Flow, u64)>,
    rejected: HashMap<Flow, Rejected>,
    handoff: Arc<Handoff>,
    /// 直通 WireGuard 的连接。
    through: Through,
    /// 要写回网卡、还没交出去的包（关闭直通连接时的 RST）。
    out: VecDeque<Vec<u8>>,
    /// 转换端口用完的告警。
    exhausted: Throttle,
    resets: watch::Receiver<()>,
    sweep: Pin<Box<Sleep>>,
}

impl Judge {
    pub fn new(live: &Live, inbound: Arc<str>, handoff: Arc<Handoff>) -> Self {
        let (tunnel, tunnels) = live.follow();
        Judge {
            resets: tunnel.shared().reset_receiver(),
            tunnel,
            tunnels,
            inbound,
            pending: HashMap::new(),
            pending_bytes: 0,
            next_epoch: 0,
            tasks: JoinSet::new(),
            task_flows: HashMap::new(),
            rejected: HashMap::new(),
            handoff,
            through: Through::new(),
            out: VecDeque::new(),
            exhausted: Throttle::new(EXHAUSTED_WARN),
            sweep: Box::pin(tokio::time::sleep(SWEEP)),
        }
    }

    /// 客户端发来的 TCP 包（不是系统栈的回包）。纯 SYN 按需要判决；RST 清掉还没 accept 的交接；
    /// 别的照常改写给系统栈。`buf` 是整个包，可能被原地改写。
    pub fn client_packet(&mut self, stack: &Stack, buf: &mut [u8], p: &Packet) -> Out {
        self.check_reset();
        let Some(side) = stack.side_for(p.dst) else {
            return Out::Drop;
        };
        let flow = Flow {
            client: p.src,
            dst: p.dst,
        };
        // 直通 WireGuard 的连接：改写了直接发进隧道
        match self.through.client(flow, buf, p) {
            Client::Done => return Out::Drop,
            Client::Reply(packet) => return Out::Packet(packet),
            Client::NotMine => {}
        }
        let rst = p.is_rst(buf);
        let syn = p.is_pure_syn(buf);
        // 坏包不能触发路由、RST，也不能清掉暂存的 SYN、交接（以前由系统栈丢掉）
        if (rst || syn) && !p.tcp_checksum_ok(buf) {
            return Out::Drop;
        }
        if rst {
            self.client_gave_up(side, flow);
        } else if syn {
            // 先锁交接表再查转换（和 apply、handle_tcp 的顺序一致）：中间被 accept 取走也不会误判成新连接
            let accepted = {
                let handoff = self.handoff.lock();
                side.nat
                    .lookup(flow)
                    .is_some_and(|(port, open)| open || handoff.contains_key(&(side.is_v6(), port)))
            };
            if !accepted {
                return self.syn(stack, side, flow, buf, p);
            }
        }
        // 已有连接的包（包括握手中重传的 SYN）：照旧改写
        match stack.tcp(buf, p) {
            true => Out::Write,
            false => Out::Drop,
        }
    }

    /// 一个要判决的 SYN。
    fn syn(&mut self, stack: &Stack, side: &Side, flow: Flow, buf: &mut [u8], p: &Packet) -> Out {
        if !stack.allowed(p.dst) {
            return Out::Drop;
        }
        let isn = p.tcp_seq(buf);
        let now = Instant::now();
        // 还在判：换成最新的 SYN（重传或者新的握手，判决对最新的那个生效），不重新路由
        if let Some(pending) = self.pending.get_mut(&flow) {
            let bytes = self.pending_bytes - pending.syn.len() + p.len;
            if buf.len() <= stack.mtu && bytes <= MAX_PENDING_BYTES {
                self.pending_bytes = bytes;
                pending.syn = buf[..p.len].to_vec();
                pending.isn = isn;
            }
            return Out::Drop;
        }
        // 刚拒绝过
        if let Some(entry) = self.rejected.get_mut(&flow) {
            let stale = now >= entry.until
                || entry.isn != isn
                || entry.basis != self.tunnel.router().basis()
                || entry.lease.as_ref().is_some_and(|l| !l.valid());
            if !stale {
                if entry.method == RejectMethod::Drop
                    || entry
                        .last_rst
                        .is_some_and(|at| now.duration_since(at) < RST_INTERVAL)
                {
                    return Out::Drop;
                }
                entry.last_rst = Some(now);
                return rst(stack, buf, p);
            }
            self.rejected.remove(&flow);
        }
        // TCP 名额满了：accept 后也会被马上关掉，不用判。不计数（重传的 SYN 会重复算），accept 时满了才计
        if self.tunnel.shared().tcp_available() == 0 {
            tracing::debug!("TCP 连接满了，丢掉 {} → {} 的 SYN", flow.client, flow.dst);
            return Out::Drop;
        }
        let mut meta = Metadata::new(
            self.inbound.clone(),
            Network::Tcp,
            flow.client,
            Address::from_ip(p.dst.ip(), p.dst.port()),
        );
        let conn = self.tunnel.shared().open_record(&meta);
        let handle = conn.handle().clone();
        let basis = self.tunnel.router().basis();
        let deadline = now + CONNECT_TIMEOUT;
        let tunnel = self.tunnel.clone();
        let v6 = p.dst.is_ipv6();
        let mut routing: Routing = Box::pin(async move {
            let decision = decide(&tunnel, &mut meta, &handle, basis.mode, deadline, v6).await;
            (meta, decision)
        });
        // 同步快路径：先就地 poll 一次
        let mut cx = Context::from_waker(Waker::noop());
        if let Poll::Ready((meta, target)) = routing.as_mut().poll(&mut cx) {
            return self.apply(
                stack, side, flow, conn, meta, target, basis, deadline, isn, buf,
            );
        }
        // 要暂存了才看暂存的上限：当场判完的不受它影响
        let mut conn = conn;
        if self.pending.len() >= MAX_PENDING
            || self.pending_bytes + p.len > MAX_PENDING_BYTES
            || buf.len() > stack.mtu
        {
            tracing::debug!("等判决的 SYN 太多，丢掉 {} → {}", flow.client, flow.dst);
            conn.fail(&"等判决的 SYN 太多");
            return Out::Drop;
        }
        let epoch = self.next_epoch;
        self.next_epoch += 1;
        let task = self.tasks.spawn(self.tunnel.shared().track(async move {
            let (meta, target) = routing.await;
            (flow, epoch, meta, target)
        }));
        self.task_flows.insert(task.id(), (flow, epoch));
        // 预置结束原因：被悄悄丢掉（入站结束、停止）时不记成正常结束；判完会改成实际的
        conn.fail(&"判决被取消");
        self.pending_bytes += p.len;
        self.pending.insert(
            flow,
            Pending {
                epoch,
                conn,
                syn: buf[..p.len].to_vec(),
                isn,
                basis,
                deadline,
                task,
            },
        );
        Out::Drop
    }

    /// 等下一个异步判决完成，返回要写回网卡的包。可以在等待中途取消。
    pub async fn recv(&mut self, stack: &Stack) -> Vec<u8> {
        loop {
            self.check_reset();
            if let Some(packet) = self.out.pop_front() {
                return packet;
            }
            let busy = !self.rejected.is_empty()
                || !self.handoff.lock().is_empty()
                || !self.through.is_empty();
            tokio::select! {
                // 换网先处理：不能把旧网络的判决改写进系统栈。到期的清理排在数据之前：直通的回包一直有的时候，
                // 排在后面就一直轮不到它（过期的交接、拒绝结果、宿主关掉的直通连接都等着它）。
                // 它清理完要一秒后才再到期，不会反过来饿着数据
                biased;
                Ok(()) = self.resets.changed() => {
                    self.resets.mark_unchanged();
                    self.reset();
                }
                Ok(()) = self.tunnels.changed() => self.follow(),
                () = &mut self.sweep, if busy => {
                    self.expire(Instant::now());
                    self.sweep.as_mut().reset(Instant::now() + SWEEP);
                }
                Some(joined) = self.tasks.join_next_with_id() => {
                    let (flow, epoch, meta, target) = match joined {
                        Ok((id, result)) => {
                            self.task_flows.remove(&id);
                            result
                        }
                        // 路由任务崩了：这个连接不能一直卡在等判决
                        Err(e) if e.is_panic() => {
                            if let Some((flow, epoch)) = self.task_flows.remove(&e.id())
                                && self.pending.get(&flow).is_some_and(|p| p.epoch == epoch)
                                && let Some(mut pending) = self.pending.remove(&flow)
                            {
                                self.pending_bytes -= pending.syn.len();
                                pending.conn.fail(&"路由任务崩了");
                            }
                            continue;
                        }
                        // 被取消的（换网、客户端放弃）已经处理过
                        Err(e) => {
                            self.task_flows.remove(&e.id());
                            continue;
                        }
                    };
                    if self.pending.get(&flow).is_none_or(|p| p.epoch != epoch) {
                        continue;
                    }
                    let pending = self.pending.remove(&flow).expect("刚找到");
                    self.pending_bytes -= pending.syn.len();
                    let Some(side) = stack.side_for(flow.dst) else { continue };
                    let mut syn = pending.syn;
                    let out = self.apply(
                        stack, side, flow, pending.conn, meta, target, pending.basis,
                        pending.deadline, pending.isn, &mut syn,
                    );
                    match out {
                        Out::Drop => {}
                        Out::Write => return syn,
                        Out::Packet(packet) => return packet,
                    }
                }
                (endpoint, port, packet) = self.through.next() => {
                    if let Some(packet) = self.through.remote(endpoint, port, packet) {
                        return packet;
                    }
                }
            }
        }
    }

    /// 执行判决。`syn` 是要判的那个 SYN（整个包），交给系统栈时原地改写它。
    #[allow(clippy::too_many_arguments)]
    fn apply(
        &mut self,
        stack: &Stack,
        side: &Side,
        flow: Flow,
        mut conn: Registration,
        mut meta: Metadata,
        decision: io::Result<Decision>,
        basis: Basis,
        deadline: Instant,
        isn: u32,
        syn: &mut [u8],
    ) -> Out {
        let Some(p) = packet::parse(syn) else {
            conn.fail(&"SYN 坏了");
            return Out::Drop;
        };
        // 判决期间假 IP 的映射回收了：结果属于旧域名，作废，不回包、不记着，等重传的 SYN 重新判
        if meta.fake.as_ref().is_some_and(|l| !l.valid()) {
            conn.fail(&"判决期间 fake-ip 的映射被回收了");
            return Out::Drop;
        }
        if conn.handle().close_requested() {
            conn.end(Reason::Closed);
            return rst(stack, syn, &p);
        }
        let target = match decision {
            Ok(Decision::Through(wg, run, remote)) => {
                // 直通也占一个 TCP 名额（和交给系统栈的一样受 tcp-connections 限制）
                if self.through.half_open_full() {
                    conn.fail(&"握手中的直通连接太多");
                    return Out::Drop;
                }
                // tcp_permit 满了时自己记一次拒绝
                let Some(permit) = self.tunnel.shared().tcp_permit() else {
                    conn.fail(&"TCP 连接满了");
                    return Out::Drop;
                };
                let open = Open {
                    wg,
                    run,
                    remote,
                    conn,
                    permit,
                    lease: meta.fake.take(),
                };
                return match self.through.open(flow, open, syn) {
                    Some(icmp) => Out::Packet(icmp),
                    None => Out::Drop,
                };
            }
            Ok(Decision::Target(target)) => Ok(target),
            Err(e) => Err(e),
        };
        match target {
            Ok(Target::Reject(method)) => {
                self.tunnel.shared().count_reject(method);
                conn.handle().rejected();
                conn.end(Reason::Rejected);
                let now = Instant::now();
                self.remember(
                    flow,
                    Rejected {
                        method,
                        isn,
                        until: now
                            + match method {
                                RejectMethod::Default => REJECT_TTL,
                                RejectMethod::Drop => DROP_TTL,
                            },
                        basis,
                        lease: meta.fake.take(),
                        last_rst: (method == RejectMethod::Default).then_some(now),
                    },
                );
                match method {
                    RejectMethod::Default => rst(stack, syn, &p),
                    RejectMethod::Drop => Out::Drop,
                }
            }
            Ok(target) => {
                let mut handoff = self.handoff.lock();
                // 等 accept 的连接 accept 时各要一个 TCP 名额：不够了就别交给系统栈（accept 后会被直接丢掉）
                if handoff.len() >= MAX_HANDOFF
                    || self.tunnel.shared().tcp_available() <= handoff.len()
                {
                    drop(handoff);
                    self.tunnel.shared().reject(Reject::TcpConnection);
                    conn.fail(&"TCP 连接满了");
                    return Out::Drop;
                }
                // 分转换端口、改写 SYN 交给系统栈。端口用完时回 RST：客户端马上失败，不用一遍遍重传 SYN 等超时
                let Some(port) = side.nat.allocate(flow) else {
                    drop(handoff);
                    self.ports_exhausted(Instant::now());
                    conn.fail(&"转换端口用完了");
                    return rst(stack, syn, &p);
                };
                let listener = std::net::SocketAddr::new(side.net.addr(), side.port);
                p.rewrite_tcp(syn, std::net::SocketAddr::new(side.peer, port), listener);
                let expires = (Instant::now() + HANDOFF_WAIT).min(deadline);
                // 预置结束原因：过期、换网、入站结束时没人取走就是没完成握手；accept 后会改成实际的
                conn.fail(&"握手没完成");
                handoff.insert(
                    (side.is_v6(), port),
                    Routed {
                        tunnel: self.tunnel.clone(),
                        meta,
                        conn,
                        target,
                        deadline,
                        expires,
                    },
                );
                Out::Write
            }
            Err(e) => {
                conn.fail(&e);
                rst(stack, syn, &p)
            }
        }
    }

    /// 转换端口用完了（在用的和刚结束、还在隔离期里的连接太多）：限频告警，不逐个记。
    fn ports_exhausted(&mut self, now: Instant) {
        if let Some(more) = self.exhausted.hit(now) {
            tracing::warn!(
                "入站 {} 的 TCP 转换端口用完了（在用的和刚结束、还在隔离期里的连接太多），新连接回 RST{}",
                self.inbound,
                Throttle::since_last(more)
            );
        }
    }

    fn remember(&mut self, flow: Flow, entry: Rejected) {
        if self.rejected.len() >= MAX_REJECTED {
            self.expire(Instant::now());
            if self.rejected.len() >= MAX_REJECTED
                && let Some(oldest) = self
                    .rejected
                    .iter()
                    .min_by_key(|(_, r)| r.until)
                    .map(|(f, _)| *f)
            {
                self.rejected.remove(&oldest);
            }
        }
        self.rejected.insert(flow, entry);
    }

    /// 客户端发了 RST：还在判的、等 accept 的都不用了。
    fn client_gave_up(&mut self, side: &Side, flow: Flow) {
        if let Some(mut pending) = self.pending.remove(&flow) {
            pending.task.abort();
            self.pending_bytes -= pending.syn.len();
            pending.conn.fail(&"握手还没完成客户端就放弃了");
        }
        if let Some((port, false)) = side.nat.lookup(flow)
            && let Some(mut routed) = self.handoff.take(side.is_v6(), port)
        {
            routed.conn.fail(&"握手还没完成客户端就放弃了");
        }
    }

    /// 清掉过期的交接条目、拒绝结果。
    fn expire(&mut self, now: Instant) {
        self.handoff.lock().retain(|_, routed| {
            let keep = routed.expires > now;
            if !keep {
                routed.conn.fail(&"握手没完成");
            }
            keep
        });
        self.rejected.retain(|_, r| r.until > now);
        let rsts = self.through.expire(now);
        self.out.extend(rsts);
    }

    fn check_reset(&mut self) {
        if self.resets.has_changed().unwrap_or(false) {
            self.resets.mark_unchanged();
            self.reset();
        }
        if self.tunnels.has_changed().unwrap_or(false) {
            self.follow();
        }
    }

    /// 换网：还在判的、等 accept 的都作废（客户端重传的 SYN 按新网络重新判），记着的拒绝也不算了。
    fn reset(&mut self) {
        for (_, mut routed) in self.handoff.lock().drain() {
            routed.conn.end(Reason::NetworkChanged);
        }
        self.forget(Reason::NetworkChanged);
    }

    /// 重载了，换到新的配置：还在判的重新判，记着的拒绝不算了，直通的连接结束（WireGuard 换了一个，旧的已经停了）。
    /// 等 accept 的已经判完，照旧接着走（[`Routed::tunnel`]）。
    fn follow(&mut self) {
        self.tunnel = self.tunnels.borrow_and_update().clone();
        self.forget(Reason::Reloaded);
    }

    fn forget(&mut self, reason: Reason) {
        for (_, mut pending) in self.pending.drain() {
            pending.task.abort();
            pending.conn.end(reason);
        }
        self.pending_bytes = 0;
        self.task_flows.clear();
        self.rejected.clear();
        let rsts = self.through.reset(reason);
        self.out.extend(rsts);
    }
}

/// 路由（限时），选到 WireGuard 节点的再准备好端点、解析出真实的远端（和客户端连的同一种 IP）：这条连接直通。
async fn decide(
    tunnel: &Tunnel,
    meta: &mut Metadata,
    handle: &crate::tunnel::Handle,
    mode: Mode,
    deadline: Instant,
    v6: bool,
) -> io::Result<Decision> {
    let target = tunnel.route_until(meta, handle, mode, deadline).await?;
    let Target::Forward(picked) = &target else {
        return Ok(Decision::Target(target));
    };
    let Some(wg) = picked.node.wireguard().cloned() else {
        return Ok(Decision::Target(target));
    };
    let resolve = async {
        // 直通的连接绑在核对过路径的这次运行上（inbound/tun/through.rs）
        let run = wg.prepare_for(picked.via(), tunnel.dns()).await?;
        let ip = wg.echo_target(meta.dial(), tunnel.dns(), v6).await?;
        io::Result::Ok((run, SocketAddr::new(ip, meta.dst.port())))
    };
    let (run, remote) = tokio::time::timeout_at(deadline, resolve)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "准备 WireGuard 超时"))??;
    Ok(Decision::Through(wg, run, remote))
}

impl Drop for Judge {
    fn drop(&mut self) {
        for (_, pending) in self.pending.drain() {
            pending.task.abort();
        }
    }
}

/// 回一个 RST|ACK 拒绝这个 SYN（`syn` 是没改写的原包）。客户端地址不该回应时不回。
fn rst(stack: &Stack, syn: &[u8], p: &Packet) -> Out {
    if !crate::packet::unreachable_allowed(p.dst.ip(), p.src.ip()) || stack.is_broadcast(p.src.ip())
    {
        return Out::Drop;
    }
    match packet::tcp_rst(p.dst, p.src, p.syn_ack_number(syn)) {
        Some(packet) => Out::Packet(packet),
        None => Out::Drop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    /// 过了期限的交接条目：accept 时取不到，自己关账成"握手没完成"，不等后台清理；没过期的照常取走。
    #[tokio::test(start_paused = true)]
    async fn take_checks_expiry() {
        let config = Config::parse(
            "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:9' }], final: d }
inbounds: [{ tag: tun-in, type: tun, address: [172.19.0.1/30] }]
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }",
        )
        .unwrap();
        let tunnel = Arc::new(
            crate::build::build_with(
                &config.into(),
                Default::default(),
                &Default::default(),
                true,
                None,
            )
            .unwrap(),
        );
        let routed = |port: u16, expires: Instant| {
            let meta = Metadata::new(
                "tun-in".into(),
                Network::Tcp,
                SocketAddr::from(([172, 19, 0, 1], port)),
                Address::from_ip([192, 0, 2, 1].into(), 443),
            );
            Routed {
                tunnel: tunnel.clone(),
                conn: tunnel.shared().open_record(&meta),
                meta,
                target: Target::Dns,
                deadline: expires,
                expires,
            }
        };
        let handoff = Handoff::default();
        let now = Instant::now();
        handoff
            .lock()
            .insert((false, 1), routed(5001, now + HANDOFF_WAIT));
        handoff
            .lock()
            .insert((false, 2), routed(5002, now + 2 * HANDOFF_WAIT));
        tokio::time::advance(HANDOFF_WAIT).await;
        assert!(handoff.take(false, 1).is_none(), "到期了");
        assert!(handoff.take(false, 1).is_none(), "也取走了");
        assert!(handoff.take(false, 2).is_some());
        let page = tunnel.shared().connections().read(0, 16, false);
        let expired = page
            .connections
            .iter()
            .find(|c| c.source == "172.19.0.1:5001")
            .unwrap();
        assert_eq!(expired.error.as_deref(), Some("握手没完成"));
    }
}
