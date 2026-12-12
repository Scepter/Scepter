//! ping（ICMP Echo）会话：TUN 收到的 Echo Request 按路由规则处理（docs/design/icmp.md）。
//!
//! 一块网卡一个 [`EchoSession`]，归 TUN 的收包循环所有（单所有者，不另起任务管状态）：
//! - **flow**：同一个来源用同一个 Echo ID 发往同一个目标的一串 Echo（序号不进 key）。第一个请求路由、选节点、
//!   解析目标（异步，结果回到会话），后面的请求复用；每次发送有自己的编号（客户端重复用一个序号也分得开），
//!   回复按（flow，发送编号）核销，对上了、没过期才交给客户端，交出去时换回客户端的序号。
//! - 拒绝（`{ type: reject }`）和"选中的节点不能 ping"不建 flow：判决当时就关账，结果记 [`REFUSED_TTL`]，
//!   期间同一个 flow 的请求不再路由，`default` / 不支持的按限频回不可达。命中不续期；模式变了、
//!   fake-ip 的映射被回收了就不再算数（和 UDP 的拒绝记忆一样，docs/design/reject.md 第 6 节）。
//! - 不在本地假回答：只有出口（[`EchoBackend`]）真的收到回复才交给客户端。
//!
//! [`recv`](EchoSession::recv) 可以在等待中途取消（TUN 的 `select!` 每收一个包就取消一次）：
//! 计时器、队列都存在会话里，取消不丢事件、不推迟清理。出口的 reset（换网、停止）由 Tunnel 统一做。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, Sleep};

use super::connections::{Reason, Registration};
use super::udp::{UnreachableLimit, unreachable_allowed};
use super::{CONNECT_TIMEOUT, Reject, Target, Tunnel};
use crate::dial::{self, Budget, Held};
use crate::dns::Lease;
use crate::mode::Mode;
use crate::outbound::EchoBackend;
use crate::outbound::ping::{ECHO_TIMEOUT, EchoBackendReply, EchoReplyTo};
use crate::route::RejectMethod;
use crate::session::{Address, Metadata, Network};

/// 每个会话最多几个 ping flow，满了丢掉新 flow 的请求。
const MAX_FLOWS: usize = 256;
/// 每个会话最多记几个被拒绝 / 不支持的结果（和 flow 分开算）。
const MAX_REFUSED: usize = 256;
/// flow 多久没有新请求就结束。
const IDLE: Duration = Duration::from_secs(10);
/// 拒绝、不支持的结果记多久（从判决起，命中不续期）。
const REFUSED_TTL: Duration = Duration::from_secs(10);
/// 同一个 flow 最多隔多久回一次不可达。
const UNREACHABLE_INTERVAL: Duration = Duration::from_secs(1);
/// 每个 flow 路由期间最多攒几个请求。
const PENDING: usize = 4;
/// 每个 flow 最多几个在途请求。
const MAX_INFLIGHT: usize = 16;
/// 出口交回来的回复最多排多少个（回复的数据占 `udp-buffer` 预算）。
const REPLY_QUEUE: usize = 64;
/// 有 flow 时多久扫一次表（清空闲的 flow、过期的结果）。
const SWEEP: Duration = Duration::from_secs(1);
/// 不可达报文最多引用多少字节的 Echo 数据（IPv6 的 1280 减去两层头）。
const UNREACHABLE_DATA: usize = 1280 - 40 - 8 - 40 - 8;

/// TUN 交来的一个 Echo Request。
pub struct EchoRequest<'a> {
    pub client: IpAddr,
    pub dst: IpAddr,
    pub id: u16,
    pub seq: u16,
    /// 原包的 IP 头到 ICMP 头末尾（拒绝时不可达报文引用它）。空的（重组出来的包、头太长）就不回不可达。
    pub header: &'a [u8],
    pub data: &'a [u8],
}

/// 交给 TUN 写回网卡的。
pub enum EchoEvent {
    /// 远端的回复：`from` 是客户端 ping 的地址（假 IP 时还是假 IP），`id`、`seq` 是客户端的。
    Reply {
        client: IpAddr,
        from: IpAddr,
        id: u16,
        seq: u16,
        data: Held,
    },
    /// 告诉客户端 `from` 不可达（主机 / 地址不可达），引用被拒绝的请求：`data.quote()` 是原包的头，
    /// `data.data()` 是 Echo 的数据（截短过）。
    Unreachable {
        client: IpAddr,
        from: IpAddr,
        data: Held,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Key {
    client: IpAddr,
    dst: IpAddr,
    id: u16,
}

struct Flow {
    /// 会话里唯一的编号：路由结果、出口的回复按它认 flow，删掉再建的是新编号。
    id: u64,
    state: State,
    /// 客户端最后一次发请求的时间。
    last_used: Instant,
    /// 发往假 IP 时反查到的映射，每个请求和每个回复都检查它还在不在。
    lease: Option<Lease>,
    conn: Registration,
}

enum State {
    /// 正在路由，先攒着请求（序号，数据）。删掉 flow 时取消路由任务。
    Routing {
        pending: Vec<(u16, Held)>,
        task: AbortHandle,
    },
    Forward {
        backend: Arc<dyn EchoBackend>,
        /// 实际 ping 的 IP（fake-ip 时是解析出的真实地址）。
        target: IpAddr,
        /// 在途请求：发送编号 →（客户端的序号，期限）。
        inflight: HashMap<u64, (u16, Instant)>,
        /// 已经在连接表里标成 active。
        active: bool,
    },
}

/// 一个被拒绝或不支持的结果。
struct Refused {
    /// None 是选中的节点不能 ping（回不可达）；Some 是规则拒绝。
    method: Option<RejectMethod>,
    until: Instant,
    /// 判决用的模式：模式变了就不算数（全局、直连下规则里的拒绝不生效）。
    mode: Mode,
    lease: Option<Lease>,
    notified: Option<Instant>,
}

/// 路由的结果。
enum Verdict {
    Forward {
        backend: Arc<dyn EchoBackend>,
        target: IpAddr,
        lease: Option<Lease>,
    },
    Reject {
        method: RejectMethod,
        lease: Option<Lease>,
    },
    /// 选中的节点不能 ping。
    Unsupported { why: String, lease: Option<Lease> },
}

/// 实际 ping 的地址能不能发（fake-ip 解析出的地址可能是环回、组播、网卡自己的网段）。TUN 给的。
pub type Forwardable = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// 一块网卡的 ping 会话，见模块说明。
pub struct EchoSession {
    tunnel: Arc<Tunnel>,
    inbound: Arc<str>,
    flows: HashMap<Key, Flow>,
    /// flow 编号 → key。
    ids: HashMap<u64, Key>,
    refused: HashMap<Key, Refused>,
    next_flow: u64,
    next_request: u64,
    /// 路由子任务，结果是（flow 编号，判决用的模式，判决）。
    routing: JoinSet<(u64, Mode, io::Result<Verdict>)>,
    replies_tx: mpsc::Sender<EchoBackendReply>,
    replies_rx: mpsc::Receiver<EchoBackendReply>,
    /// 要交给 TUN 的事件，和产生它的 flow 编号（不可达的没有）：交出去之前再核对一次 flow 还在、没被关闭。
    out: VecDeque<(Option<u64>, EchoEvent)>,
    sweep: Pin<Box<Sleep>>,
    resets: watch::Receiver<()>,
    /// 有 flow 被宿主请求关闭时唤醒（所有 flow 的记录共用）。
    wake: Arc<Notify>,
    unreachable: Arc<UnreachableLimit>,
    budget: Budget,
    forwardable: Forwardable,
}

impl Tunnel {
    /// 一块 TUN 网卡的 ping 会话。`unreachable` 是同一块网卡 UDP 会话的不可达总限频（共用）；
    /// `forwardable` 判断实际 ping 的地址能不能发。
    pub fn echo_session(
        self: &Arc<Self>,
        inbound: Arc<str>,
        unreachable: Arc<UnreachableLimit>,
        forwardable: Forwardable,
    ) -> EchoSession {
        let (replies_tx, replies_rx) = mpsc::channel(REPLY_QUEUE);
        let budget = Budget::new(self.udp_buffer.clone(), {
            let rejects = self.rejects.clone();
            move || rejects.note(Reject::UdpBuffer)
        });
        EchoSession {
            tunnel: self.clone(),
            inbound,
            flows: HashMap::new(),
            ids: HashMap::new(),
            refused: HashMap::new(),
            next_flow: 0,
            next_request: 0,
            routing: JoinSet::new(),
            replies_tx,
            replies_rx,
            out: VecDeque::new(),
            sweep: Box::pin(tokio::time::sleep(SWEEP)),
            resets: self.reset_receiver(),
            wake: Arc::new(Notify::new()),
            unreachable,
            budget,
            forwardable,
        }
    }

    /// 节点能 ping 的话是它的后端（登记下来，换网、停止时统一 reset），不能的话是原因。测试里可以换成假的。
    fn echo_backend(&self, node: &crate::outbound::Node) -> Result<Arc<dyn EchoBackend>, String> {
        #[cfg(test)]
        if let Some(backend) = self.echo_override.lock().unwrap().clone() {
            // 换掉 direct 的（不管这个平台的 direct 能不能 ping），代理节点照旧不能
            return match node.is_direct() {
                true => Ok(backend),
                false => Err(format!("出站 {} 不支持 ICMP", node.tag)),
            };
        }
        let backend = node
            .echo()
            .map_err(|why| format!("出站 {} 不支持 ICMP：{why}", node.tag))?;
        let mut backends = self.echo_backends.lock().unwrap();
        if !backends.iter().any(|b| Arc::ptr_eq(b, &backend)) {
            backends.push(backend.clone());
        }
        Ok(backend)
    }
}

#[cfg(test)]
impl Tunnel {
    /// 测试用：之后能 ping 的节点都用 `backend` 发。
    pub fn set_echo_backend(&self, backend: Arc<dyn EchoBackend>) {
        *self.echo_override.lock().unwrap() = Some(backend.clone());
        self.echo_backends.lock().unwrap().push(backend);
    }
}

impl EchoSession {
    /// 客户端发来一个 Echo Request。不会等待：名额、预算不够时丢掉。
    pub fn submit(&mut self, request: EchoRequest<'_>) {
        self.check_reset();
        let key = Key {
            client: request.client,
            dst: request.dst,
            id: request.id,
        };
        let Some(data) = self.hold(request.header, request.data) else {
            return;
        };
        let now = Instant::now();
        // 已有的 flow 不能用了（被宿主关闭、空闲到期、假 IP 的映射回收）就结束它，当成新的
        if let Some(flow) = self.flows.get(&key) {
            let reason = if flow.conn.handle().close_requested() {
                Some(Reason::Closed)
            } else if now.duration_since(flow.last_used) >= IDLE {
                Some(Reason::Idle)
            } else if flow.lease.as_ref().is_some_and(|lease| !lease.valid()) {
                Some(Reason::Error)
            } else {
                None
            };
            if let Some(reason) = reason {
                let mut flow = self.remove(key).expect("刚找到");
                match reason {
                    Reason::Error => flow.conn.fail(&"fake-ip 的映射被回收了，重新路由"),
                    reason => flow.conn.end(reason),
                }
            }
        }
        let data = match self.flows.get(&key) {
            Some(_) => data,
            None => match self.still_refused(key, data, now) {
                Some(data) => data,
                None => return,
            },
        };
        let Some(flow) = self.flows.get_mut(&key) else {
            return self.new_flow(key, request.seq, data, now);
        };
        flow.last_used = now;
        match &mut flow.state {
            State::Routing { pending, .. } => {
                if pending.len() < PENDING {
                    pending.push((request.seq, data));
                }
            }
            State::Forward { .. } => self.send(key, request.seq, data),
        }
    }

    /// 取下一个要写回网卡的事件。可以在等待中途取消。
    pub async fn recv(&mut self) -> EchoEvent {
        loop {
            // 已经换了网（Tunnel::reset 返回了）：排着的旧事件一个都不交
            self.check_reset();
            while let Some((flow, event)) = self.out.pop_front() {
                // 排队期间 flow 可能被关闭、删掉了：它的回复不再交。下行在真正交出去时才算
                let Some(id) = flow else {
                    return event;
                };
                let live = self
                    .ids
                    .get(&id)
                    .and_then(|key| self.flows.get(key))
                    .filter(|f| f.id == id && !f.conn.handle().close_requested());
                if let Some(f) = live {
                    if let EchoEvent::Reply { data, .. } = &event {
                        f.conn.handle().download(data.data().len());
                    }
                    return event;
                }
            }
            let busy = !self.flows.is_empty() || !self.refused.is_empty();
            tokio::select! {
                Some(joined) = self.routing.join_next() => {
                    // 同时换了网的话先清掉旧 flow（select 不保证先处理换网）：旧的判决不再生效、不发积压的请求
                    self.check_reset();
                    // 被取消的（flow 删掉了）不管
                    if let Ok((id, mode, verdict)) = joined {
                        self.routed(id, mode, verdict);
                    }
                }
                Some(reply) = self.replies_rx.recv() => {
                    self.check_reset();
                    self.reply(reply);
                }
                () = &mut self.sweep, if busy => {
                    self.expire(Instant::now());
                    self.sweep.as_mut().reset(Instant::now() + SWEEP);
                }
                () = self.wake.notified() => self.close_requested(),
                Ok(()) = self.resets.changed() => {
                    self.resets.mark_unchanged();
                    self.reset();
                }
            }
        }
    }

    /// 不等待地看一下是不是换了网，换了就先清掉旧的 flow 和事件。
    fn check_reset(&mut self) {
        if self.resets.has_changed().unwrap_or(false) {
            self.resets.mark_unchanged();
            self.reset();
        }
    }

    /// 复制请求的数据（计 `udp-buffer` 预算），原包的头存进前面的空位，拒绝时引用。
    fn hold(&self, header: &[u8], data: &[u8]) -> Option<Held> {
        let mut held = Held::with_headroom(&self.tunnel.udp_buffer, data, dial::HEADROOM);
        match &mut held {
            Some(held) => {
                held.set_quote(header);
            }
            None => self.tunnel.reject(Reject::UdpBuffer),
        }
        held
    }

    /// `key` 最近被拒绝 / 不支持、还算数：丢掉这个请求（按限频回不可达），返回 None；不算数就把请求还回去。
    fn still_refused(&mut self, key: Key, data: Held, now: Instant) -> Option<Held> {
        let Some(entry) = self.refused.get(&key) else {
            return Some(data);
        };
        let stale = now >= entry.until
            || entry.lease.as_ref().is_some_and(|lease| !lease.valid())
            || self.tunnel.router().current_mode() != entry.mode;
        if stale {
            self.refused.remove(&key);
            return Some(data);
        }
        let notify = entry.method != Some(RejectMethod::Drop)
            && entry
                .notified
                .is_none_or(|at| now.duration_since(at) >= UNREACHABLE_INTERVAL);
        if notify && self.unreachable(key, data) {
            self.refused.get_mut(&key).expect("刚找到").notified = Some(now);
        }
        None
    }

    fn new_flow(&mut self, key: Key, seq: u16, data: Held, now: Instant) {
        if self.flows.len() >= MAX_FLOWS {
            tracing::debug!("ping flow 太多，丢掉 {} → {} 的请求", key.client, key.dst);
            return;
        }
        let id = self.next_flow;
        self.next_flow += 1;
        let mut meta = Metadata::new(
            self.inbound.clone(),
            Network::Icmp,
            SocketAddr::new(key.client, 0),
            Address::from_ip(key.dst, 0),
        );
        meta.echo_id = Some(key.id);
        let conn = self.tunnel.connections.open(&meta, self.wake.clone());
        let handle = conn.handle().clone();
        // 模式在首包这里只读一次：路由和记着的结果用同一个
        let mode = self.tunnel.router().current_mode();
        let tunnel = self.tunnel.clone();
        let v6 = key.dst.is_ipv6();
        let task = self.routing.spawn(self.tunnel.track(async move {
            let decide = async {
                let target = tunnel.route_in(&mut meta, &handle, mode).await?;
                let lease = meta.fake.take();
                match target {
                    Target::Reject(method) => Ok(Verdict::Reject { method, lease }),
                    // ICMP 跳过劫持规则（route.rs），不会走到这里
                    Target::Dns => Err(io::Error::other("ICMP 不能劫持成 DNS")),
                    // ICMP 跳过嗅探规则（没有能嗅的协议），也不会走到这里
                    Target::Sniff(_) => Err(io::Error::other("ICMP 不能嗅探")),
                    Target::Forward(picked) => {
                        let backend = match tunnel.echo_backend(&picked.node) {
                            Ok(backend) => backend,
                            Err(why) => return Ok(Verdict::Unsupported { why, lease }),
                        };
                        let target = picked
                            .node
                            .echo_target(meta.dial(), &tunnel.dns, v6)
                            .await?;
                        Ok(Verdict::Forward {
                            backend,
                            target,
                            lease,
                        })
                    }
                }
            };
            let verdict = tokio::time::timeout(CONNECT_TIMEOUT, decide)
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "路由超时")));
            (id, mode, verdict)
        }));
        self.flows.insert(
            key,
            Flow {
                id,
                state: State::Routing {
                    pending: vec![(seq, data)],
                    task,
                },
                last_used: now,
                lease: None,
                conn,
            },
        );
        self.ids.insert(id, key);
    }

    /// 路由结果回来了。flow 期间可能被删掉（关闭、换网、空闲），或者删掉又建了新的：按编号认。
    fn routed(&mut self, id: u64, mode: Mode, verdict: io::Result<Verdict>) {
        let Some(&key) = self.ids.get(&id) else {
            return;
        };
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        if flow.id != id || !matches!(flow.state, State::Routing { .. }) {
            return;
        }
        if flow.conn.handle().close_requested() {
            let mut flow = self.remove(key).expect("刚找到");
            flow.conn.end(Reason::Closed);
            return;
        }
        let pending = match &mut flow.state {
            State::Routing { pending, .. } => std::mem::take(pending),
            State::Forward { .. } => unreachable!("上面判断过"),
        };
        // 判决期间假 IP 的映射回收了：结果属于旧域名，作废，不回任何东西、不记着，下一个请求重新反查
        let lease_lost = |lease: &Option<Lease>| lease.as_ref().is_some_and(|l| !l.valid());
        if let Ok(
            Verdict::Forward { lease, .. }
            | Verdict::Reject { lease, .. }
            | Verdict::Unsupported { lease, .. },
        ) = &verdict
            && lease_lost(lease)
        {
            let mut flow = self.remove(key).expect("刚找到");
            flow.conn.fail(&"判决期间 fake-ip 的映射被回收了");
            return;
        }
        let verdict = match verdict {
            // 实际 ping 的地址不能发（假 IP 解析成了环回、组播、网卡自己的网段），或者不是同一种 IP
            Ok(Verdict::Forward { target, .. })
                if target.is_ipv6() != key.dst.is_ipv6() || !(self.forwardable)(target) =>
            {
                Err(io::Error::other(format!("{target} 不能 ping")))
            }
            verdict => verdict,
        };
        match verdict {
            Ok(Verdict::Forward {
                backend,
                target,
                lease,
            }) => {
                flow.lease = lease;
                flow.state = State::Forward {
                    backend,
                    target,
                    inflight: HashMap::new(),
                    active: false,
                };
                for (seq, data) in pending {
                    self.send(key, seq, data);
                }
            }
            Ok(Verdict::Reject { method, lease }) => {
                self.tunnel.count_reject(method);
                let mut flow = self.remove(key).expect("刚找到");
                flow.conn.handle().rejected();
                flow.conn.end(Reason::Rejected);
                drop(flow);
                self.refuse(key, Some(method), lease, mode, pending);
            }
            Ok(Verdict::Unsupported { why, lease }) => {
                let mut flow = self.remove(key).expect("刚找到");
                flow.conn.fail(&why);
                drop(flow);
                self.refuse(key, None, lease, mode, pending);
            }
            // 路由失败（没有映射的假 IP、解析不到同族地址、超时……）：回不可达，不记着，下一个请求重新路由
            Err(e) => {
                tracing::debug!("{} → {} 的 ping 路由失败: {e}", key.client, key.dst);
                let mut flow = self.remove(key).expect("刚找到");
                flow.conn.fail(&e);
                drop(flow);
                for (_, data) in pending {
                    if self.unreachable(key, data) {
                        break;
                    }
                }
            }
        }
    }

    /// 记下拒绝 / 不支持的结果；不是 `drop` 的，用攒着的第一个能引用的请求回一次不可达。
    fn refuse(
        &mut self,
        key: Key,
        method: Option<RejectMethod>,
        lease: Option<Lease>,
        mode: Mode,
        pending: Vec<(u16, Held)>,
    ) {
        let mut notified = None;
        if method != Some(RejectMethod::Drop) {
            for (_, data) in pending {
                if self.unreachable(key, data) {
                    notified = Some(Instant::now());
                    break;
                }
            }
        }
        if self.refused.len() >= MAX_REFUSED {
            // 满了：先清过期的，还满就挤掉最早到期的
            self.expire(Instant::now());
            if self.refused.len() >= MAX_REFUSED
                && let Some(oldest) = self
                    .refused
                    .iter()
                    .min_by_key(|(_, r)| r.until)
                    .map(|(k, _)| *k)
            {
                self.refused.remove(&oldest);
            }
        }
        self.refused.insert(
            key,
            Refused {
                method,
                until: Instant::now() + REFUSED_TTL,
                mode,
                lease,
                notified,
            },
        );
    }

    /// 把一个请求交给出口。
    fn send(&mut self, key: Key, seq: u16, data: Held) {
        let request = self.next_request;
        self.next_request += 1;
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        let State::Forward {
            backend,
            target,
            inflight,
            active,
        } = &mut flow.state
        else {
            return;
        };
        let now = Instant::now();
        inflight.retain(|_, (_, deadline)| *deadline > now);
        if inflight.len() >= MAX_INFLIGHT {
            tracing::debug!("{} → {} 在途的 ping 太多，丢掉一个", key.client, key.dst);
            return;
        }
        let reply = EchoReplyTo {
            tx: self.replies_tx.clone(),
            flow: flow.id,
            request,
            deadline: now + ECHO_TIMEOUT,
            budget: self.budget.clone(),
        };
        match backend.send(*target, data.data(), reply) {
            Ok(()) => {
                inflight.insert(request, (seq, now + ECHO_TIMEOUT));
                flow.conn.handle().upload(data.data().len());
                if !*active {
                    *active = true;
                    flow.conn.handle().established(true);
                }
            }
            // 本地暂时发不了（发送缓冲满、出口在途太多）：只丢这一个，flow 和别的在途请求不动
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                tracing::debug!("{} → {} 的 ping 丢了一个: {e}", key.client, key.dst);
            }
            // 出口用不了（没有权限、平台不支持）：回不可达，这个 flow 结束，下一个请求重新来
            Err(e) => {
                tracing::debug!("{} → {} 的 ping 发不出去: {e}", key.client, key.dst);
                let mut flow = self.remove(key).expect("刚找到");
                flow.conn.fail(&e);
                drop(flow);
                self.unreachable(key, data);
            }
        }
    }

    /// 出口收到了回复。
    fn reply(&mut self, reply: EchoBackendReply) {
        let Some(&key) = self.ids.get(&reply.flow) else {
            return;
        };
        let Some(flow) = self.flows.get_mut(&key) else {
            return;
        };
        if flow.id != reply.flow {
            return;
        }
        if flow.conn.handle().close_requested() {
            let mut flow = self.remove(key).expect("刚找到");
            flow.conn.end(Reason::Closed);
            return;
        }
        let State::Forward { inflight, .. } = &mut flow.state else {
            return;
        };
        // 发送编号要在在途表里、没过期：重复的、过期的、别人的都不交
        let now = Instant::now();
        let Some((seq, deadline)) = inflight.remove(&reply.request) else {
            return;
        };
        if deadline <= now {
            return;
        }
        if flow.lease.as_ref().is_some_and(|lease| !lease.valid()) {
            let mut flow = self.remove(key).expect("刚找到");
            flow.conn.fail(&"fake-ip 的映射被回收了");
            return;
        }
        let id = flow.id;
        self.out.push_back((
            Some(id),
            EchoEvent::Reply {
                client: key.client,
                from: key.dst,
                id: key.id,
                seq,
                data: reply.data,
            },
        ));
    }

    /// 回一个不可达（引用 `data`），返回发出去没有：地址不该回应、总限频到顶、没有原包的头时不发。
    /// `data` 就地截短，多余的预算马上还回去。
    fn unreachable(&mut self, key: Key, mut data: Held) -> bool {
        if data.quote().is_none()
            || !unreachable_allowed(key.dst, key.client)
            || !self.unreachable.allow()
        {
            return false;
        }
        data.truncate(UNREACHABLE_DATA);
        self.out.push_back((
            None,
            EchoEvent::Unreachable {
                client: key.client,
                from: key.dst,
                data,
            },
        ));
        true
    }

    /// 清掉空闲的 flow、过期的拒绝结果。
    fn expire(&mut self, now: Instant) {
        let idle: Vec<Key> = self
            .flows
            .iter()
            .filter(|(_, flow)| now.duration_since(flow.last_used) >= IDLE)
            .map(|(key, _)| *key)
            .collect();
        for key in idle {
            if let Some(mut flow) = self.remove(key) {
                flow.conn.end(Reason::Idle);
            }
        }
        self.refused.retain(|_, r| r.until > now);
    }

    fn close_requested(&mut self) {
        let closing: Vec<Key> = self
            .flows
            .iter()
            .filter(|(_, flow)| flow.conn.handle().close_requested())
            .map(|(key, _)| *key)
            .collect();
        for key in closing {
            if let Some(mut flow) = self.remove(key) {
                flow.conn.end(Reason::Closed);
            }
        }
    }

    /// 网络变了：所有 flow 结束、在途请求作废（之后到的回复对不上编号），排着的事件也不交了。
    /// 出口丢掉旧 socket 由 Tunnel 统一做（[`Tunnel::reset`]）。
    fn reset(&mut self) {
        let keys: Vec<Key> = self.flows.keys().copied().collect();
        for key in keys {
            if let Some(mut flow) = self.remove(key) {
                flow.conn.end(Reason::NetworkChanged);
            }
        }
        self.refused.clear();
        self.out.clear();
        // 排着的旧回复对不上 flow 了：现在就丢，还回它们占的 udp-buffer 预算，新请求的回复不会因为预算不够被丢
        while self.replies_rx.try_recv().is_ok() {}
    }

    /// 删掉一个 flow：还在路由的取消路由任务。
    fn remove(&mut self, key: Key) -> Option<Flow> {
        let flow = self.flows.remove(&key)?;
        self.ids.remove(&flow.id);
        if let State::Routing { task, .. } = &flow.state {
            task.abort();
        }
        Some(flow)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::outbound::ping::EchoReplyTo;

    /// 留着回复去处的假出口。
    #[derive(Default)]
    struct Capture {
        replies: Mutex<Vec<EchoReplyTo>>,
    }

    impl EchoBackend for Capture {
        fn send(&self, _dst: IpAddr, _data: &[u8], reply: EchoReplyTo) -> io::Result<()> {
            self.replies.lock().unwrap().push(reply);
            Ok(())
        }
        fn reset(&self) {}
        fn shutdown(&self) -> Vec<tokio::task::JoinHandle<()>> {
            Vec::new()
        }
    }

    fn request(seq: u16) -> EchoRequest<'static> {
        EchoRequest {
            client: "172.19.0.1".parse().unwrap(),
            dst: "192.0.2.9".parse().unwrap(),
            id: 1,
            seq,
            header: &[0x45; 28],
            data: b"x",
        }
    }

    /// 让会话处理一会儿事件，返回交出来的事件（没有就 None）。
    async fn step(session: &mut EchoSession) -> Option<EchoEvent> {
        tokio::time::timeout(Duration::from_millis(50), session.recv())
            .await
            .ok()
    }

    /// Tunnel::reset 返回后（中间不让出），旧 flow 的回复不交，下一个请求建新 flow（重新路由）。
    #[tokio::test]
    async fn reset_voids_old_flow_immediately() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let backend = Arc::new(Capture::default());
        tunnel.set_echo_backend(backend.clone());
        let mut session = tunnel.echo_session("tun".into(), Arc::default(), Arc::new(|_| true));
        session.submit(request(1));
        assert!(step(&mut session).await.is_none(), "路由、发出，还没有回复");
        let old = backend.replies.lock().unwrap().pop().unwrap();
        old.deliver(b"x");
        tunnel.reset();
        // 不让出：先提交一个新请求，再处理事件
        session.submit(request(2));
        assert!(step(&mut session).await.is_none(), "旧回复不交");
        let page = tunnel.connections().read(0, 16, false);
        assert_eq!(page.connections.len(), 2, "换网后建了新 flow");
        assert_eq!(page.connections[0].reason, Some(Reason::NetworkChanged));
        // 新 flow 的回复照常交
        let new = backend.replies.lock().unwrap().pop().unwrap();
        new.deliver(b"y");
        match step(&mut session).await {
            Some(EchoEvent::Reply { seq, data, .. }) => {
                assert_eq!((seq, data.data()), (2, &b"y"[..]));
            }
            _ => panic!("应该交出新 flow 的回复"),
        }
    }
}
