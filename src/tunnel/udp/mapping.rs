//! 一个来源的 NAT 映射：它的 flow、经过各个出站的通道，以及收回包的任务。

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::{fmt, io};

use tokio::sync::{Notify, OwnedSemaphorePermit, mpsc};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use super::{Replies, Reply, answer_dns, deliver, unreachable};
use crate::dial::{self, Held, Packet, PacketRecv, PacketSend};
use crate::dns::Lease;
use crate::mode::Mode;
use crate::outbound::Picked;
use crate::route::RejectMethod;
use crate::session::{Address, Metadata, Network};
use crate::sniff::{Found, Quic, Sniffed};
use crate::tunnel::connections::{Handle, Reason, Registration};
use crate::tunnel::{CONNECT_TIMEOUT, Paused, Reject, Target, Tunnel};
use crate::udp_stats::UdpCounters;

/// 没有通道的映射（通常只有劫持的 DNS）多久没有客户端发出的包就结束。
/// 它在外面没有占着端口，没有要保持的 NAT 映射，不必等 [`udp_timeout`](Tunnel::udp_timeout)。
/// TUN 下系统每个 DNS 查询都换一个源端口、各占一个映射，等 5 分钟的话名额很快就满了。
const NO_CHANNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// 一个 flow 在路由、等通道建立期间，最多先攒多少个包。
const PENDING: usize = 8;
/// 映射的任务一次唤醒最多处理几个客户端的包，处理完再看计时器、子任务的事件和关闭请求。
/// 和入站一次收的个数一样：入站一次交来的一批，这里一次就处理完。
const BATCH: usize = dial::READ_BATCH;
/// 每个映射最多记多少个 flow（BT 的 DHT 这类应用一个端口会联系很多目标）。
const MAX_FLOWS: usize = 1024;
/// 每个映射最多同时路由几个新 flow。路由和 direct 解析目标可能要查 DNS，不限的话
/// 一个来源连发很多新目标就能同时发起上千个查询。超出的包丢掉，客户端重发时再路由。
const MAX_ROUTING: usize = 16;
/// 每个映射最多几个独占的通道（目标被换过的 flow 各占一个，每个都是一个 socket）。
const MAX_DEDICATED: usize = 64;
/// 活跃的 fake-ip flow 隔多久给映射续一次期（要比 fake-ip 的保留期短），不让它被回收。
const LEASE_KEEP_ALIVE: Duration = Duration::from_secs(10);
/// flow 满了要清掉超时的 flow 时，每个映射最多隔这么久扫一次表。flow 至少空闲 `udp-timeout`（不少于 2 分钟）
/// 才算超时，几秒内再扫一遍也清不出多少；名额一直满着时不能每个包都扫一遍整张表。
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);
/// 映射一直有客户端的包时，最多隔多久清一次空闲的 flow 和没人用的共用通道（见 [`Mapping::evict`]）。
/// 它们至少空闲 `udp-timeout`（不少于 2 分钟）才清，晚半分钟清掉影响不大；不能每批包都扫一遍表。
const RECLAIM_INTERVAL: Duration = Duration::from_secs(30);
/// 每个映射最多同时回答几个被劫持的 DNS 查询，再多就丢。
const DNS_CONCURRENCY: usize = 4;
/// 每个映射最多记几个被规则拒绝的目标，满了淘汰最早记的（docs/design/reject.md 第 6 节）。
const MAX_REJECTED: usize = 32;
/// 被拒绝的目标从判决起记多久，命中不续期。期间发往它的包直接丢，不重新路由、不记连接。
const REJECTED_TTL: Duration = Duration::from_secs(10);
/// 同一个被拒绝的目标最多隔多久回一次 ICMP 端口不可达。
const UNREACHABLE_INTERVAL: Duration = Duration::from_secs(1);

/// 一个来源的 NAT 映射。所有状态只在它自己的任务里改，不用加锁；
/// 路由、建通道、收包、回答 DNS 这些要等待的事放在子任务里，做完了发回一个 [`Event`]。
/// 子任务归映射所有，映射结束（或者被会话取消）时一起取消。
pub(super) struct Mapping {
    tunnel: Arc<Tunnel>,
    inbound: Arc<str>,
    source: SocketAddr,
    flows: HashMap<Address, Flow>,
    /// 这个来源的通道。共用的按节点分，节点个数是固定的；独占的跟着它的 flow，最多 [`MAX_DEDICATED`] 个。
    channels: Channels,
    tasks: JoinSet<Event>,
    /// 正在路由的 flow 数。
    routing: usize,
    /// 等嗅探的 flow 各拿一份（[`Sniffing`]），引用数减一就是等嗅探的个数，也算在"同时路由"里。
    /// 第一次嗅探时才建，不嗅探的映射不多分配。
    sniffing: Option<Arc<()>>,
    dns_queries: usize,
    /// 下一个 flow 的编号。
    next_flow: u64,
    /// 上次看到的 [`Tunnel::udp_flow_pressure`]，见 [`send`](Self::send)。
    flow_pressure: u64,
    /// 下一次可以为了腾 flow 名额扫表的时间，见 [`evict_if_due`](Self::evict_if_due)。
    next_sweep: Instant,
    /// 下一次按时清表的时间，见 [`RECLAIM_INTERVAL`]。
    next_reclaim: Instant,
    replies: Replies,
    /// 最近被规则拒绝的目标，按判决的先后，最多 [`MAX_REJECTED`] 个。
    rejected: VecDeque<Rejected>,
    /// 有 flow 被请求关闭时唤醒（所有 flow 的连接表记录共用），见 [`close_requested`](Self::close_requested)。
    wake: Arc<Notify>,
}

struct Flow {
    /// 这个 flow 的编号。同一个目标的 flow 可能删掉又重建，路由结果按编号认 flow，见 [`Event::Routed`]。
    id: u64,
    state: FlowState,
    /// 路由期间、通道建立期间到达的包，先攒着（最多 [`PENDING`] 个）。
    pending: Vec<Held>,
    /// 客户端最后一次发包的时间。
    last_used: Instant,
    /// 发往假 IP 的 flow 路由时反查到的映射（见 dns/fakeip.rs）。后面的包不再反查，
    /// 所以每个包检查映射还在不在：地址回收后可能发给了别的域名，这个 flow 要重新路由。
    lease: Option<Lease>,
    /// 上次给映射续期的时间，见 [`LEASE_KEEP_ALIVE`]。
    kept: Instant,
    /// `limits.udp-flows` 的名额，删掉 flow 时还回去。
    _permit: OwnedSemaphorePermit,
    /// 连接表里的记录，删掉 flow 时结束。删之前用 [`Registration::end`] 写下原因。
    conn: Registration,
}

/// 一个被规则拒绝的目标（flow 的 key：客户端原来的目标），见 [`MAX_REJECTED`]。
struct Rejected {
    dst: Address,
    method: RejectMethod,
    /// 到这个时间就不记了，下一个包重新路由。
    until: Instant,
    /// 上次为它回 ICMP 的时间。
    notified: Option<Instant>,
    /// 发往假 IP 时反查到的映射：地址被回收后可能给了别的域名，要重新路由。
    lease: Option<Lease>,
}

impl Flow {
    /// 攒下这个包，攒满了就丢掉。返回攒下了没有。
    fn hold(&mut self, data: Held) -> bool {
        let room = self.pending.len() < PENDING;
        if room {
            self.pending.push(data);
        } else {
            data.counters().pending_rejects.inc();
        }
        room
    }
}

enum FlowState {
    Routing,
    /// 路由停在嗅探规则，等 QUIC 的 ClientHello（docs/design/sniff.md 4.3）。
    Sniffing(Box<Sniffing>),
    /// 走 `channel` 这个通道，包实际发往 `targets[0]`（direct 已经把域名换成了 IP）。
    /// 其余的是备选，只在本机发不出去时换，见 [`transmit`]。
    Forward {
        channel: ChannelId,
        targets: Vec<Address>,
    },
    /// 被劫持的 DNS：每个包都是一个查询。
    Dns,
}

/// 停在嗅探规则的 flow：攒着的包挨个喂进嗅探器，有结论（或者超时、攒满）就接着路由。
struct Sniffing {
    meta: Metadata,
    paused: Box<Paused>,
    quic: Quic,
    /// 嗅探的时限：过了时限才到的包不拿来嗅探，结果不随定时器和收包谁先被处理而变。
    wait: Instant,
    /// 首判开始时定的期限，续判也用它。
    deadline: Instant,
    /// 等嗅探也占着一个"同时路由"的名额（[`Mapping::sniffing`]），flow 删掉、接着路由时还回去。
    _slot: Arc<()>,
    /// 首批包没判完才起：到时发 [`Event::SniffTimeout`]。flow 删掉、接着路由时跟着取消。
    timer: Option<Task>,
}

/// 一个通道（建立中的也算），占一个 `limits.udp-channels` 的名额，删掉通道时还回去。
///
/// 同一个节点的 flow 共用一个通道，对外是同一个地址（EIM）。
/// 按实际拨号的节点分，不按分组：经过不同分组、选到同一个节点的 flow 也共用；
/// 同一个分组前后选了不同节点的 flow 各用各的（docs/design/groups.md 3.2）。
/// 节点有 detour 时按整条路径分：同一个节点经过不同 detour 的不共用（docs/design/layers.md 第 3 节）。
///
/// 目标被换过的 flow（fake-ip 换回了域名、被 override 改写）例外，单独一个通道：它的回包要把发送方换回
/// 客户端原来的目标，否则客户端认不出（TUN 下系统会直接丢掉）。共用的通道上分不清回包属于哪个 flow：
/// 别的 flow 可能直接联系同一个实际目标，或者也改写到了这里；目标是域名、经过代理时，
/// 回包的发送方是 IP，也对不上。独占的通道上，所有回包都属于这个 flow。
struct Channel {
    /// 建它时分到的代号，见 [`ChannelId`]。
    generation: u64,
    /// 节点和它的 detour 路径上各节点的 tag（从近到远，见 [`Picked::path`]），tag 在一份 `Tunnel` 里唯一。
    path: Vec<String>,
    /// 独占这个通道的 flow（客户端原来的目标）。共用的是 None。
    dedicated: Option<Address>,
    /// 最后一次经它发出包的时间（建立时算一次）。共用的通道只靠发出的包续命，见 [`Mapping::evict`]。
    last_tx: Instant,
    state: ChannelState,
}

enum ChannelState {
    /// 正在建立。要用它的 flow 把包攒在自己那里，建好后由 [`flush`] 发出。
    /// 名额在建立的任务手里，建好后随 [`Event::Connected`] 交回来：建立期间删掉通道（比如独占它的 flow 被关闭）时，
    /// 任务跟着停掉，名额和建了一半的 socket 一起释放；已经建好、还没处理的结果被丢掉时也一起释放。
    Connecting { _dial: Task },
    /// 发送端，和收包任务（见 [`read`]）。删掉通道时收包任务也停掉。
    Ready {
        conn: Box<dyn PacketSend>,
        _reader: Task,
        _permit: OwnedSemaphorePermit,
    },
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.path.join(" 经 "))?;
        match &self.dedicated {
            None => Ok(()),
            Some(dst) => write!(f, "（{dst} 独占）"),
        }
    }
}

/// 通道的编号：在通道表（[`Channels`]）里的下标，加上建它时分到的代号。下标会留给之后建的通道，
/// 所以按代号认：删掉的通道迟到的事件（建好了、坏了）对不上新的通道，不会动到它。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ChannelId {
    index: u32,
    generation: u64,
}

/// 一个来源的通道。flow 记着自己通道的编号，发包时直接按下标取，不用每个包都按节点路径查一次表。
/// 共用的通道按路径找只在 flow 路由完时找一次；通道个数不多（共用的按节点分，独占的最多
/// [`MAX_DEDICATED`] 个），挨个比就行。
#[derive(Default)]
struct Channels {
    slots: Vec<Option<Channel>>,
    /// 有几个通道（不是空位的下标）。
    len: usize,
    /// 下一个通道的代号。
    next_generation: u64,
}

impl Channels {
    fn get(&self, id: ChannelId) -> Option<&Channel> {
        let channel = self.slots.get(id.index as usize)?.as_ref()?;
        (channel.generation == id.generation).then_some(channel)
    }

    fn get_mut(&mut self, id: ChannelId) -> Option<&mut Channel> {
        let channel = self.slots.get_mut(id.index as usize)?.as_mut()?;
        (channel.generation == id.generation).then_some(channel)
    }

    /// 给下一个通道分一个编号（空着的下标、新的代号）。拿到编号后马上 [`insert`](Self::insert)，中间不能再分。
    fn next_id(&mut self) -> ChannelId {
        let index = self
            .slots
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.slots.len());
        let generation = self.next_generation;
        self.next_generation += 1;
        ChannelId {
            index: index as u32,
            generation,
        }
    }

    /// 把通道放在 [`next_id`](Self::next_id) 分到的编号上。
    fn insert(&mut self, id: ChannelId, channel: Channel) {
        debug_assert_eq!(channel.generation, id.generation);
        let index = id.index as usize;
        if index == self.slots.len() {
            self.slots.push(None);
        }
        debug_assert!(self.slots[index].is_none(), "下标已经有通道了");
        self.slots[index] = Some(channel);
        self.len += 1;
    }

    fn remove(&mut self, id: ChannelId) -> Option<Channel> {
        self.get(id)?;
        self.len -= 1;
        self.slots[id.index as usize].take()
    }

    /// 经过 `path` 的共用通道。
    fn shared(&self, path: &[String]) -> Option<ChannelId> {
        self.iter()
            .find(|(_, c)| c.dedicated.is_none() && c.path == path)
            .map(|(id, _)| id)
    }

    fn iter(&self) -> impl Iterator<Item = (ChannelId, &Channel)> {
        self.slots.iter().enumerate().filter_map(|(index, slot)| {
            let channel = slot.as_ref()?;
            let id = ChannelId {
                index: index as u32,
                generation: channel.generation,
            };
            Some((id, channel))
        })
    }

    /// 只留下 `keep` 说要留的通道。
    fn retain(&mut self, mut keep: impl FnMut(ChannelId, &Channel) -> bool) {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            let Some(channel) = slot else { continue };
            let id = ChannelId {
                index: index as u32,
                generation: channel.generation,
            };
            if !keep(id, channel) {
                *slot = None;
                self.len -= 1;
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn dedicated(&self) -> usize {
        self.iter().filter(|(_, c)| c.dedicated.is_some()).count()
    }
}

/// 通道的子任务（建立、收包），drop 时停掉。
struct Task(AbortHandle);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// 子任务做完的事。
enum Event {
    /// `id` 是发起路由的 flow 的编号：期间这个目标的 flow 可能删掉又重建了，结果不能给新的。
    Routed {
        dst: Address,
        id: u64,
        result: io::Result<Route>,
    },
    /// 通道建好了或者建不起来。通道可能在这期间删掉了（比如独占它的 flow 空闲删掉），下标又给了新的通道：
    /// 按编号里的代号认，旧的事件迟到时不能动新的通道。
    /// `permit` 是这个通道的名额，见 [`ChannelState::Connecting`]。
    Connected {
        channel: ChannelId,
        result: io::Result<Packet>,
        permit: OwnedSemaphorePermit,
    },
    /// 通道坏了（比如上游 socks5 关闭了控制连接）。收包任务被 abort 时可能已经产生了这个事件，
    /// 所以也要按代号认。
    Closed {
        channel: ChannelId,
        error: io::Error,
    },
    /// 一个劫持的 DNS 查询处理完了（应答已经由子任务交给会话）。
    Answered,
    /// 嗅探等到时限了。`id` 同 [`Event::Routed`]。
    SniffTimeout { dst: Address, id: u64 },
}

enum Route {
    Forward {
        /// 路由时选出的节点和它的 detour 路径。建通道也用它，不再问分组：期间可能切换了选择。
        picked: Picked,
        targets: Vec<Address>,
        /// 目标被换过：fake-ip 换回了域名，或者规则改写了目标（override）。
        overridden: bool,
        /// fake-ip 换回域名时反查到的映射。
        lease: Option<Lease>,
    },
    Dns,
    /// 被规则拒绝。`lease` 同 `Forward`。
    Reject {
        method: RejectMethod,
        lease: Option<Lease>,
    },
    /// 停在嗅探规则：Metadata 交回映射，等首包。带着首判开始时定的期限。
    Sniff(Box<(Metadata, Box<Paused>, Instant)>),
}

impl Mapping {
    pub(super) fn new(
        tunnel: Arc<Tunnel>,
        inbound: Arc<str>,
        source: SocketAddr,
        replies: Replies,
    ) -> Self {
        let flow_pressure = tunnel.udp_flow_pressure.load(Ordering::Relaxed);
        Mapping {
            tunnel,
            inbound,
            source,
            flows: HashMap::new(),
            channels: Channels::default(),
            tasks: JoinSet::new(),
            routing: 0,
            sniffing: None,
            next_flow: 0,
            flow_pressure,
            next_sweep: Instant::now(),
            next_reclaim: Instant::now() + RECLAIM_INTERVAL,
            dns_queries: 0,
            replies,
            rejected: VecDeque::new(),
            wake: Arc::new(Notify::new()),
        }
    }

    /// `_permit` 是映射的名额，任务结束时还回去。网络变了（[`Tunnel::reset`]）时也结束，
    /// 通道和子任务跟着一起关掉，下一个包重新建映射。
    pub(super) async fn run(
        mut self,
        mut rx: mpsc::Receiver<(Address, Held)>,
        _permit: OwnedSemaphorePermit,
    ) {
        // 客户端最后一次发包的时间。回包和子任务的事件不续命
        let mut active = Instant::now();
        let idle = tokio::time::sleep(self.idle_timeout());
        let reset = self.tunnel.reset_signal();
        let wake = self.wake.clone();
        tokio::pin!(idle, reset);
        let ended = loop {
            tokio::select! {
                packet = rx.recv() => {
                    // 会话关闭了
                    let Some(first) = packet else { break Ok(Reason::Done) };
                    // 一次唤醒把已经排着的包一起处理（最多 BATCH 个），之后再看计时器和子任务的事件
                    let mut left = BATCH - 1;
                    active = self.send_batch(first, &mut || {
                        left = left.checked_sub(1)?;
                        rx.try_recv().ok()
                    });
                }
                Some(joined) = self.tasks.join_next() => match joined {
                    Ok(event) => self.handle(event),
                    // 删掉的通道的收包任务
                    Err(e) if e.is_cancelled() => {}
                    // 子任务 panic 了（某个出站的实现有 bug）：只结束这个映射。不往上传：
                    // 入站的任务（TUN 的同一个任务还管着 TCP）不能因为一个 flow 跟着停掉
                    Err(e) => break Err(e),
                },
                () = wake.notified() => self.close_requested(),
                () = &mut idle => break Ok(Reason::Idle),
                () = &mut reset => break Ok(Reason::NetworkChanged),
            }
            // 空闲多久结束取决于有没有通道，处理完包和事件都可能变
            idle.as_mut().reset(active + self.idle_timeout());
        };
        match ended {
            Ok(reason) => {
                for flow in self.flows.values_mut() {
                    flow.conn.end(reason);
                }
            }
            Err(panicked) => {
                let why = format!("UDP 映射的子任务出错退出了（{panicked}）");
                tracing::error!("{} {why}，关掉这个映射", self.source);
                for flow in self.flows.values_mut() {
                    flow.conn.fail(&why);
                }
            }
        }
    }

    /// 删掉被请求关闭的 flow（按记录认，同一个目标重建的新 flow 不受影响）。它独占的通道一起关，共用的不动。
    fn close_requested(&mut self) {
        let closing: Vec<Address> = self
            .flows
            .iter()
            .filter(|(_, flow)| flow.conn.handle().close_requested())
            .map(|(dst, _)| dst.clone())
            .collect();
        for dst in closing {
            if let Some(mut flow) = self.remove(&dst) {
                flow.conn.end(Reason::Closed);
            }
        }
    }

    /// 映射空闲多久结束。正在路由、建通道、回答 DNS 时按有通道算，等它们做完再决定。
    fn idle_timeout(&self) -> Duration {
        if self.channels.is_empty() && self.routing() == 0 && self.dns_queries == 0 {
            NO_CHANNEL_IDLE_TIMEOUT
        } else {
            self.tunnel.udp_timeout
        }
    }

    /// 同时在路由的 flow（包括等嗅探的）。
    fn routing(&self) -> usize {
        self.routing
            + self
                .sniffing
                .as_ref()
                .map_or(0, |s| Arc::strong_count(s) - 1)
    }

    /// 子任务也算内核的任务，[`Instance::stop`](crate::Instance::stop) 要等它们结束。
    fn spawn(&mut self, task: impl Future<Output = Event> + Send + 'static) -> AbortHandle {
        self.tasks.spawn(self.tunnel.track(task))
    }

    /// 客户端发来的一批包：`first`，和之后从 `more` 里不等待地取到的。整批只取一次时间，返回这个时间。
    fn send_batch(
        &mut self,
        first: (Address, Held),
        more: &mut dyn FnMut() -> Option<(Address, Held)>,
    ) -> Instant {
        let now = Instant::now();
        // 别的映射因为全局 flow 名额不够被拒绝过：清掉自己超时的 flow，把名额还出来。
        // 还没到能扫的时候就先记着，下一批再看
        let pressure = self.tunnel.udp_flow_pressure.load(Ordering::Relaxed);
        if pressure != self.flow_pressure && self.evict_if_due(now) {
            self.flow_pressure = pressure;
        }
        // 映射只要客户端还在发包就一直活着，不按时清的话，空闲的 flow 和换了节点后旧节点的通道会一直留着
        if now >= self.next_reclaim {
            self.next_reclaim = now + RECLAIM_INTERVAL;
            self.evict(now);
        }
        let mut next = Some(first);
        while let Some((dst, data)) = next {
            next = self.send(dst, data, now, more);
        }
        now
    }

    /// 客户端发往 `dst` 的一个包。flow 能直接发的时候，接着把 `more` 里紧跟着、同样发往 `dst` 的包也发掉：
    /// 一串包只查一次 flow、记一次账。返回从 `more` 取到的下一个包（发往别处的，或者没处理的）。
    fn send(
        &mut self,
        dst: Address,
        data: Held,
        now: Instant,
        more: &mut dyn FnMut() -> Option<(Address, Held)>,
    ) -> Option<(Address, Held)> {
        let timeout = self.tunnel.udp_timeout;
        // 空闲太久的 flow 重新路由：规则、DNS 可能已经变了。正在路由的不会这么久。
        // 发往假 IP、映射已经被回收的也重新路由（重新反查）
        let stale = |flow: &Flow| {
            let idle = now.duration_since(flow.last_used) >= timeout;
            let recycled = flow.lease.as_ref().is_some_and(|lease| !lease.valid());
            (idle || recycled).then_some(idle)
        };
        let flow = match self.flows.get_mut(&dst) {
            Some(flow) => match stale(flow) {
                None => Some(flow),
                Some(idle) => {
                    if let Some(mut flow) = self.remove(&dst) {
                        if idle {
                            flow.conn.end(Reason::Idle);
                        } else {
                            flow.conn.fail(&"fake-ip 的映射被回收了，重新路由");
                        }
                    }
                    None
                }
            },
            None => None,
        };
        let Some(flow) = flow else {
            if let Some(data) = self.still_rejected(&dst, data, now) {
                self.new_flow(dst, data, now);
            }
            return more();
        };
        flow.last_used = now;
        if let Some(lease) = &flow.lease
            && now.duration_since(flow.kept) >= LEASE_KEEP_ALIVE
        {
            lease.keep_alive();
            flow.kept = now;
        }
        match &mut flow.state {
            FlowState::Routing => {
                flow.hold(data);
            }
            FlowState::Sniffing(_) => {
                let from = flow.pending.len();
                if flow.hold(data) {
                    self.sniff(&dst, from);
                }
            }
            FlowState::Forward { channel, targets } => match self.channels.get_mut(*channel) {
                Some(Channel {
                    state: ChannelState::Ready { conn, .. },
                    last_tx,
                    ..
                }) => {
                    *last_tx = now;
                    let counters = self.tunnel.udp_counters();
                    let mut sent = transmit(conn.as_mut(), targets, data, self.source, counters);
                    let next = loop {
                        match more() {
                            Some((to, data)) if to == dst => {
                                sent +=
                                    transmit(conn.as_mut(), targets, data, self.source, counters);
                            }
                            other => break other,
                        }
                    };
                    if sent > 0 {
                        flow.conn.handle().upload(sent);
                    }
                    return next;
                }
                // 通道还在建立。通道关闭时会一起删掉用它的 flow，正常不会是 None
                _ => {
                    flow.hold(data);
                }
            },
            FlowState::Dns => {
                let handle = flow.conn.handle().clone();
                self.query_dns(dst, data, handle)
            }
        }
        more()
    }

    /// `dst` 最近被拒绝过、还记着：丢掉这个包（`default` 时按限频回 ICMP），返回 None。
    /// 没记着，或者过期了、假 IP 的映射被回收了、现在是全局或直连模式（规则里的拒绝不生效）时，
    /// 把包还回去，交给路由。
    fn still_rejected(&mut self, dst: &Address, data: Held, now: Instant) -> Option<Held> {
        let Some(i) = self.rejected.iter().position(|r| r.dst == *dst) else {
            return Some(data);
        };
        let entry = &mut self.rejected[i];
        let stale = now >= entry.until
            || entry.lease.as_ref().is_some_and(|lease| !lease.valid())
            || self.tunnel.router().current_mode() != Mode::Rule;
        if stale {
            self.rejected.remove(i);
            return Some(data);
        }
        self.tunnel.udp_counters().route_denied.inc();
        if entry.method == RejectMethod::Default
            && entry
                .notified
                .is_none_or(|at| now.duration_since(at) >= UNREACHABLE_INTERVAL)
            && unreachable(&self.tunnel, &self.replies, self.source, dst.clone(), data)
        {
            entry.notified = Some(now);
        }
        None
    }

    /// 记下一个刚被拒绝的目标。`notified`：判决时是不是已经回过 ICMP。
    fn remember_rejected(
        &mut self,
        dst: Address,
        method: RejectMethod,
        lease: Option<Lease>,
        notified: Option<Instant>,
    ) {
        self.rejected.retain(|r| r.dst != dst);
        if self.rejected.len() >= MAX_REJECTED {
            self.rejected.pop_front();
        }
        self.rejected.push_back(Rejected {
            dst,
            method,
            until: Instant::now() + REJECTED_TTL,
            notified,
            lease,
        });
    }

    /// 新目标：记下 flow，开始路由。
    fn new_flow(&mut self, dst: Address, data: Held, now: Instant) {
        if self.routing() >= MAX_ROUTING {
            self.tunnel.udp_counters().mapping_limit_rejects.inc();
            tracing::debug!("{} 同时路由的目标太多，丢掉发往 {dst} 的包", self.source);
            return;
        }
        if self.flows.len() >= MAX_FLOWS {
            self.evict_if_due(now);
            if self.flows.len() >= MAX_FLOWS {
                self.tunnel.udp_counters().mapping_limit_rejects.inc();
                tracing::debug!("{} 联系的目标太多，丢掉发往 {dst} 的包", self.source);
                return;
            }
        }
        // 全局名额满了：先清掉自己超时的 flow 再试。不清别人的、也不提前清还在用的：
        // 那会关掉它独占的通道，正在进行的 QUIC 会话就换了对外端口
        let permits = self.tunnel.udp_flows.clone();
        let permit = match permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                let swept = self.evict_if_due(now);
                match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        let pressure = self
                            .tunnel
                            .udp_flow_pressure
                            .fetch_add(1, Ordering::Relaxed);
                        // 刚清过的话这次通知自己不用再处理；在冷却期没清的，留着下次清
                        if swept {
                            self.flow_pressure = pressure + 1;
                        }
                        return self.tunnel.reject(Reject::UdpFlow);
                    }
                }
            }
        };
        let id = self.next_flow;
        self.next_flow += 1;
        // flow 按原来的目标记，路由可能改写 meta.dst（override），所以单独留一份
        let key = dst.clone();
        let mut meta = Metadata::new(self.inbound.clone(), Network::Udp, self.source, dst);
        let conn = self.tunnel.connections.open(&meta, self.wake.clone());
        let handle = conn.handle().clone();
        let flow = Flow {
            id,
            state: FlowState::Routing,
            pending: vec![data],
            last_used: now,
            lease: None,
            kept: now,
            _permit: permit,
            conn,
        };
        self.flows.insert(key.clone(), flow);
        self.routing += 1;

        let tunnel = self.tunnel.clone();
        self.spawn(async move {
            // 路由、出站解析目标共用一个时限，和 TCP 一样，停在嗅探的续判也算在里面。建通道另算（见 connect）
            let deadline = Instant::now() + CONNECT_TIMEOUT;
            let route = async {
                let target = tunnel.route(&mut meta, &handle).await?;
                routed(&tunnel, meta, &key, target, deadline).await
            };
            let result = tokio::time::timeout_at(deadline, route)
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "路由超时")));
            Event::Routed {
                dst: key,
                id,
                result,
            }
        });
    }

    /// 嗅探中的 flow 攒着的包从第 `from` 个起喂进嗅探器。嗅出了、确定不是、攒满了就接着路由。
    fn sniff(&mut self, dst: &Address, from: usize) {
        let Some(flow) = self.flows.get_mut(dst) else {
            return;
        };
        let FlowState::Sniffing(sniffing) = &mut flow.state else {
            return;
        };
        if Instant::now() >= sniffing.wait {
            return self.resume(dst, None);
        }
        let mut decided = None;
        for held in &flow.pending[from..] {
            match sniffing.quic.feed(held.data()) {
                Sniffed::More => {}
                Sniffed::Found(found) => {
                    decided = Some(Some(found));
                    break;
                }
                Sniffed::No => {
                    decided = Some(None);
                    break;
                }
            }
        }
        match decided {
            Some(found) => self.resume(dst, found),
            None if flow.pending.len() >= PENDING => self.resume(dst, None),
            None => {}
        }
    }

    /// 嗅完了（`found` 是嗅出的域名），从停下的地方接着路由。之后和第一次路由一样，结果是 [`Event::Routed`]。
    fn resume(&mut self, dst: &Address, found: Option<Found>) {
        let Some(flow) = self.flows.get_mut(dst) else {
            return;
        };
        let FlowState::Sniffing(_) = flow.state else {
            return;
        };
        // 已经受理的关闭不再续判（关闭请求的处理可能还排在后面）
        if flow.conn.handle().close_requested() {
            if let Some(mut flow) = self.flows.remove(dst) {
                flow.conn.end(Reason::Closed);
            }
            return;
        }
        let FlowState::Sniffing(sniffing) = std::mem::replace(&mut flow.state, FlowState::Routing)
        else {
            unreachable!("刚看过")
        };
        // 定时器在这里跟着取消，名额换成路由的
        let Sniffing {
            mut meta,
            paused,
            deadline,
            ..
        } = *sniffing;
        let id = flow.id;
        let handle = flow.conn.handle().clone();
        self.routing += 1;
        let tunnel = self.tunnel.clone();
        let key = dst.clone();
        self.spawn(async move {
            let route = async {
                let target = tunnel
                    .resume_until(&mut meta, &handle, paused, found, deadline)
                    .await?;
                routed(&tunnel, meta, &key, target, deadline).await
            };
            let result = tokio::time::timeout_at(deadline, route)
                .await
                .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "路由超时")));
            Event::Routed {
                dst: key,
                id,
                result,
            }
        });
    }

    /// 为了腾 flow 名额清一次超时的 flow，距上次不到 [`SWEEP_INTERVAL`] 就不清。返回清了没有。
    fn evict_if_due(&mut self, now: Instant) -> bool {
        if now < self.next_sweep {
            return false;
        }
        self.next_sweep = now + SWEEP_INTERVAL;
        self.evict(now);
        true
    }

    /// 清掉空闲超过 `udp_timeout` 的 flow（它们独占的通道跟着删掉），和没人用的共用通道：
    /// 没有 flow 用它，`udp_timeout` 内也没经它发出过包（RFC 4787 只让发出的包给映射续命，收到的不算）。
    /// 换了节点（手动切换、自动选择、负载均衡给新 flow 选了别的成员）后，旧节点的通道就会这样空下来。
    fn evict(&mut self, now: Instant) {
        let timeout = self.tunnel.udp_timeout;
        self.flows.retain(|_, flow| {
            let keep = now.duration_since(flow.last_used) < timeout;
            if !keep {
                flow.conn.end(Reason::Idle);
            }
            keep
        });
        let flows = &self.flows;
        let uses = |flow: &Flow, id| matches!(flow.state, FlowState::Forward { channel, .. } if channel == id);
        let source = self.source;
        self.channels
            .retain(|id, channel| match &channel.dedicated {
                // 独占的通道跟着它的 flow 删掉
                Some(dst) => flows.get(dst).is_some_and(|flow| uses(flow, id)),
                None => {
                    let keep = now.duration_since(channel.last_tx) < timeout
                        || flows.values().any(|flow| uses(flow, id));
                    if !keep {
                        tracing::debug!("{source} 经过 {channel} 的 UDP 通道没人用了，关掉");
                    }
                    keep
                }
            });
    }

    /// 独占的通道是不是满了。满了先清掉空闲的 flow（它们独占的通道跟着删掉）再看：
    /// fake-ip 的 flow 都独占通道，一个来源访问很多域名时（QUIC）很快就会用到上限。
    fn dedicated_full(&mut self) -> bool {
        if self.channels.dedicated() < MAX_DEDICATED {
            return false;
        }
        self.evict(Instant::now());
        self.channels.dedicated() >= MAX_DEDICATED
    }

    /// 删掉一个 flow，它独占的通道也删掉。返回删掉的 flow：调用方写下原因，drop 时连接表关账。
    fn remove(&mut self, dst: &Address) -> Option<Flow> {
        let flow = self.flows.remove(dst)?;
        if let FlowState::Forward { channel, .. } = flow.state
            && self
                .channels
                .get(channel)
                .is_some_and(|c| c.dedicated.is_some())
        {
            self.channels.remove(channel);
        }
        Some(flow)
    }

    /// 回答一个被劫持的 DNS 查询。应答由子任务直接交给会话，回包的发送方是客户端原来的目标。
    /// 查询和应答的字节记在 flow 的记录上。
    fn query_dns(&mut self, dst: Address, query: Held, conn: Handle) {
        if self.dns_queries >= DNS_CONCURRENCY {
            self.tunnel.udp_counters().mapping_limit_rejects.inc();
            tracing::debug!("{} 同时在问的 DNS 查询太多，丢掉一个", self.source);
            return;
        }
        self.dns_queries += 1;
        conn.upload(query.data().len());
        let tunnel = self.tunnel.clone();
        let inbound = self.inbound.clone();
        let client = self.source;
        let replies = self.replies.tx.clone();
        self.spawn(async move {
            answer_dns(&tunnel, &inbound, client, dst, query, &replies, Some(&conn)).await;
            Event::Answered
        });
    }

    /// 处理子任务的结果。
    fn handle(&mut self, event: Event) {
        match event {
            Event::Routed { dst, id, result } => {
                self.routing -= 1;
                // flow 可能在路由期间被清掉了（或者清掉后又建了新的）
                let Some(flow) = self.flows.get_mut(&dst) else {
                    return;
                };
                if flow.id != id || !matches!(flow.state, FlowState::Routing) {
                    return;
                }
                // 期间被宿主关闭的就按关闭算：不记拒绝、不嗅探、不发出攒着的包
                if flow.conn.handle().close_requested() {
                    if let Some(mut flow) = self.flows.remove(&dst) {
                        flow.conn.end(Reason::Closed);
                    }
                    return;
                }
                match result {
                    Ok(Route::Reject { method, lease }) => {
                        let mut flow = self.flows.remove(&dst).expect("上面找到了");
                        flow.conn.handle().rejected();
                        flow.conn.end(Reason::Rejected);
                        self.tunnel.count_reject(method);
                        // 攒着的包都丢掉；`default` 回一次 ICMP，用第一个能引用的包（重组出来的包没法引用）
                        let pending = std::mem::take(&mut flow.pending);
                        self.tunnel.udp_counters().route_denied.add(pending.len());
                        let mut notified = None;
                        if method == RejectMethod::Default {
                            for data in pending {
                                if unreachable(
                                    &self.tunnel,
                                    &self.replies,
                                    self.source,
                                    dst.clone(),
                                    data,
                                ) {
                                    notified = Some(Instant::now());
                                    break;
                                }
                            }
                        }
                        // flow 现在 drop：连接表关账，名额还回去
                        drop(flow);
                        self.remember_rejected(dst, method, lease, notified);
                    }
                    Ok(Route::Dns) => {
                        flow.state = FlowState::Dns;
                        let conn = flow.conn.handle().clone();
                        conn.established(true);
                        for query in std::mem::take(&mut flow.pending) {
                            self.query_dns(dst.clone(), query, conn.clone());
                        }
                    }
                    Ok(Route::Forward {
                        picked,
                        targets,
                        overridden,
                        lease,
                    }) => {
                        flow.lease = lease;
                        // 共用的通道按节点路径找；目标被换过的 flow 每个新建一个独占的
                        let path = picked.path();
                        let shared = match overridden {
                            false => self.channels.shared(&path),
                            true => None,
                        };
                        let channel = match shared {
                            Some(channel) => channel,
                            None => {
                                if overridden && self.dedicated_full() {
                                    tracing::debug!(
                                        "{} 改写过目标的 flow 太多，丢掉发往 {dst} 的包",
                                        self.source
                                    );
                                    if let Some(mut flow) = self.flows.remove(&dst) {
                                        self.tunnel
                                            .udp_counters()
                                            .mapping_limit_rejects
                                            .add(flow.pending.len());
                                        flow.conn.fail(&"改写过目标的 flow 太多");
                                    }
                                    return;
                                }
                                // 独占的通道只发往这个 flow 的目标，出站可以按它挑网卡
                                let to = match &targets[0] {
                                    Address::Ip(addr) if overridden => Some(*addr),
                                    _ => None,
                                };
                                let dedicated = overridden.then(|| dst.clone());
                                let first = targets[0].clone();
                                match self.connect(&dst, picked, path, dedicated, to, first) {
                                    Some(channel) => channel,
                                    None => return,
                                }
                            }
                        };
                        // 上面可能清掉了空闲的 flow（不会是这个，它刚有包）
                        let Some(flow) = self.flows.get_mut(&dst) else {
                            return;
                        };
                        flow.state = FlowState::Forward { channel, targets };
                        if let Some(Channel {
                            state: ChannelState::Ready { conn, .. },
                            dedicated,
                            last_tx,
                            ..
                        }) = self.channels.get_mut(channel)
                        {
                            *last_tx = Instant::now();
                            established(flow, dedicated.is_some());
                            flush(flow, conn.as_mut(), self.source, self.tunnel.udp_counters())
                        }
                    }
                    Ok(Route::Sniff(paused)) => {
                        let (meta, paused, deadline) = *paused;
                        let wait = (Instant::now() + paused.timeout()).min(deadline);
                        let slot = self.sniffing.get_or_insert_with(Arc::default).clone();
                        // 嗅探器收下的 CRYPTO 数据也从 udp-buffer 里扣（docs/design/sniff.md 第 5 节）
                        flow.state = FlowState::Sniffing(Box::new(Sniffing {
                            meta,
                            paused,
                            quic: Quic::new(self.tunnel.udp_buffer.clone()),
                            wait,
                            deadline,
                            _slot: slot,
                            timer: None,
                        }));
                        // 攒着的包先判，判不完才要定时器
                        self.sniff(&dst, 0);
                        if !self
                            .flows
                            .get(&dst)
                            .is_some_and(|f| matches!(f.state, FlowState::Sniffing(_)))
                        {
                            return;
                        }
                        let key = dst.clone();
                        let timer = Task(self.spawn(async move {
                            tokio::time::sleep_until(wait).await;
                            Event::SniffTimeout { dst: key, id }
                        }));
                        if let Some(Flow {
                            state: FlowState::Sniffing(sniffing),
                            ..
                        }) = self.flows.get_mut(&dst)
                        {
                            sniffing.timer = Some(timer);
                        }
                    }
                    // 删掉 flow，下一个包会重新路由
                    Err(e) => {
                        tracing::debug!("{} => {dst} 路由失败: {e}", self.source);
                        if let Some(mut flow) = self.flows.remove(&dst) {
                            self.tunnel
                                .udp_counters()
                                .setup_drops
                                .add(flow.pending.len());
                            flow.conn.fail(&e);
                        }
                    }
                }
            }
            Event::Connected {
                channel,
                result,
                permit,
            } => match result {
                Ok((mut conn, receiver)) => {
                    // 独占的通道在建立期间可能跟着它的 flow 删掉了（下标还可能给了新的通道），就不要了
                    // （socket 和名额随这个事件一起释放）
                    let Some(dedicated) = self.channels.get(channel).map(|c| c.dedicated.clone())
                    else {
                        return;
                    };
                    let owner =
                        dedicated
                            .as_ref()
                            .and_then(|dst| self.flows.get(dst))
                            .map(|flow| Owner {
                                lease: flow.lease.clone(),
                                conn: flow.conn.handle().clone(),
                            });
                    let shared = dedicated.is_none();
                    let reader = self.spawn(read(
                        channel,
                        dedicated,
                        owner,
                        receiver,
                        self.source,
                        self.tunnel.clone(),
                        self.replies.tx.clone(),
                    ));
                    for flow in self.flows.values_mut() {
                        // 已经受理关闭的不发出攒着的包，留给关闭请求的处理删掉
                        if matches!(flow.state, FlowState::Forward { channel: c, .. } if c == channel)
                            && !flow.conn.handle().close_requested()
                        {
                            established(flow, !shared);
                            flush(flow, conn.as_mut(), self.source, self.tunnel.udp_counters());
                        }
                    }
                    let slot = self.channels.get_mut(channel).expect("上面找到了");
                    slot.last_tx = Instant::now();
                    slot.state = ChannelState::Ready {
                        conn,
                        _reader: Task(reader),
                        _permit: permit,
                    };
                }
                Err(e) => self.close(channel, e),
            },
            Event::Closed { channel, error } => self.close(channel, error),
            Event::Answered => self.dns_queries -= 1,
            Event::SniffTimeout { dst, id } => {
                if self.flows.get(&dst).is_some_and(|flow| flow.id == id) {
                    self.resume(&dst, None);
                }
            }
        }
    }

    /// 为发往 `dst` 的 flow 建立经过 `picked` 的通道（`path` 是它的路径，`dedicated` 见 [`Channel`]），
    /// 返回通道的编号，flow 记下它等通道建好。通道一般被很多 flow 共用，
    /// 所以有自己的时限，不算在哪个 flow 的路由时限里。
    /// `to`、`first` 见 [`Node::connect_packet`]。
    /// 建不了时返回 None：通道个数到了上限时 flow 跟着删掉；flow 已经被清掉了就不建。
    fn connect(
        &mut self,
        dst: &Address,
        picked: Picked,
        path: Vec<String>,
        dedicated: Option<Address>,
        to: Option<SocketAddr>,
        first: Address,
    ) -> Option<ChannelId> {
        // 全内核的通道个数有上限：每个通道一个 socket、一块收包缓冲，socks 的还有一条控制连接。
        // 满了就不建，等它的 flow 删掉、下一个包重新路由；已有的通道和映射不受影响
        let permits = self.tunnel.udp_channels.clone();
        let permit = match permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            // 先清掉自己空闲的 flow（它们独占的通道跟着删掉，名额还回去）再试一次
            Err(_) => {
                self.evict(Instant::now());
                // 要这个通道的 flow 也可能被清掉了（处理事件晚了很久，比如进程被挂起过），就不建了
                if !self.flows.contains_key(dst) {
                    return None;
                }
                match permits.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        self.tunnel.reject(Reject::UdpChannel);
                        tracing::debug!(
                            "{} 经过 {} 的 UDP 通道建不了：个数到了上限（limits.udp-channels）",
                            self.source,
                            path.join(" 经 ")
                        );
                        if let Some(mut flow) = self.flows.remove(dst) {
                            self.tunnel
                                .udp_counters()
                                .setup_drops
                                .add(flow.pending.len());
                            flow.conn
                                .fail(&"UDP 通道个数到了上限（limits.udp-channels）");
                        }
                        return None;
                    }
                }
            }
        };
        let channel = self.channels.next_id();
        let tunnel = self.tunnel.clone();
        let dial = self.spawn(async move {
            // 名额跟着这个任务：任务被停掉时一起还回去
            let connect = picked.connect_packet(&tunnel.dns, to, &first, &tunnel.udp_buffer);
            let result = tokio::time::timeout(CONNECT_TIMEOUT, connect)
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(io::ErrorKind::TimedOut, "建立 UDP 通道超时"))
                });
            Event::Connected {
                channel,
                result,
                permit,
            }
        });
        let connecting = Channel {
            generation: channel.generation,
            path,
            dedicated,
            last_tx: Instant::now(),
            state: ChannelState::Connecting { _dial: Task(dial) },
        };
        self.channels.insert(channel, connecting);
        Some(channel)
    }

    /// 通道建不起来或者坏了：删掉它和用它的 flow，之后的包重新路由、重新建通道。
    /// 已经不是它（删掉了，下标又给了新的通道）就不管。
    fn close(&mut self, channel: ChannelId, error: io::Error) {
        let Some(closed) = self.channels.remove(channel) else {
            return;
        };
        tracing::debug!("{} 经过 {closed} 的 UDP 通道关闭: {error}", self.source);
        self.flows.retain(|_, flow| {
            let uses = matches!(flow.state, FlowState::Forward { channel: c, .. } if c == channel);
            if uses {
                if !flow.pending.is_empty() {
                    self.tunnel
                        .udp_counters()
                        .setup_drops
                        .add(flow.pending.len());
                }
                flow.conn.fail(&error);
            }
            !uses
        });
    }
}

/// 路由的结果（TCP 那边是拨号）：交给出站的再按节点算出包实际发往哪里，停在嗅探规则的把 Metadata 交回映射。
async fn routed(
    tunnel: &Tunnel,
    mut meta: Metadata,
    key: &Address,
    target: Target,
    deadline: Instant,
) -> io::Result<Route> {
    Ok(match target {
        Target::Forward(picked) => {
            let targets = picked.node.packet_targets(meta.dial(), &tunnel.dns).await?;
            let overridden = meta.dst != *key;
            Route::Forward {
                picked,
                targets,
                overridden,
                lease: meta.fake.take(),
            }
        }
        Target::Dns => Route::Dns,
        Target::Reject(method) => Route::Reject {
            method,
            lease: meta.fake.take(),
        },
        Target::Sniff(paused) => Route::Sniff(Box::new((meta, paused, deadline))),
    })
}

/// flow 的通道建好了：连接表里算活跃。独占通道上的回包都是它的；共用通道上分不清，
/// 下行算不了（docs/design/connections.md 第 3 节）。
fn established(flow: &Flow, dedicated: bool) {
    flow.conn.handle().established(dedicated);
}

/// 通道建好了：把 flow 攒着的包发出去，交出去的一起记进 flow 的上行。
fn flush(flow: &mut Flow, conn: &mut dyn PacketSend, source: SocketAddr, counters: &UdpCounters) {
    let FlowState::Forward { targets, .. } = &mut flow.state else {
        return;
    };
    let mut sent = 0;
    for data in flow.pending.drain(..) {
        sent += transmit(conn, targets, data, source, counters);
    }
    if sent > 0 {
        flow.conn.handle().upload(sent);
    }
}

/// 把 flow 的一个包发往 `targets[0]`，返回交出去的字节数（调用方记进 flow 的上行，一串包记一次）。
/// 发送失败只丢这一个包，返回 0：UDP 本来就可能丢包，通道还能继续用。
fn transmit(
    conn: &mut dyn PacketSend,
    targets: &mut [Address],
    data: Held,
    source: SocketAddr,
    counters: &UdpCounters,
) -> usize {
    let len = data.data().len();
    let Err(e) = conn.send_to(data, &targets[0]) else {
        counters.channel_sent.inc();
        return len;
    };
    counters.channel_send_failures.inc();
    tracing::debug!("{source} 发往 {} 失败: {e}", targets[0]);
    // 本机发不出去这种协议的包（比如没有 IPv4 网络）：之后换另一种协议的地址。
    // 只轮换不删，网络恢复后还能换回来
    if wrong_family(&e) {
        switch_family(targets);
    }
    0
}

/// 独占通道的那个 flow，收包任务要用的部分。
struct Owner {
    /// flow 发往假 IP 时的映射。映射被回收后，假 IP 可能已经发给了别的域名，
    /// 再把旧域名迟到的回包标成这个假 IP 交给客户端就错了，丢掉（flow 下一个包会重新路由，通道跟着删掉）。
    lease: Option<Lease>,
    /// flow 的记录：交给会话的回包都记进它的下行。
    conn: Handle,
}

/// 本机发不出这种协议的包：没有这种网络，或者 socket 不支持这种地址。
fn wrong_family(e: &io::Error) -> bool {
    // 地址族不支持在 Rust 里没有对应的 ErrorKind，只能认错误码
    #[cfg(unix)]
    const EAFNOSUPPORT: i32 = libc::EAFNOSUPPORT;
    #[cfg(windows)]
    const EAFNOSUPPORT: i32 = 10047; // WSAEAFNOSUPPORT
    matches!(
        e.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::AddrNotAvailable
            | io::ErrorKind::Unsupported
    ) || e.raw_os_error() == Some(EAFNOSUPPORT)
}

/// 把另一种 IP 协议的下一个地址换到最前面；没有就不变。只轮换不删，以后还能换回来。
fn switch_family(targets: &mut [Address]) {
    let ipv6 = |a: &Address| matches!(a, Address::Ip(addr) if addr.is_ipv6());
    let first = ipv6(&targets[0]);
    if let Some(i) = targets.iter().position(|t| ipv6(t) != first) {
        targets.rotate_left(i);
    }
}

/// 一直从通道收包，直接交给会话。通道出错时结束。
/// 回包的发送方原样交给客户端（direct 是对方的实际地址，代理是上游包头里的地址），
/// 独占的通道（`dedicated` 是它的 flow 原来的目标）换成这个目标，见 [`Channel`]。
/// `owner`：独占这个通道的 flow，见 [`Owner`]；共用的通道没有。
///
/// 收包缓冲用线程共用的那块（[`dial::with_scratch`]）：等待时不占缓冲，收到的包在借用期间就复制进排队的包。
async fn read(
    channel: ChannelId,
    dedicated: Option<Address>,
    owner: Option<Owner>,
    mut conn: Box<dyn PacketRecv>,
    client: SocketAddr,
    tunnel: Arc<Tunnel>,
    replies: mpsc::Sender<Reply>,
) -> Event {
    let closed = |error| Event::Closed { channel, error };
    loop {
        if let Err(error) = conn.ready().await {
            return closed(error);
        }
        let mut drained = false;
        // 这一批交给会话的字节，收完一批一起记账
        let mut delivered = 0;
        let mut broken = None;
        for _ in 0..dial::READ_BATCH {
            let received = dial::with_scratch(|buf| -> io::Result<()> {
                let Some((range, from)) = conn.try_recv(buf)? else {
                    tunnel.udp_counters().channel_discarded.inc();
                    return Ok(());
                };
                let lease = owner.as_ref().and_then(|o| o.lease.as_ref());
                if lease.is_some_and(|lease| !lease.valid()) {
                    tunnel.udp_counters().channel_discarded.inc();
                    return Ok(());
                }
                tunnel.udp_counters().channel_received.inc();
                let from = dedicated.clone().unwrap_or(from);
                let len = range.len();
                if deliver(&replies, &tunnel, client, from, &buf[range]) {
                    delivered += len;
                }
                Ok(())
            });
            match received {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    drained = true;
                    break;
                }
                Err(error) => {
                    broken = Some(error);
                    break;
                }
            }
        }
        if delivered > 0 {
            // 共用通道上分不清是哪个 flow 的，只记进总量
            match &owner {
                Some(owner) => owner.conn.download(delivered),
                None => tunnel.connections.count_download(delivered),
            }
        }
        if let Some(error) = broken {
            return closed(error);
        }
        // 收满一批还有包：让出一次再接着收；收空了就回去等可读
        if !drained {
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::sync::Semaphore;

    use super::*;
    use std::ops::Range;

    use crate::dial::PacketFuture;

    fn addr() -> SocketAddr {
        "127.0.0.1:1".parse().unwrap()
    }

    /// 删掉建立中的通道（比如独占它的 flow 被关闭）时，建立的任务跟着停掉，名额这时才还回来，
    /// 不会在名额还回去之后接着拨号。
    #[tokio::test]
    async fn dropping_connecting_channel_stops_dial() {
        let permits = Arc::new(Semaphore::new(1));
        let permit = permits.clone().try_acquire_owned().unwrap();
        let dial = tokio::spawn(async move {
            let _permit = permit;
            std::future::pending::<()>().await
        });
        let channel = Channel {
            generation: 0,
            path: vec!["direct".into()],
            dedicated: None,
            last_tx: Instant::now(),
            state: ChannelState::Connecting {
                _dial: Task(dial.abort_handle()),
            },
        };
        assert_eq!(permits.available_permits(), 0);
        drop(channel);
        let _returned = tokio::time::timeout(std::time::Duration::from_secs(1), permits.acquire())
            .await
            .expect("拨号任务停掉了，名额还回来")
            .unwrap();
    }

    #[test]
    fn switch_family_rotates() {
        let a = |s: &str| Address::Ip(s.parse().unwrap());
        let mut targets = vec![a("1.1.1.1:53"), a("1.0.0.1:53"), a("[::1]:53")];
        switch_family(&mut targets);
        assert_eq!(targets[0], a("[::1]:53"));
        switch_family(&mut targets);
        assert_eq!(targets[0], a("1.1.1.1:53"), "能换回来");
        let mut single = vec![Address::Domain("example.com".into(), 53)];
        switch_family(&mut single);
        assert_eq!(single.len(), 1);
    }

    #[test]
    fn wrong_family_errors() {
        // 用真实的系统调用拿错误码，不抄常数：IPv4 socket 发往 IPv6 地址
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let e = socket.send_to(b"x", "[::1]:9").unwrap_err();
        assert!(wrong_family(&e), "{e:?}");
        assert!(wrong_family(&io::ErrorKind::NetworkDown.into()));
        assert!(wrong_family(&io::ErrorKind::NetworkUnreachable.into()));
        assert!(!wrong_family(&io::ErrorKind::WouldBlock.into()));
        assert!(!wrong_family(&io::ErrorKind::InvalidInput.into()));
    }

    /// 没有通道、手上也没有事的映射很快结束，其余按配置的 udp-timeout。
    #[tokio::test]
    async fn idle_timeout() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }
limits: { udp-timeout: 3m }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let (replies, _) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel, "in".into(), addr(), Replies::new(replies));
        assert_eq!(mapping.idle_timeout(), NO_CHANNEL_IDLE_TIMEOUT);

        let configured = Duration::from_secs(3 * 60);
        mapping.dns_queries = 1;
        assert_eq!(mapping.idle_timeout(), configured, "还在回答 DNS");
        mapping.dns_queries = 0;
        mapping.routing = 1;
        assert_eq!(mapping.idle_timeout(), configured, "还在路由");
        mapping.routing = 0;
        // 同一个下标上先后两个通道：旧的删掉了，新的还在建立
        let old = connecting(&mut mapping);
        mapping.channels.remove(old);
        assert_eq!(mapping.idle_timeout(), NO_CHANNEL_IDLE_TIMEOUT);
        let channel = connecting(&mut mapping);
        assert_eq!(channel.index, old.index, "下标留给了新的通道");
        assert_eq!(mapping.idle_timeout(), configured, "有通道");

        // 旧通道迟到的事件不动新的通道
        let closed = |channel| Event::Closed {
            channel,
            error: io::Error::other("通道坏了"),
        };
        mapping.handle(closed(old));
        assert!(
            mapping.channels.get(channel).is_some(),
            "旧通道的关闭事件不算"
        );
        mapping.handle(Event::Connected {
            channel: old,
            result: Err(io::Error::other("旧的通道建不起来")),
            permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        });
        assert!(
            mapping.channels.get(channel).is_some(),
            "旧通道的建立结果不算"
        );
        mapping.handle(closed(channel));
        assert!(
            mapping.channels.get(channel).is_none(),
            "这个通道的关闭事件算"
        );
        assert_eq!(mapping.idle_timeout(), NO_CHANNEL_IDLE_TIMEOUT);
    }

    /// 放进一个还在建立的共用通道（经过 direct），返回它的编号。
    fn connecting(mapping: &mut Mapping) -> ChannelId {
        connecting_via(mapping, "direct")
    }

    /// 放进一个还在建立的、经过节点 `node` 的共用通道，返回它的编号。
    fn connecting_via(mapping: &mut Mapping, node: &str) -> ChannelId {
        let id = mapping.channels.next_id();
        let channel = Channel {
            generation: id.generation,
            path: vec![node.into()],
            dedicated: None,
            last_tx: Instant::now(),
            state: ChannelState::Connecting {
                _dial: Task(tokio::spawn(std::future::pending::<()>()).abort_handle()),
            },
        };
        mapping.channels.insert(id, channel);
        id
    }
    /// 什么都不做的报文通道。
    struct Nop;

    impl PacketSend for Nop {
        fn send_to(&mut self, _: Held, _: &Address) -> io::Result<()> {
            Ok(())
        }
    }

    impl PacketRecv for Nop {
        fn ready(&mut self) -> PacketFuture<'_, ()> {
            Box::pin(std::future::pending())
        }

        fn try_recv(&mut self, _: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    /// 旧一代的通道迟到地建好了：不能拿走新一代的名额、变成 Ready；同一代的才算。
    #[tokio::test]
    async fn stale_connected() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let (replies, _) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel, "in".into(), addr(), Replies::new(replies));
        // 同一个下标上，旧的通道删掉了，新的还在建立
        let old = connecting(&mut mapping);
        mapping.channels.remove(old);
        let channel = connecting(&mut mapping);
        // 每个通道的名额在自己的建立结果里
        let permits = Arc::new(Semaphore::new(2));
        let connected = |channel| Event::Connected {
            channel,
            result: Ok((
                Box::new(Nop) as Box<dyn PacketSend>,
                Box::new(Nop) as Box<dyn PacketRecv>,
            )),
            permit: permits.clone().try_acquire_owned().unwrap(),
        };
        mapping.handle(connected(old));
        assert!(matches!(
            mapping.channels.get(channel),
            Some(Channel {
                state: ChannelState::Connecting { .. },
                ..
            })
        ));
        assert_eq!(
            permits.available_permits(),
            2,
            "旧通道的结果连同名额一起丢掉"
        );
        mapping.handle(connected(channel));
        assert!(matches!(
            mapping.channels.get(channel),
            Some(Channel {
                state: ChannelState::Ready { .. },
                ..
            })
        ));
        assert_eq!(permits.available_permits(), 1, "名额交给了建好的通道");
        // 删掉通道时名额还回来
        mapping.channels.remove(channel);
        assert_eq!(permits.available_permits(), 2);
    }

    /// 数发出了几个包的报文通道。
    struct Counting(Arc<std::sync::atomic::AtomicUsize>);

    impl PacketSend for Counting {
        fn send_to(&mut self, _: Held, _: &Address) -> io::Result<()> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
    }

    /// 通道建好时 flow 已经被请求关闭（关闭的处理还排在后面）：攒着的包不发出去。
    #[tokio::test]
    async fn closed_flow_not_flushed() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let (replies, _) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(replies));
        let dst = Address::Ip(SocketAddr::from(([192, 0, 2, 1], 9)));
        mapping.send_batch(
            (dst.clone(), Held::new(&tunnel.udp_buffer, b"x").unwrap()),
            &mut || None,
        );
        // 假装路由完了、在等通道
        let channel = connecting(&mut mapping);
        let flow = mapping.flows.get_mut(&dst).unwrap();
        flow.state = FlowState::Forward {
            channel,
            targets: vec![dst.clone()],
        };
        tunnel.connections.close_all();

        let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        mapping.handle(Event::Connected {
            channel,
            result: Ok((
                Box::new(Counting(sent.clone())) as Box<dyn PacketSend>,
                Box::new(Nop) as Box<dyn PacketRecv>,
            )),
            permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        });
        assert_eq!(sent.load(std::sync::atomic::Ordering::Relaxed), 0);
        mapping.close_requested();
        assert!(mapping.flows.is_empty());
    }

    fn send(mapping: &mut Mapping, port: u16) -> Address {
        let dst = Address::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let data = Held::new(&mapping.tunnel.udp_buffer, b"x").unwrap();
        mapping.send_batch((dst.clone(), data), &mut || None);
        dst
    }

    #[tokio::test]
    async fn routing_full_and_setup_failure() {
        let tunnel = super::super::tests::tunnel("");
        let (tx, _rx) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(tx));
        for port in 1..=MAX_ROUTING {
            send(&mut mapping, port as u16);
        }
        send(&mut mapping, 9000);
        assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 1);
        // 已有的 flow 还能攒包。路由失败按丢包数记。
        let dst = send(&mut mapping, 1);
        mapping.handle(Event::Routed {
            id: mapping.flows[&dst].id,
            dst,
            result: Err(io::ErrorKind::TimedOut.into()),
        });
        assert_eq!(tunnel.stats().udp_setup_drops, 2);
        assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 1);

        // DNS 并发也在单个映射内限额，攒着的两个查询都交不出去。
        mapping.dns_queries = DNS_CONCURRENCY;
        let dst = send(&mut mapping, 2);
        mapping.handle(Event::Routed {
            id: mapping.flows[&dst].id,
            dst,
            result: Ok(Route::Dns),
        });
        assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 3);
        assert_eq!(tunnel.stats().udp_setup_drops, 2);
    }

    #[tokio::test]
    async fn mapping_flow_and_dedicated_limits() {
        let tunnel = super::super::tests::tunnel("");
        let (tx, _rx) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(tx));
        // 前 MAX_DEDICATED 个 flow 各占一个通道。下一个申请独占失败，后面的还能共用。
        connecting(&mut mapping);
        for port in 1..=MAX_FLOWS + 1 {
            let dst = send(&mut mapping, port as u16);
            let mut routed = mapping.tasks.join_next().await.unwrap().unwrap();
            if port == MAX_DEDICATED + 1 {
                let Event::Routed {
                    result: Ok(Route::Forward { overridden, .. }),
                    ..
                } = &mut routed
                else {
                    panic!("应该直连");
                };
                *overridden = true;
            }
            mapping.handle(routed);
            if port <= MAX_DEDICATED {
                let id = connecting(&mut mapping);
                mapping.channels.get_mut(id).unwrap().dedicated = Some(dst.clone());
                let FlowState::Forward { channel, .. } =
                    &mut mapping.flows.get_mut(&dst).unwrap().state
                else {
                    panic!("应该在等通道");
                };
                *channel = id;
            }
        }
        assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 1);
        assert_eq!(mapping.flows.len(), MAX_FLOWS);
        send(&mut mapping, 9001);
        assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 2);
        assert_eq!(tunnel.stats().udp_flow_rejects, 0);
    }

    #[tokio::test]
    async fn invalid_response_is_discarded_once() {
        struct Invalid(bool);
        impl PacketRecv for Invalid {
            fn ready(&mut self) -> PacketFuture<'_, ()> {
                Box::pin(async { Ok(()) })
            }
            fn try_recv(&mut self, _: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
                if std::mem::take(&mut self.0) {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::BrokenPipe.into())
                }
            }
        }
        let tunnel = super::super::tests::tunnel("");
        let (tx, _rx) = mpsc::channel(1);
        let channel = ChannelId {
            index: 0,
            generation: 0,
        };
        read(
            channel,
            None,
            None,
            Box::new(Invalid(true)),
            addr(),
            tunnel.clone(),
            tx,
        )
        .await;
        assert_eq!(tunnel.stats().udp_channel_discarded, 1);
        assert_eq!(tunnel.stats().udp_channel_received, 0);
    }

    #[tokio::test]
    async fn pending_full_and_send_failure() {
        struct Blocked;
        impl PacketSend for Blocked {
            fn send_to(&mut self, _: Held, _: &Address) -> io::Result<()> {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }

        let tunnel = super::super::tests::tunnel("");
        let (tx, _rx) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(tx));
        let dst = Address::Ip(addr());
        let packet = || (dst.clone(), Held::new(&tunnel.udp_buffer, b"x").unwrap());
        for _ in 0..=PENDING {
            mapping.send_batch(packet(), &mut || None);
        }
        assert_eq!(tunnel.stats().udp_pending_rejects, 1);
        let channel = connecting(&mut mapping);
        let flow = mapping.flows.get_mut(&dst).unwrap();
        flow.state = FlowState::Forward {
            channel,
            targets: vec![dst.clone()],
        };
        mapping.send_batch(packet(), &mut || None);
        assert_eq!(tunnel.stats().udp_pending_rejects, 2);
        mapping.handle(Event::Connected {
            channel,
            result: Ok((Box::new(Blocked), Box::new(Nop))),
            permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        });
        assert_eq!(tunnel.stats().udp_channel_send_failures, PENDING as u64);
        mapping.send_batch(packet(), &mut || None);
        let stats = tunnel.stats();
        assert_eq!(stats.udp_channel_send_failures, PENDING as u64 + 1);
        assert_eq!(
            (stats.udp_channel_sent, stats.upload, stats.udp_buffer),
            (0, 0, 0)
        );
    }

    /// 记下发出的每个包的报文通道。
    struct Recording(Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

    impl PacketSend for Recording {
        fn send_to(&mut self, packet: Held, _: &Address) -> io::Result<()> {
            self.0.lock().unwrap().push(packet.data().to_vec());
            Ok(())
        }
    }

    /// 一批包按顺序处理：发往同一个目标的连续几个一起发、一起记账，中间夹着的新目标照样建 flow。
    #[tokio::test]
    async fn batch_keeps_order_and_counts_once() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let (replies, _) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(replies));
        let dst = |port| Address::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let held = |data: &[u8]| Held::new(&tunnel.udp_buffer, data).unwrap();
        // 假装 dst(1) 的 flow 已经路由完、通道建好了
        mapping.send_batch((dst(1), held(b"0")), &mut || None);
        let channel = connecting(&mut mapping);
        let flow = mapping.flows.get_mut(&dst(1)).unwrap();
        flow.pending.clear();
        flow.state = FlowState::Forward {
            channel,
            targets: vec![dst(1)],
        };
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        mapping.handle(Event::Connected {
            channel,
            result: Ok((
                Box::new(Recording(sent.clone())) as Box<dyn PacketSend>,
                Box::new(Nop) as Box<dyn PacketRecv>,
            )),
            permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        });

        let mut rest = vec![
            (dst(1), held(b"22")),
            (dst(2), held(b"x")),
            (dst(1), held(b"4444")),
        ]
        .into_iter();
        mapping.send_batch((dst(1), held(b"1")), &mut || rest.next());
        assert_eq!(*sent.lock().unwrap(), [&b"1"[..], b"22", b"4444"]);
        assert!(
            mapping.flows.contains_key(&dst(2)),
            "夹在中间的新目标建了 flow"
        );
        let page = tunnel.connections().read(0, 10, true);
        let flow = page
            .connections
            .iter()
            .find(|c| c.destination.ends_with(":1"));
        assert_eq!(flow.unwrap().upload, 7, "交出去的都记进 flow 的上行");
        assert_eq!(tunnel.stats().upload, 7);
        assert_eq!(tunnel.stats().udp_channel_sent, 3);
    }

    /// 换了节点后，旧节点的共用通道没有 flow 用、udp-timeout 内也没经它发出过包，映射还活着也关掉，
    /// 名额还回去；还在发包的通道不动。
    #[tokio::test(start_paused = true)]
    async fn unused_shared_channel_is_reclaimed() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let (replies, _) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(replies));
        let dst = |port| Address::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let held = || Held::new(&tunnel.udp_buffer, b"x").unwrap();
        let permits = Arc::new(Semaphore::new(2));
        // 两个节点各一个建好的共用通道，各有一个 flow
        let old = connecting_via(&mut mapping, "a");
        let new = connecting_via(&mut mapping, "b");
        for (channel, port) in [(old, 1), (new, 2)] {
            mapping.send_batch((dst(port), held()), &mut || None);
            let flow = mapping.flows.get_mut(&dst(port)).unwrap();
            flow.pending.clear();
            flow.state = FlowState::Forward {
                channel,
                targets: vec![dst(port)],
            };
            mapping.handle(Event::Connected {
                channel,
                result: Ok((
                    Box::new(Nop) as Box<dyn PacketSend>,
                    Box::new(Nop) as Box<dyn PacketRecv>,
                )),
                permit: permits.clone().try_acquire_owned().unwrap(),
            });
        }
        assert_eq!(permits.available_permits(), 0);

        // 之后只有发往 dst(2) 的包：经过 b 的通道一直在用，经过 a 的没人发了
        let end = Instant::now() + tunnel.udp_timeout + RECLAIM_INTERVAL;
        while Instant::now() < end {
            tokio::time::advance(Duration::from_secs(10)).await;
            mapping.send_batch((dst(2), held()), &mut || None);
        }
        assert!(mapping.channels.get(old).is_none(), "旧节点的通道关掉了");
        assert!(!mapping.flows.contains_key(&dst(1)), "空闲的 flow 也清掉了");
        assert!(mapping.channels.get(new).is_some(), "还在用的通道不动");
        assert!(mapping.flows.contains_key(&dst(2)));
        assert_eq!(permits.available_permits(), 1, "名额还回来了");
    }

    /// 一等就 panic 的接收端（出站实现里的 bug）。
    struct Panics;

    impl PacketRecv for Panics {
        fn ready(&mut self) -> PacketFuture<'_, ()> {
            Box::pin(async { panic!("出站的实现出错了") })
        }

        fn try_recv(&mut self, _: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    /// 子任务（这里是收包任务）panic 了：映射结束，flow 记下原因，panic 不往上传给会话和入站。
    #[tokio::test]
    async fn subtask_panic_ends_only_the_mapping() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let (replies, _replies) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(replies));
        let dst = Address::Ip(SocketAddr::from(([192, 0, 2, 1], 9)));
        mapping.send_batch(
            (dst.clone(), Held::new(&tunnel.udp_buffer, b"x").unwrap()),
            &mut || None,
        );
        let channel = connecting(&mut mapping);
        let flow = mapping.flows.get_mut(&dst).unwrap();
        flow.state = FlowState::Forward {
            channel,
            targets: vec![dst.clone()],
        };
        mapping.handle(Event::Connected {
            channel,
            result: Ok((
                Box::new(Nop) as Box<dyn PacketSend>,
                Box::new(Panics) as Box<dyn PacketRecv>,
            )),
            permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        });

        let (_queue, rx) = mpsc::channel(1);
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let run = tokio::spawn(mapping.run(rx, permit));
        tokio::time::timeout(Duration::from_secs(5), run)
            .await
            .expect("映射结束了")
            .expect("panic 没有传出来");
        let page = tunnel.connections().read(0, 10, true);
        let error = page.connections[0].error.as_deref().unwrap_or_default();
        assert!(error.contains("出错退出"), "{error}");
    }

    /// 全局 flow 名额满了：只清掉自己超时的 flow 腾名额，还在用的不动；删掉 flow 时名额还回去。
    #[tokio::test(start_paused = true)]
    async fn global_flow_limit() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }
limits: { udp-flows: 2 }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let (replies, _) = mpsc::channel(1);
        let mut mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(replies));
        let dst = |port| Address::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let held = || Held::new(&tunnel.udp_buffer, b"x").unwrap();

        mapping.send_batch((dst(1), held()), &mut || None);
        mapping.send_batch((dst(2), held()), &mut || None);
        mapping.send_batch((dst(3), held()), &mut || None);
        assert_eq!(mapping.flows.len(), 2);
        assert_eq!(tunnel.stats().udp_flow_rejects, 1);
        assert_eq!(tunnel.stats().udp_flows, 2);

        // flow 1 一直在用，flow 2 超时了：新目标拿走 flow 2 的名额
        tokio::time::advance(Duration::from_secs(60)).await;
        mapping.send_batch((dst(1), held()), &mut || None);
        tokio::time::advance(tunnel.udp_timeout - Duration::from_secs(30)).await;
        mapping.send_batch((dst(3), held()), &mut || None);
        assert!(mapping.flows.contains_key(&dst(1)) && mapping.flows.contains_key(&dst(3)));
        assert!(!mapping.flows.contains_key(&dst(2)));

        drop(mapping);
        assert_eq!(tunnel.stats().udp_flows, 0, "名额都还回来了");
    }

    /// 名额被别的映射的过期 flow 占着：被拒绝一次后，那个映射处理下一个包时清掉过期的，名额就让出来了。
    #[tokio::test(start_paused = true)]
    async fn flow_pressure_reclaims_other_mappings() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }
limits: { udp-flows: 2 }";
        let config = crate::config::Config::parse(text).unwrap();
        let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
        let (replies, _) = mpsc::channel(1);
        let source = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let mut a = Mapping::new(
            tunnel.clone(),
            "in".into(),
            source(1),
            Replies::new(replies.clone()),
        );
        let mut b = Mapping::new(
            tunnel.clone(),
            "in".into(),
            source(2),
            Replies::new(replies),
        );
        let dst = |port| Address::Ip(SocketAddr::from(([192, 0, 2, 1], port)));
        let held = || Held::new(&tunnel.udp_buffer, b"x").unwrap();

        a.send_batch((dst(1), held()), &mut || None);
        a.send_batch((dst(2), held()), &mut || None);
        // a 一直在用 dst(1)，dst(2) 过期了，但 a 自己不满，不会去清
        tokio::time::advance(Duration::from_secs(60)).await;
        a.send_batch((dst(1), held()), &mut || None);
        tokio::time::advance(tunnel.udp_timeout - Duration::from_secs(30)).await;
        b.send_batch((dst(9), held()), &mut || None);
        assert!(b.flows.is_empty(), "全局名额被 a 的过期 flow 占着");

        a.send_batch((dst(1), held()), &mut || None);
        assert_eq!(a.flows.len(), 1, "a 看到被拒绝过，清掉了过期的 flow");
        b.send_batch((dst(9), held()), &mut || None);
        assert_eq!(b.flows.len(), 1);

        // 一直有拒绝时不会每个包都扫表：刚扫过，新的拒绝先记着，过了 SWEEP_INTERVAL 才再扫
        let pressure = || tunnel.udp_flow_pressure.load(Ordering::Relaxed);
        tunnel.udp_flow_pressure.fetch_add(1, Ordering::Relaxed);
        a.send_batch((dst(1), held()), &mut || None);
        assert_ne!(a.flow_pressure, pressure(), "还在冷却，没扫");
        tokio::time::advance(SWEEP_INTERVAL).await;
        a.send_batch((dst(1), held()), &mut || None);
        assert_eq!(a.flow_pressure, pressure(), "过了冷却期，扫了");
    }
}
