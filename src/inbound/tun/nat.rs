//! TCP 的地址转换表：一条"客户端 → 目标"的连接对应一个端口。IPv4、IPv6 各一张表。
//!
//! 客户端的包改写成"网卡的下一个地址:这个端口 → 监听"后交给系统的 TCP 协议栈，
//! 监听接受连接时、系统回包时，按这个端口找回原来的客户端和目标。
//!
//! 连接结束后端口先隔离一段时间才换给别的连接，免得旧连接迟到的包被当成新连接的。隔离多久看收尾：
//! 两边的 FIN 都被确认了、或者有一边发了 RST，隔离 [`QUARANTINE`]（本机系统协议栈的 TIME_WAIT）；
//! 没看到这样的收尾（客户端不见了、握手没完成……），隔离 [`IDLE`]。收尾从经过的包上看出来（[`Segment`]）。
//! 端口按顺序往后分，刚空出来的端口尽量晚才再用；都占满时新连接的 SYN 回 RST（judge.rs），客户端马上失败。
//! 隔离期满的转换删掉，表空出很多时缩小，一阵突发之后内存还回去。

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use crate::packet::Packet;

/// 没看到完整收尾的连接结束（或者一直没被接受）后，端口至少空闲这么久才换给别的连接：
/// 比各系统 TIME_WAIT 最长的 4 分钟还长，旧连接迟到的包不会被当成新连接的。
/// 从开始空闲算起，迟到的包不续期：过了这么久，系统协议栈那边的旧连接早就没了。
const IDLE: Duration = Duration::from_secs(5 * 60);

/// 看到了完整收尾（两边的 FIN 都被确认，或者 RST）的连接，端口隔离这么久：本机系统协议栈的 TIME_WAIT（2×MSL）。
/// 系统那边（被监听接受的那一端）先关时，它要在 TIME_WAIT 里待这么久，期间同一个四元组上来的新 SYN 可能被当成
/// 旧连接的（回一个旧的 ACK，客户端要等一秒重传）；RST 关闭的、客户端先关的，系统那边不进 TIME_WAIT，
/// 这段时间也足够迟到、重传的包排空（都是本机里的路）。
/// 比 [`IDLE`] 短得多：持续新建连接时，每种 IP 每秒能建的连接从约 185 条（5.5 万个端口 / 5 分钟）提到约 460–1850 条。
#[cfg(target_vendor = "apple")]
const QUARANTINE: Duration = Duration::from_secs(30); // MSL 15 秒（net.inet.tcp.msl）
#[cfg(windows)]
const QUARANTINE: Duration = Duration::from_secs(120); // TcpTimedWaitDelay 的默认值
#[cfg(not(any(target_vendor = "apple", windows)))]
const QUARANTINE: Duration = Duration::from_secs(60); // Linux、Android 的 TCP_TIMEWAIT_LEN

const PORTS: RangeInclusive<u16> = 10000..=65535;

/// 表和队列的容量超过这么多、用到的又不到四分之一时缩小。小表不值得来回缩。
const SHRINK_ABOVE: usize = 64;

const FIN: u8 = 0x01;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// 一条被转换的连接。
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Flow {
    pub client: SocketAddr,
    pub dst: SocketAddr,
}

/// 一个 TCP 包里和收尾有关的：标志位、确认号，带 FIN 时 FIN 之后的序号（对方确认到这里就是确认了 FIN）。
#[derive(Clone, Copy)]
pub struct Segment {
    flags: u8,
    ack: u32,
    fin: Option<u32>,
}

impl Segment {
    pub fn of(p: &Packet, buf: &[u8]) -> Self {
        let flags = p.tcp_flags(buf);
        Segment {
            flags,
            ack: p.tcp_ack(buf),
            fin: (flags & FIN != 0).then(|| p.tcp_next_seq(buf)),
        }
    }
}

pub struct Nat {
    inner: Mutex<Inner>,
}

struct Inner {
    ports: HashMap<Flow, u16>,
    entries: HashMap<u16, Entry>,
    first: u16,
    /// 端口有没有被占着（在用的、在隔离期里的），从 `first` 起一个端口一位；范围之外的位一直占着。
    used: Box<[u64]>,
    /// 空着的端口数。
    free: usize,
    /// 下一次从这里（从 `first` 起的序号）往后找空着的端口：依次往后分，刚空出来的端口要等一圈才再用。
    cursor: usize,
    /// 开始隔离的端口和时间，按时间先后排队：没看到完整收尾的（等 [`IDLE`]）、看到了的（等 [`QUARANTINE`]）。
    /// 一个端口每开始隔离一次排一次。和表里对不上的是过时的（又被接受了、收尾的情况变了、端口已经换了人），取到时跳过。
    idle: VecDeque<(u16, Instant)>,
    closed: VecDeque<(u16, Instant)>,
}

struct Entry {
    flow: Flow,
    /// 监听接受的连接还没结束。这时不管空闲多久都不回收（比如没开 keepalive 的 SSH）。
    open: bool,
    /// 开始隔离的时间：建立转换时、连接结束时，或者结束后看到收尾的情况变了时。
    since: Instant,
    close: Close,
}

/// 收尾的进度：从两个方向经过的包上看出来。
#[derive(Default)]
struct Close {
    /// 客户端的 FIN 之后的序号，系统栈确认到这里时 `client_done`。
    client_fin: Option<u32>,
    client_done: bool,
    /// 系统栈的 FIN 之后的序号，客户端确认到这里时 `stack_done`。
    stack_fin: Option<u32>,
    stack_done: bool,
    reset: bool,
    /// RST 之后，客户端、系统栈各自还发过正常的包没有。
    after_reset: [bool; 2],
}

impl Close {
    /// 完整收尾了：两边的 FIN 都被确认，或者有一边发了 RST。
    fn finished(&self) -> bool {
        self.reset || (self.client_done && self.stack_done)
    }

    /// 记下经过的一个包。`from_client`：客户端发给系统栈的；否则是系统栈回给客户端的。
    fn observe(&mut self, seg: Segment, from_client: bool) {
        if seg.flags & RST != 0 {
            self.reset = true;
            self.after_reset = [false; 2];
            return;
        }
        // RST 之后两边都还在正常收发：那个 RST 没被接受（不在接收窗口里，比如别的程序伪造的），连接还在。
        // 只有一边的不算：另一边在收到 RST 之前发出、还在路上的包照样会到
        if self.reset {
            self.after_reset[usize::from(from_client)] = true;
            self.reset = self.after_reset != [true; 2];
        }
        let (fin, theirs, theirs_done) = match from_client {
            true => (&mut self.client_fin, self.stack_fin, &mut self.stack_done),
            false => (&mut self.stack_fin, self.client_fin, &mut self.client_done),
        };
        if fin.is_none() {
            *fin = seg.fin;
        }
        if seg.flags & ACK != 0
            && let Some(theirs) = theirs
            && seg.ack.wrapping_sub(theirs) as i32 >= 0
        {
            *theirs_done = true;
        }
    }
}

impl Nat {
    pub fn new() -> Self {
        Nat::with_ports(PORTS)
    }

    /// 只用 `ports` 里的端口（测试里用小范围）。
    pub(super) fn with_ports(ports: RangeInclusive<u16>) -> Self {
        let (first, last) = (*ports.start(), *ports.end());
        let span = usize::from(last - first) + 1;
        let mut used = vec![0u64; span.div_ceil(64)].into_boxed_slice();
        // 最后一个字里范围之外的位当成占着，永远分不出去
        if !span.is_multiple_of(64) {
            used[span / 64] = !0 << (span % 64);
        }
        Nat {
            inner: Mutex::new(Inner {
                ports: HashMap::new(),
                entries: HashMap::new(),
                first,
                used,
                free: span,
                cursor: 0,
                idle: VecDeque::new(),
                closed: VecDeque::new(),
            }),
        }
    }

    /// 判决通过的新连接的 SYN（judge.rs）：返回这个连接的转换端口，没有就分一个，端口都占满时返回 None。
    /// 只有这里会建转换：别的包（包括带 RST 的 SYN）只能查已有的（[`forward`](Self::forward)），
    /// 不经判决就占不了端口。
    ///
    /// 客户端可能用同一对地址重新连（比如固定了本地端口），新的 SYN 落在空着的旧转换上：这是一条新连接，
    /// 收尾的记录清掉，从现在重新算空闲，否则它可能排在队头，在监听接受之前就被换给别的连接。
    pub fn allocate(&self, flow: Flow) -> Option<u16> {
        let now = Instant::now();
        let mut inner = self.lock();
        if let Some(&port) = inner.ports.get(&flow) {
            let entry = inner.entries.get_mut(&port).expect("两张表一致");
            if !entry.open {
                entry.close = Close::default();
                entry.since = now;
                inner.enqueue(port, now, false);
            }
            return Some(port);
        }
        inner.reclaim(now);
        let port = inner.take_port()?;
        inner.ports.insert(flow, port);
        inner.entries.insert(
            port,
            Entry {
                flow,
                open: false,
                since: now,
                close: Close::default(),
            },
        );
        // 一直没被接受的转换也要能回收，所以建立时就排队
        inner.enqueue(port, now, false);
        Some(port)
    }

    /// 客户端发出的包（判决的 SYN 之外的，包括重传的 SYN）：返回改写用的端口，顺带记下收尾的进度。
    /// 只查已有的转换，找不到返回 None（丢掉），不会新建。
    pub fn forward(&self, flow: Flow, seg: Segment) -> Option<u16> {
        let mut inner = self.lock();
        let port = *inner.ports.get(&flow)?;
        inner.observe(port, seg, true);
        Some(port)
    }

    /// 只读：这个连接现在有没有转换（端口），监听是不是正接受着它。不新建、不续期。
    pub fn lookup(&self, flow: Flow) -> Option<(u16, bool)> {
        let inner = self.lock();
        let port = *inner.ports.get(&flow)?;
        Some((port, inner.entries.get(&port).is_some_and(|e| e.open)))
    }

    /// 系统协议栈回给客户端的包：按端口找回原来的连接，顺带记下收尾的进度。
    pub fn back(&self, port: u16, seg: Segment) -> Option<Flow> {
        let mut inner = self.lock();
        let flow = inner.entries.get(&port)?.flow;
        inner.observe(port, seg, false);
        Some(flow)
    }

    /// 监听接受了这个端口上的连接。返回的 [`Open`] 活着时，端口不会换给别人。
    pub fn open(self: &Arc<Self>, port: u16) -> Option<(Flow, Open)> {
        let mut inner = self.lock();
        let entry = inner.entries.get_mut(&port)?;
        entry.open = true;
        let open = Open {
            nat: self.clone(),
            port,
        };
        Some((entry.flow, open))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Inner {
    /// 记下经过这个端口的一个包。连接已经结束（不在监听手里）、收尾的情况又变了时，按新的情况重新开始隔离。
    fn observe(&mut self, port: u16, seg: Segment, from_client: bool) {
        let entry = self.entries.get_mut(&port).expect("两张表一致");
        let before = entry.close.finished();
        entry.close.observe(seg, from_client);
        let after = entry.close.finished();
        if !entry.open && before != after {
            let now = Instant::now();
            entry.since = now;
            self.enqueue(port, now, after);
        }
    }

    /// 端口从 `since` 开始隔离，排进对应队列的队尾。过时的排队记录多过转换数时清掉一遍，队不会无限变长。
    fn enqueue(&mut self, port: u16, since: Instant, finished: bool) {
        let queue = match finished {
            true => &mut self.closed,
            false => &mut self.idle,
        };
        queue.push_back((port, since));
        if queue.len() > 2 * self.entries.len() + SHRINK_ABOVE {
            let entries = &self.entries;
            queue.retain(|&(port, since)| current(entries, port, since, finished));
        }
    }

    /// 删掉隔离期满的转换，端口空出来；表空出很多时缩小。两个队列都按时间排，只看队头：队头不够久，后面的也不够久。
    fn reclaim(&mut self, now: Instant) {
        for (finished, wait) in [(true, QUARANTINE), (false, IDLE)] {
            loop {
                let queue = match finished {
                    true => &mut self.closed,
                    false => &mut self.idle,
                };
                let Some(&(port, since)) = queue.front() else {
                    break;
                };
                let live = current(&self.entries, port, since, finished);
                if live && now.duration_since(since) <= wait {
                    break;
                }
                queue.pop_front();
                if live {
                    let entry = self.entries.remove(&port).expect("刚检查过");
                    self.ports.remove(&entry.flow);
                    self.release(port);
                }
            }
        }
        self.shrink();
    }

    /// 突发之后表、队列空出很多：缩小，内存还回去（删元素不会释放容量）。
    fn shrink(&mut self) {
        if self.entries.capacity() > SHRINK_ABOVE
            && self.entries.len() * 4 < self.entries.capacity()
        {
            self.entries.shrink_to(self.entries.len() * 2);
            self.ports.shrink_to(self.ports.len() * 2);
        }
        for queue in [&mut self.idle, &mut self.closed] {
            if queue.capacity() > SHRINK_ABOVE && queue.len() * 4 < queue.capacity() {
                queue.shrink_to(queue.len() * 2);
            }
        }
    }

    /// 从游标往后找一个空着的端口占上。
    fn take_port(&mut self) -> Option<u16> {
        if self.free == 0 {
            return None;
        }
        let words = self.used.len();
        let mut word = self.cursor / 64;
        // 游标所在的字先只看游标之后的位，转一圈回来再看整个字
        let mut free = !self.used[word] & (!0 << (self.cursor % 64));
        for _ in 0..=words {
            if free != 0 {
                let bit = free.trailing_zeros() as usize;
                self.used[word] |= 1 << bit;
                self.free -= 1;
                let index = word * 64 + bit;
                self.cursor = (index + 1) % (words * 64);
                return Some(self.first + index as u16);
            }
            word = (word + 1) % words;
            free = !self.used[word];
        }
        unreachable!("free 不是 0，一定找得到")
    }

    fn release(&mut self, port: u16) {
        let index = usize::from(port - self.first);
        self.used[index / 64] &= !(1 << (index % 64));
        self.free += 1;
    }
}

/// 这条排队记录还算数：端口有转换、连接已经结束、收尾的情况和队列对得上，而且就是从这时开始隔离的。
fn current(entries: &HashMap<u16, Entry>, port: u16, since: Instant, finished: bool) -> bool {
    entries
        .get(&port)
        .is_some_and(|e| !e.open && e.since == since && e.close.finished() == finished)
}

/// 一条被监听接受、还没结束的连接。drop 时开始隔离，顺带回收隔离期满的端口。
pub struct Open {
    nat: Arc<Nat>,
    port: u16,
}

impl Drop for Open {
    fn drop(&mut self) {
        let mut inner = self.nat.lock();
        let now = Instant::now();
        if let Some(entry) = inner.entries.get_mut(&self.port) {
            entry.open = false;
            entry.since = now;
            let finished = entry.close.finished();
            inner.enqueue(self.port, now, finished);
        }
        inner.reclaim(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(client_port: u16) -> Flow {
        Flow {
            client: SocketAddr::from(([172, 19, 0, 1], client_port)),
            dst: SocketAddr::from(([1, 2, 3, 4], 443)),
        }
    }

    /// 一个包：标志位、确认号，带 FIN 时 FIN 之后的序号。
    fn seg(flags: u8, ack: u32, fin: Option<u32>) -> Segment {
        Segment { flags, ack, fin }
    }

    /// 普通的数据包，不带收尾的信息。
    fn data() -> Segment {
        seg(ACK, 0, None)
    }

    /// 两边都发 FIN、都被确认：客户端的 FIN 占序号 100，系统栈的占 500。
    fn clean_close(nat: &Nat, port: u16, f: Flow) {
        nat.forward(f, seg(FIN | ACK, 0, Some(101))).unwrap();
        nat.back(port, seg(FIN | ACK, 101, Some(501))).unwrap();
        nat.forward(f, seg(ACK, 501, None)).unwrap();
    }

    /// 只有判决过的 SYN 建转换，别的包只查；重传的 SYN 拿到同一个端口。
    #[test]
    fn only_allocate_creates() {
        let nat = Nat::new();
        assert_eq!(nat.forward(flow(1), data()), None);
        assert_eq!(nat.forward(flow(1), data()), None, "查不会新建");
        let port = nat.allocate(flow(1)).unwrap();
        assert_eq!(nat.allocate(flow(1)), Some(port));
        assert_eq!(nat.forward(flow(1), data()), Some(port));
        assert_ne!(nat.allocate(flow(2)), Some(port));
        assert_eq!(nat.back(port, data()), Some(flow(1)));
        assert_eq!(nat.back(port.wrapping_sub(1), data()), None);
    }

    /// 端口依次往后分，空出来的要等一圈才再用；都占满时分不出来。
    #[tokio::test(start_paused = true)]
    async fn ports_in_turn() {
        let nat = Arc::new(Nat::with_ports(1..=3));
        for i in 1..=3 {
            assert_eq!(nat.allocate(flow(i)), Some(i));
        }
        assert_eq!(nat.allocate(flow(4)), None, "满了");
        // 端口 2 RST 关闭、隔离期满：空出来的只有它
        nat.back(2, seg(RST, 0, None)).unwrap();
        tokio::time::advance(QUARANTINE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(4)), Some(2));
        assert_eq!(nat.forward(flow(2), data()), None, "旧的转换删掉了");
        // 端口多的时候接着往后分，不回头用刚空出来的
        let nat = Arc::new(Nat::with_ports(1..=100));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        nat.back(1, seg(RST, 0, None)).unwrap();
        tokio::time::advance(QUARANTINE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(2)), Some(2));
        assert_eq!(nat.allocate(flow(3)), Some(3));
    }

    /// 两边的 FIN 都被确认了、监听手里的连接也结束了：隔离 QUARANTINE 后就能换给别人，不用等 IDLE。
    #[tokio::test(start_paused = true)]
    async fn clean_close_reuses_after_quarantine() {
        let nat = Arc::new(Nat::with_ports(1..=1));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        let (_, open) = nat.open(1).unwrap();
        clean_close(&nat, 1, flow(1));
        // 还在监听手里：不回收
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(2)), None);
        drop(open);
        tokio::time::advance(QUARANTINE - Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(2)), None, "还在隔离期里");
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(nat.allocate(flow(2)), Some(1));
        assert_eq!(nat.back(1, data()), Some(flow(2)));
    }

    /// 收尾没完成（有一个 FIN 没被确认）、或者什么都没看到的：等 IDLE。
    #[tokio::test(start_paused = true)]
    async fn unclean_close_waits_idle() {
        let nat = Arc::new(Nat::with_ports(1..=2));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        assert_eq!(nat.allocate(flow(2)), Some(2));
        let (_, one) = nat.open(1).unwrap();
        let (_, two) = nat.open(2).unwrap();
        // 1：两边都发了 FIN，客户端的没被确认（确认号差一）
        nat.forward(flow(1), seg(FIN | ACK, 0, Some(101))).unwrap();
        nat.back(1, seg(FIN | ACK, 100, Some(501))).unwrap();
        nat.forward(flow(1), seg(ACK, 501, None)).unwrap();
        drop((one, two));
        tokio::time::advance(QUARANTINE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(3)), None);
        tokio::time::advance(IDLE).await;
        assert_eq!(nat.allocate(flow(3)), Some(1));
        assert_eq!(nat.allocate(flow(4)), Some(2));
    }

    /// RST 关闭的（连接结束之后才看到 RST 也算）：隔离 QUARANTINE，另一边还在路上的包不影响。RST 之后两边都还在
    /// 正常收发，说明 RST 没被接受：不算收尾，重新按 IDLE 隔离。
    #[tokio::test(start_paused = true)]
    async fn reset_and_late_packets() {
        let nat = Arc::new(Nat::with_ports(1..=2));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        assert_eq!(nat.allocate(flow(2)), Some(2));
        let (_, one) = nat.open(1).unwrap();
        drop(one);
        nat.back(1, seg(RST, 0, None)).unwrap();
        nat.forward(flow(1), data()).unwrap();
        nat.forward(flow(2), seg(RST, 0, None)).unwrap();
        nat.forward(flow(2), data()).unwrap();
        nat.back(2, data()).unwrap();
        tokio::time::advance(QUARANTINE + Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(3)), Some(1), "客户端在路上的包不撤销 RST");
        assert_eq!(
            nat.allocate(flow(4)),
            None,
            "两边都还在收发：端口 2 的 RST 被撤销了"
        );
        tokio::time::advance(IDLE).await;
        assert_eq!(nat.allocate(flow(4)), Some(2));
    }

    /// 迟到的包不续期：一直有包经过的端口，空闲够久也照样回收，不会把表判满。
    #[tokio::test(start_paused = true)]
    async fn late_packets_do_not_extend() {
        let nat = Arc::new(Nat::with_ports(1..=2));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        assert_eq!(nat.allocate(flow(2)), Some(2));
        tokio::time::advance(IDLE + Duration::from_secs(1)).await;
        assert_eq!(nat.back(1, data()), Some(flow(1)));
        assert_eq!(nat.forward(flow(1), data()), Some(1));
        assert_eq!(nat.allocate(flow(3)), Some(1));
        assert_eq!(nat.forward(flow(1), data()), None, "旧的转换删掉了");
    }

    /// 空着的旧转换上来了新的 SYN：重新算空闲，旧连接的收尾也不算了，不会在被接受之前换给别人。
    #[tokio::test(start_paused = true)]
    async fn new_syn_on_idle_entry_restarts() {
        let nat = Arc::new(Nat::with_ports(1..=2));
        assert_eq!(nat.allocate(flow(1)), Some(1));
        assert_eq!(nat.allocate(flow(2)), Some(2));
        nat.back(1, seg(RST, 0, None)).unwrap();
        nat.back(2, seg(RST, 0, None)).unwrap();
        tokio::time::advance(QUARANTINE - Duration::from_secs(1)).await;
        assert_eq!(nat.allocate(flow(1)), Some(1));
        // 端口 1 刚重新开始空闲（按 IDLE 算），回收的是端口 2
        tokio::time::advance(Duration::from_secs(2)).await;
        assert_eq!(nat.allocate(flow(3)), Some(2));
        assert_eq!(nat.allocate(flow(4)), None);
        assert_eq!(nat.back(1, data()), Some(flow(1)));
    }

    /// 一阵突发之后，隔离期满的转换删掉，表缩回去。
    #[tokio::test(start_paused = true)]
    async fn shrinks_after_burst() {
        let nat = Arc::new(Nat::new());
        for i in 0..2000 {
            let port = nat.allocate(flow(i)).unwrap();
            let (_, open) = nat.open(port).unwrap();
            nat.back(port, seg(RST, 0, None)).unwrap();
            drop(open);
        }
        let big = nat.lock().entries.capacity();
        assert!(big >= 2000);
        tokio::time::advance(QUARANTINE + Duration::from_secs(1)).await;
        let port = nat.allocate(flow(5000)).unwrap();
        let inner = nat.lock();
        assert_eq!(inner.entries.len(), 1);
        assert!(
            inner.entries.capacity() < big / 4,
            "{}",
            inner.entries.capacity()
        );
        assert!(inner.closed.capacity() < 2000);
        assert_eq!(inner.free, PORTS.len() - 1);
        drop(inner);
        assert_eq!(nat.back(port, data()), Some(flow(5000)));
    }
}
