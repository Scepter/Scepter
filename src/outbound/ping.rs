//! direct 出站的 ping：用系统的非特权 ICMP socket 发 Echo Request、收 Echo Reply（docs/design/icmp.md 第 5 节）。
//!
//! 按（IP 种类，要绑的网卡）分 socket，这个出站的所有 ping 会话共用，第一次用时才建（`build` 不起任务）：
//! - Darwin（macOS / iOS）：`SOCK_DGRAM` + `IPPROTO_ICMP` 不需要权限，但内核把每个 Echo Reply 交给**所有**
//!   这类 socket（实测），所以不能一个会话一个 socket，否则每个回复唤醒所有 socket。收到的 IPv4 数据带 IP 头
//!   （按 IHL 剥掉），IPv6 的从 ICMPv6 头开始，还会收到自己发出的请求（按类型滤掉）。内核不改 Echo ID：
//!   每个 socket 选一个进程内没人用的 ID（`IDS`），收包时核对；别的进程的同 ID 回复再靠来源、序号滤掉。
//! - Linux：同样的 socket（受 `ping_group_range` 限制），内核把 Echo ID 改成 socket 绑定的标识、按它分发回复，
//!   收到的数据从 ICMP 头开始。绑定后用 `getsockname` 读出实际的标识，收包时核对。
//! - Windows：还不支持（IP Helper 的阻塞调用开始后取消不了，以后单独做），节点的能力检查直接说不支持。
//!
//! 线上的序号由这里分配（客户端的 ID、序号不上线）。一个序号从发出到期限过去一直占着（回复到了也不放），
//! 期限内不会给别的请求，迟到的副本对不上任何人。回复的发送方、ID、序号都对上才交回去。
//!
//! 同一个 socket 只能绑一块网卡（macOS 整个 socket 只能绑一块），所以按 [`Dialer::interface_for`] 分开：
//! 默认网卡一个，本机别的网段（局域网）各一个。
//!
//! [`Dialer::interface_for`]: crate::dial::Dialer::interface_for

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::budget::{Budget, Held};

/// 一个 ping 请求的期限：过了还没回复，就不再等，回复来了也不交。
pub const ECHO_TIMEOUT: Duration = Duration::from_secs(10);

/// 能发 ping 的出站（现在只有 direct；以后的 WireGuard 也是）。会话只通过它发请求，测试里换成假的。
pub trait EchoBackend: super::Runtime {
    /// 发一个 Echo Request 给 `dst`，数据是 `data`。回复（在期限内）经 `reply` 交回。不等待。
    /// 返回 `WouldBlock` 是本地暂时发不了（发送缓冲满、在途太多）：只丢这一个请求；别的错误是这个出口用不了。
    fn send(&self, dst: IpAddr, data: &[u8], reply: EchoReplyTo) -> io::Result<()>;
}

/// 回复交给谁：会话的队列，和会话用来认出是哪个 flow、哪个请求的标记。
pub struct EchoReplyTo {
    pub tx: mpsc::Sender<EchoBackendReply>,
    /// 会话给 flow 的编号（每个 flow 不同，删掉再建的也不同）。
    pub flow: u64,
    /// 会话给这次发送的编号（每次发送不同：客户端重复用一个序号也分得开）。
    pub request: u64,
    pub deadline: Instant,
    /// 回复的数据按它申请 `udp-buffer` 预算（申请不到就丢掉回复）。
    pub budget: Budget,
}

/// 收到的一个回复。
pub struct EchoBackendReply {
    pub flow: u64,
    pub request: u64,
    /// Echo 的数据（ICMP 头之后），占着预算。
    pub data: Held,
}

impl EchoReplyTo {
    /// 交回一个回复：先占队列的位置，再复制数据（拿预算）。队列满了、预算不够都丢掉，不等。
    pub fn deliver(self, data: &[u8]) {
        let Ok(slot) = self.tx.try_reserve() else {
            return;
        };
        if let Some(data) = self.budget.hold(data) {
            slot.send(EchoBackendReply {
                flow: self.flow,
                request: self.request,
                data,
            });
        }
    }
}

/// 本地暂时发不了：只丢这一个请求。
pub fn would_block(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, why.to_string())
}

#[cfg(unix)]
pub use unix::Pinger;

#[cfg(unix)]
mod unix {
    use std::collections::{HashMap, VecDeque};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, LazyLock, Mutex};

    use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
    use tokio::io::unix::AsyncFd;

    use super::*;
    use crate::dial::Dialer;
    use crate::outbound::Runtime;

    /// 一个 socket 上最多占着多少个序号（发出到期限过去，所有会话一起）。
    const MAX_SLOTS: usize = 4096;
    /// 最大的 IP 包。
    const MAX_PACKET: usize = 65535;
    /// 一次可读时最多收几个包，收满就让出。
    const READ_BATCH: usize = 32;
    /// 选 Echo ID 最多试几次（Linux 是重建 socket 让内核换一个标识）。
    const ID_TRIES: usize = 16;

    /// 进程里各 ping socket 用着的、和刚退下来还在隔离的 Echo ID：ID → None（在用）/ Some（隔离到这个时间）。
    /// Darwin 上内核把回复交给所有 ICMP socket，ID 相同就分不开；socket 重建后旧 ID 的迟到回复不能核销新请求，
    /// 所以退下来的 ID 要等到它最后一个请求的期限过去才能再用。Linux 的标识由内核分配，同样登记、同样隔离。
    static IDS: LazyLock<Mutex<HashMap<u16, Option<Instant>>>> = LazyLock::new(Mutex::default);

    /// 借用的一个 Echo ID，drop 时隔离到 `until`（最后一个请求的期限）。
    struct IdLease {
        id: u16,
        until: Mutex<Instant>,
    }

    impl IdLease {
        /// 登记 `id`：没人用、也不在隔离期就借给调用方。
        fn take(id: u16) -> Option<Self> {
            let now = Instant::now();
            let mut ids = IDS.lock().unwrap_or_else(|e| e.into_inner());
            match ids.get(&id) {
                None => {}
                Some(Some(until)) if *until <= now => {}
                Some(_) => return None,
            }
            ids.insert(id, None);
            Some(IdLease {
                id,
                until: Mutex::new(now),
            })
        }

        /// 用它发了一个期限是 `deadline` 的请求。
        fn used_until(&self, deadline: Instant) {
            let mut until = self.until.lock().unwrap_or_else(|e| e.into_inner());
            *until = (*until).max(deadline);
        }
    }

    impl Drop for IdLease {
        fn drop(&mut self) {
            let until = *self.until.lock().unwrap_or_else(|e| e.into_inner());
            let mut ids = IDS.lock().unwrap_or_else(|e| e.into_inner());
            if until <= Instant::now() {
                ids.remove(&self.id);
            } else {
                ids.insert(self.id, Some(until));
            }
        }
    }

    /// socket 按（是不是 IPv6，绑的网卡）分。
    #[derive(Default)]
    struct Endpoints {
        open: HashMap<(bool, Option<u32>), Arc<Endpoint>>,
        /// 停止了：不再建。
        closed: bool,
    }

    /// direct 出站的 ping 后端，见模块说明。
    pub struct Pinger {
        dialer: Dialer,
        endpoints: Mutex<Endpoints>,
        /// 取消了、可能还没退出的收包任务（换网、socket 坏了退下来的），停止时一起等。
        retired: Mutex<Vec<JoinHandle<()>>>,
    }

    /// 一个 socket、收包任务和占着的序号。
    struct Endpoint {
        fd: AsyncFd<Socket>,
        v6: bool,
        /// 回复里的 Echo ID 应该是这个。
        id: IdLease,
        slots: Mutex<Slots>,
        reader: Mutex<Option<JoinHandle<()>>>,
        /// 收包出了致命错误：不再用，下一次发送重新建。
        dead: AtomicBool,
    }

    #[derive(Default)]
    struct Slots {
        by_seq: HashMap<u16, Slot>,
        /// 按发出的先后（期限也是这个顺序）：（序号，期限，槽的代号）。到期从队头清掉；
        /// 代号对不上的是已经撤销、序号又分给别人了，跳过。
        order: VecDeque<(u16, Instant, u64)>,
        next_seq: u16,
        next_epoch: u64,
    }

    struct Slot {
        epoch: u64,
        dst: IpAddr,
        /// 发出去的数据的摘要：回复原样带回。别的进程（Darwin 上所有 ICMP socket 都收得到回复）碰巧用了
        /// 同样的 ID、序号 ping 同一个地址，或者 ID 复用后迟到的旧回复，数据对不上就不算。
        digest: u64,
        /// 还在等回复。回复到了就取走，序号继续占到期限。
        reply: Option<EchoReplyTo>,
    }

    impl Pinger {
        pub fn new(dialer: &Dialer) -> Self {
            Pinger {
                dialer: dialer.clone(),
                endpoints: Mutex::default(),
                retired: Mutex::default(),
            }
        }

        /// 发往 `dst` 用的 socket，没有（或者坏了）就建一个。建失败不缓存，下次再试。
        fn endpoint(&self, dst: IpAddr) -> io::Result<Arc<Endpoint>> {
            let v6 = dst.is_ipv6();
            let wanted = self.dialer.interface_for(dst)?;
            let mut endpoints = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
            if endpoints.closed {
                return Err(io::Error::new(io::ErrorKind::NotConnected, "内核在停止"));
            }
            let endpoints = &mut endpoints.open;
            if let Some(endpoint) = endpoints.get(&(v6, wanted)) {
                if !endpoint.dead.load(Ordering::Relaxed) {
                    return Ok(endpoint.clone());
                }
                if let Some(reader) = endpoint.close() {
                    self.retire(reader);
                }
                endpoints.remove(&(v6, wanted));
            }
            // 按实际绑上的网卡记（和上面查的可能不一样：两次之间网卡变了）
            let (endpoint, bound) = Endpoint::open(&self.dialer, dst)?;
            if let Some(old) = endpoints.get(&(v6, bound)) {
                // 实际那张网卡已经有好的 socket：用它（上面别的会话的请求还等着它收回复），刚建的不要
                if !old.dead.load(Ordering::Relaxed) {
                    let old = old.clone();
                    if let Some(reader) = endpoint.close() {
                        self.retire(reader);
                    }
                    return Ok(old);
                }
                if let Some(reader) = old.close() {
                    self.retire(reader);
                }
            }
            endpoints.insert((v6, bound), endpoint.clone());
            Ok(endpoint)
        }

        /// 关掉所有 socket；`forever` 时之后不再建。
        fn close(&self, forever: bool) {
            // 摘除和登记收包任务在同一把锁里：并发的 shutdown 要么看到 socket 还在（自己来关），
            // 要么看到收包任务已经登记好，不会漏等
            let mut endpoints = self.endpoints.lock().unwrap_or_else(|e| e.into_inner());
            endpoints.closed |= forever;
            for (_, endpoint) in endpoints.open.drain() {
                if let Some(reader) = endpoint.close() {
                    self.retire(reader);
                }
            }
        }

        fn retire(&self, reader: JoinHandle<()>) {
            let mut retired = self.retired.lock().unwrap_or_else(|e| e.into_inner());
            retired.retain(|r| !r.is_finished());
            retired.push(reader);
        }
    }

    impl Drop for Pinger {
        fn drop(&mut self) {
            self.close(true);
        }
    }

    impl EchoBackend for Pinger {
        fn send(&self, dst: IpAddr, data: &[u8], reply: EchoReplyTo) -> io::Result<()> {
            self.endpoint(dst)?.send(dst, data, reply)
        }
    }

    impl Runtime for Pinger {
        fn reset(&self) {
            self.close(false);
        }

        fn stop_now(&self) {
            self.close(true);
        }

        /// 返回所有被取消过、可能还没退出的收包任务，包括之前换网退下来的。
        fn shutdown(&self) -> Vec<JoinHandle<()>> {
            self.close(true);
            std::mem::take(&mut *self.retired.lock().unwrap_or_else(|e| e.into_inner()))
        }
    }

    impl Endpoint {
        /// 建一个发往 `dst` 那种 IP 的 socket，返回它和实际绑上的网卡。
        fn open(dialer: &Dialer, dst: IpAddr) -> io::Result<(Arc<Self>, Option<u32>)> {
            let v6 = dst.is_ipv6();
            let linux = cfg!(any(target_os = "linux", target_os = "android"));
            for _ in 0..ID_TRIES {
                let socket = new_socket(v6)?;
                // Linux：内核给的标识在隔离期就换一个 socket 再试；别的系统：随机选一个没人用的
                let id = if linux {
                    let id = socket
                        .local_addr()?
                        .as_socket()
                        .map(|a| a.port())
                        .ok_or_else(|| io::Error::other("读不出 ping socket 的标识"))?;
                    IdLease::take(id)
                } else {
                    let mut id = [0u8; 2];
                    getrandom::fill(&mut id).map_err(|e| io::Error::other(e.to_string()))?;
                    IdLease::take(u16::from_be_bytes(id))
                };
                let Some(id) = id else { continue };
                let bound = dialer.protect_chosen(SockRef::from(&socket), dst)?;
                let endpoint = Arc::new(Endpoint {
                    // SAFETY: socket2 的 Socket 拥有这个 fd，在 AsyncFd 存在期间一直开着、不变
                    fd: unsafe { AsyncFd::register(socket) }.map_err(|e| e.into_parts().1)?,
                    v6,
                    id,
                    slots: Mutex::default(),
                    reader: Mutex::new(None),
                    dead: AtomicBool::new(false),
                });
                let reader = tokio::spawn(read(endpoint.clone()));
                *endpoint.reader.lock().unwrap() = Some(reader);
                return Ok((endpoint, bound));
            }
            Err(would_block("没有可用的 Echo ID"))
        }

        /// 取消收包任务，返回它（停止时等它退出）。收包任务持有自己的 `Arc`，退出后 socket 才关、ID 才进隔离。
        fn close(&self) -> Option<JoinHandle<()>> {
            self.dead.store(true, Ordering::Relaxed);
            let reader = self.reader.lock().unwrap().take()?;
            reader.abort();
            Some(reader)
        }

        fn send(&self, dst: IpAddr, data: &[u8], reply: EchoReplyTo) -> io::Result<()> {
            let deadline = reply.deadline;
            let (seq, epoch) = {
                let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                slots.expire(Instant::now());
                if slots.by_seq.len() >= MAX_SLOTS {
                    return Err(would_block("在途的 ping 太多"));
                }
                // 找一个没占着的序号：占着的最多 MAX_SLOTS 个，一定找得到
                let mut seq = slots.next_seq;
                while slots.by_seq.contains_key(&seq) {
                    seq = seq.wrapping_add(1);
                }
                slots.next_seq = seq.wrapping_add(1);
                let epoch = slots.next_epoch;
                slots.next_epoch += 1;
                slots.by_seq.insert(
                    seq,
                    Slot {
                        epoch,
                        dst,
                        digest: digest(data),
                        reply: Some(reply),
                    },
                );
                slots.order.push_back((seq, deadline, epoch));
                (seq, epoch)
            };
            let packet = echo_request(self.v6, self.id.id, seq, data);
            let to: SockAddr = SocketAddr::new(dst, 0).into();
            // 不等可写：发送缓冲满了就算这个请求丢了（ping 本来就会丢）
            match self.fd.get_ref().send_to(&packet, &to) {
                Ok(_) => {
                    self.id.used_until(deadline);
                    Ok(())
                }
                Err(e) => {
                    // 没发出去：序号马上放掉（不用隔离），不然短时的拥塞会占满序号
                    let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                    if slots.by_seq.get(&seq).is_some_and(|s| s.epoch == epoch) {
                        slots.by_seq.remove(&seq);
                    }
                    // 到期索引里的这一条也撤掉（多半就在队尾），持续发不出去时索引不会按包速变长；
                    // 不在队尾的（别的请求插到后面了）到期时按代号跳过
                    if slots
                        .order
                        .back()
                        .is_some_and(|&(s, _, e)| s == seq && e == epoch)
                    {
                        slots.order.pop_back();
                    }
                    // 网卡队列满（Darwin 上常见 ENOBUFS）、单个包太大，都只是这一个请求的事
                    let transient =
                        matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) || matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EMSGSIZE));
                    if transient {
                        Err(would_block(&format!("这个 ping 没发出去: {e}")))
                    } else {
                        Err(e)
                    }
                }
            }
        }

        /// 收到一个包：是给我们的 Echo Reply 就交给对应的会话。
        fn receive(&self, data: &[u8], from: IpAddr) {
            let Some((id, seq, payload)) = parse_reply(self.v6, data) else {
                return;
            };
            if id != self.id.id {
                return;
            }
            let now = Instant::now();
            let reply = {
                let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
                match slots.by_seq.get_mut(&seq) {
                    // 发送方、数据也要对上：别处发来的、别人的同序号回复不算
                    Some(slot) if slot.dst == from && slot.digest == digest(payload) => {
                        slot.reply.take()
                    }
                    _ => None,
                }
            };
            if let Some(reply) = reply.filter(|r| now < r.deadline) {
                reply.deliver(payload);
            }
        }
    }

    impl Slots {
        /// 放掉过了期限的序号。
        fn expire(&mut self, now: Instant) {
            while let Some(&(seq, deadline, epoch)) = self.order.front() {
                if deadline > now {
                    break;
                }
                self.order.pop_front();
                if self.by_seq.get(&seq).is_some_and(|s| s.epoch == epoch) {
                    self.by_seq.remove(&seq);
                }
            }
        }
    }

    /// 建一个非阻塞的 ping socket，绑好本地地址（Linux 上绑定时分配标识）。
    fn new_socket(v6: bool) -> io::Result<Socket> {
        let (domain, protocol) = if v6 {
            (Domain::IPV6, Protocol::ICMPV6)
        } else {
            (Domain::IPV4, Protocol::ICMPV4)
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(protocol)).map_err(|e| {
            io::Error::new(e.kind(), format!("建不了 ping socket（没有权限？）: {e}"))
        })?;
        socket.set_nonblocking(true)?;
        let any: SocketAddr = if v6 {
            // 只发 IPv6：macOS 上 ICMPv6 socket 默认双栈，保护时会按 IPv4 绑网卡
            socket.set_only_v6(true)?;
            (Ipv6Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        };
        socket.bind(&any.into())?;
        Ok(socket)
    }

    /// 收包任务。`close` 时被取消；收包出致命错误时把 socket 标成坏的、退出。
    async fn read(endpoint: Arc<Endpoint>) {
        let mut buf = vec![0u8; MAX_PACKET];
        loop {
            let mut guard = match endpoint.fd.readable().await {
                Ok(guard) => guard,
                Err(e) => {
                    tracing::debug!("ping socket 出错: {e}");
                    endpoint.dead.store(true, Ordering::Relaxed);
                    return;
                }
            };
            let mut received = 0;
            while received < READ_BATCH {
                let result = {
                    // SAFETY: 已经初始化的缓冲区当成可能未初始化的用，recv 只往里写
                    let uninit = unsafe {
                        &mut *(buf.as_mut_slice() as *mut [u8]
                            as *mut [std::mem::MaybeUninit<u8>])
                    };
                    endpoint.fd.get_ref().recv_from(uninit)
                };
                match result {
                    Ok((n, from)) => {
                        received += 1;
                        if let Some(from) = from.as_socket() {
                            endpoint.receive(&buf[..n], from.ip().to_canonical());
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        tracing::debug!("ping socket 收包失败: {e}");
                        endpoint.dead.store(true, Ordering::Relaxed);
                        return;
                    }
                }
            }
            drop(guard);
            // 收满一批可能还有：让出一次
            if received == READ_BATCH {
                tokio::task::yield_now().await;
            }
        }
    }

    /// Echo 数据的摘要（只用来认回复，不用防伪造）。
    fn digest(data: &[u8]) -> u64 {
        use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};
        BuildHasherDefault::<DefaultHasher>::default().hash_one(data)
    }

    /// 构造 Echo Request（ICMP 头 + 数据）。IPv4 自己算校验和；ICMPv6 的含伪头，由内核算。
    fn echo_request(v6: bool, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
        let mut packet = Vec::with_capacity(8 + data.len());
        packet.extend_from_slice(&[if v6 { 128 } else { 8 }, 0, 0, 0]);
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(data);
        if !v6 {
            let sum = !fold(sum(&packet));
            packet[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        packet
    }

    /// 从收到的数据里认出 Echo Reply，返回（ID，序号，数据）。IPv4 的数据可能带 IP 头（Darwin），按 IHL 剥掉。
    fn parse_reply(v6: bool, mut data: &[u8]) -> Option<(u16, u16, &[u8])> {
        if !v6 && data.first().is_some_and(|b| b >> 4 == 4) {
            let ihl = usize::from(data[0] & 0x0f) * 4;
            if ihl < 20 || data.len() < ihl {
                return None;
            }
            data = &data[ihl..];
        }
        let reply_type = if v6 { 129 } else { 0 };
        if data.len() < 8 || data[0] != reply_type || data[1] != 0 {
            return None;
        }
        let id = u16::from_be_bytes([data[4], data[5]]);
        let seq = u16::from_be_bytes([data[6], data[7]]);
        Some((id, seq, &data[8..]))
    }

    fn sum(data: &[u8]) -> u32 {
        data.chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
            .sum()
    }

    fn fold(mut acc: u32) -> u16 {
        while acc > 0xffff {
            acc = (acc & 0xffff) + (acc >> 16);
        }
        acc as u16
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;

        use crate::budget::ByteBudget;

        use super::*;

        fn budget() -> Budget {
            Arc::new(ByteBudget::new(1 << 20))
        }

        /// 真的 ping 本机环回：IPv4（Darwin 带 IP 头）、IPv6（会收到自己的请求）都能拿到对应的回复；
        /// 同一个 socket 上不同请求的回复不串；两个 Pinger（两个 direct 节点）的 ID 不同、回复不串。
        /// 没有权限的环境（Linux 的 ping_group_range）跳过。
        #[tokio::test]
        async fn ping_loopback() {
            let pinger = Pinger::new(&Dialer::default());
            let other = Pinger::new(&Dialer::default());
            let (tx, mut rx) = mpsc::channel(8);
            let deadline = Instant::now() + ECHO_TIMEOUT;
            let reply = |flow, request| EchoReplyTo {
                tx: tx.clone(),
                flow,
                request,
                deadline,
                budget: budget(),
            };
            let v4: IpAddr = Ipv4Addr::LOCALHOST.into();
            if let Err(e) = pinger.send(v4, b"scepter-a", reply(1, 1)) {
                eprintln!("跳过：{e}");
                return;
            }
            pinger.send(v4, b"scepter-b", reply(1, 2)).unwrap();
            other.send(v4, b"scepter-c", reply(2, 3)).unwrap();
            let mut got = Vec::new();
            for _ in 0..3 {
                let r = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                    .await
                    .expect("等不到回复")
                    .unwrap();
                got.push((r.flow, r.request, r.data.data().to_vec()));
            }
            got.sort();
            assert_eq!(
                got,
                vec![
                    (1, 1, b"scepter-a".to_vec()),
                    (1, 2, b"scepter-b".to_vec()),
                    (2, 3, b"scepter-c".to_vec())
                ]
            );

            let v6: IpAddr = Ipv6Addr::LOCALHOST.into();
            if pinger.send(v6, b"six", reply(3, 4)).is_ok() {
                let r = tokio::time::timeout(Duration::from_secs(2), rx.recv())
                    .await
                    .expect("等不到 IPv6 回复")
                    .unwrap();
                assert_eq!((r.flow, r.request, r.data.data()), (3, 4, &b"six"[..]));
            }
            // 没有别的回复（自己发出的 IPv6 请求、另一个 Pinger 的回复都被滤掉了）
            assert!(
                tokio::time::timeout(Duration::from_millis(200), rx.recv())
                    .await
                    .is_err()
            );
            // 停止时收包任务退出，ID 进隔离（最后一个请求的期限还没到）
            let id = pinger
                .endpoints
                .lock()
                .unwrap()
                .open
                .values()
                .next()
                .unwrap()
                .id
                .id;
            for reader in pinger.shutdown().into_iter().chain(other.shutdown()) {
                let _ = reader.await;
            }
            assert!(matches!(IDS.lock().unwrap().get(&id), Some(Some(_))));
            assert!(IdLease::take(id).is_none(), "隔离期内不能再借");
            // 停了之后不再建 socket
            let e = pinger.send(v6, b"late", reply(4, 5)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NotConnected);
            assert!(pinger.endpoints.lock().unwrap().open.is_empty());
        }

        /// 序号占到期限才放：回复到了也不放；期限过了才能再分给别人。
        #[test]
        fn slots_held_until_deadline() {
            let now = Instant::now();
            let mut slots = Slots::default();
            let (tx, _rx) = mpsc::channel(1);
            for seq in 0..3u16 {
                let deadline = now + Duration::from_secs(u64::from(seq) + 1);
                let reply = EchoReplyTo {
                    tx: tx.clone(),
                    flow: 0,
                    request: 0,
                    deadline,
                    budget: budget(),
                };
                slots.by_seq.insert(
                    seq,
                    Slot {
                        epoch: u64::from(seq),
                        dst: Ipv4Addr::LOCALHOST.into(),
                        digest: 0,
                        reply: Some(reply),
                    },
                );
                slots.order.push_back((seq, deadline, u64::from(seq)));
            }
            slots.by_seq.get_mut(&0).unwrap().reply = None;
            slots.expire(now);
            assert_eq!(slots.by_seq.len(), 3, "回复过的序号也占着");
            slots.expire(now + Duration::from_millis(1500));
            assert!(!slots.by_seq.contains_key(&0));
            assert_eq!(slots.by_seq.len(), 2);
            // 序号 1 被撤销、又分给了新的槽：旧的到期记录不能清掉新的
            slots.by_seq.get_mut(&1).unwrap().epoch = 99;
            slots.expire(now + Duration::from_millis(2500));
            assert!(slots.by_seq.contains_key(&1));
        }

        #[test]
        fn parse_replies() {
            // Darwin 的 IPv4：带 IP 头（IHL 不一定是 5）
            let mut v4 = vec![0x46; 24];
            v4.extend_from_slice(&[0, 0, 0, 0, 0x12, 0x34, 0, 5, b'x']);
            assert_eq!(parse_reply(false, &v4), Some((0x1234, 5, &b"x"[..])));
            // Linux 的 IPv4：从 ICMP 头开始
            assert_eq!(parse_reply(false, &v4[24..]), Some((0x1234, 5, &b"x"[..])));
            // IPv6 自己发出的请求（128）不算
            assert_eq!(parse_reply(true, &[128, 0, 0, 0, 0, 1, 0, 1]), None);
            assert_eq!(
                parse_reply(true, &[129, 0, 0, 0, 0, 1, 0, 1]),
                Some((1, 1, &[][..]))
            );
            // 太短、错误报文
            assert_eq!(parse_reply(false, &[3, 3, 0, 0]), None);
        }
    }
}
