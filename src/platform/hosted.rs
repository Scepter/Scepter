//! 宿主给的包流：iOS / macOS 的 Network Extension 用公开的 `NEPacketTunnelFlow` 收发包。宿主把读到的包一批批交给
//! 内核（[`TunPort::input`]），内核把要写回的包攒成一批交给宿主（[`TunHost::write`]）。内核这边把它当成一块网卡
//! （[`PortDevice`]），TUN 入站不关心包是从哪来的。
//!
//! **输入**是有界队列，包数和字节两个上限同时生效。一批包能放下多少放多少，在调用里复制完，告诉宿主接受了前几个，
//! 没接受的尾部由宿主留着以后再交。队列到了高水位时返回"暂停"和一个 pause_id：宿主不再发起新的读；收包循环把队列
//! 排空到低水位时用这个 id 通知宿主继续（[`TunHost::resume`]），每个 id 最多通知一次。入队、水位、pause_id、关闭
//! 都在一把锁里改，一批包只锁一次；回调宿主时不拿这把锁。
//!
//! 非法的包（空的、超过 IP 包最大长度的、宿主给的描述不对的）也算接受了，直接丢掉并计数：输入不能卡在一个永远
//! 交不进来的包上。
//!
//! **输出**：收包循环写出的包复制进一块连续的缓冲，一轮处理完（[`TunDevice::flush`]）或者攒满一批时，在当前的工作
//! 线程上同步调用宿主的 `write` 整批交出去。只有收包循环一个执行者，批次的先后就是写的先后。宿主报告写失败时这批
//! 按丢包算，不重试：不知道写成了几个，重试可能重复交付。
//!
//! **关闭**（[`TunPort::close`]）：之后的输入返回 [`TunStatus::Closed`]，排着的包丢掉；它等正在执行的回调返回，
//! 返回后保证不再回调宿主，宿主就可以释放回调用的上下文了。
//!
//! **计数**（[`TunPort::stats`]）：上面这些水位、批的大小是估的初值，真机上要看暂停多频繁、每批多少个包再调。
//! 计数只在已经拿着的锁里加，或者每批一次原子加，不给每个包添开销。

use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

use super::TunDevice;

/// 输入队列最多排多少个包、多少字节。512 KiB 在 1 Gbit/s 下约是 4 毫秒的流量，够吸收收包循环一时被调度得晚；
/// 一个最大的 IP 包放进空队列一定放得下。
const MAX_PACKETS: usize = 256;
const MAX_BYTES: usize = 512 << 10;
/// 到了任何一项就让宿主暂停读。到上限之间的余量留给宿主手里那一批剩下的包，通常一次就交得完。
const HIGH_PACKETS: usize = 192;
const HIGH_BYTES: usize = 384 << 10;
/// 两项都回到这以下才通知宿主继续：和高水位隔开一段，免得在水位附近反复暂停、恢复，每次都多一个跨线程的通知。
const LOW_PACKETS: usize = 64;
const LOW_BYTES: usize = 128 << 10;
/// 一个 IP 包最长多少：IPv4 的总长度字段是 16 位；收包循环的缓冲也是这么大（不支持 IPv6 的超大包）。
pub const MAX_PACKET: usize = u16::MAX as usize;
/// 交给宿主的一批最多多少个包、多少字节，攒到了就先交出去，不等一轮结束。
const BATCH_PACKETS: usize = 64;
const BATCH_BYTES: usize = 256 << 10;

/// 宿主：把包写回系统，输入从暂停恢复时得到通知。两个回调都在内核的工作线程上同步调用，同一时刻最多一个，
/// 回调期间内核不拿着别的锁。
pub trait TunHost: Send + Sync + 'static {
    /// 把一批包写回系统（宿主调 `writePackets`），返回写成没有。失败的这一批内核按丢包算，不重试。
    fn write(&self, packets: &Packets<'_>) -> bool;
    /// 输入从暂停（[`TunStatus::Paused`] 里的 `pause_id`）恢复了：宿主可以重新交没被接受的包、继续读。
    /// 只应该把消息投递出去，马上返回。
    fn resume(&self, pause_id: u64);
}

/// 交给宿主的一批包，按写出的顺序。
pub struct Packets<'a> {
    data: &'a [u8],
    /// 每个包在 `data` 里的结束位置。
    ends: &'a [usize],
}

impl<'a> Packets<'a> {
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &'a [u8]> + 'a {
        let (data, ends) = (self.data, self.ends);
        (0..ends.len()).map(move |i| {
            let start = if i == 0 { 0 } else { ends[i - 1] };
            &data[start..ends[i]]
        })
    }
}

/// 一次输入的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunInput {
    /// 接受了前几个包（包括丢掉的非法包）。宿主只留后面没接受的，以后再交。
    pub accepted: usize,
    pub status: TunStatus,
}

/// 包流的计数（[`TunPort::stats`]），除了队列的峰值都是启动以来的累计。宿主经 `scepter_stats` 读到。
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct PacketFlowStats {
    /// 宿主交进来的批数（带着包的 [`TunPort::input`]，包括恢复后重交的尾部）和其中进了队列的包数（不含非法包）。
    pub inputs: u64,
    pub input_packets: u64,
    /// 丢掉的非法包。
    pub invalid: u64,
    /// 让宿主暂停读的次数（发出的 pause_id），和一共暂停了多久（毫秒，正在暂停的算到现在）。
    pub pauses: u64,
    pub paused_ms: u64,
    /// 输入队列最深的时候：包数、字节数（各自的最大值，不一定是同一时刻）。
    pub queue_peak_packets: usize,
    pub queue_peak_bytes: usize,
    /// 交给宿主写回的批数、包数，和宿主说没写成的包数。
    pub writes: u64,
    pub write_packets: u64,
    pub write_failures: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunStatus {
    /// 都接受了，宿主可以接着读。
    Ready,
    /// 到了高水位：宿主不要再发起新的读，没接受的留着，等 [`TunHost::resume`] 带着这个 id 回来再交。
    /// 没接受完时一定是这个状态。
    Paused(u64),
    /// 已经关闭，什么都没接受。
    Closed,
}

/// 数据面句柄：宿主和内核共用（`Arc`），可以在任何线程上用。
pub struct TunPort {
    ingress: Mutex<Ingress>,
    /// 队列里有了包时唤醒收包循环。
    readable: Notify,
    /// 宿主的回调。回调期间一直拿着这把锁：[`close`](Self::close) 拿到它就说明没有在执行的回调了，
    /// 清掉之后不会再回调。只有收包循环一个执行者回调，这把锁没有竞争。
    host: Mutex<Option<Box<dyn TunHost>>>,
    /// 丢掉的非法包。
    invalid: AtomicU64,
    /// 交给宿主写回的批数、包数，宿主说没写成的包数（[`PacketFlowStats`]）。只有收包循环加，每批一次。
    writes: AtomicU64,
    write_packets: AtomicU64,
    write_failures: AtomicU64,
}

#[derive(Default)]
struct Ingress {
    queue: VecDeque<Box<[u8]>>,
    bytes: usize,
    /// 告诉了宿主暂停、还没通知它继续的 pause_id。
    paused: Option<u64>,
    /// 上一个发出去的 pause_id，从 1 开始，也就是暂停过几次。
    last_pause: u64,
    closed: bool,
    /// 计数（[`PacketFlowStats`]）。这次暂停从什么时候开始，恢复（或者关闭）时把时长加进 `paused_time`。
    inputs: u64,
    input_packets: u64,
    peak_packets: usize,
    peak_bytes: usize,
    paused_since: Option<Instant>,
    paused_time: Duration,
}

impl Ingress {
    fn fits(&self, len: usize) -> bool {
        self.queue.len() < MAX_PACKETS && self.bytes + len <= MAX_BYTES
    }

    fn above_high(&self) -> bool {
        self.queue.len() >= HIGH_PACKETS || self.bytes >= HIGH_BYTES
    }

    fn below_low(&self) -> bool {
        self.queue.len() <= LOW_PACKETS && self.bytes <= LOW_BYTES
    }

    /// 暂停结束（恢复、关闭），返回结束的 pause_id。
    fn unpause(&mut self) -> Option<u64> {
        let id = self.paused.take()?;
        if let Some(since) = self.paused_since.take() {
            self.paused_time += since.elapsed();
        }
        Some(id)
    }
}

impl TunPort {
    pub fn new(host: impl TunHost) -> Arc<Self> {
        Arc::new(TunPort {
            ingress: Mutex::default(),
            readable: Notify::new(),
            host: Mutex::new(Some(Box::new(host))),
            invalid: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            write_packets: AtomicU64::new(0),
            write_failures: AtomicU64::new(0),
        })
    }

    /// 交给内核一批包（`None` 是宿主给的描述就不对的包，当非法包丢掉）。接受的在返回前已经复制好。
    /// 可以和别的调用并发，但宿主应该只从一个地方按顺序交，否则包的先后就乱了。
    pub fn input<'a>(&self, packets: impl IntoIterator<Item = Option<&'a [u8]>>) -> TunInput {
        // 先在锁外复制，锁里只入队、改水位。最多复制队列能放下的那么多，再多也进不去
        let mut copies: Vec<Option<Box<[u8]>>> = Vec::new();
        let (mut valid, mut bytes) = (0, 0);
        let mut truncated = false;
        for packet in packets {
            let copy = match packet {
                Some(p) if (1..=MAX_PACKET).contains(&p.len()) => {
                    if valid == MAX_PACKETS || bytes + p.len() > MAX_BYTES {
                        truncated = true;
                        break;
                    }
                    valid += 1;
                    bytes += p.len();
                    Some(Box::from(p))
                }
                _ => None,
            };
            copies.push(copy);
        }
        let (mut accepted, mut queued, mut invalid) = (0, 0, 0);
        let status = {
            let mut ingress = self.lock();
            if ingress.closed {
                return TunInput {
                    accepted: 0,
                    status: TunStatus::Closed,
                };
            }
            for copy in &mut copies {
                match copy {
                    None => invalid += 1,
                    Some(packet) => {
                        if !ingress.fits(packet.len()) {
                            break;
                        }
                        ingress.bytes += packet.len();
                        ingress.queue.push_back(std::mem::take(packet));
                        queued += 1;
                    }
                }
                accepted += 1;
            }
            if !copies.is_empty() {
                ingress.inputs += 1;
                ingress.input_packets += queued;
                ingress.peak_packets = ingress.peak_packets.max(ingress.queue.len());
                ingress.peak_bytes = ingress.peak_bytes.max(ingress.bytes);
            }
            if ingress.above_high() {
                let id = match ingress.paused {
                    Some(id) => id,
                    None => {
                        ingress.last_pause += 1;
                        ingress.paused = Some(ingress.last_pause);
                        ingress.paused_since = Some(Instant::now());
                        ingress.last_pause
                    }
                };
                TunStatus::Paused(id)
            } else {
                // 有放不下的包时队列一定过了高水位（一个包最多 64 KiB，比上限和高水位的差小），这里都接受了
                debug_assert!(!truncated && accepted == copies.len());
                TunStatus::Ready
            }
        };
        // 没放下的副本在锁外释放
        drop(copies);
        if invalid > 0 {
            self.note_invalid(invalid);
        }
        if queued > 0 {
            self.readable.notify_one();
        }
        TunInput { accepted, status }
    }

    /// 关闭：之后的输入返回 [`TunStatus::Closed`]，排着的包丢掉。等正在执行的回调返回，返回后不再回调宿主。
    /// 不能在宿主的回调里调用（会等自己）。可以重复调用。
    pub fn close(&self) {
        let dropped = {
            let mut ingress = self.lock();
            ingress.closed = true;
            ingress.unpause();
            ingress.bytes = 0;
            std::mem::take(&mut ingress.queue)
        };
        drop(dropped);
        let host = self
            .host
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(host);
    }

    /// 包流到现在的计数。
    pub fn stats(&self) -> PacketFlowStats {
        let ingress = self.lock();
        let paused = ingress.paused_time
            + ingress
                .paused_since
                .map_or(Duration::ZERO, |at| at.elapsed());
        PacketFlowStats {
            inputs: ingress.inputs,
            input_packets: ingress.input_packets,
            invalid: self.invalid.load(Ordering::Relaxed),
            pauses: ingress.last_pause,
            paused_ms: u64::try_from(paused.as_millis()).unwrap_or(u64::MAX),
            queue_peak_packets: ingress.peak_packets,
            queue_peak_bytes: ingress.peak_bytes,
            writes: self.writes.load(Ordering::Relaxed),
            write_packets: self.write_packets.load(Ordering::Relaxed),
            write_failures: self.write_failures.load(Ordering::Relaxed),
        }
    }

    /// 非法包是宿主的问题：第 1、2、4、8……个时告警，一直有也不会刷屏。
    fn note_invalid(&self, n: u64) {
        let before = self.invalid.fetch_add(n, Ordering::Relaxed);
        let after = before + n;
        if (before + 1).next_power_of_two() <= after {
            tracing::warn!(
                "宿主交来的包里一共有 {after} 个不合法（空的、超长的、协议族和包头对不上），已丢掉"
            );
        }
    }

    /// 等到队列里有包。关闭后一直等下去（收包循环随内核一起停）。可以中途取消。
    async fn readable(&self) {
        loop {
            let notified = self.readable.notified();
            if !self.lock().queue.is_empty() {
                return;
            }
            notified.await;
        }
    }

    /// 收包循环取一个包，复制进 `buf`。排空到低水位时通知宿主继续（在锁外）。
    fn pop(&self, buf: &mut [u8]) -> io::Result<usize> {
        let (packet, resume) = {
            let mut ingress = self.lock();
            let packet = ingress.queue.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
            ingress.bytes -= packet.len();
            let resume = match ingress.below_low() {
                true => ingress.unpause(),
                false => None,
            };
            (packet, resume)
        };
        if let Some(id) = resume {
            self.with_host(|host| host.resume(id));
        }
        let n = packet.len();
        buf.get_mut(..n)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "收包缓冲放不下"))?
            .copy_from_slice(&packet);
        Ok(n)
    }

    /// 回调宿主。已经关闭时不调，返回 None。
    fn with_host<R>(&self, f: impl FnOnce(&dyn TunHost) -> R) -> Option<R> {
        let host = self.host.lock().unwrap_or_else(PoisonError::into_inner);
        host.as_deref().map(f)
    }

    fn lock(&self) -> MutexGuard<'_, Ingress> {
        self.ingress.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// 宿主的包流当成网卡：收包从 [`TunPort`] 的队列里取，写出的包攒成一批交给宿主。归收包循环所有。
pub struct PortDevice {
    port: Arc<TunPort>,
    /// 这一批还没交出去的包。只有收包循环用，锁没有竞争；交给宿主时拿着它，也挡不住别人。
    out: Mutex<Outbox>,
}

#[derive(Default)]
struct Outbox {
    /// 包首尾相接。
    data: Vec<u8>,
    /// 每个包在 `data` 里的结束位置。
    ends: Vec<usize>,
    /// 上次 flush 之后没交付成的包。
    failed: usize,
}

impl PortDevice {
    pub fn new(port: Arc<TunPort>) -> Self {
        PortDevice {
            port,
            out: Mutex::default(),
        }
    }

    fn push(&self, packet: &[u8]) -> io::Result<usize> {
        if packet.is_empty() || packet.len() > MAX_PACKET {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("包长 {} 字节，交不出去", packet.len()),
            ));
        }
        let mut out = self.lock();
        out.data.extend_from_slice(packet);
        let end = out.data.len();
        out.ends.push(end);
        if out.ends.len() >= BATCH_PACKETS || out.data.len() >= BATCH_BYTES {
            self.submit(&mut out);
        }
        Ok(packet.len())
    }

    /// 把攒着的包整批交给宿主。宿主说没写成的按丢包算；已经关闭了的（正在停止）直接丢掉，不算出错，也不计数。
    fn submit(&self, out: &mut Outbox) {
        let n = out.ends.len();
        if n == 0 {
            return;
        }
        let packets = Packets {
            data: &out.data,
            ends: &out.ends,
        };
        let port = &self.port;
        let written = port.with_host(|host| {
            // 交出去之前就计上：宿主在回调里看到这批包时，计数里已经有它
            port.writes.fetch_add(1, Ordering::Relaxed);
            port.write_packets.fetch_add(n as u64, Ordering::Relaxed);
            host.write(&packets)
        });
        if written == Some(false) {
            out.failed += n;
            port.write_failures.fetch_add(n as u64, Ordering::Relaxed);
        }
        out.data.clear();
        out.ends.clear();
    }

    fn lock(&self) -> MutexGuard<'_, Outbox> {
        self.out.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl TunDevice for PortDevice {
    async fn readable(&self) -> io::Result<()> {
        self.port.readable().await;
        Ok(())
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.port.pop(buf)
    }

    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send {
        std::future::ready(self.push(packet))
    }

    fn flush(&self) -> usize {
        let mut out = self.lock();
        self.submit(&mut out);
        std::mem::take(&mut out.failed)
    }
}

#[cfg(test)]
mod tests;
