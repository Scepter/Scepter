//! `limits.udp-buffer` 的字节预算，和占着预算排队的包 [`Held`]。各层共用，不依赖拨号。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::udp_stats::UdpCounters;

/// `limits.udp-buffer` 的字节预算，一个字节一个名额，全内核共用一份（见 [`Budget`]、[`Held`]）。
///
/// 只会试着拿、拿不到就丢包，从不排队等，所以不用 tokio 的 `Semaphore`：它每次归还都要拿等待队列的锁，
/// 而这里每个包都要拿一次、还一次，所有线程挤在同一把锁上。这里拿是一次 CAS，还是一次原子加。
/// 它只计数、不用来同步别的数据，所以都用 `Relaxed`。
pub struct ByteBudget {
    available: AtomicUsize,
    pub counters: Arc<UdpCounters>,
    rejected: Box<dyn Fn() + Send + Sync>,
}

impl ByteBudget {
    #[cfg(test)]
    pub fn new(bytes: usize) -> Self {
        Self::with_rejection(bytes, || {})
    }

    pub fn with_rejection(bytes: usize, rejected: impl Fn() + Send + Sync + 'static) -> Self {
        ByteBudget {
            rejected: Box::new(rejected),
            available: AtomicUsize::new(bytes),
            counters: Arc::default(),
        }
    }

    /// 还剩多少字节没被拿走。
    pub fn available(&self) -> usize {
        self.available.load(Ordering::Relaxed)
    }

    /// 给出站的包预留协议头。
    pub fn hold(self: &Arc<Self>, data: &[u8]) -> Option<Held> {
        Held::with_headroom(self, data, HEADROOM)
    }

    /// 复制入站的 UDP 或 Echo 请求，原包头能放进预留的空位时留给 ICMP 不可达引用。
    pub fn hold_quoted(self: &Arc<Self>, header: &[u8], data: &[u8]) -> Option<Held> {
        let mut held = self.hold(data)?;
        held.set_quote(header);
        Some(held)
    }

    /// 在这里统一记预算拒绝。CAS 重试不算，调用方也不用再记。
    pub fn try_take(self: &Arc<Self>, bytes: usize) -> Option<Permit> {
        let mut left = self.available.load(Ordering::Relaxed);
        loop {
            let Some(rest) = left.checked_sub(bytes) else {
                (self.rejected)();
                return None;
            };
            match self.available.compare_exchange_weak(
                left,
                rest,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(Permit {
                        budget: self.clone(),
                        bytes,
                    });
                }
                Err(now) => left = now,
            }
        }
    }
}

/// 从 [`ByteBudget`] 拿到的一份额度，丢掉时还回去。
pub struct Permit {
    budget: Arc<ByteBudget>,
    bytes: usize,
}

impl Permit {
    /// 这份额度有多少字节。
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// 从这份里分出 `bytes` 字节，成为单独的一份（比如截短的包把多出来的先还回去）。不够分时返回 None。
    pub fn split(&mut self, bytes: usize) -> Option<Permit> {
        self.bytes = self.bytes.checked_sub(bytes)?;
        Some(Permit {
            budget: self.budget.clone(),
            bytes,
        })
    }

    /// 把同一个预算的另一份并进来，之后一起还（比如分片拼成了整个包）。
    pub fn merge(&mut self, mut other: Permit) {
        assert!(
            Arc::ptr_eq(&self.budget, &other.budget),
            "不能合并两个预算的额度"
        );
        self.bytes += std::mem::take(&mut other.bytes);
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if self.bytes > 0 {
            self.budget
                .available
                .fetch_add(self.bytes, Ordering::Relaxed);
        }
    }
}

/// 各层共用的字节预算和包计数。
pub type Budget = Arc<ByteBudget>;

/// 发往出站的包前面预留多少字节给代理协议的包头。够放 IP 目标和 56 字节以内的域名目标
/// （trojan 的帧头是 地址 + 4 字节，socks5 是 3 字节 + 地址）；更长的域名加包头时挪一次数据。
/// 不预留到最长（263 字节）：空位不算预算，每个排队的包都带着它，队列满的时候加起来不少。
pub const HEADROOM: usize = 64;

/// 一个排队的 UDP 包最少按多少字节算预算（[`Held`]）：除了数据，每个包还占着前面的空位、`Vec` 和队列的槽位，
/// 只按数据算的话，空包、小包不占预算，加深的队列（每个映射 256 个、每个会话 1024 个）排满了也不受
/// `limits.udp-buffer` 约束。大包照实际长度算，`udp-buffer` 至少 64 KiB 的检查不受影响。
pub const MIN_PACKET_CHARGE: usize = 256;

/// 一个包按多少字节算预算。
fn charge(len: usize) -> usize {
    len.max(MIN_PACKET_CHARGE)
}

/// 排队中的一个 UDP 包，带着它占着的 `limits.udp-buffer` 预算（按数据算，最少 [`MIN_PACKET_CHARGE`]），丢掉时还回去。
/// 数据前面可以留出空位（[`HEADROOM`]），代理协议原地加上包头，不用再复制一遍数据。
pub struct Held {
    buf: Vec<u8>,
    /// 数据（含加上的包头）从这里开始，之前是空位。
    start: usize,
    /// 紧挨着数据前面存的原包包头有几个字节，见 [`set_quote`](Self::set_quote)。0 是没有。
    quote: u8,
    permit: Permit,
}

impl Held {
    /// 先拿预算再复制，预算不够时不复制、返回 None，这个包就丢了。
    pub fn new(budget: &Arc<ByteBudget>, data: &[u8]) -> Option<Self> {
        Self::with_headroom(budget, data, 0)
    }

    /// 同 [`new`](Self::new)，数据前面留出 `headroom` 字节的空位。
    pub fn with_headroom(budget: &Arc<ByteBudget>, data: &[u8], headroom: usize) -> Option<Self> {
        let permit = budget.try_take(charge(data.len()))?;
        let mut buf = Vec::with_capacity(headroom + data.len());
        buf.resize(headroom, 0);
        buf.extend_from_slice(data);
        Some(Held {
            buf,
            start: headroom,
            quote: 0,
            permit,
        })
    }

    pub fn counters(&self) -> &UdpCounters {
        &self.permit.budget.counters
    }

    pub fn data(&self) -> &[u8] {
        &self.buf[self.start..]
    }

    /// 把收到这个包时的原始包头（TUN 的 IP 头到 UDP 或 ICMP 头末尾）存进数据前面的空位，拒绝时回 ICMP 引用它
    /// （docs/design/reject.md 第 5 节）。空位放不下就不存，返回 false。不算预算：空位本来就在。
    fn set_quote(&mut self, header: &[u8]) -> bool {
        let Ok(len) = u8::try_from(header.len()) else {
            return false;
        };
        if header.is_empty() || header.len() > self.start {
            return false;
        }
        self.buf[self.start - header.len()..self.start].copy_from_slice(header);
        self.quote = len;
        true
    }

    /// [`set_quote`](Self::set_quote) 存的原包包头。加过代理协议的包头（[`prepend`](Self::prepend)）后就没有了。
    pub fn quote(&self) -> Option<&[u8]> {
        let len = usize::from(self.quote);
        (len > 0).then(|| &self.buf[self.start - len..self.start])
    }

    /// 只留数据的前 `len` 字节，多出来的预算马上还回去（内存也缩小）。原包包头（[`quote`](Self::quote)）保留。
    pub fn truncate(&mut self, len: usize) {
        let data = self.buf.len() - self.start;
        if len >= data {
            return;
        }
        self.buf.truncate(self.start + len);
        self.buf.shrink_to_fit();
        // 按截短后的长度重新算（见 with_headroom），分出多余的部分丢掉就还回去了
        let keep = charge(len);
        let held = self.permit.bytes();
        if held > keep {
            drop(self.permit.split(held - keep));
        }
    }

    /// 数据已经复制到了别处、还没发出去：丢掉这份数据，只留着它的预算，发完再还。
    pub fn into_permit(self) -> Permit {
        self.permit
    }

    /// 在数据前面加上 `head`。空位不够时挪一次数据。会覆盖 [`set_quote`](Self::set_quote) 存的包头。
    pub fn prepend(&mut self, head: &[u8]) {
        self.quote = 0;
        if head.len() <= self.start {
            self.start -= head.len();
            self.buf[self.start..self.start + head.len()].copy_from_slice(head);
        } else {
            self.buf.splice(..self.start, head.iter().copied());
            self.start = 0;
        }
    }
}

#[cfg(test)]
mod tests;
