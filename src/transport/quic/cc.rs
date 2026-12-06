//! 拥塞控制：建连时用 BBR，认证后按服务器的回答可能换成 Brutal（固定速率），见 docs/design/hysteria2.md。
//!
//! quinn 在建连时就从 `ControllerFactory` 建好控制器，之后不能换，所以装进去的是 [`Switch`]：
//! 它先把调用转给 BBR，[`Handle::use_brutal`] 之后转给 [`Brutal`]。
//!
//! Brutal 的意思是"按给定的速率发，丢包不减速"：
//! - 速率：`bps / 确认率`，确认率是最近 5 秒里被确认的包占（确认 + 丢失）的比例，最低按 0.8 算
//!   （丢得多就多发一些补上，但最多多发 25%）；
//! - 窗口：`速率 × RTT × 2`，只是在途数据的上限，不是限速手段；
//! - 限速靠 pacing：quinn 自己的 pacer 按"窗口 / RTT"放行，会比目标快一倍，所以真正的节拍由发包的 socket 按
//!   [`Handle::pace`] 给的速率卡（transport/quic/socket.rs）。

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use quinn_proto::RttEstimator;
use quinn_proto::congestion::{Bbr, BbrConfig, Controller, ControllerFactory};

/// 确认率按几秒统计、样本少于多少不算（都当 1）、最低算多少。
const SLOTS: usize = 5;
const MIN_SAMPLES: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
/// 窗口是速率 × RTT 的几倍。
const WINDOW_GAIN: f64 = 2.0;
/// 还没有 RTT 样本时的窗口。
const INITIAL_WINDOW: u64 = 10240;
/// 算窗口时 RTT 再加上对方最多推迟多久回 ACK（RFC 9000 的默认 max_ack_delay）：quinn 的 RTT 估计扣掉了 ACK 的推迟，
/// RTT 很小（同机房、回环）时窗口只够一两个包，对方攒着 ACK 的那段时间就发不了，速率远低于目标。
/// 窗口只是在途数据的上限，速率由 pacing 卡，放宽它不会多发。
const ACK_DELAY: std::time::Duration = std::time::Duration::from_millis(25);

/// 一条连接的拥塞控制状态里，连接外面要读写的部分：认证后设的目标速率、给 socket 的 pacing 速率。
#[derive(Default)]
pub struct Shared {
    /// Brutal 的目标速率（字节/秒），0 是还没切换（用 BBR）。
    target: AtomicU64,
    /// 现在要 socket 按多快发（字节/秒，已经除过确认率），0 是不限（socket 不 pacing）。
    pace: AtomicU64,
}

/// 连接外面拿着的那一端。
#[derive(Clone, Default)]
pub struct Handle(Arc<Shared>);

impl Handle {
    /// 认证后切到 Brutal，按 `bps`（字节/秒）发。只能切一次，之后不会再换回 BBR。
    pub fn use_brutal(&self, bps: u64) {
        self.0.target.store(bps, Ordering::Relaxed);
        self.0.pace.store(bps, Ordering::Relaxed);
    }

    /// socket 的 pacing 速率（字节/秒），0 是不限。
    pub fn pace(&self) -> u64 {
        self.0.pace.load(Ordering::Relaxed)
    }

    /// 给 quinn 的 `TransportConfig::congestion_controller_factory`。
    pub fn factory(&self) -> Arc<dyn ControllerFactory + Send + Sync> {
        Arc::new(Factory(self.0.clone()))
    }
}

struct Factory(Arc<Shared>);

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Switch {
            shared: self.0.clone(),
            bbr: Box::new(Bbr::new(Arc::new(BbrConfig::default()), current_mtu)),
            brutal: None,
            mtu: current_mtu,
        })
    }
}

/// 先 BBR、认证后可能换成 Brutal 的控制器。
struct Switch {
    shared: Arc<Shared>,
    bbr: Box<dyn Controller>,
    brutal: Option<Brutal>,
    mtu: u16,
}

impl Switch {
    fn active(&mut self) -> &mut dyn Controller {
        if self.brutal.is_none() {
            let bps = self.shared.target.load(Ordering::Relaxed);
            if bps > 0 {
                self.brutal = Some(Brutal::new(bps, self.mtu, self.shared.clone()));
            }
        }
        match &mut self.brutal {
            Some(brutal) => brutal,
            None => &mut *self.bbr,
        }
    }

    fn current(&self) -> &dyn Controller {
        match &self.brutal {
            Some(brutal) => brutal,
            None => &*self.bbr,
        }
    }
}

impl Controller for Switch {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.active().on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.active().on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.active()
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.active()
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
        self.bbr.on_mtu_update(new_mtu);
        if let Some(brutal) = &mut self.brutal {
            brutal.on_mtu_update(new_mtu);
        }
    }

    fn window(&self) -> u64 {
        // 切换在 `active` 里发生（quinn 先 on_* 再问窗口）；这里还没切也只差一次调用
        self.current().window()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Switch {
            shared: self.shared.clone(),
            bbr: self.bbr.clone_box(),
            brutal: self.brutal.clone(),
            mtu: self.mtu,
        })
    }

    fn initial_window(&self) -> u64 {
        self.current().initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// 一秒的确认、丢失统计（按字节）。
#[derive(Clone, Copy, Default)]
struct Slot {
    second: u64,
    acked: u64,
    lost: u64,
}

#[derive(Clone)]
struct Brutal {
    bps: u64,
    mtu: u16,
    rtt: Option<std::time::Duration>,
    ack_rate: f64,
    slots: [Slot; SLOTS],
    /// 统计按秒分桶的起点。
    epoch: Instant,
    shared: Arc<Shared>,
}

impl Brutal {
    fn new(bps: u64, mtu: u16, shared: Arc<Shared>) -> Self {
        Brutal {
            bps,
            mtu,
            rtt: None,
            ack_rate: 1.0,
            slots: [Slot::default(); SLOTS],
            epoch: Instant::now(),
            shared,
        }
    }

    fn slot(&mut self, now: Instant) -> &mut Slot {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let slot = &mut self.slots[(second % SLOTS as u64) as usize];
        if slot.second != second {
            *slot = Slot {
                second,
                acked: 0,
                lost: 0,
            };
        }
        slot
    }

    /// 重算确认率和 socket 的 pacing 速率。
    fn update(&mut self, now: Instant) {
        let second = now.saturating_duration_since(self.epoch).as_secs();
        let (mut acked, mut lost) = (0, 0);
        for slot in &self.slots {
            // 最近 SLOTS 秒里的（含这一秒）
            if second.saturating_sub(slot.second) < SLOTS as u64 {
                acked += slot.acked;
                lost += slot.lost;
            }
        }
        let mtu = u64::from(self.mtu.max(1));
        self.ack_rate = if (acked + lost) / mtu < MIN_SAMPLES {
            1.0
        } else {
            (acked as f64 / (acked + lost) as f64).max(MIN_ACK_RATE)
        };
        self.shared
            .pace
            .store(self.rate() as u64, Ordering::Relaxed);
    }

    fn rate(&self) -> f64 {
        self.bps as f64 / self.ack_rate
    }
}

impl Controller for Brutal {
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.rtt = Some(rtt.get());
        self.slot(now).acked += bytes;
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        _in_flight: u64,
        _app_limited: bool,
        _largest: Option<u64>,
    ) {
        self.update(now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _persistent: bool,
        lost_bytes: u64,
    ) {
        self.slot(now).lost += lost_bytes;
        self.update(now);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        let Some(rtt) = self.rtt else {
            return INITIAL_WINDOW;
        };
        let window = (self.rate() * (rtt + ACK_DELAY).as_secs_f64() * WINDOW_GAIN) as u64;
        // 至少两个包：quinn 在"在途 + 这个包 >= 窗口"时不发，只有一个包的窗口可能一个也发不了
        window.max(2 * u64::from(self.mtu))
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn brutal() -> (Brutal, Handle) {
        let handle = Handle::default();
        handle.use_brutal(1_000_000);
        (Brutal::new(1_000_000, 1200, handle.0.clone()), handle)
    }

    #[test]
    fn ack_rate() {
        let (mut b, handle) = brutal();
        let start = b.epoch;
        assert_eq!(b.window(), INITIAL_WINDOW);
        // 样本不够：确认率按 1
        b.slot(start).acked += 1200 * 10;
        b.slot(start).lost += 1200 * 10;
        b.update(start);
        assert_eq!(handle.pace(), 1_000_000);
        // 10% 丢包：速率提高到 1/0.9
        b.slot(start).acked = 1200 * 90;
        b.slot(start).lost = 1200 * 10;
        b.update(start);
        assert_eq!(handle.pace(), 1_111_111);
        // 丢得再多也最多按 0.8 算
        b.slot(start).lost = 1200 * 900;
        b.update(start);
        assert_eq!(handle.pace(), 1_250_000);
        // 5 秒以前的不算
        b.update(start + Duration::from_secs(6));
        assert_eq!(handle.pace(), 1_000_000);
    }

    #[test]
    fn window_follows_rtt() {
        let (mut b, _) = brutal();
        b.rtt = Some(Duration::from_millis(75));
        // 1 MB/s × (0.075 + 0.025) s × 2
        assert_eq!(b.window(), 200_000);
        // RTT 很小时至少能放下对方攒 ACK 的那段时间
        b.rtt = Some(Duration::ZERO);
        assert_eq!(b.window(), 50_000);
    }

    #[test]
    fn switch_after_auth() {
        let handle = Handle::default();
        let mut c = handle.factory().build(Instant::now(), 1200);
        let bbr_window = c.window();
        assert_eq!(handle.pace(), 0);
        handle.use_brutal(500_000);
        c.on_sent(Instant::now(), 1200, 1);
        assert_eq!(c.window(), INITIAL_WINDOW);
        assert_ne!(bbr_window, 0);
        assert_eq!(handle.pace(), 500_000);
    }
}
