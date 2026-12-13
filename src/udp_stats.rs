//! 一次运行的 UDP 包计数。通道可能共用，计数不摊到 flow 上。
//! 和字节预算一起交给各层，只有建通道时才克隆 Arc。

use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub(crate) struct Counter(AtomicU64);

impl Counter {
    #[inline]
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add(&self, n: usize) {
        self.0.fetch_add(n as u64, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// 口径见 [`crate::Stats`]。预算和回包队列沿用原有的拒绝计数。
#[derive(Default)]
pub(crate) struct UdpCounters {
    pub socks_received: Counter,
    pub socks_invalid: Counter,
    pub direct_received: Counter,
    pub tproxy_received: Counter,
    pub tproxy_invalid: Counter,
    pub tun_received: Counter,
    pub tun_filtered: Counter,
    pub mapping_queue_rejects: Counter,
    pub pending_rejects: Counter,
    pub mapping_limit_rejects: Counter,
    pub route_denied: Counter,
    pub setup_drops: Counter,
    pub channel_sent: Counter,
    pub channel_send_failures: Counter,
    pub channel_queue_rejects: Counter,
    pub channel_received: Counter,
    pub channel_discarded: Counter,
    pub outer_sent: Counter,
    pub outer_send_failures: Counter,
    pub outer_received: Counter,
    pub wg_decrypt_failures: Counter,
    pub wg_filtered: Counter,
    pub wg_queue_rejects: Counter,
    pub hy2_session_queue_rejects: Counter,
    pub hy2_datagram_queue_rejects: Counter,
    pub hy2_datagram_pressure_rejects: Counter,
    pub hy2_datagram_evictions: Counter,
    pub hy2_datagrams_submitted: Counter,
    pub hy2_datagram_send_failures: Counter,
    pub hy2_datagrams_received: Counter,
    pub client_sent: Counter,
    pub client_send_failures: Counter,
}

impl UdpCounters {
    #[inline]
    pub fn outer_send(&self, sent: bool) {
        if sent {
            self.outer_sent.inc();
        } else {
            self.outer_send_failures.inc();
        }
    }

    #[inline]
    pub fn client_send(&self, sent: bool) {
        if sent {
            self.client_sent.inc();
        } else {
            self.client_send_failures.inc();
        }
    }
}
