//! 网络环境变了怎么办（docs/design/network-change.md）。
//!
//! 平台只管取信号：默认网卡是哪块、Wi-Fi 叫什么。桌面上是内核自己的监控，托管模式下是宿主。
//! 信号都交给 [`Live`](super::Live)，换没换网、规则的结果变没变、要不要关掉已有的连接，各个平台是同一份判断。

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::watch;

use super::Tunnel;

impl Tunnel {
    /// 配置里有没有 `ssid` 条件。没有就不用去读 Wi-Fi 的名字。
    pub fn uses_ssid(&self) -> bool {
        !self.ssids.is_empty()
    }

    /// 换了网：这份配置的 DNS、出站丢掉旧网络上的连接。只管这一份，见 [`Live::reset`](super::Live::reset)。
    pub(super) fn invalidate(&self) {
        self.dns.network_changed();
        for runtime in &self.runtimes {
            runtime.reset();
        }
        #[cfg(test)]
        if let Some(backend) = &*self.echo_override.lock().unwrap() {
            backend.reset();
        }
    }

    /// 测试用：只有这一份配置时的 [`Live::reset`](super::Live::reset)。
    #[cfg(test)]
    pub fn reset(&self) {
        self.invalidate();
        self.shared.network.advance();
    }
}

/// 现在是第几代网络：换一次网（[`Live::reset`](super::Live::reset)）加一。
pub(super) struct NetworkEpoch {
    /// 正在转发的连接、UDP 映射收到后结束。
    resets: watch::Sender<()>,
    /// TCP 连接登记时记下（[`Shared::open_record`]），开始转发时对不上就是登记之后换过网，见 [`since`](Self::since)。
    epoch: AtomicU64,
}

impl NetworkEpoch {
    pub fn new() -> Self {
        NetworkEpoch {
            resets: watch::Sender::new(()),
            epoch: AtomicU64::new(0),
        }
    }

    /// 现在的代数。
    pub fn current(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// 订阅换网，见 [`Shared::reset_receiver`](super::Shared::reset_receiver)。
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.resets.subscribe()
    }

    /// 换网了。先加代数再通知：开始转发的连接先订阅再比代数，两步之间的换网也不会漏（[`since`](Self::since)）。
    pub fn advance(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        self.resets.send_replace(());
    }

    /// 等下一次换网。之前的不算。
    pub fn next(&self) -> impl Future<Output = ()> + use<> {
        let mut resets = self.resets.subscribe();
        async move {
            // 发送端归 Shared，运行期间不会出错
            let _ = resets.changed().await;
        }
    }

    /// 等第 `epoch` 代网络之后的下一次换网：那之后已经换过的话马上返回。
    /// 连接在登记时记下代数，从登记起就不会漏掉换网，不管拨号花了多久。
    pub fn since(&self, epoch: u64) -> impl Future<Output = ()> + use<> {
        let mut resets = self.resets.subscribe();
        // 先订阅再看代数：两步之间换的网，代数已经变了（advance 里先加代数再通知）
        let missed = self.current() != epoch;
        async move {
            if !missed {
                let _ = resets.changed().await;
            }
        }
    }
}
