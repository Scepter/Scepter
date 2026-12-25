//! 网络环境变了怎么办（docs/design/network-change.md）。
//!
//! 平台只管取信号：默认网卡是哪块、Wi-Fi 叫什么。桌面上是内核自己的监控，托管模式下是宿主。
//! 信号都交到这里，换没换网、规则的结果变没变、要不要关掉已有的连接，各个平台是同一份判断。

use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::watch;

use super::Tunnel;
use crate::platform::Snapshot;

impl Tunnel {
    /// 默认网卡现在是 `default`（IPv4、IPv6 各自的序号，None 是没有默认路由）。系统每通知一次调一次，不用去重。
    /// 换了网就 [`reset`](Self::reset)，并且当作不知道 Wi-Fi 的名字，等 [`set_ssid`](Self::set_ssid) 报来新的。
    /// 只是断了一下不算：名字也留着，回来的还是原来的网时规则的结果不变。
    pub fn path_updated(&self, default: [Option<u32>; 2]) {
        let mut exits = self.shared.exits.lock().unwrap_or_else(|e| e.into_inner());
        if exits.changed(Snapshot::read(default)) {
            self.ssids.set(None);
            self.reset();
        }
    }

    /// Wi-Fi 的名字现在是 `ssid`。None：不知道，没连 Wi-Fi，或者默认网卡不是 Wi-Fi。
    /// 有规则的结果跟着变时才 [`reset`](Self::reset)：已有的连接是按原来的结果走的。
    pub fn set_ssid(&self, ssid: Option<&str>) {
        // 和 path_updated 用同一把锁：两边都是"改标记、再 reset"，不能交错
        let _serial = self.shared.exits.lock().unwrap_or_else(|e| e.into_inner());
        if self.ssids.set(ssid) {
            tracing::info!("Wi-Fi 变了，规则的结果跟着变，关掉已有的连接");
            self.reset();
        }
    }

    /// 配置里有没有 `ssid` 条件。没有就不用去读 Wi-Fi 的名字。
    pub fn uses_ssid(&self) -> bool {
        !self.ssids.is_empty()
    }

    /// 换了网（docs/design/network-change.md）：通知所有正在转发的连接和 UDP 映射结束，换网前发出、之后才回来的
    /// DNS 应答不再写进缓存（已有的缓存照旧按 TTL 用）。它们的 socket 绑的还是旧网卡、用的还是旧地址，
    /// 留着只会一直卡到超时。客户端会重连，UDP 的下一个包重新建映射。还在建立中的 TCP 连接不打断（它们有自己的时限），
    /// 连上之后一开始转发就结束：登记时记下的网络代数对不上（`NetworkEpoch::since`）。
    pub fn reset(&self) {
        self.dns.network_changed();
        for runtime in &self.runtimes {
            runtime.reset();
        }
        #[cfg(test)]
        if let Some(backend) = &*self.echo_override.lock().unwrap() {
            backend.reset();
        }
        self.shared.network.advance();
    }
}

/// 现在是第几代网络：换一次网（[`Tunnel::reset`](super::Tunnel::reset)）加一。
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
