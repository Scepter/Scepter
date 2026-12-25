//! 正在运行的配置，和重载时怎么换（docs/design/reload.md）。
//!
//! 一份配置是一个 [`Tunnel`]。监听、UDP 会话、控制接口活得比它长，拿的是 [`Live`]，要用时再取现在的那一份：
//! 一条新的 TCP 连接、一个新的 UDP 映射、一次查询各取一次，之后整个过程都用取到的那一份。
//!
//! 换下来的那一份（"旧的"）只留给已经在用它的 TCP 连接，最后一条结束后回收（[`Retiree`]）。
//! 其余的都改用新的：UDP 映射、ping、劫持的 DNS 连接结束重来，WireGuard 停掉（同一把私钥不能同时有两个设备）。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::{Shared, Tunnel};
use crate::dns::Dns;
use crate::outbound::Runtime;
use crate::platform::{Exits, Snapshot};

pub struct Live {
    shared: Arc<Shared>,
    current: watch::Sender<Arc<Tunnel>>,
    /// 换下来的，可能还有连接在用。不强引用：没有连接用了就该回收。
    old: Mutex<Vec<Weak<Tunnel>>>,
}

/// 建下一份配置时从正在运行的那一份接过来的。
pub struct Carry {
    pub shared: Arc<Shared>,
    pub dns: Arc<Dns>,
}

/// 周围的网络，换网和 Wi-Fi 变化用同一把锁处理，换配置也在这把锁里：新的那一份看到的不会是旧网络。
#[derive(Default)]
pub(super) struct Surroundings {
    exits: Exits,
    /// Wi-Fi 的名字。编号只在一份配置里有意义（[`Ssids`](crate::ssid::Ssids)），所以记原文。
    ssid: Option<String>,
}

/// 一份配置什么时候该让位。都是电平触发：先换了再来等的，马上就完成。
pub(super) struct Lifetime {
    /// 第几份，从 0 开始。换上之前写好，和这份配置一起被看到。
    generation: AtomicU64,
    /// 换下来了：不能留在旧配置上的（见模块说明）结束。
    pub retired: CancellationToken,
    /// 又换了一次：还在用它的 TCP 连接也结束。旧的最多留一份。
    pub cut: CancellationToken,
    /// [`Tunnel`] 释放时触发。
    gone: CancellationToken,
}

impl Lifetime {
    pub fn new() -> Self {
        Lifetime {
            generation: AtomicU64::new(0),
            retired: CancellationToken::new(),
            cut: CancellationToken::new(),
            gone: CancellationToken::new(),
        }
    }
}

impl Drop for Lifetime {
    fn drop(&mut self) {
        self.gone.cancel();
    }
}

impl Live {
    pub fn new(tunnel: Arc<Tunnel>) -> Arc<Self> {
        Arc::new(Live {
            shared: tunnel.shared.clone(),
            current: watch::Sender::new(tunnel),
            old: Mutex::default(),
        })
    }

    /// 现在的配置。
    pub fn current(&self) -> Arc<Tunnel> {
        self.current.borrow().clone()
    }

    /// 现在的配置，和它被换掉的通知。
    pub fn follow(&self) -> (Arc<Tunnel>, watch::Receiver<Arc<Tunnel>>) {
        let mut tunnels = self.current.subscribe();
        let tunnel = tunnels.borrow_and_update().clone();
        (tunnel, tunnels)
    }

    /// 换过几次配置。
    pub fn generation(&self) -> u64 {
        self.current
            .borrow()
            .lifetime
            .generation
            .load(Ordering::Acquire)
    }

    /// 整次运行共用的状态，不随配置换。
    pub fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// 换上 `next`，返回换下来的那一份。同步完成：返回之后来的连接都用新的。
    pub fn publish(&self, next: Arc<Tunnel>) -> Arc<Tunnel> {
        let around = self.around();
        next.ssids.set(around.ssid.as_deref());
        let old = self.current();
        // 先停旧的 WireGuard 再让新的接流量：两个设备用同一把私钥，对端会在两个地址之间来回跳
        old.stop_endpoints();
        // 反查表接着用，旧的先不能再写
        old.dns.retire();
        let generation = old.lifetime.generation.load(Ordering::Acquire) + 1;
        next.lifetime
            .generation
            .store(generation, Ordering::Release);
        self.current.send_replace(next);
        {
            let mut before = self.old.lock().unwrap_or_else(|e| e.into_inner());
            for tunnel in before.iter().filter_map(Weak::upgrade) {
                tunnel.lifetime.cut.cancel();
            }
            before.retain(|tunnel| tunnel.strong_count() > 0);
            before.push(Arc::downgrade(&old));
        }
        old.lifetime.retired.cancel();
        drop(around);
        self.shared.touch();
        old
    }

    /// 默认网卡现在是 `default`（IPv4、IPv6 各自的序号，None 是没有默认路由）。系统每通知一次调一次，不用去重。
    /// 换了网就 [`reset`](Self::reset)，并且当作不知道 Wi-Fi 的名字，等 [`set_ssid`](Self::set_ssid) 报来新的。
    /// 只是断了一下不算：名字也留着，回来的还是原来的网时规则的结果不变。
    pub fn path_updated(&self, default: [Option<u32>; 2]) {
        let mut around = self.around();
        if around.exits.changed(Snapshot::read(default)) {
            around.ssid = None;
            self.each(|tunnel| {
                tunnel.ssids.set(None);
            });
            self.reset_locked();
        }
    }

    /// Wi-Fi 的名字现在是 `ssid`。None：不知道，没连 Wi-Fi，或者默认网卡不是 Wi-Fi。
    /// 有规则的结果跟着变时才 [`reset`](Self::reset)：已有的连接是按原来的结果走的。
    pub fn set_ssid(&self, ssid: Option<&str>) {
        let mut around = self.around();
        around.ssid = ssid.map(str::to_owned);
        let mut changed = false;
        self.each(|tunnel| changed |= tunnel.ssids.set(ssid));
        if changed {
            tracing::info!("Wi-Fi 变了，规则的结果跟着变，关掉已有的连接");
            self.reset_locked();
        }
    }

    /// 换了网（docs/design/network-change.md）：通知所有正在转发的连接和 UDP 映射结束，换网前发出、之后才回来的
    /// DNS 应答不再写进缓存（已有的缓存照旧按 TTL 用）。它们的 socket 绑的还是旧网卡、用的还是旧地址，
    /// 留着只会一直卡到超时。客户端会重连，UDP 的下一个包重新建映射。还在建立中的 TCP 连接不打断（它们有自己的时限），
    /// 连上之后一开始转发就结束：登记时记下的网络代数对不上（`NetworkEpoch::since`）。
    pub fn reset(&self) {
        // 不能和换配置交错：换上的那一份会漏掉
        let _around = self.around();
        self.reset_locked();
    }

    fn reset_locked(&self) {
        self.each(Tunnel::invalidate);
        self.shared.network.advance();
    }

    /// 实例被直接 drop（没有 stop）时：关掉有运行状态的出站的连接。宿主可能还拿着 `Control`（它持有 `Live`），
    /// 不关的话 hysteria2 的连接会一直保活、跳端口。之后（入站任务还没完全结束时）也不再建新连接。
    /// 可能不在运行时里：只做同步的关闭。
    pub fn close_runtimes(&self) {
        self.each(Tunnel::close_runtimes);
    }

    fn around(&self) -> MutexGuard<'_, Surroundings> {
        self.shared.around.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 现在的，和还有连接在用的旧的。
    fn each(&self, mut f: impl FnMut(&Tunnel)) {
        f(&self.current());
        let old: Vec<_> = {
            let old = self.old.lock().unwrap_or_else(|e| e.into_inner());
            old.iter().filter_map(Weak::upgrade).collect()
        };
        for tunnel in old {
            f(&tunnel);
        }
    }
}

/// 换下来的一份配置里要收掉的东西：有后台任务的出站和 DNS。不拿着 [`Tunnel`] 本身，靠它释放时的通知知道没人用了。
///
/// 没等到就被丢掉（实例直接 drop）时同步地关掉它们。
pub struct Retiree {
    gone: CancellationToken,
    runtimes: Vec<Arc<dyn Runtime>>,
    dns: Arc<Dns>,
}

impl Tunnel {
    /// 换下来之后怎么回收，交给 [`Retiree::reap`]。
    pub fn retiree(&self) -> Retiree {
        Retiree {
            gone: self.lifetime.gone.clone(),
            runtimes: self.runtimes.clone(),
            dns: self.dns.clone(),
        }
    }

    /// 停掉 WireGuard，之后也不再启动。
    pub fn stop_endpoints(&self) {
        for wg in &self.endpoints {
            wg.stop_now();
        }
    }

    /// 重载时能接过来的状态。
    pub fn carry(&self) -> Carry {
        Carry {
            shared: self.shared.clone(),
            dns: self.dns.clone(),
        }
    }
}

impl Retiree {
    /// 等最后一条连接用完（`force` 触发时不再等），停掉后台任务并等它们退出。
    pub async fn reap(mut self, force: CancellationToken) {
        tokio::select! {
            () = self.gone.cancelled() => {}
            () = force.cancelled() => {}
        }
        super::shut_down(&self.runtimes, &self.dns).await;
        self.runtimes.clear();
        tracing::debug!("旧配置已回收");
    }
}

impl Drop for Retiree {
    fn drop(&mut self) {
        for runtime in &self.runtimes {
            runtime.stop_now();
        }
        self.dns.close();
    }
}
