//! 默认网卡监控和绑定网卡（Windows、macOS）。
//!
//! 开了自动路由，系统的默认路由指向 TUN，内核自己的 socket 要绑定物理网卡才不会绕回来。
//! 绑哪块要跟着系统走（换 Wi-Fi、插网线）：[`Network::watch`] 收到系统的通知就重新读路由表和网卡地址，
//! 新的 socket 绑新的网卡；换了网（[`Exits`]）时，已有的连接全部关掉（[`Tunnel::reset`](crate::tunnel::Tunnel::reset)）。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use ipnet::IpNet;
use socket2::SockRef;

use super::exits::{Exits, Snapshot};
use super::net::Interfaces;
use crate::dial::Protect;

#[cfg(target_os = "macos")]
use super::macos as sys;
#[cfg(windows)]
use super::windows as sys;

pub struct Network {
    watch: sys::Watch,
    /// 我们的 TUN 的网卡序号（0 是还没有），挑默认网卡时跳过它。
    tun: AtomicU32,
    /// None 是要重新读：还没读过，或者上次读失败了。
    current: Mutex<Option<Interfaces>>,
}

impl Network {
    pub fn new() -> io::Result<Self> {
        Ok(Network {
            watch: sys::Watch::new()?,
            tun: AtomicU32::new(0),
            current: Mutex::new(None),
        })
    }

    /// 打开自动路由的 TUN 之后、改路由表之前调用。
    pub fn set_tun(&self, index: u32) {
        self.tun.store(index, Ordering::Relaxed);
        *self.current.lock().expect("没有 panic") = None;
    }

    /// 跟着系统的通知重新读网卡情况，一直运行；换了网（[`Exits::update`]）时调用 `reset`。
    /// 只在收不到通知时返回错误，读网卡情况失败不算（下次建 socket 时再读）。
    pub async fn watch(&self, reset: impl Fn()) -> io::Result<()> {
        // 上次读到的默认网卡
        let mut last = None;
        let mut exits = Exits::default();
        loop {
            match sys::scan(self.tun.load(Ordering::Relaxed)) {
                Ok(new) => {
                    let default = new.default;
                    *self.current.lock().expect("没有 panic") = Some(new);
                    if last != Some(default) {
                        tracing::info!(
                            "出站绑定的默认网卡：IPv4 {}，IPv6 {}",
                            name(default[0]),
                            name(default[1])
                        );
                        last = Some(default);
                    }
                    if exits.changed(Snapshot::read(default)) {
                        reset();
                    }
                }
                Err(e) => {
                    tracing::debug!("读网卡情况失败: {e}");
                    *self.current.lock().expect("没有 panic") = None;
                }
            }
            // 读的过程中又有变化，通知留着，马上再读一遍
            self.watch.changed().await?;
        }
    }

    /// 用当前的网卡情况做 `f`，还没有就先读。
    fn with<T>(&self, f: impl FnOnce(&Interfaces) -> io::Result<T>) -> io::Result<T> {
        let mut current = self.current.lock().expect("没有 panic");
        if current.is_none() {
            *current = Some(sys::scan(self.tun.load(Ordering::Relaxed))?);
        }
        f(current.as_ref().expect("刚读过"))
    }
}

fn name(index: Option<u32>) -> String {
    match index {
        Some(index) => sys::name(index).unwrap_or_else(|| format!("#{index}")),
        None => "无".into(),
    }
}

/// 除了 TUN 以外、开着的网卡上的网段（发往这些网段的连接直接走对应网卡）。
pub(super) fn local_nets(tun: u32) -> io::Result<Vec<(IpNet, u32)>> {
    let mut nets = Vec::new();
    for interface in getifaddrs::getifaddrs()? {
        let Some(index) = interface.index else {
            continue;
        };
        if index == tun || !interface.flags.contains(getifaddrs::InterfaceFlags::UP) {
            continue;
        }
        let (Some(ip), Some(mask)) = (interface.address.ip_addr(), interface.address.netmask())
        else {
            continue;
        };
        if let Ok(net) = IpNet::with_netmask(ip, mask) {
            nets.push((net.trunc(), index));
        }
    }
    Ok(nets)
}

/// socket 能发哪几种 IP（true 是 IPv6），`dst` 的那种排在前面。
fn families(socket: &SockRef<'_>, dst: Option<SocketAddr>) -> io::Result<Vec<bool>> {
    let mut families = match socket.local_addr().ok().and_then(|a| a.as_socket()) {
        Some(SocketAddr::V4(_)) => vec![false],
        Some(SocketAddr::V6(_)) if !socket.only_v6()? => vec![false, true],
        Some(SocketAddr::V6(_)) => vec![true],
        // 还没绑定本地地址（要连 dst 的 TCP socket，Windows 上读不到本地地址），只会发往 dst
        None => match dst {
            Some(dst) => vec![dst.is_ipv6()],
            None => return Err(io::Error::other("要保护的 UDP socket 还没绑定本地地址")),
        },
    };
    if dst.is_some_and(|d| d.is_ipv6()) {
        families.reverse();
    }
    Ok(families)
}

impl Protect for Network {
    /// 每种 IP 各绑各的网卡：`dst` 那种按 `dst` 挑（本机网段走对应网卡），别的绑默认网卡。
    /// 只绑一部分的话，另一种 IP 的包会进 TUN 绕回来，所以有一种绑不上就整个失败。
    fn protect(&self, socket: SockRef<'_>, dst: Option<SocketAddr>) -> io::Result<()> {
        let families = families(&socket, dst)?;
        self.with(|interfaces| {
            let mut binds = Vec::new();
            for v6 in families {
                let index = match dst {
                    // 环回地址不用绑
                    Some(dst) if dst.is_ipv6() == v6 => interfaces.choose(dst.ip())?,
                    _ => Some(interfaces.default_for(v6)?),
                };
                binds.push((v6, index));
            }
            sys::bind(&socket, &binds)
        })
    }

    fn interface_for(&self, dst: IpAddr) -> io::Result<Option<u32>> {
        self.with(|interfaces| interfaces.choose(dst))
    }

    /// 只发一种 IP（`dst` 那种）的 socket：选一次网卡，绑它，返回它。
    fn protect_chosen(&self, socket: SockRef<'_>, dst: IpAddr) -> io::Result<Option<u32>> {
        self.with(|interfaces| {
            let index = interfaces.choose(dst)?;
            sys::bind(&socket, &[(dst.is_ipv6(), index)])?;
            Ok(index)
        })
    }
}
