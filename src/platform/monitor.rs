//! 默认网卡监控和绑定网卡（Windows、macOS）。
//!
//! 开了自动路由，系统的默认路由指向 TUN，内核自己的 socket 要绑定物理网卡才不会绕回来。
//! 绑哪块要跟着系统走（换 Wi-Fi、插网线）：系统通知网络变了只记一个标记，
//! 下次建 socket 时才重新读路由表和网卡地址，不用单独的任务或线程。
//! 网卡变了，已有的连接不动（多半会自然断开），新连接用新网卡。

use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use ipnet::IpNet;
use socket2::SockRef;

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
    /// None 是要重新读。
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

    /// 用当前的网卡情况做 `f`，网络变过就先重新读。
    fn with<T>(&self, f: impl FnOnce(&Interfaces) -> io::Result<T>) -> io::Result<T> {
        let mut current = self.current.lock().expect("没有 panic");
        // 先取标记再读：读的过程中又有变化，标记会重新立起来，下次再读
        let changed = self.watch.changed();
        if changed || current.is_none() {
            let new = sys::scan(self.tun.load(Ordering::Relaxed))?;
            if current.as_ref().map(|c| c.default) != Some(new.default) {
                let name = |index: Option<u32>| match index {
                    Some(index) => sys::name(index).unwrap_or_else(|| format!("#{index}")),
                    None => "无".into(),
                };
                tracing::info!(
                    "出站绑定的默认网卡：IPv4 {}，IPv6 {}",
                    name(new.default[0]),
                    name(new.default[1])
                );
            }
            *current = Some(new);
        }
        f(current.as_ref().expect("刚读过"))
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

impl Protect for Network {
    fn protect(&self, socket: SockRef<'_>, dst: Option<std::net::SocketAddr>) -> io::Result<()> {
        self.with(|interfaces| match dst {
            Some(dst) => match interfaces.choose(dst.ip())? {
                Some(index) => sys::bind(&socket, dst.is_ipv6(), index),
                None => Ok(()),
            },
            // 无连接的 UDP 发往哪里都行：IPv4、IPv6 各绑各的默认网卡。
            // 只有一种 IP 的 socket 另一种会失败，一种成功就行
            None => {
                let v4 = sys::bind(&socket, false, interfaces.default_for(false)?);
                let v6 = sys::bind(&socket, true, interfaces.default_for(true)?);
                v4.or(v6)
            }
        })
    }
}
