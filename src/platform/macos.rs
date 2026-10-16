//! macOS：用路由套接字监控网络变化，用 IP_BOUND_IF 绑网卡，用 route_manager 改路由。
//!
//! 自动路由和 sing-box 一样：0.0.0.0/0 拆成两个 /1 指向 TUN。它们比系统的默认路由更具体，
//! 不用动系统原来的默认路由；本机网段的路由更具体，照常走物理网卡。
//! 绑定了网卡的 socket 按那块网卡自己的路由走，不受这些路由影响。

use std::io::{self, Read};
use std::num::NonZeroU32;
use std::sync::Arc;

use ipnet::IpNet;
use route_manager::{Route, RouteKind, RouteManager};
use socket2::{Domain, SockRef, Socket, Type};

use super::net::Interfaces;
use super::{Network, has_family, monitor, route_ranges};
use crate::config::TunConfig;

/// 网卡打开后对系统的修改，drop 时撤销（撤销失败只记日志）。
pub struct Takeover {
    _routes: Routes,
}

impl Takeover {
    /// `network` 在开了 `auto-route` 时必须有。`system-dns` 在 config::build 里已经拒绝了。
    pub fn new(
        device: &Arc<tun_rs::AsyncDevice>,
        config: &TunConfig,
        network: Option<&Network>,
    ) -> io::Result<Self> {
        let mut routes = Routes {
            manager: RouteManager::new()?,
            added: Vec::new(),
        };
        if config.auto_route {
            network
                .expect("开了 auto-route 时 Instance 会建 Network")
                .set_tun(device.if_index()?);
            for net in route_ranges(&config.address, &config.route_exclude) {
                let gateway = config
                    .address
                    .iter()
                    .find(|a| a.addr().is_ipv6() == net.addr().is_ipv6())
                    .expect("route_ranges 只给网卡有地址的那种 IP")
                    .addr();
                for half in split(net) {
                    routes
                        .add(Route::new(half.network(), half.prefix_len()).with_gateway(gateway))?;
                }
            }
            // 没有 IPv6 地址时，IPv6 进不了网卡，干脆不让走（绑定了网卡的内核自己的 socket 不受影响）
            if config.strict_route && !has_family(&config.address, true) {
                for half in split("::/0".parse().expect("合法的网段")) {
                    let route = Route::new(half.network(), half.prefix_len())
                        .with_kind(RouteKind::Unreachable);
                    routes.add(route)?;
                }
            }
        }
        Ok(Takeover { _routes: routes })
    }
}

/// 默认路由（/0）拆成两个 /1，别的原样。
fn split(net: IpNet) -> Vec<IpNet> {
    if net.prefix_len() == 0 {
        net.subnets(1).expect("/1 比 /0 长").collect()
    } else {
        vec![net]
    }
}

/// 加过的路由。
struct Routes {
    manager: RouteManager,
    added: Vec<Route>,
}

impl Routes {
    fn add(&mut self, route: Route) -> io::Result<()> {
        self.manager.add(&route)?;
        self.added.push(route);
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for route in &self.added {
            if let Err(e) = self.manager.delete(route) {
                tracing::warn!("删除 TUN 路由 {route} 失败: {e}");
            }
        }
    }
}

/// 路由套接字：路由、网卡、地址有变化时，系统往里面写一条消息。设成不阻塞，读空了就是没有变化。
pub struct Watch {
    socket: Socket,
}

impl Watch {
    pub fn new() -> io::Result<Self> {
        let socket = Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None)?;
        socket.set_nonblocking(true)?;
        Ok(Watch { socket })
    }

    /// 上次调用以来网络有没有变过。
    pub fn changed(&self) -> bool {
        let mut buf = [0u8; 2048];
        let mut changed = false;
        loop {
            match (&self.socket).read(&mut buf) {
                Ok(_) => changed = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return changed,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // 读不了（比如消息太多丢了），当作变过，重新读一遍
                Err(_) => return true,
            }
        }
    }
}

/// 读当前的默认网卡和本机网段。默认网卡是系统的主默认路由（不限定网卡的那条）所在的网卡。
pub fn scan(tun: u32) -> io::Result<Interfaces> {
    let mut default = [None, None];
    for route in RouteManager::new()?.list()? {
        if route.prefix() != 0 || route.if_scope() {
            continue;
        }
        let Some(index) = route.if_index().filter(|&i| i != tun) else {
            continue;
        };
        let slot = &mut default[usize::from(route.destination().is_ipv6())];
        slot.get_or_insert(index);
    }
    Ok(Interfaces {
        default,
        nets: monitor::local_nets(tun)?,
    })
}

/// 网卡的名字（比如 en0），日志用。
pub fn name(index: u32) -> Option<String> {
    getifaddrs::if_indextoname(index).ok()
}

/// 让 socket 只从 `index` 这块网卡发出（只影响这种 IP）。
pub fn bind(socket: &SockRef<'_>, v6: bool, index: u32) -> io::Result<()> {
    let index = NonZeroU32::new(index);
    if v6 {
        socket.bind_device_by_index_v6(index)
    } else {
        socket.bind_device_by_index_v4(index)
    }
}
