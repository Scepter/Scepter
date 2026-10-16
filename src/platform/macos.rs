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
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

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

/// 路由套接字：路由、网卡、地址有变化时，系统往里面写一条消息（和 sing-box 一样，不细分是哪种消息）。
pub struct Watch {
    socket: AsyncFd<Socket>,
}

impl Watch {
    /// 要在 tokio 运行时里调用。
    pub fn new() -> io::Result<Self> {
        let socket = Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None)?;
        socket.set_nonblocking(true)?;
        // SAFETY: socket 归 AsyncFd 所有，这期间不会被关掉或者换掉
        let socket = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE)? };
        Ok(Watch { socket })
    }

    /// 等网络变化：等到消息就把攒着的都读掉（多次变化合成一次）。
    pub async fn changed(&self) -> io::Result<()> {
        let mut buf = [0u8; 2048];
        loop {
            let mut guard = self.socket.readable().await?;
            let mut changed = false;
            loop {
                match guard.get_inner().read(&mut buf) {
                    Ok(_) => changed = true,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    // 消息太多，系统丢了一些：反正要重新读
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => changed = true,
                    Err(e) => return Err(e),
                }
            }
            if changed {
                return Ok(());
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

/// 让 socket 只从一块网卡发出。`binds` 是 socket 发的每种 IP（true 是 IPv6）该绑的网卡，None 是不绑。
///
/// macOS 上绑定是整个 socket 的，不分 IP：IPv6 socket（包括双栈的）用 IPV6_BOUND_IF，IPv4 的用 IP_BOUND_IF，
/// 只能绑一块。按排在第一的那种（要连的地址那种）绑；它不用绑（环回地址）就都不绑。
/// 双栈 socket 两种 IP 的默认网卡不同时，另一种只能跟着走这块网卡。
pub fn bind(socket: &SockRef<'_>, binds: &[(bool, Option<u32>)]) -> io::Result<()> {
    let Some(&(_, Some(index))) = binds.first() else {
        return Ok(());
    };
    let index = NonZeroU32::new(index);
    if binds.iter().any(|&(v6, _)| v6) {
        socket.bind_device_by_index_v6(index)
    } else {
        socket.bind_device_by_index_v4(index)
    }
}
