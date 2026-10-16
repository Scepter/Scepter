//! Windows：用 IP Helper 改路由、监控默认网卡，用 IP_UNICAST_IF 绑网卡，用 WFP 放行和拦截（[`wfp`]）。
//!
//! 自动路由和 sing-box 一样：0.0.0.0/0、::/0 直接挂在 TUN 上（没有下一跳），路由和网卡的跃点数都是 0，
//! 比物理网卡的默认路由优先。本机网段的路由更具体，照常走物理网卡。网卡关掉时这些路由跟着消失。

mod wfp;

use std::ffi::c_void;
use std::io;
use std::net::IpAddr;
use std::os::windows::io::AsRawSocket;
use std::ptr::{addr_of, null_mut};
use std::sync::Arc;

use ipnet::IpNet;
use socket2::SockRef;
use tokio::sync::Notify;
use windows_sys::Win32::Foundation::{
    ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, HANDLE, WIN32_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToAlias,
    CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2,
    GetIpInterfaceEntry, GetIpInterfaceTable, InitializeIpForwardEntry, MIB_IPFORWARD_ROW2,
    MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange,
    NotifyRouteChange2, NotifyUnicastIpAddressChange, SetIpInterfaceEntry,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6,
    IPV6_UNICAST_IF, SOCKADDR_INET, SOCKET, SOCKET_ERROR, setsockopt,
};

use super::net::Interfaces;
use super::{Network, has_family, monitor, route_ranges};
use crate::config::{TunConfig, tun_peer};

/// 网卡打开后对系统的修改，drop 时撤销（撤销失败只记日志）。
pub struct Takeover {
    // 按撤销的顺序排：先撤路由，流量不再进网卡；再清 DNS；最后关 WFP 会话
    _routes: Routes,
    _dns: Option<Dns>,
    _wfp: wfp::Session,
}

impl Takeover {
    /// `network` 在开了 `auto-route` 时必须有。中途失败时，已经做了的修改随局部变量撤销。
    pub fn new(
        device: &Arc<tun_rs::AsyncDevice>,
        config: &TunConfig,
        network: Option<&Network>,
    ) -> io::Result<Self> {
        let index = device.if_index()?;
        // system 栈要在网卡地址上接受改写后的连接，默认会被 Windows 防火墙拦下，所以总要放行
        let wfp = wfp::Session::new(index, config)?;
        let mut routes = Routes {
            luid: device.if_luid()?,
            added: Vec::new(),
        };
        if config.auto_route {
            network
                .expect("开了 auto-route 时 Instance 会建 Network")
                .set_tun(index);
            for v6 in [false, true] {
                if has_family(&config.address, v6) {
                    set_interface_metric(index, v6)?;
                }
            }
            for net in route_ranges(&config.address, &config.route_exclude) {
                routes.add(net)?;
            }
        }
        let dns = if config.system_dns {
            Some(Dns::set(device, &config.address)?)
        } else {
            None
        };
        Ok(Takeover {
            _routes: routes,
            _dns: dns,
            _wfp: wfp,
        })
    }
}

/// 加在 TUN 上的路由。
struct Routes {
    luid: NET_LUID_LH,
    added: Vec<MIB_IPFORWARD_ROW2>,
}

impl Routes {
    fn add(&mut self, net: IpNet) -> io::Result<()> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        // 填上默认值：永久有效、协议是"网络管理"
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = self.luid;
        row.DestinationPrefix.Prefix = sockaddr(net.network());
        row.DestinationPrefix.PrefixLength = net.prefix_len();
        // 下一跳是全 0 的地址：直接从网卡发出（on-link）
        row.NextHop.si_family = family(net.addr().is_ipv6());
        row.Metric = 0;
        match unsafe { CreateIpForwardEntry2(&row) } {
            // 网卡是这次新建的，不该已经有；有了也当作是自己的，退出时一起删
            0 | ERROR_OBJECT_ALREADY_EXISTS => {}
            e => return Err(error(e)),
        }
        self.added.push(row);
        Ok(())
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for row in &self.added {
            match unsafe { DeleteIpForwardEntry2(row) } {
                0 | ERROR_NOT_FOUND => {}
                e => tracing::warn!("删除 TUN 路由失败: {}", error(e)),
            }
        }
    }
}

/// 网卡上设置的系统 DNS，drop 时清掉。网卡下次打开时可能还是同一个，不清会留在系统设置里。
struct Dns {
    device: Arc<tun_rs::AsyncDevice>,
    /// 设置过的 IP 种类（true 是 IPv4，同 tun-rs 的参数）。
    set: Vec<bool>,
}

impl Dns {
    fn set(device: &Arc<tun_rs::AsyncDevice>, address: &[IpNet]) -> io::Result<Self> {
        let mut dns = Dns {
            device: device.clone(),
            set: Vec::new(),
        };
        // tun-rs 要求一次只设一种 IP；设完会刷新系统的 DNS 缓存
        for net in address {
            let server = tun_peer(net).expect("config::build 检查过");
            dns.device.set_dns_servers(&[server])?;
            dns.set.push(server.is_ipv4());
        }
        Ok(dns)
    }
}

impl Drop for Dns {
    fn drop(&mut self) {
        for &v4 in &self.set {
            if let Err(e) = self.device.clear_dns_servers(v4) {
                tracing::warn!("清除 TUN 网卡的 DNS 设置失败: {e}");
            }
        }
    }
}

/// 网卡跃点数设成 0，系统优先用它的路由。网卡是我们自己的，不用改回去。
fn set_interface_metric(index: u32, v6: bool) -> io::Result<()> {
    let mut row = MIB_IPINTERFACE_ROW {
        Family: family(v6),
        InterfaceIndex: index,
        ..Default::default()
    };
    check(unsafe { GetIpInterfaceEntry(&mut row) })?;
    row.UseAutomaticMetric = false;
    row.Metric = 0;
    // 读出来的值写回去会被拒绝（tun-rs 里也这样处理）
    row.SitePrefixLength = 0;
    check(unsafe { SetIpInterfaceEntry(&mut row) })
}

/// 系统通知路由、网卡状态、网卡地址变了，就唤醒等着的 [`changed`](Self::changed)。
/// 回调在系统的线程上运行，只做这一件事。
pub struct Watch {
    notify: Arc<Notify>,
    handles: Vec<HANDLE>,
}

// HANDLE 只是注销时用的句柄，在哪个线程用都行
unsafe impl Send for Watch {}
unsafe impl Sync for Watch {}

impl Watch {
    pub fn new() -> io::Result<Self> {
        let mut watch = Watch {
            notify: Arc::new(Notify::new()),
            handles: Vec::new(),
        };
        // 回调拿到的是 notify 的地址，它归 watch 所有，注销（drop）之后才释放
        let context = Arc::as_ptr(&watch.notify).cast::<c_void>();
        let mut handle = null_mut();
        unsafe {
            check(NotifyRouteChange2(
                AF_UNSPEC,
                Some(notified::<MIB_IPFORWARD_ROW2>),
                context,
                false,
                &mut handle,
            ))?;
            watch.handles.push(handle);
            check(NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(notified::<MIB_IPINTERFACE_ROW>),
                context,
                false,
                &mut handle,
            ))?;
            watch.handles.push(handle);
            check(NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(notified::<MIB_UNICASTIPADDRESS_ROW>),
                context,
                false,
                &mut handle,
            ))?;
            watch.handles.push(handle);
        }
        Ok(watch)
    }

    /// 等网络变化。上次返回以来已经有过变化的，马上返回（多次变化合成一次）。
    pub async fn changed(&self) -> io::Result<()> {
        self.notify.notified().await;
        Ok(())
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        // 返回时正在运行的回调已经结束，之后不会再有
        for &handle in &self.handles {
            unsafe { CancelMibChangeNotify2(handle) };
        }
    }
}

unsafe extern "system" fn notified<T>(
    context: *const c_void,
    _row: *const T,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    let notify = unsafe { &*context.cast::<Notify>() };
    // 没有人在等时留下一个通知，下次 changed 马上返回
    notify.notify_one();
}

/// 读当前的默认网卡和本机网段。默认网卡和 sing-box 一样挑：
/// 有默认路由、已连接的网卡里，路由跃点数 + 网卡跃点数最小的那块。
pub fn scan(tun: u32) -> io::Result<Interfaces> {
    let mut table = null_mut();
    check(unsafe { GetIpInterfaceTable(AF_UNSPEC, &mut table) })?;
    let _free = MibTable(table.cast());
    let interfaces = unsafe {
        std::slice::from_raw_parts(
            addr_of!((*table).Table).cast::<MIB_IPINTERFACE_ROW>(),
            (*table).NumEntries as usize,
        )
    };
    let mut table = null_mut();
    check(unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) })?;
    let _free = MibTable(table.cast());
    let routes = unsafe {
        std::slice::from_raw_parts(
            addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
            (*table).NumEntries as usize,
        )
    };

    // IPv4、IPv6 各自最好的（跃点数, 网卡序号）
    let mut best: [Option<(u32, u32)>; 2] = [None, None];
    for route in routes {
        if route.DestinationPrefix.PrefixLength != 0 || route.InterfaceIndex == tun {
            continue;
        }
        let family = unsafe { route.DestinationPrefix.Prefix.si_family };
        let Some(interface) = interfaces
            .iter()
            .find(|i| i.Family == family && i.InterfaceIndex == route.InterfaceIndex)
        else {
            continue;
        };
        if !interface.Connected {
            continue;
        }
        let metric = route.Metric.saturating_add(interface.Metric);
        let slot = &mut best[usize::from(family == AF_INET6)];
        if slot.is_none_or(|(m, _)| metric < m) {
            *slot = Some((metric, route.InterfaceIndex));
        }
    }
    Ok(Interfaces {
        default: best.map(|b| b.map(|(_, index)| index)),
        nets: monitor::local_nets(tun)?,
    })
}

/// 让 socket 发的每种 IP（true 是 IPv6）只从对应的网卡发出，None 是这种不绑。
/// 每种 IP 各设各的，双栈 socket 上 IPv4 的选项管发往 IPv4 地址的包。网卡关了 IPv6 时，
/// IPv6 的选项会设置失败（mihomo 也遇到过），调用方退回只有 IPv4 的 socket。
pub fn bind(socket: &SockRef<'_>, binds: &[(bool, Option<u32>)]) -> io::Result<()> {
    for &(v6, index) in binds {
        let Some(index) = index else { continue };
        // IPv4 的网卡序号要用网络字节序，IPv6 的不用
        let (level, name, value) = if v6 {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
        } else {
            (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
        };
        let result = unsafe {
            setsockopt(
                socket.as_raw_socket() as SOCKET,
                level,
                name,
                (&raw const value).cast(),
                size_of::<u32>() as i32,
            )
        };
        if result == SOCKET_ERROR {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// 网卡在系统里显示的名字（比如“WLAN”），日志用。
pub fn name(index: u32) -> Option<String> {
    let mut luid = NET_LUID_LH::default();
    check(unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) }).ok()?;
    let mut alias = [0u16; 257];
    check(unsafe { ConvertInterfaceLuidToAlias(&luid, alias.as_mut_ptr(), alias.len()) }).ok()?;
    let len = alias.iter().position(|&c| c == 0).unwrap_or(alias.len());
    Some(String::from_utf16_lossy(&alias[..len]))
}

/// IP Helper 返回的表，drop 时释放。
struct MibTable(*const c_void);

impl Drop for MibTable {
    fn drop(&mut self) {
        unsafe { FreeMibTable(self.0) };
    }
}

fn family(v6: bool) -> ADDRESS_FAMILY {
    if v6 { AF_INET6 } else { AF_INET }
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut addr = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(ip) => {
            addr.Ipv4.sin_family = AF_INET;
            addr.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            addr.Ipv6.sin6_family = AF_INET6;
            addr.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    addr
}

fn check(code: WIN32_ERROR) -> io::Result<()> {
    match code {
        0 => Ok(()),
        e => Err(error(e)),
    }
}

fn error(code: WIN32_ERROR) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}
