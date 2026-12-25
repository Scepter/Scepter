//! 跟操作系统打交道的能力，见 docs/design/platform.md。
//!
//! - 收发 IP 包的网卡（[`TunDevice`]）。桌面上内核自己打开 TUN 网卡（[`open_tun`]）；托管模式下（iOS / macOS 的
//!   Network Extension）网卡由系统按 App 的设置建好，包经 App 用公开的 `NEPacketTunnelFlow` 收发，
//!   内核拿到的是一个包流（`hosted.rs` 的 `TunPort`），不碰网卡本身。系统协议栈要用的网卡序号按配置的地址
//!   找（`apple.rs`）。
//!
//! 只有桌面系统（`cfg(desktop)`，见 build.rs）有 [`open_tun`]、[`Takeover`]、[`Network`]；
//! iOS 上路由、DNS 都由 App 设置，内核只走托管模式。
//! - 网卡打开后对系统的修改（[`Takeover`]）：自动路由、系统 DNS、防火墙，drop 时撤销。
//! - 防回环（[`Network`]）：开了自动路由时，内核自己的 socket 绑定物理网卡（Linux 上打标记），
//!   不被吸回 TUN。以后 Android 上换成 VpnService 的 `protect(fd)`，同样实现 [`Protect`](crate::dial::Protect)。

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(any(desktop, target_vendor = "apple"))]
mod exits;
// 测试里各个系统都用它当网卡
#[cfg(any(target_vendor = "apple", test))]
mod hosted;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(windows, target_os = "macos"))]
mod monitor;
#[cfg(desktop)]
mod net;
// 配置检查在各个系统上都要用到（网卡名、网段重叠），规则只在 Linux 上加载
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[cfg(windows)]
mod windows;

use std::io;
use std::sync::Arc;

#[cfg(desktop)]
use ipnet::IpNet;

#[cfg(target_vendor = "apple")]
pub use self::apple::tunnel_interface;
#[cfg(target_vendor = "apple")]
pub use self::exits::{Exits, Snapshot};
#[cfg(target_vendor = "apple")]
pub use self::hosted::PacketFlowStats;
#[cfg(any(target_vendor = "apple", test))]
pub use self::hosted::{Packets, PortDevice, TunHost, TunInput, TunPort, TunStatus};
#[cfg(target_os = "linux")]
pub use self::linux::{Marker, Network, SOCKET_MARK, Takeover};
#[cfg(target_os = "macos")]
pub use self::macos::Takeover;
#[cfg(any(windows, target_os = "macos"))]
pub use self::monitor::Network;
#[cfg(windows)]
pub use self::windows::Takeover;

/// 收发 IP 包的网卡。TUN 入站只认这个，不关心网卡是内核自己建的，还是宿主给的包流。
///
/// 网卡只管收发 IP 包；TCP 怎么终结（现在是改写后交给系统协议栈，由本机的监听接受）是 TUN 入站在它上面的事，
/// 以后换成用户态的实现也不用动网卡这一层。
///
/// 收包分两步：[`readable`](Self::readable) 等到可能有包，[`try_recv`](Self::try_recv) 不等待地一个个取，
/// 取到 WouldBlock 才再等。收包循环一轮能连着处理好几个包，等待用的 future 也不用每个包重建一次。
/// 两步都不用记 tokio 的协作额度，收包循环按处理的事件自己记。
/// 发包逐个 [`send`](Self::send)，一轮处理完调一次 [`flush`](Self::flush)：逐包直接写的网卡（tun-rs）
/// 什么都不用做，攒成一批交给宿主的网卡这时整批交出去。
pub trait TunDevice: Send + Sync + 'static {
    /// 等到可能有包可收（可能误报，之后的 `try_recv` 还是 WouldBlock）。只在 `try_recv` 取到 WouldBlock 之后等：
    /// 可读的通知可以是边沿触发的（Windows 上 wintun 的读事件自动复位，等待本身就把通知消耗掉），没收空就等的话，
    /// 剩下的包要等到下一个新包来才收得到。可以放在 `select!` 里取消，但取消可能有代价（Windows 上要等后台的
    /// 等待线程退出），收包循环一直挂着它，不中途丢掉。
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send;
    /// 不等待地收一个包，返回长度；现在没有包时返回 WouldBlock。`buf` 要放得下最大的 IP 包（64 KiB）。
    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize>;
    /// 写一个包，返回写了多少字节：和包长不一样的是短写，调用方按出错算，不能把剩下的当成新包再写。
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// 一轮处理完了，把攒着的包交出去，返回交付失败（按丢包算）的包数。逐包直接写的网卡不用实现。
    fn flush(&self) -> usize {
        0
    }
}

#[cfg(desktop)]
impl TunDevice for tun_rs::AsyncDevice {
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send {
        tun_rs::AsyncDevice::readable(self)
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        tun_rs::AsyncDevice::try_recv(self, buf)
    }

    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send {
        tun_rs::AsyncDevice::send(self, packet)
    }
}

/// [`Takeover`] 撤销设置时还要用到网卡（比如 Windows 上清掉网卡的 DNS），所以网卡要能共享。
impl<T: TunDevice> TunDevice for Arc<T> {
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send {
        (**self).readable()
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        (**self).try_recv(buf)
    }

    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send {
        (**self).send(packet)
    }

    fn flush(&self) -> usize {
        (**self).flush()
    }
}

/// 桌面系统上自己创建网卡（要管理员 / root 权限；Windows 还要 wintun.dll 放在程序旁边）。
/// `address` 已由 build 检查过：IPv4、IPv6 各最多一个。
#[cfg(desktop)]
pub fn open_tun(address: &[IpNet], mtu: u16) -> io::Result<tun_rs::AsyncDevice> {
    let mut builder = tun_rs::DeviceBuilder::new().mtu(mtu);
    for net in address {
        builder = match net {
            IpNet::V4(net) => builder.ipv4(net.addr(), net.prefix_len(), None),
            IpNet::V6(net) => builder.ipv6(net.addr(), net.prefix_len()),
        };
    }
    builder.build_async()
}

/// 网卡上有没有这种 IP 的地址。
#[cfg(desktop)]
fn has_family(address: &[IpNet], v6: bool) -> bool {
    address.iter().any(|net| net.addr().is_ipv6() == v6)
}

/// 自动路由要进 TUN 的网段：网卡有地址的那种 IP，去掉 `route-exclude`。
#[cfg(desktop)]
fn route_ranges(address: &[IpNet], exclude: &[IpNet]) -> Vec<IpNet> {
    [false, true]
        .into_iter()
        .filter(|&v6| has_family(address, v6))
        .flat_map(|v6| net::complement(v6, exclude))
        .collect()
}
