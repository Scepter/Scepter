//! 跟操作系统打交道的能力，见 docs/design/platform.md。
//!
//! - 打开 TUN 网卡（[`open_tun`]）。移动端（Network Extension、VpnService）由 App 打开网卡，
//!   交给内核一个 fd，内核把它包成 [`TunDevice`]（`adopt_tun`）。Apple 系统上 NE 不直接给 fd，
//!   要在进程的 fd 里找出 utun 的控制 socket（`find_utun`，见 `apple.rs`）。
//!
//! 只有桌面系统（`cfg(desktop)`，见 build.rs）有 [`open_tun`]、[`Takeover`]、[`Network`]；
//! iOS 上路由、DNS 都由 App 设置，内核只走托管模式。
//! - 网卡打开后对系统的修改（[`Takeover`]）：自动路由、系统 DNS、防火墙，drop 时撤销。
//! - 防回环（[`Network`]）：开了自动路由时，内核自己的 socket 绑定物理网卡（Linux 上打标记），
//!   不被吸回 TUN。以后 Android 上换成 VpnService 的 `protect(fd)`，同样实现 [`Protect`](crate::dial::Protect)。

#[cfg(target_vendor = "apple")]
mod apple;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(windows, target_os = "macos"))]
mod monitor;
#[cfg(desktop)]
mod net;
#[cfg(windows)]
mod windows;

use std::io;
use std::sync::Arc;

#[cfg(desktop)]
use ipnet::IpNet;

#[cfg(target_vendor = "apple")]
pub use self::apple::{adopt_tun, find_utun, utun_interface};
#[cfg(target_os = "linux")]
pub use self::linux::{Network, Takeover};
#[cfg(target_os = "macos")]
pub use self::macos::Takeover;
#[cfg(any(windows, target_os = "macos"))]
pub use self::monitor::Network;
#[cfg(windows)]
pub use self::windows::Takeover;

/// 收发 IP 包的网卡。TUN 入站只认这个，不关心网卡是内核自己建的，还是 App 交来的 fd。
pub trait TunDevice: Send + Sync + 'static {
    /// 收一个 IP 包，返回长度。要能放在 `select!` 里取消，取消时不能丢包。
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;
    /// 发一个 IP 包。
    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send;
}

impl TunDevice for tun_rs::AsyncDevice {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        tun_rs::AsyncDevice::recv(self, buf)
    }

    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send {
        tun_rs::AsyncDevice::send(self, packet)
    }
}

/// [`Takeover`] 撤销设置时还要用到网卡（比如 Windows 上清掉网卡的 DNS），所以网卡要能共享。
impl<T: TunDevice> TunDevice for Arc<T> {
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        (**self).recv(buf)
    }

    fn send(&self, packet: &[u8]) -> impl Future<Output = io::Result<usize>> + Send {
        (**self).send(packet)
    }
}

/// 桌面系统上自己创建网卡（要管理员 / root 权限；Windows 还要 wintun.dll 放在程序旁边）。
/// `address` 已由 config::build 检查过：IPv4、IPv6 各最多一个。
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
