//! 跟操作系统打交道的能力，见 docs/dns-design/platform.md。
//!
//! 现在只有"打开 TUN 网卡"。以后 protect socket、设置系统 DNS 也放在这里；
//! 移动端（Network Extension、VpnService）由 App 打开网卡，交给内核一个 fd，内核把它包成 [`TunDevice`]。

use std::io;

use ipnet::IpNet;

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

/// 桌面系统上自己创建网卡（要管理员 / root 权限；Windows 还要 wintun.dll 放在程序旁边）。
/// `address` 已由 config::build 检查过：IPv4、IPv6 各最多一个。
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
