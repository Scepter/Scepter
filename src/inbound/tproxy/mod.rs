//! tproxy 入站（只有 Linux）：防火墙用内核的 TPROXY 把包交给本机的透明 socket，包头不改，
//! TCP 连接的本地地址、UDP 包的原目标（控制消息）就是客户端原来要去的地方。
//! 设计见 docs/design/tproxy.md。防火墙规则和策略路由（`auto-rules`）在 platform/linux.rs。

#[cfg(any(target_os = "linux", test))]
mod orig;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{bind, serve};

#[cfg(target_os = "linux")]
use crate::config::TproxyConfig;
#[cfg(target_os = "linux")]
use crate::platform::nft::Plan;

/// `auto-rules` 要加的规则。`fake`：fake-ip 地址池，一定接管。
#[cfg(target_os = "linux")]
pub fn plan(config: &TproxyConfig, fake: &[ipnet::IpNet]) -> Plan {
    Plan {
        port: config.listen.port(),
        v6: config.listen.is_ipv6(),
        local: config.local(),
        interfaces: config.interfaces.clone(),
        fake: fake.to_vec(),
        exclude: config.route_exclude.clone(),
        tproxy_mark: crate::platform::TPROXY_MARK,
        own_mark: crate::platform::SOCKET_MARK,
    }
}
