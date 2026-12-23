//! tproxy 入站（只有 Linux）：防火墙用内核的 TPROXY 把包交给本机的透明 socket，包头不改，
//! TCP 连接的本地地址、UDP 包的原目标（控制消息）就是客户端原来要去的地方。
//! 设计见 docs/design/tproxy.md。防火墙规则和策略路由由用户自己写，内核不碰。

#[cfg(any(target_os = "linux", test))]
mod orig;

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{bind, serve};
