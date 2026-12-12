//! QUIC 客户端（quinn）的几块自己的部件，见 docs/design/hysteria2.md：
//! - [`crypto`]：TLS 和包保护用 BoringSSL（不引入第二个加密库）；
//! - [`cc`]：认证后能从 BBR 换成 Brutal 的拥塞控制；
//! - [`socket`]：受保护的 UDP socket，加上端口跳跃、混淆（Brutal 的速率由 [`cc`] 交给 quinn-proto 的 pacer）。

pub mod cc;
pub mod crypto;
pub mod socket;
