//! hysteria2 的 QUIC 客户端：quinn-proto（协议状态机）加上自己的几块，见 docs/design/hysteria2.md：
//! - [`driver`]：每条连接一个任务，独占 quinn-proto 的状态和 socket，应用只通过队列和它打交道；
//! - [`stream`]：应用这边的流（有界的收发队列）；
//! - [`socket`]：驱动下面的 UDP 收发：受保护的 socket 或 detour 的通道，加上端口跳跃、混淆；
//! - [`crypto`]：TLS 和包保护用 BoringSSL（不引入第二个加密库）；
//! - [`cc`]：认证后能从 BBR 换成 Brutal 的拥塞控制；Brutal 的速率交给 quinn-proto 的 pacer。

pub mod cc;
pub mod crypto;
pub mod driver;
pub mod socket;
pub mod stream;

#[cfg(test)]
mod tests;
