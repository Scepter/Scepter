//! scepter 内核。
//!
//! 内核是一个库，`main.rs` 只是其中一种外壳。iOS/macOS 的 Network Extension（`ffi/` 和 `apple/`）、
//! 以后 Android 的 VpnService 都是"App 把内核当库调用"，见 docs/design/platform.md。
//! 为了让这条路一直走得通，内核要守住这几条边界：
//!
//! - **不初始化日志**：只用 `tracing` 的宏记录，日志输出到哪由外壳决定（NE 里不能写 stdout）。
//!   要显示最近日志的外壳把 [`logs`] 的缓冲装进自己的 subscriber。
//! - **文件的位置由宿主定**：内核可以读写文件，但只在宿主用 [`FileSource`] 给的位置，配置里不能写。
//!   主配置和本地规则集只读；状态、缓存、锁文件由内核自己管（docs/design/storage.md）。
//!   只有配置文本时用 [`Config::parse`]，不碰磁盘。内核不读命令行。
//! - **不创建 tokio 运行时**：由调用方提供。C 接口（`ffi/`）由 FFI 层创建运行时。
//! - **能被外部停止**：[`Instance::stop`] 要把内核起的任务全部停掉，不能留下后台任务。
//! - **跟系统打交道的事做成可替换的**：比如 TUN 入站，桌面版自己创建网卡（`Instance::start`），
//!   托管模式的包经 App 的包流收发（`Instance::start_hosted` 和 `TunPort`，App 先用 [`HostedPrepared`] 拿到网卡设置）。
//! - **检查的就是启动的**：配置先准备成 [`HostedPrepared`]（桌面是 `Prepared`），检查、建好运行时对象只做一次，
//!   启动时直接用它，不再重新解析、读名单。
//!
//! 对外接口保持很小：[`Config`]、准备好的实例、[`Instance`]，运行中查看、控制用的 [`Control`]，和日志缓冲 [`logs`]。
//! 其余模块都是内部实现。
//! C 接口和 staticlib 在单独的 `ffi/` crate 里，不放进内核。

pub mod api;
mod blocking;
mod budget;
mod build;
mod clock;
pub mod config;
mod control;
mod dial;
mod dns;
mod domain;
mod health;
mod inbound;
mod instance;
#[cfg(test)]
mod layers;
pub mod logs;
mod mode;
mod outbound;
mod packet;
mod platform;
mod prepare;
mod protocol;
mod reload;
mod resource;
mod route;
mod rule;
mod ruleset;
mod session;
mod sniff;
mod ssid;
mod stats;
mod storage;
mod transport;
mod tunnel;
mod udp_stats;

pub use crate::build::{GroupPreview, MemberPreview, Preselected, Preview};
pub use crate::config::{Config, Defaults, HostedTun};
pub use crate::control::{
    ConnectionInfo, ConnectionPage, Control, GroupInfo, MemberInfo, Reloaded, RestartRequired, Stats,
    TrafficPage,
};
#[cfg(desktop)]
pub use crate::instance::Prepared;
pub use crate::instance::{HostedPrepared, Instance};
pub use crate::mode::{Mode, ModeInfo};
#[cfg(target_vendor = "apple")]
pub use crate::platform::{PacketFlowStats, Packets, TunHost, TunInput, TunPort, TunStatus};
pub use crate::prepare::{SetStatus, UpdateReport, UpdateRequest, VersionStatus};
pub use crate::resource::ItemResult;
pub use crate::storage::{
    Access, Choice, FileSource, Inputs, LockGate, Persistence, PolicyProblems, Selections, Stopped,
};
