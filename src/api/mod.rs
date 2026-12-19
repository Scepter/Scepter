//! Scepter Control API：运行中的内核对外的管理接口，HTTP/1.1 + JSON，实时数据用 SSE。
//! 契约见 docs/design/control-api.md 和 docs/control-api/v1.openapi.yaml。
//!
//! 给桌面上的宿主（CLI）用：配置里写了 `control-api` 时，宿主在启动内核之前 [`Server::bind`]，
//! 内核启动好了交给它 [`Control`](crate::Control)。接口只通过 `Control` 和日志缓冲读写内核，不碰内部；
//! 没被用到时（Network Extension）整个模块不会被链接进去。

mod events;
mod http;
mod model;
mod pages;
mod run;
mod server;

pub use server::Server;
