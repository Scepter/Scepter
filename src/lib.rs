//! spectra 内核。
//!
//! 内核是一个库，`main.rs` 只是其中一种外壳。以后 iOS/macOS 的 Network Extension、
//! Android 的 VpnService 都是"App 把内核当库调用"，见 docs/dns-design/platform.md。
//! 为了让这条路一直走得通，内核要守住这几条边界：
//!
//! - **不初始化日志**：只用 `tracing` 的宏记录，日志输出到哪由外壳决定（NE 里不能写 stdout）。
//! - **不读文件、不读命令行**：配置以文本传进来，见 [`Config::parse`]。
//! - **不创建 tokio 运行时**：由调用方提供。以后做 FFI 时，由 FFI 层创建运行时。
//! - **能被外部停止**：[`Instance::stop`] 要把内核起的任务全部停掉，不能留下后台任务。
//! - **跟系统打交道的事做成可替换的**：比如以后的 TUN 入站，桌面版自己创建网卡，
//!   移动端则从平台拿一个 fd。
//!
//! 对外接口保持很小：[`Config`] 和 [`Instance`]。其余模块都是内部实现。
//! uniffi / C FFI / staticlib 这类导出，等真正需要做 App 时再加一层，不放进内核。

pub mod config;
mod dns;
mod domain;
mod inbound;
mod outbound;
mod route;
mod session;
mod socks5;
mod tunnel;

use std::sync::Arc;

use tokio::task::JoinSet;

pub use crate::config::Config;
use crate::config::InboundConfig;
use crate::tunnel::Tunnel;

/// 一个正在运行的内核实例。
///
/// 直接 drop 也会中止所有任务（JoinSet 的行为），但不会等它们结束；需要干净退出时用 [`stop`](Self::stop)。
pub struct Instance {
    inbounds: JoinSet<anyhow::Result<()>>,
}

impl Instance {
    /// 按配置启动。必须在 tokio 运行时里调用。
    ///
    /// 配置错误、端口被占用等问题会在这里直接返回，而不是启动后才在后台报错。
    pub async fn start(config: Config) -> anyhow::Result<Self> {
        let tunnel = Arc::new(Tunnel::new(&config)?);

        // 先把所有端口都监听上，全部成功后再开始服务；中途失败时，已监听的端口随 listeners 一起释放
        let mut listeners = Vec::new();
        for inbound in config.inbounds {
            match inbound {
                InboundConfig::Socks { tag, listen } => {
                    let listener = inbound::socks::bind(&tag, listen).await?;
                    listeners.push((tag, listener));
                }
            }
        }
        if listeners.is_empty() {
            anyhow::bail!("没有配置任何入站");
        }

        let mut inbounds = JoinSet::new();
        for (tag, listener) in listeners {
            inbounds.spawn(inbound::socks::serve(tag, listener, tunnel.clone()));
        }
        Ok(Instance { inbounds })
    }

    /// 等待内核出错。入站正常情况下一直运行，所以这个函数只会在某个入站出错时返回。
    pub async fn wait(&mut self) -> anyhow::Result<()> {
        while let Some(result) = self.inbounds.join_next().await {
            result??;
        }
        Ok(())
    }

    /// 停止所有入站和它们的连接，并等待它们真正结束。
    pub async fn stop(mut self) {
        self.inbounds.shutdown().await;
        tracing::info!("已停止");
    }
}
