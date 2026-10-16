//! 命令行外壳：负责日志、读配置文件、处理退出信号。内核逻辑都在 lib.rs 里。
//! 这里不要加内核功能，App 等其他外壳用不到 main.rs。

use anyhow::Context;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 日志级别用环境变量 RUST_LOG 控制，默认 info；看解析细节用 RUST_LOG=spectra=debug
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "config.yaml".into());
    let text = std::fs::read_to_string(&path).with_context(|| format!("读取配置 {path} 失败"))?;
    let config = spectra::Config::parse(&text)?;

    let mut instance = spectra::Instance::start(config).await?;

    // 内核出错或收到退出信号，都先停干净再退出：开了 auto-route 时要把路由、DNS 改回来
    let result = tokio::select! {
        result = instance.wait() => result,
        signal = exit_signal() => signal.map(|name| tracing::info!("收到 {name}，正在停止")),
    };
    instance.stop().await;
    result
}

/// 等退出信号，返回信号的名字：Ctrl+C，Unix 上还有 SIGTERM（systemd、kill 的默认信号），
/// Windows 上还有关闭控制台窗口、注销和关机（系统只等几秒，停不完也比不改回路由好）。
async fn exit_signal() -> anyhow::Result<&'static str> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            r = tokio::signal::ctrl_c() => r.map(|()| "Ctrl+C"),
            _ = term.recv() => Ok("SIGTERM"),
        }
        .map_err(Into::into)
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_close, ctrl_logoff, ctrl_shutdown};
        let (mut close, mut logoff, mut shutdown) =
            (ctrl_close()?, ctrl_logoff()?, ctrl_shutdown()?);
        tokio::select! {
            r = tokio::signal::ctrl_c() => r.map(|()| "Ctrl+C").map_err(Into::into),
            _ = close.recv() => Ok("关闭窗口"),
            _ = logoff.recv() => Ok("注销"),
            _ = shutdown.recv() => Ok("关机"),
        }
    }
}
