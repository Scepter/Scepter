//! 命令行外壳：负责日志、读配置文件、处理 Ctrl+C。内核逻辑都在 lib.rs 里。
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

    // 内核出错或用户按 Ctrl+C，都先停干净再退出
    let result = tokio::select! {
        result = instance.wait() => result,
        signal = tokio::signal::ctrl_c() => {
            tracing::info!("收到 Ctrl+C，正在停止");
            signal.map_err(Into::into)
        }
    };
    instance.stop().await;
    result
}
