mod config;
mod dns;
mod inbound;
mod outbound;
mod route;
mod session;
mod socks5;
mod tunnel;

use std::sync::Arc;

use anyhow::Context;
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;

use crate::config::{Config, InboundConfig};
use crate::tunnel::Tunnel;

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
    let config: Config = serde_yaml_ng::from_str(&text).context("配置格式错误")?;

    let tunnel = Arc::new(Tunnel::new(&config)?);

    let mut inbounds = JoinSet::new();
    for inbound in config.inbounds {
        match inbound {
            InboundConfig::Socks { tag, listen } => {
                inbounds.spawn(inbound::socks::serve(tag, listen, tunnel.clone()));
            }
        }
    }
    if inbounds.is_empty() {
        anyhow::bail!("没有配置任何入站");
    }

    // 入站正常情况下一直运行；任何一个出错退出，整个程序就退出
    while let Some(result) = inbounds.join_next().await {
        result??;
    }
    Ok(())
}
