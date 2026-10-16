//! 内核实例的生命周期：启动、等待、停止。

use std::pin::Pin;
use std::sync::Arc;

use tokio::task::JoinSet;

use crate::config::{self, Config, InboundConfig};
use crate::inbound;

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
        let tunnel = Arc::new(config::build::build(&config)?);

        // 先把所有端口都监听上，全部成功后再开始服务；中途失败时，已监听的端口随 servers 一起释放。
        // future 在 spawn 之前不会运行
        let mut servers: Vec<Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send>>> = Vec::new();
        for inbound in config.inbounds {
            let tunnel = tunnel.clone();
            match inbound {
                InboundConfig::Socks { tag, listen } => {
                    let listener = inbound::socks::bind(&tag, listen).await?;
                    servers.push(Box::pin(inbound::socks::serve(tag, listener, tunnel)));
                }
                InboundConfig::Direct { tag, listen } => {
                    let listener = inbound::direct::bind(&tag, listen).await?;
                    servers.push(Box::pin(inbound::direct::serve(tag, listener, tunnel)));
                }
                InboundConfig::Tun {
                    tag,
                    address,
                    system_dns,
                } => {
                    let device = inbound::tun::open(&tag, &address)?;
                    servers.push(Box::pin(async move {
                        inbound::tun::serve(tag, device, &address, system_dns, tunnel).await
                    }));
                }
            }
        }
        if servers.is_empty() {
            anyhow::bail!("没有配置任何入站");
        }

        let mut inbounds = JoinSet::new();
        for server in servers {
            inbounds.spawn(server);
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
