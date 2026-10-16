//! 内核实例的生命周期：启动、等待、停止。

use std::sync::Arc;

use tokio::task::JoinSet;

use crate::config::{self, Config};
use crate::inbound;
use crate::tunnel::Tunnel;

/// 一个正在运行的内核实例。
///
/// 直接 drop 也会中止所有任务（JoinSet 的行为），但不会等它们结束；需要干净退出时用 [`stop`](Self::stop)。
pub struct Instance {
    tunnel: Arc<Tunnel>,
    inbounds: JoinSet<anyhow::Result<()>>,
}

impl Instance {
    /// 按配置启动。必须在 tokio 运行时里调用。
    ///
    /// 配置错误、端口被占用等问题会在这里直接返回，而不是启动后才在后台报错。
    pub async fn start(config: Config) -> anyhow::Result<Self> {
        let tunnel = Arc::new(config::build::build(&config)?);
        if config.inbounds.is_empty() {
            anyhow::bail!("没有配置任何入站");
        }

        // 先把所有端口都监听上，全部成功后再开始服务；中途失败时，已监听的端口随 servers 一起释放
        let mut servers = Vec::new();
        for inbound in config.inbounds {
            servers.push(inbound::bind(inbound, tunnel.clone()).await?);
        }

        let mut inbounds = JoinSet::new();
        for server in servers {
            inbounds.spawn(tunnel.track(server));
        }
        Ok(Instance { tunnel, inbounds })
    }

    /// 等待内核出错。入站正常情况下一直运行，所以这个函数只会在某个入站出错时返回。
    pub async fn wait(&mut self) -> anyhow::Result<()> {
        while let Some(result) = self.inbounds.join_next().await {
            result??;
        }
        Ok(())
    }

    /// 停止所有入站和它们的连接、UDP 映射，并等待它们真正结束。
    ///
    /// 入站任务被取消时，它们的 JoinSet 跟着 drop，又取消了里面的连接和映射；这些任务都登记过
    /// （见 [`Tunnel::track`]），所以能等到全部结束。内核里别的等待（DNS 查询、Happy Eyeballs 的
    /// 连接尝试）都不另开任务，在发起它的任务里进行，跟着一起结束。
    pub async fn stop(mut self) {
        self.inbounds.shutdown().await;
        self.tunnel.shutdown().await;
        tracing::info!("已停止");
    }
}
