//! 内核实例的生命周期：启动、等待、停止。

use std::sync::Arc;

use tokio::task::JoinSet;

use crate::config::{self, Config, InboundConfig};
use crate::dial::Dialer;
use crate::tunnel::Tunnel;
use crate::{inbound, platform};

/// 一个正在运行的内核实例。
///
/// 直接 drop 也会中止所有任务（JoinSet 的行为），但不会等它们结束；需要干净退出时用 [`stop`](Self::stop)。
pub struct Instance {
    tunnel: Arc<Tunnel>,
    /// 入站，还有开了自动路由时的网络监控。
    tasks: JoinSet<anyhow::Result<()>>,
    /// TUN 入站对系统的修改（路由、DNS、防火墙），drop 时撤销。
    takeovers: Vec<platform::Takeover>,
}

impl Instance {
    /// 按配置启动。必须在 tokio 运行时里调用。
    ///
    /// 配置错误、端口被占用等问题会在这里直接返回，而不是启动后才在后台报错。
    pub async fn start(config: Config) -> anyhow::Result<Self> {
        // 开了 auto-route，系统的默认路由会指向 TUN，内核自己的 socket 要绑定物理网卡才不会绕回来
        let auto_route = config
            .inbounds
            .iter()
            .any(|i| matches!(i, InboundConfig::Tun(tun) if tun.auto_route));
        let (network, dialer) = if auto_route {
            let network = Arc::new(platform::Network::new()?);
            (Some(network.clone()), Dialer::new(network))
        } else {
            (None, Dialer::default())
        };
        let tunnel = Arc::new(config::build::build(&config, &dialer)?);
        if config.inbounds.is_empty() {
            anyhow::bail!("没有配置任何入站");
        }

        // 先把所有端口都监听上，全部成功后再开始服务；中途失败时，已监听的端口随 servers 一起释放，
        // 对系统的修改随 takeovers 一起撤销
        let mut servers = Vec::new();
        let mut takeovers = Vec::new();
        for inbound in config.inbounds {
            let (server, takeover) =
                inbound::bind(inbound, tunnel.clone(), network.as_deref()).await?;
            servers.push(server);
            takeovers.extend(takeover);
        }

        let mut tasks = JoinSet::new();
        for server in servers {
            tasks.spawn(tunnel.track(server));
        }
        if let Some(network) = network {
            // 默认网卡换了时关掉所有连接和 UDP 映射（同 sing-box）。监控出错不影响别的，只是不再重置
            let tunnel_ = tunnel.clone();
            tasks.spawn(tunnel.track(async move {
                if let Err(e) = network.watch(|| tunnel_.reset()).await {
                    tracing::warn!("监控网络变化失败，换网时已有的连接不会自动关掉: {e}");
                }
                Ok(())
            }));
        }
        Ok(Instance {
            tunnel,
            tasks,
            takeovers,
        })
    }

    /// 等待内核出错。入站正常情况下一直运行，所以这个函数只会在某个入站出错时返回。
    pub async fn wait(&mut self) -> anyhow::Result<()> {
        while let Some(result) = self.tasks.join_next().await {
            result??;
        }
        Ok(())
    }

    /// 停止所有入站和它们的连接、UDP 映射，并等待它们真正结束。
    ///
    /// 入站任务被取消时，它们的 JoinSet 跟着 drop，又取消了里面的连接和映射；这些任务都登记过
    /// （见 [`Tunnel::track`]），所以能等到全部结束。内核里别的等待（DNS 查询、Happy Eyeballs 的
    /// 连接尝试）都不另开任务，在发起它的任务里进行，跟着一起结束。
    ///
    /// 先撤销对系统的修改（路由不再指向 TUN），再停入站。
    pub async fn stop(mut self) {
        self.takeovers.clear();
        self.tasks.shutdown().await;
        self.tunnel.shutdown().await;
        tracing::info!("已停止");
    }
}
