//! 内核实例的生命周期：启动、等待、停止。

use std::sync::Arc;

use tokio::task::JoinSet;

#[cfg(desktop)]
use crate::config::InboundConfig;
use crate::config::{self, Config};
use crate::control::{Control, Selections};
use crate::dial::Dialer;
use crate::inbound::{self, Server};
use crate::mode::Mode;
#[cfg(desktop)]
use crate::platform;
use crate::tunnel::Tunnel;

/// 一个正在运行的内核实例。
///
/// 直接 drop 也会中止所有任务（JoinSet 的行为），但不会等它们结束；需要干净退出时用 [`stop`](Self::stop)。
pub struct Instance {
    tunnel: Arc<Tunnel>,
    /// 入站，还有开了自动路由时的网络监控。
    tasks: JoinSet<anyhow::Result<()>>,
    /// 分组的健康检查调度器（见 health/scheduler.rs）。单独放：它永远不会自己结束，
    /// 放进 `tasks` 的话入站全都结束时 `wait` 也不会返回；停止时第一个取消它。
    scheduler: JoinSet<()>,
    /// TUN 入站对系统的修改（路由、DNS、防火墙），drop 时撤销。
    #[cfg(desktop)]
    takeovers: Vec<platform::Takeover>,
}

impl Instance {
    /// 按配置启动。必须在 tokio 运行时里调用。
    ///
    /// 配置错误、端口被占用等问题会在这里直接返回，而不是启动后才在后台报错。
    #[cfg(desktop)]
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
        // 远程规则集：不联网，把下载好的新版本检查后换上；还没下载的报错（docs/design/rule-set.md 7.5，
        // CLI 在这之前调 Config::update_resources 下载缺的）
        crate::resource::prepare_local(&config, &dialer, &Selections::new(), false)?;
        let tunnel = Arc::new(config::build::build(&config, &dialer)?);
        // 接受对端主动访问的 WireGuard 端点也是入站
        if config.inbounds.is_empty() && !tunnel.endpoints().iter().any(|wg| wg.wants_inbound()) {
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

        let mut tasks = spawn(&tunnel, servers);
        if let Some(network) = network {
            // 默认网卡换了时关掉所有连接和 UDP 映射。监控出错不影响别的，只是不再重置
            let tunnel_ = tunnel.clone();
            tasks.spawn(tunnel.track(async move {
                if let Err(e) = network.watch(|| tunnel_.reset()).await {
                    tracing::warn!("监控网络变化失败，换网时已有的连接不会自动关掉: {e}");
                }
                Ok(())
            }));
        }
        Ok(Instance {
            scheduler: start_scheduler(&tunnel),
            tunnel,
            tasks,
            takeovers,
        })
    }

    /// 托管模式：App 打开网卡、设置好路由和 DNS（iOS / macOS 的 Network Extension），
    /// 把网卡的 fd 交给内核。内核复制一份自己用，`tun_fd` 仍归调用方；运行期间调用方不能再从它收包
    /// （副本和它共用收包队列），也不要改它的非阻塞设置。必须在 tokio 运行时里调用。
    ///
    /// 配置要能通过 [`Config::hosted_tun`] 的检查。内核自己的 socket 不做防回环处理：
    /// Network Extension 进程自己建的 socket 本来就不走隧道（没开 `includeAllNetworks` 时）。
    /// 返回时所有入站都已经监听好，入站任务已经开始运行。
    ///
    /// `selections` 是宿主保存的分组选择（见 [`Selections`]），没有就传空的；
    /// `mode` 是宿主保存的出站模式，没有就用配置的 `route.default-mode`。
    ///
    /// 只支持 Apple 系统（iOS、macOS）：tun-rs 对交来的 fd 有要求（Linux 上要是 `IFF_NO_PI` 的 TUN），
    /// Apple 上内核会先确认它是 utun；Android 的 VpnService 以后再加。
    #[cfg(target_vendor = "apple")]
    pub async fn start_hosted(
        config: Config,
        tun_fd: std::os::fd::BorrowedFd<'_>,
        selections: &Selections,
        mode: Option<Mode>,
    ) -> anyhow::Result<Self> {
        let tunnel = Arc::new(config::build::build_hosted(
            &config,
            &Dialer::default(),
            selections,
        )?);
        // 入站开始接流量之前就是保存的模式
        if let Some(mode) = mode {
            tunnel.router().set_mode(mode);
        }
        let mut servers = Vec::new();
        for inbound in config.inbounds {
            servers.push(inbound::bind_hosted(inbound, tunnel.clone(), tun_fd).await?);
        }
        Ok(Instance {
            tasks: spawn(&tunnel, servers),
            scheduler: start_scheduler(&tunnel),
            tunnel,
            #[cfg(desktop)]
            takeovers: Vec::new(),
        })
    }

    /// 控制接口，可以在 `Instance` 移走（比如交给等待它的任务）之前取出来。
    pub fn control(&self) -> Control {
        Control::new(self.tunnel.clone())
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
        // 之后结束的连接在连接表里记成"内核停止"
        self.tunnel.connections().stopping();
        #[cfg(desktop)]
        self.takeovers.clear();
        // 调度器先停：它被取消后不会再开始新的测试；进行中的测试跟着它的 JoinSet 一起取消
        self.scheduler.shutdown().await;
        self.tasks.shutdown().await;
        self.tunnel.shutdown().await;
        tracing::info!("已停止");
    }
}

impl Drop for Instance {
    /// 直接 drop 时任务随 JoinSet 中止；有自己连接的出站（hysteria2）另外关掉，见 [`Tunnel::close_runtimes`]。
    fn drop(&mut self) {
        self.tunnel.close_runtimes();
    }
}

/// 入站都监听好之后才开始健康检查和远程规则集的刷新：`build` 不起任务（预检也会 build）。
/// 没有分组时不起健康检查（也就没有可测的），没有远程规则集时不起刷新。
fn start_scheduler(tunnel: &Arc<Tunnel>) -> JoinSet<()> {
    let mut scheduler = JoinSet::new();
    if !tunnel.groups().is_empty() {
        scheduler.spawn(tunnel.track(crate::health::run(tunnel.clone())));
    }
    if tunnel.remotes().is_some() {
        scheduler.spawn(tunnel.track(crate::resource::refresh(tunnel.clone())));
    }
    scheduler
}

/// 开始运行已经监听好的入站，和要接受对端主动访问的 WireGuard 端点（docs/design/endpoint.md 第 6 节）。
fn spawn(tunnel: &Arc<Tunnel>, servers: Vec<Server>) -> JoinSet<anyhow::Result<()>> {
    let mut tasks = JoinSet::new();
    for server in servers {
        tasks.spawn(tunnel.track(server));
    }
    for wg in tunnel.endpoints() {
        if wg.wants_inbound() {
            tasks.spawn(tunnel.track(crate::outbound::wgaccept::serve(wg, tunnel.clone())));
        }
    }
    tasks
}

/// 启动的 future 要能交给 `tokio::spawn`（嵌入内核的程序可能这么用）：准备远程规则集不能让它丢掉 `Send`。
#[cfg(desktop)]
#[allow(dead_code)]
fn start_is_send(
    config: Config,
) -> impl std::future::Future<Output = anyhow::Result<Instance>> + Send {
    Instance::start(config)
}
