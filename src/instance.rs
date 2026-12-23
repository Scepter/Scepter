//! 内核实例的生命周期：启动、等待、停止。

use std::sync::Arc;

use tokio::task::JoinSet;

use crate::config::{HostedTun, InboundConfig};
use crate::control::Control;
use crate::dial::Dialer;
use crate::inbound::{self, Server};
#[cfg(desktop)]
use crate::platform;
use crate::storage::{FileSource, Inputs, PolicyWriter};
use crate::tunnel::Tunnel;

/// 一个正在运行的内核实例。
///
/// 直接 drop 也会中止所有任务（JoinSet 的行为），但不会等它们结束；需要干净退出时用 [`stop`](Self::stop)。
pub struct Instance {
    tunnel: Arc<Tunnel>,
    /// 用户的显式切换都经过它，所有 [`Control`] 共用这一个。
    policy: Arc<PolicyWriter>,
    /// 入站，还有开了自动路由时的网络监控。
    tasks: JoinSet<anyhow::Result<()>>,
    /// 分组的健康检查调度器（见 health/scheduler.rs）。单独放：它永远不会自己结束，
    /// 放进 `tasks` 的话入站全都结束时 `wait` 也不会返回；停止时第一个取消它。
    scheduler: JoinSet<()>,
    /// TUN 入站对系统的修改（路由、DNS、防火墙），drop 时撤销。
    #[cfg(desktop)]
    takeovers: Vec<platform::Takeover>,
}

/// 准备好、还没运行的实例（桌面）：配置检查过，远程规则集换好，运行时对象建好（只建这一次）。
/// 不监听、不改系统、不起任务；用 [`Instance::start`] 启动，只能启动一次。
#[cfg(desktop)]
pub struct Prepared {
    tunnel: Tunnel,
    policy: PolicyWriter,
    inbounds: Vec<InboundConfig>,
    /// 开了 auto-route 时：内核自己的 socket 绑定物理网卡，也监控默认网卡的变化。
    network: Option<Arc<platform::Network>>,
}

#[cfg(desktop)]
impl Prepared {
    /// 不联网：远程规则集用已经下载好的（docs/design/rule-set.md 7.5，CLI 在这之前调
    /// [`Inputs::update_resources`] 下载缺的）。必须在 tokio 运行时里调用（auto-route 时要监听网卡）。
    pub fn new(inputs: impl Into<Inputs>) -> anyhow::Result<Self> {
        let inputs = inputs.into();
        inputs.log_problems();
        let config = &inputs.config;
        // 开了 auto-route，系统的默认路由会指向 TUN，内核自己的 socket 要绑定物理网卡才不会绕回来；
        // 有 tproxy 入站时内核自己的 socket 打标记，防火墙按它放过（docs/design/tproxy.md 3.3）
        let (network, dialer) = if config.inbounds.iter().any(protects_sockets) {
            let network = Arc::new(platform::Network::new()?);
            (Some(network.clone()), Dialer::new(network))
        } else {
            (None, Dialer::default())
        };
        // Control API 的监听也算：代理的客户端不能经 direct 出站连到管理接口上
        let api = config.control_api.as_ref().and_then(|c| match c.listen {
            crate::config::ControlListen::Tcp(addr) => Some(addr),
            crate::config::ControlListen::Unix(_) => None,
        });
        let dialer = dialer.listening(listens(&config.inbounds).chain(api));
        let tunnel = crate::resource::prepare_local(&inputs, &dialer, false, &Default::default())?;
        // 接受对端主动访问的 WireGuard 端点也是入站
        if config.inbounds.is_empty() && !tunnel.endpoints().iter().any(|wg| wg.wants_inbound()) {
            anyhow::bail!("没有配置任何入站");
        }
        Ok(Prepared {
            tunnel,
            policy: writer(inputs.files.as_ref()),
            inbounds: inputs.config.inbounds,
            network,
        })
    }
}

/// 托管模式下准备好的实例，同 [`Prepared`]，另带 App 要给网卡做的设置（[`settings`](Self::settings)）。
/// App 拿着它去设置网卡，设置好了用 [`Instance::start_hosted`] 启动：检查的就是启动的，中间配置、名单文件再变也不影响。
/// 不需要 tokio 运行时，可以在别的线程上建好再交过去。
pub struct HostedPrepared {
    // 托管启动（start_hosted）现在只有 Apple 有；别的平台只用它检查配置、给出网卡设置
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    tunnel: Tunnel,
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    policy: PolicyWriter,
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    inbounds: Vec<InboundConfig>,
    settings: HostedTun,
}

impl HostedPrepared {
    /// 按托管模式检查（要正好一个 TUN 入站，见 `build_with`），不联网：远程规则集用已经下载好的，
    /// 还没下载的报错（docs/design/rule-set.md 7.5）。
    ///
    /// `cancel` 是这一轮启动的取消：触发后不再改远程规则集的缓存，返回错误。
    pub fn new(
        inputs: impl Into<Inputs>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<Self> {
        let inputs = inputs.into();
        inputs.log_problems();
        let dialer = Dialer::default().listening(listens(&inputs.config.inbounds));
        let tunnel = crate::resource::prepare_local(&inputs, &dialer, true, cancel)?;
        Ok(HostedPrepared {
            settings: inputs.config.hosted_tun(),
            tunnel,
            policy: writer(inputs.files.as_ref()),
            inbounds: inputs.config.inbounds,
        })
    }

    /// App 要给网卡做的设置。
    pub fn settings(&self) -> &HostedTun {
        &self.settings
    }
}

impl Instance {
    /// 启动准备好的实例。必须在 tokio 运行时里调用。
    ///
    /// 端口被占用等问题会在这里直接返回，而不是启动后才在后台报错。
    #[cfg(desktop)]
    pub async fn start(prepared: Prepared) -> anyhow::Result<Self> {
        let Prepared {
            mut tunnel,
            policy,
            inbounds,
            network,
        } = prepared;
        tunnel.begin();
        let tunnel = Arc::new(tunnel);
        // 先把所有端口都监听上，全部成功后再开始服务；中途失败时，已监听的端口随 servers 一起释放，
        // 对系统的修改随 takeovers 一起撤销
        let mut servers = Vec::new();
        let mut takeovers = Vec::new();
        // 开了 auto-rules 的 tproxy 最后监听：它一加上防火墙规则就开始接管流量，这时别的入站都已经监听好了
        // （配置检查保证最多一个）
        let mut inbounds = inbounds;
        inbounds.sort_by_key(|i| matches!(i, InboundConfig::Tproxy(t) if t.auto_rules));
        for inbound in inbounds {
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
            policy: Arc::new(policy),
            tasks,
            takeovers,
        })
    }

    /// 托管模式：App 按 [`HostedPrepared::settings`] 设置好网卡、路由和 DNS（iOS / macOS 的 Network Extension），
    /// 包经 App 的包流收发：App 读到的包交给 `port`（[`TunPort::input`](crate::platform::TunPort::input)），
    /// 内核写出的包经 `port` 的回调交回 App。`port` 由 App 和内核共用；停止时由调用方先关掉它
    /// （[`TunPort::close`](crate::platform::TunPort::close)），再 [`stop`](Self::stop)。必须在 tokio 运行时里调用。
    ///
    /// 内核自己的 socket 不做防回环处理：Network Extension 进程自己建的 socket 本来就不走隧道
    /// （没开 `includeAllNetworks` 时）。返回时所有入站都已经监听好，入站任务已经开始运行。
    ///
    /// 只支持 Apple 系统（iOS、macOS）：交给系统协议栈的 TCP 要按地址找到隧道的网卡、监听绑在上面
    /// （`IP_BOUND_IF`）；Android 的 VpnService 以后再加。
    #[cfg(target_vendor = "apple")]
    pub async fn start_hosted(
        prepared: HostedPrepared,
        port: std::sync::Arc<crate::platform::TunPort>,
    ) -> anyhow::Result<Self> {
        let HostedPrepared {
            mut tunnel,
            policy,
            inbounds,
            ..
        } = prepared;
        tunnel.begin();
        let tunnel = Arc::new(tunnel);
        let mut servers = Vec::new();
        for inbound in inbounds {
            servers.push(inbound::bind_hosted(inbound, tunnel.clone(), &port).await?);
        }
        Ok(Instance {
            tasks: spawn(&tunnel, servers),
            scheduler: start_scheduler(&tunnel),
            tunnel,
            policy: Arc::new(policy),
            #[cfg(desktop)]
            takeovers: Vec::new(),
        })
    }

    /// 控制接口，可以在 `Instance` 移走（比如交给等待它的任务）之前取出来。
    pub fn control(&self) -> Control {
        Control::new(self.tunnel.clone(), self.policy.clone())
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
    /// （见 [`Tunnel::track`]），所以能等到全部结束。Happy Eyeballs 的连接尝试不另开任务，在发起它的任务里进行，
    /// 跟着一起结束；内核自己的 DNS 查询由 DNS 的任务推动（等待的人走了也查完），`Tunnel::shutdown` 关 DNS 时取消。
    ///
    /// 先撤销对系统的修改（路由不再指向 TUN），再停入站。
    /// 之后的切换都不执行；正在保存的那一次写完再返回。
    pub async fn stop(mut self) {
        self.policy.close();
        // 之后结束的连接在连接表里记成"内核停止"
        self.tunnel.connections().stopping();
        #[cfg(desktop)]
        self.takeovers.clear();
        // 调度器先停：它被取消后不会再开始新的测试；进行中的测试跟着它的 JoinSet 一起取消
        self.scheduler.shutdown().await;
        self.tasks.shutdown().await;
        self.tunnel.shutdown().await;
        // 放在最后：慢的磁盘不推迟撤销对系统的修改
        self.policy.drain().await;
        tracing::info!("已停止");
    }
}

impl Drop for Instance {
    /// 直接 drop 时任务随 JoinSet 中止；有自己连接的出站（hysteria2）另外关掉，见 [`Tunnel::close_runtimes`]。
    fn drop(&mut self) {
        self.policy.close();
        // 先撤销对系统的修改（同 stop），再随字段的 drop 中止任务：规则还在、监听已经没了的话，
        // 该接管的流量会被丢掉
        #[cfg(desktop)]
        self.takeovers.clear();
        self.tunnel.close_runtimes();
    }
}

fn writer(files: Option<&FileSource>) -> PolicyWriter {
    PolicyWriter::new(files.map(FileSource::policy))
}

/// 这个入站要不要内核自己的 socket 防回环（[`platform::Network`]）：开了 auto-route 的 TUN，tproxy。
#[cfg(desktop)]
pub(crate) fn protects_sockets(inbound: &InboundConfig) -> bool {
    match inbound {
        InboundConfig::Tun(tun) => tun.auto_route,
        InboundConfig::Tproxy(_) => cfg!(target_os = "linux"),
        _ => false,
    }
}

/// 监听端口的入站（socks、direct、tproxy）在配置里写的地址：direct 出站不连它们，见 [`Dialer::own_listener`]。
fn listens(inbounds: &[InboundConfig]) -> impl Iterator<Item = std::net::SocketAddr> + '_ {
    inbounds.iter().filter_map(|inbound| match inbound {
        InboundConfig::Socks { listen, .. }
        | InboundConfig::Direct { listen, .. }
        | InboundConfig::Tproxy(crate::config::TproxyConfig { listen, .. }) => Some(*listen),
        InboundConfig::Tun(_) => None,
    })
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

/// 启动的 future 要能交给 `tokio::spawn`（嵌入内核的程序可能这么用）。
#[cfg(desktop)]
#[allow(dead_code)]
fn start_is_send(
    prepared: Prepared,
) -> impl std::future::Future<Output = anyhow::Result<Instance>> + Send {
    Instance::start(prepared)
}

/// 准备好的实例要能交给别的线程：App 在后台队列上准备、在生命周期队列上启动。
#[allow(dead_code)]
fn prepared_is_send(prepared: HostedPrepared) -> impl Send {
    prepared
}

#[cfg(all(test, desktop))]
mod tests {
    use std::time::Duration;

    use super::*;

    /// 检查的就是启动的：准备好以后名单文件没了也照样启动（不再读）；运行时长从启动算起，不含放着的那段。
    #[tokio::test]
    async fn starts_what_was_checked() {
        let dir = std::env::temp_dir().join(format!("scepter-prepared-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("list.yaml"),
            "rule-set-version: 1\nentries:\n  domain: [+.a.example]\n",
        )
        .unwrap();
        let text = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: [{ tag: in, type: socks, listen: '127.0.0.1:0' }]
outbounds: [{ tag: direct, type: direct }]
rule-sets: [{ tag: list, path: list.yaml }]
route:
  rules: [{ match: { rule-set: list }, action: { type: reject } }]
  final: direct";
        std::fs::write(dir.join("config.yaml"), text).unwrap();
        let files = FileSource::at(dir.join("config.yaml")).unwrap();
        let prepared = Prepared::new(files.load(&Default::default()).unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let instance = Instance::start(prepared).await.unwrap();
        assert!(instance.control().stats().uptime_ms < 200);
        instance.stop().await;
    }
}
