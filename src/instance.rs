//! 内核实例的生命周期：启动、等待、停止。

use std::sync::Arc;

use tokio::task::JoinSet;

use crate::config::{HostedTun, InboundConfig};
use crate::control::Control;
use crate::dial::Dialer;
use crate::inbound::{self, Server};
#[cfg(desktop)]
use crate::platform;
use crate::reload::{Core, Source};
use crate::storage::{FileSource, Inputs, PolicyWriter};
use crate::tunnel::{Live, Tunnel};

/// 一个正在运行的内核实例。
///
/// 直接 drop 也会中止所有任务（JoinSet 的行为），但不会等它们结束；需要干净退出时用 [`stop`](Self::stop)。
pub struct Instance {
    /// 跟着配置走的，和怎么换（reload.rs），所有 [`Control`] 共用这一个。
    core: Arc<Core>,
    /// 入站，还有开了自动路由时的网络监控。
    tasks: JoinSet<anyhow::Result<()>>,
    /// TUN 入站对系统的修改（路由、DNS、防火墙），drop 时撤销。
    #[cfg(desktop)]
    takeovers: Vec<platform::Takeover>,
}

/// 准备好、还没运行的实例（桌面）：配置检查过，缺的规则集下载好，运行时对象建好（只建这一次）。
/// 不监听、不改系统、不起任务；用 [`Instance::start`] 启动，只能启动一次。
#[cfg(desktop)]
pub struct Prepared {
    tunnel: Tunnel,
    policy: PolicyWriter,
    inbounds: Vec<InboundConfig>,
    /// 开了 auto-route 时：内核自己的 socket 绑定物理网卡，也监控默认网卡的变化。
    network: Option<Arc<platform::Network>>,
    reload: Option<Source>,
}

#[cfg(desktop)]
impl Prepared {
    /// 有远程规则集还没下载过就先下载，下载不了报错（docs/design/rule-set.md 7.4）；下载过的不等更新。
    /// 必须在 tokio 运行时里调用。
    pub async fn new(inputs: impl Into<Inputs>) -> anyhow::Result<Self> {
        let inputs = Arc::new(inputs.into());
        inputs.log_problems();
        let config = &inputs.config;
        // 开了 auto-route，系统的默认路由会指向 TUN，内核自己的 socket 要绑定物理网卡才不会绕回来；
        // 有 tproxy 入站时内核自己的 socket 打标记，用户的防火墙规则按它放过（docs/design/tproxy.md 3.1）
        let (network, dialer) = if config.inbounds.iter().any(InboundConfig::protects_sockets) {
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
        let dialer = dialer.listening(
            config
                .inbounds
                .iter()
                .filter_map(InboundConfig::listen)
                .chain(api),
        );
        let tunnel =
            crate::prepare::assemble(&inputs, &dialer, false, None, &Default::default()).await?;
        config.check_inbounds()?;
        Ok(Prepared {
            reload: Source::new(&inputs, dialer, None),
            tunnel,
            policy: writer(inputs.files.as_ref()),
            inbounds: inputs.config.inbounds.clone(),
            network,
        })
    }
}

fn accepts_peers(tunnel: &Tunnel) -> bool {
    tunnel.endpoints().iter().any(|wg| wg.wants_inbound())
}

/// 托管模式下准备好的实例，同 [`Prepared`]，另带 App 要给网卡做的设置（[`settings`](Self::settings)）。
/// App 拿着它去设置网卡，设置好了用 [`Instance::start_hosted`] 启动：检查的就是启动的，中间配置、名单文件再变也不影响。
/// 准备要在 tokio 运行时里做（可能要下载），但不用是之后启动它的那一个。
pub struct HostedPrepared {
    // 托管启动（start_hosted）现在只有 Apple 有；别的平台只用它检查配置、给出网卡设置
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    tunnel: Tunnel,
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    policy: PolicyWriter,
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    inbounds: Vec<InboundConfig>,
    settings: HostedTun,
    #[cfg_attr(not(target_vendor = "apple"), allow(dead_code))]
    reload: Option<Source>,
}

impl HostedPrepared {
    /// 按托管模式检查（要正好一个 TUN 入站，见 `build_with`）。有远程规则集还没下载过就先下载，下载不了报错
    /// （docs/design/rule-set.md 7.4）；下载过的不等更新。
    ///
    /// `cancel` 是这一轮启动的取消：触发后尽快返回错误。
    pub async fn new(
        inputs: impl Into<Inputs>,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<Self> {
        let inputs = Arc::new(inputs.into());
        inputs.log_problems();
        let dialer = Dialer::default().listening(
            inputs
                .config
                .inbounds
                .iter()
                .filter_map(InboundConfig::listen),
        );
        let tunnel = crate::prepare::assemble(&inputs, &dialer, true, None, cancel).await?;
        let settings = inputs.config.hosted_tun();
        Ok(HostedPrepared {
            reload: Source::new(&inputs, dialer, Some(settings.clone())),
            settings,
            tunnel,
            policy: writer(inputs.files.as_ref()),
            inbounds: inputs.config.inbounds.clone(),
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
            reload,
        } = prepared;
        tunnel.begin();
        if tunnel.uses_ssid() {
            tracing::warn!("规则里写了 ssid，但这里读不到 Wi-Fi 的名字：这些规则都不会命中");
        }
        let live = Live::new(Arc::new(tunnel));
        // 先把所有端口都监听上，全部成功后再开始服务；中途失败时，已监听的端口随 servers 一起释放，
        // 对系统的修改随 takeovers 一起撤销
        let mut servers = Vec::new();
        let mut takeovers = Vec::new();
        for inbound in inbounds {
            let (server, takeover) =
                inbound::bind(inbound, live.clone(), network.as_deref()).await?;
            servers.push(server);
            takeovers.extend(takeover);
        }

        let mut tasks = spawn(&live, servers);
        if let Some(network) = network {
            // 换了网时关掉所有连接和 UDP 映射。监控出错不影响别的，只是不再重置
            let watched = live.clone();
            tasks.spawn(live.shared().track(async move {
                if let Err(e) = network.watch(|default| watched.path_updated(default)).await {
                    tracing::warn!("监控网络变化失败，换网时已有的连接不会自动关掉: {e}");
                }
                Ok(())
            }));
        }
        Ok(Instance {
            core: Core::start(live, policy, reload),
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
            reload,
            ..
        } = prepared;
        tunnel.begin();
        let live = Live::new(Arc::new(tunnel));
        let mut servers = Vec::new();
        for inbound in inbounds {
            servers.push(inbound::bind_hosted(inbound, live.clone(), &port).await?);
        }
        Ok(Instance {
            tasks: spawn(&live, servers),
            core: Core::start(live, policy, reload),
            #[cfg(desktop)]
            takeovers: Vec::new(),
        })
    }

    /// 控制接口，可以在 `Instance` 移走（比如交给等待它的任务）之前取出来。
    pub fn control(&self) -> Control {
        Control::new(self.core.clone())
    }

    #[cfg(test)]
    pub(crate) fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// 等待内核出错。入站正常情况下一直运行，所以这个函数只会在某个入站出错时返回。
    pub async fn wait(&mut self) -> anyhow::Result<()> {
        while let Some(result) = self.tasks.join_next().await {
            result??;
        }
        // 没有别的入站，只有 WireGuard 端点接受对端访问：它们随配置换，不在上面
        if accepts_peers(&self.core.live.current()) {
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    /// 停止所有入站和它们的连接、UDP 映射，并等待它们真正结束。
    ///
    /// 入站任务被取消时，它们的 JoinSet 跟着 drop，又取消了里面的连接和映射；这些任务都登记过
    /// （见 [`Shared::track`](crate::tunnel::Shared::track)），所以能等到全部结束。Happy Eyeballs 的连接尝试不另开任务，在发起它的任务里进行，
    /// 跟着一起结束；内核自己的 DNS 查询由 DNS 的任务推动（等待的人走了也查完），`Tunnel::shutdown` 关 DNS 时取消。
    ///
    /// 先撤销对系统的修改（路由不再指向 TUN），再停入站。
    /// 之后的切换都不执行；正在保存的那一次写完再返回。
    pub async fn stop(mut self) {
        self.core.policy.close();
        let live = self.core.live.clone();
        // 之后结束的连接在连接表里记成"内核停止"
        live.shared().connections().stopping();
        #[cfg(desktop)]
        self.takeovers.clear();
        // 调度器先停：它被取消后不会再开始新的测试；进行中的测试跟着它的 JoinSet 一起取消。
        // 之后不会再换配置，下面停的就是最后一份
        let retired = self.core.stop().await;
        self.tasks.shutdown().await;
        live.current().shutdown().await;
        retired.finish().await;
        // 放在最后：慢的磁盘不推迟撤销对系统的修改
        self.core.policy.drain().await;
        tracing::info!("已停止");
    }
}

impl Drop for Instance {
    /// 直接 drop 时任务随 JoinSet 中止；有自己连接的出站（hysteria2）另外关掉，见 [`Live::close_runtimes`]。
    fn drop(&mut self) {
        self.core.policy.close();
        // 先撤销对系统的修改（同 stop），再随字段的 drop 中止任务：规则还在、监听已经没了的话，
        // 该接管的流量会被丢掉
        #[cfg(desktop)]
        self.takeovers.clear();
        self.core.abandon();
    }
}

fn writer(files: Option<&FileSource>) -> PolicyWriter {
    PolicyWriter::new(files.map(FileSource::policy))
}

/// 开始运行已经监听好的入站。
fn spawn(live: &Live, servers: Vec<Server>) -> JoinSet<anyhow::Result<()>> {
    let mut tasks = JoinSet::new();
    for server in servers {
        tasks.spawn(live.shared().track(server));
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
        let prepared = Prepared::new(files.load(&Default::default()).unwrap())
            .await
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let instance = Instance::start(prepared).await.unwrap();
        assert!(instance.control().stats().uptime_ms < 200);
        instance.stop().await;
    }
}
