//! 重载配置（docs/design/reload.md）：重读宿主给的那份配置文件，在旁边建好，再一次换上。
//!
//! 换上之前出任何错都什么也不改。换上之后不会再出错：入站、名额、控制接口都不随配置换，
//! 它们变了就不重载，告诉用户要重启（[`RestartRequired`]）。
//!
//! 一次重载是实例自己的一个任务，和是谁要求的无关：调用的人走了也做完，实例停止时取消、等它退出。

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, bail};
use tokio::runtime::Handle;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::blocking::blocking;
use crate::config::{Config, ControlApiConfig, Defaults, HostedTun, InboundConfig, LimitsConfig};
use crate::dial::Dialer;
use crate::inbound;
use crate::storage::{Access, FileSource, Inputs, PolicyWriter, SavedPolicy, Stopped};
use crate::tunnel::{Carry, Live, Retiree, Tunnel};

/// 改动里有不能在运行中换的，每一项说明是什么。现在的配置没动。
#[derive(Debug)]
pub struct RestartRequired(pub Vec<String>);

impl fmt::Display for RestartRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "这些改动要重启才能生效：{}", self.0.join("、"))
    }
}

impl std::error::Error for RestartRequired {}

/// 换上了。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reloaded {
    /// 换上的那份配置文件的摘要，同 [`Inputs::digest`](crate::Inputs::digest)。
    pub digest: Option<[u8; 32]>,
}

/// 重载要的东西，启动时记下。
pub(crate) struct Source {
    files: FileSource,
    defaults: Defaults,
    /// 建连接的地方，重载前后是同一个：绑定网卡、打标记的设置都不变。
    dialer: Dialer,
    fixed: Fixed,
    /// 托管模式：App 给网卡做的设置。
    hosted: Option<HostedTun>,
}

impl Source {
    /// `inputs` 只有配置文本时是 None：没有文件可以重读。
    pub fn new(inputs: &Inputs, dialer: Dialer, hosted: Option<HostedTun>) -> Option<Self> {
        Some(Source {
            files: inputs.files.clone()?,
            defaults: inputs.defaults.clone(),
            dialer,
            fixed: Fixed::of(&inputs.config),
            hosted,
        })
    }
}

/// 运行中不能换的那部分配置。
struct Fixed {
    /// 监听、网卡一直开着，它们的连接也归它们管。
    inbounds: Vec<InboundConfig>,
    /// 名额是整次运行共用的，已经发出去的收不回来。
    limits: LimitsConfig,
    /// 归宿主管，跟着进程。
    control_api: Option<ControlApiConfig>,
}

impl Fixed {
    fn of(config: &Config) -> Self {
        Fixed {
            inbounds: config.inbounds.clone(),
            limits: config.limits.clone(),
            control_api: config.control_api.clone(),
        }
    }

    /// 和 `new` 比，变了的都列出来。入站的书写顺序没有意义，不比。
    fn check(&self, new: &Config) -> Result<(), RestartRequired> {
        let mut changed = Vec::new();
        for inbound in &new.inbounds {
            match self.inbounds.iter().find(|old| old.tag() == inbound.tag()) {
                Some(old) if old == inbound => {}
                Some(_) => changed.push(format!("改了入站 {}", inbound.tag())),
                None => changed.push(format!("新增了入站 {}", inbound.tag())),
            }
        }
        for old in &self.inbounds {
            if !new.inbounds.iter().any(|new| new.tag() == old.tag()) {
                changed.push(format!("删除了入站 {}", old.tag()));
            }
        }
        if self.limits != new.limits {
            changed.push("改了 limits".into());
        }
        if self.control_api != new.control_api {
            changed.push("改了 control-api".into());
        }
        match changed.is_empty() {
            true => Ok(()),
            false => Err(RestartRequired(changed)),
        }
    }
}

/// 一次运行里跟着配置走的那部分：正在用哪一份配置、它的后台任务，和怎么换。
/// [`Instance`](crate::Instance) 和所有 [`Control`](crate::Control) 共用。
pub(crate) struct Core {
    pub live: Arc<Live>,
    /// 用户的显式切换都经过它。
    pub policy: PolicyWriter,
    /// 不能重载的实例（只有配置文本）是 None。
    source: Option<Source>,
    /// 停止时取走，之后不能再换。
    tasks: Mutex<Option<Tasks>>,
    /// 一次只有一个重载，从读文件到换上。
    serial: tokio::sync::Mutex<()>,
    /// 停止了：正在进行的重载尽快退出。
    stopping: CancellationToken,
    /// 实例所在的运行时：重载起的任务不能跟着调用者的运行时没了。
    runtime: Handle,
}

/// 后台任务。
#[derive(Default)]
struct Tasks {
    /// 现在这份配置的：健康检查、WireGuard 端点的主动访问。
    current: JoinSet<()>,
    /// 规则集的刷新，换下来的那份的可能还在收尾：不直接取消，它可能正在写缓存。
    refreshes: JoinSet<()>,
    /// 让现在这份的刷新退出。
    refresh: CancellationToken,
    /// 等着回收换下来的配置。不登记进 `Shared::track`：停止时先等连接结束，再催它们。
    retirees: JoinSet<()>,
    /// 催它们不要再等。
    force: CancellationToken,
}

impl Core {
    /// `tunnel` 开始运行：入站都已经监听好。必须在 tokio 运行时里调用。
    pub fn start(live: Arc<Live>, policy: PolicyWriter, source: Option<Source>) -> Arc<Self> {
        let tunnel = live.current();
        let mut tasks = Tasks::default();
        tasks.start(checker(&tunnel), &tunnel);
        Arc::new(Core {
            live,
            policy,
            source,
            tasks: Mutex::new(Some(tasks)),
            serial: Default::default(),
            stopping: CancellationToken::new(),
            runtime: Handle::current(),
        })
    }

    /// 见 [`Control::reload`](crate::Control::reload)。
    pub async fn reload(self: &Arc<Self>) -> anyhow::Result<Reloaded> {
        if self.source.is_none() {
            bail!("这个实例不能重载配置：只有配置文本，没有文件可以重读");
        }
        let this = self.clone();
        self.runtime
            .spawn(async move {
                let _serial = this.serial.lock().await;
                let source = this.source.as_ref().expect("上面看过");
                let result = this.replace(source).await;
                match &result {
                    Ok(_) => tracing::info!("已重载配置"),
                    Err(e) if e.is::<Stopped>() => {}
                    Err(e) => tracing::error!("重载配置失败，继续用原来的: {e:#}"),
                }
                result
            })
            .await
            .context("重载配置的任务没有做完")?
    }

    async fn replace(&self, source: &Source) -> anyhow::Result<Reloaded> {
        let result: anyhow::Result<_> = async {
            let inputs = self.load(source).await?;
            // 托管模式不在这里下载：App 先下好再要求重载，扩展的内存留给检查。缺的在准备时报错
            if source.hosted.is_none() {
                inputs
                    .download_missing_via(&source.dialer, self.stopping.clone())
                    .await?;
            }
            let digest = inputs.digest();
            Ok((self.build(source, inputs).await?, digest))
        }
        .await;
        // 停止时各步报的是取消，说成"已经停止"
        if self.stopping.is_cancelled() {
            return Err(Stopped.into());
        }
        let ((next, saved), digest) = result?;
        self.publish(next, saved)?;
        Ok(Reloaded { digest })
    }

    async fn load(&self, source: &Source) -> anyhow::Result<Inputs> {
        let (files, defaults) = (source.files.clone(), source.defaults.clone());
        let cancel = self.stopping.clone();
        let mut inputs = blocking(&self.stopping, move || {
            let access = Access {
                cancel: Some(&cancel),
                ..Default::default()
            };
            files.load_again(&defaults, access)
        })
        .await?;
        source.fixed.check(&inputs.config)?;
        inputs.config.check_inbounds()?;
        // 托管模式下网卡的路由还跟着 fake-ip 的地址段，入站没变也可能变
        if let Some(hosted) = &source.hosted
            && *hosted != inputs.config.hosted_tun()
        {
            return Err(RestartRequired(vec!["网卡的设置变了".into()]).into());
        }
        // 接着的下载可能经过分组：要走用户现在选的出口
        self.policy.overlay(&mut inputs.saved);
        Ok(inputs)
    }

    async fn build(
        &self,
        source: &Source,
        inputs: Inputs,
    ) -> anyhow::Result<(Tunnel, SavedPolicy)> {
        let (dialer, cancel) = (source.dialer.clone(), self.stopping.clone());
        let carry: Carry = self.live.current().carry();
        let mut inputs = inputs;
        let hosted = source.hosted.is_some();
        blocking(&self.stopping, move || {
            inputs.log_problems();
            // 先按新配置的默认建，选择都在换上的那一刻做：建的期间用户还可能切换
            let saved = std::mem::take(&mut inputs.saved);
            let tunnel =
                crate::prepare::prepare_local(&inputs, &dialer, hosted, &cancel, Some(&carry))?;
            Ok((tunnel, saved))
        })
        .await
    }

    /// 换上 `next`。从这里开始不会失败，也不等待。
    fn publish(&self, next: Tunnel, saved: SavedPolicy) -> anyhow::Result<()> {
        let mut tasks = self.tasks();
        let Some(tasks) = tasks.as_mut() else {
            return Err(Stopped.into());
        };
        let next = Arc::new(next);
        // 建好就算开始运行，换上以后马上就能测速；真的跑起来要等换上：它们可能经过 WireGuard，那时旧的才停
        let checker = checker(&next);
        let old = self.policy.replay(
            saved,
            |choice| {
                // 分组、成员不在新的配置里了：按新配置的默认
                if let Err(e) = next.apply(&choice) {
                    tracing::info!("重载后不再沿用之前的选择：{e:#}");
                }
            },
            || {
                next.inherit_choices(&self.live.current());
                self.live.publish(next.clone())
            },
        );
        // 旧的随 JoinSet 取消；它们登记过，停止时等得到
        tasks.start(checker, &next);
        while tasks.retirees.try_join_next().is_some() {}
        let retiree: Retiree = old.retiree();
        tasks.retirees.spawn(retiree.reap(tasks.force.clone()));
        Ok(())
    }

    /// 停止：之后不能再重载，取消跟着配置的后台任务。等正在进行的重载退出。
    /// 返回的在所有连接都结束之后再 [`finish`](Stopping::finish)。
    pub async fn stop(&self) -> Stopping {
        self.stopping.cancel();
        let tasks = self.tasks().take();
        let _serial = self.serial.lock().await;
        let mut tasks = tasks.unwrap_or_default();
        tasks.refresh.cancel();
        tasks.current.shutdown().await;
        while tasks.refreshes.join_next().await.is_some() {}
        Stopping(tasks)
    }

    /// 实例被直接 drop：同 [`stop`](Self::stop)，不等。换下来的配置随它们的回收任务关掉。
    pub fn abandon(&self) {
        self.stopping.cancel();
        let tasks = self.tasks().take();
        drop(tasks);
        self.live.close_runtimes();
    }

    fn tasks(&self) -> MutexGuard<'_, Option<Tasks>> {
        self.tasks.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 停止到一半：还没收掉换下来的配置。
pub(crate) struct Stopping(Tasks);

impl Stopping {
    /// 收掉换下来的配置，等它们的后台任务退出。
    pub async fn finish(mut self) {
        self.0.force.cancel();
        while self.0.retirees.join_next().await.is_some() {}
    }
}

/// 健康检查，还没起；没有分组时没有（也就没有可测的）。`build` 不起任务（预检也会 build）。
fn checker(tunnel: &Arc<Tunnel>) -> Option<impl Future<Output = ()> + Send + use<>> {
    (!tunnel.groups().is_empty()).then(|| crate::health::run(tunnel.clone()))
}

impl Tasks {
    /// 起 `tunnel` 的后台任务，换掉上一份的。上一份的登记过，停止时等得到它们真正结束。
    fn start(
        &mut self,
        checker: Option<impl Future<Output = ()> + Send + 'static>,
        tunnel: &Arc<Tunnel>,
    ) {
        let shared = tunnel.shared();
        self.current = JoinSet::new();
        if let Some(checker) = checker {
            self.current.spawn(shared.track(checker));
        }
        // 要接受对端主动访问的 WireGuard 端点（docs/design/endpoint.md 第 6 节）
        for wg in tunnel.endpoints().iter().filter(|wg| wg.wants_inbound()) {
            let serve = inbound::endpoint::serve(wg.clone(), tunnel.clone());
            self.current.spawn(shared.track(serve));
        }
        self.refresh.cancel();
        self.refresh = CancellationToken::new();
        while self.refreshes.try_join_next().is_some() {}
        if let Some(remotes) = tunnel.remotes() {
            let refresh = crate::resource::refresh(
                remotes.clone(),
                tunnel.dns_arc().clone(),
                shared.reset_receiver(),
                self.refresh.clone(),
            );
            // 它用着这份配置的出站：退出之前不能回收
            let using = tunnel.clone();
            self.refreshes.spawn(shared.track(async move {
                refresh.await;
                drop(using);
            }));
        }
    }
}

#[cfg(test)]
mod tests;
