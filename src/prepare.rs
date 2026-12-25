//! 启动前的准备和更新：要把整个内核建一遍才能检查的那部分（docs/design/rule-set.md 7.4、7.5）。
//!
//! - 准备（[`prepare_local`]）：不联网。把远程规则集的候选版本和其余名单整份检查，通过的提升为当前版本，
//!   返回检查时建好的运行时对象，启动就用它；有名单一个可用的版本都没有就报错（要先更新）。
//! - 更新（[`Inputs::update_resources`]）：App、CLI 在启动前联网下载，只写成候选版本，不需要实例。
//!
//! 下载、缓存在 [`resource`](crate::resource)，它不知道内核怎么建。

use std::future::Future;
use std::pin::Pin;

use anyhow::{Context, bail};
use futures_util::{StreamExt, stream};

use crate::build::build_with;
use crate::config::{Config, RuleSetConfig};
use crate::dial::Dialer;
use crate::resource::cache;
use crate::resource::cache::{Cache, Version};
use crate::resource::fetch::{FetchCtx, Fetcher, ItemResult, Net, fetch_one};
use crate::resource::http::BodyBudget;
use crate::resource::{RemoteUrl, check_interval, lock_path};
use crate::ruleset::{Override, Overrides, SOURCE_LIMIT, TOTAL_SOURCE_LIMIT};
use crate::storage::fs::CANCELLED;
use crate::storage::{FileSource, Inputs};
use crate::tunnel::{Carry, Tunnel};

/// 准备时同时下载几份。
const PREPARE_CONCURRENCY: usize = 6;

/// 远程名单要有文件来源。
fn source(inputs: &Inputs) -> anyhow::Result<&FileSource> {
    inputs
        .files
        .as_ref()
        .context("没有缓存目录（只给了配置文本），不能用 url 规则集")
}

/// 配置里的远程名单：(声明, URL)。
fn remotes(config: &Config) -> Vec<(&RuleSetConfig, &str)> {
    config
        .rule_sets
        .iter()
        .filter_map(|c| c.url.as_deref().map(|u| (c, u)))
        .collect()
}

/// 一份远程名单在准备时的状态。
struct Slot {
    tag: String,
    manifest: cache::Manifest,
    /// 当前版本的正文在磁盘上、和清单对得上。
    current: bool,
    /// 候选版本（正文在磁盘上、和清单对得上才有）。只记版本，不把正文读进来：检查时由 build 读、解析完就放掉，
    /// 几份候选不同时占着内存（合计可以到 16 MiB），原文合计的上限也由 build 照常计。
    candidate: Option<Version>,
}

/// 读所有远程名单的状态（正文边读边核对，不留在内存里）。
fn load_slots(inputs: &Inputs, cache: &Cache) -> anyhow::Result<Vec<Slot>> {
    remotes(&inputs.config)
        .into_iter()
        .map(|(c, url)| {
            let manifest = cache.manifest(&c.tag, url)?;
            let current = manifest
                .current
                .as_ref()
                .is_some_and(|v| cache.intact(v, SOURCE_LIMIT));
            // 读候选出错（没权限之类）只告警：不该让能用的当前版本也启动不了
            let candidate = match manifest
                .candidate
                .as_ref()
                .map(|v| cache.verify(v, SOURCE_LIMIT))
            {
                Some(Ok(true)) => manifest.candidate.clone(),
                Some(Err(e)) => {
                    tracing::warn!("规则集 {}：读候选版本失败: {e:#}", c.tag);
                    None
                }
                _ => None,
            };
            Ok(Slot {
                tag: c.tag.clone(),
                manifest,
                current,
                candidate,
            })
        })
        .collect()
}

/// 检查用的上下文：检查就是建出启动要用的运行时对象，通过的那一份直接拿去启动。
struct Checker<'a> {
    inputs: &'a Inputs,
    dialer: &'a Dialer,
    hosted: bool,
    carry: Option<&'a Carry>,
}

impl Checker<'_> {
    fn check(&self, slots: &[Slot], chosen: &[usize]) -> anyhow::Result<Tunnel> {
        let overrides: Overrides = chosen
            .iter()
            .map(|&i| {
                let version = slots[i].candidate.clone().expect("只选有候选的");
                (slots[i].tag.clone(), Override::Candidate(version))
            })
            .collect();
        build_with(
            self.inputs,
            self.dialer,
            self.hosted,
            &overrides,
            self.carry,
        )
    }

    /// 决定换上哪些候选（docs/design/rule-set.md 7.4 的 ②）：检查的就是最终要用的那一组。
    /// 没有当前版本的必须用候选；其余的先全部试，不行就从必需的那组开始逐个加（必需的那组自己不过也继续试，
    /// 有的候选让条目变少）。返回选中的和用它们建好的运行时对象；没有能启动的组合时返回错误。
    fn decide(&self, slots: &[Slot], quiet: bool) -> anyhow::Result<(Vec<usize>, Tunnel)> {
        let required: Vec<usize> = (0..slots.len())
            .filter(|&i| !slots[i].current && slots[i].candidate.is_some())
            .collect();
        let optional: Vec<usize> = (0..slots.len())
            .filter(|&i| slots[i].current && slots[i].candidate.is_some())
            .collect();
        let all: Vec<usize> = required.iter().chain(&optional).copied().collect();
        if let Ok(tunnel) = self.check(slots, &all) {
            return Ok((all, tunnel));
        }
        // 逐个加：同时只留一份建好的（大的名单建一份就不小），试下一个组合之前放掉上一份。
        // `last` 是到目前为止选中的组合能不能过，`Some` 是它建好的那份还留着
        let mut chosen = required;
        let mut last = self.check(slots, &chosen).map(Some);
        for &i in &optional {
            chosen.push(i);
            if let Ok(kept) = &mut last {
                *kept = None;
            }
            match self.check(slots, &chosen) {
                Ok(tunnel) => last = Ok(Some(tunnel)),
                Err(e) => {
                    chosen.pop();
                    if last.is_ok() && !quiet {
                        tracing::error!(
                            "规则集 {}：下载的新版本检查不过，丢掉: {e:#}",
                            slots[i].tag
                        );
                    }
                }
            }
        }
        let tunnel = match last? {
            Some(tunnel) => tunnel,
            // 最后试的那个没过，选中的组合之前建过、已经放掉了：再建一次
            None => self.check(slots, &chosen)?,
        };
        Ok((chosen, tunnel))
    }
}

/// 重读一遍，返回还没有可用版本的。
fn missing_after(inputs: &Inputs, cache: &Cache) -> anyhow::Result<Vec<String>> {
    Ok(missing(&load_slots(inputs, cache)?))
}

/// 名单都有可用的版本吗：没有的返回它们的 tag。
fn missing(slots: &[Slot]) -> Vec<String> {
    slots
        .iter()
        .filter(|s| !s.current && s.candidate.is_none())
        .map(|s| s.tag.clone())
        .collect()
}

/// 启动前的本地准备（docs/design/rule-set.md 7.5）：不联网。把候选和其余名单整份检查，通过的换上，
/// 返回用换上的这一组名单建好的运行时对象：检查用的就是启动用的，只建这一次，之后名单文件再变也不影响它。
/// 有名单还没下载就报错。整段持缓存目录的锁（`current` 只有这里会改）。
///
/// `cancel` 触发后返回错误、不再改缓存：开始时、等锁时、提交前都看。等锁的过程中这一轮启动已经被停止的，
/// 不能再按它的配置换上或丢掉候选。提交（写一组清单）是一个整体，开始了就做完，不回滚。
/// `carry` 同 [`build_with`]。
pub(crate) fn prepare_local(
    inputs: &Inputs,
    dialer: &Dialer,
    hosted: bool,
    cancel: &tokio_util::sync::CancellationToken,
    carry: Option<&Carry>,
) -> anyhow::Result<Tunnel> {
    let live = || {
        if cancel.is_cancelled() {
            bail!(CANCELLED);
        }
        Ok(())
    };
    live()?;
    // 没有要换的候选：照常建，建完再看一次取消（建要几十毫秒）
    let build = || {
        let tunnel = build_with(inputs, dialer, hosted, &Overrides::new(), carry)?;
        live()?;
        Ok(tunnel)
    };
    if remotes(&inputs.config).is_empty() {
        return build();
    }
    let files = source(inputs)?;
    let cache = Cache::open(&files.cache)?;
    let _lock = cache::lock(&lock_path(files), cancel)?;
    let mut slots = load_slots(inputs, &cache)?;
    let lacking = missing(&slots);
    if !lacking.is_empty() {
        bail!(
            "规则集 {} 还没下载（在 App 的「规则集」里更新）",
            lacking.join("、")
        );
    }
    let checker = Checker {
        inputs,
        dialer,
        hosted,
        carry,
    };
    let required: Vec<usize> = (0..slots.len()).filter(|&i| !slots[i].current).collect();
    let with_candidate: Vec<usize> = (0..slots.len())
        .filter(|&i| slots[i].candidate.is_some())
        .collect();
    if with_candidate.is_empty() {
        return build();
    }
    let (chosen, tunnel) = match checker.decide(&slots, false) {
        Ok(decided) => decided,
        Err(e) => {
            live()?;
            // 没有能启动的组合：丢掉必需的那些候选（下次重新下载，上游可能已经改好），其余的留着
            for &i in &required {
                slots[i].manifest.candidate = None;
                if let Err(e) = cache.commit(&slots[i].manifest) {
                    tracing::warn!("规则集 {}：更新缓存的清单失败: {e:#}", slots[i].tag);
                }
            }
            return Err(e.context("远程规则集合起来检查不过"));
        }
    };
    live()?;
    // 全部决定了才提交：先把清单都写好，全部成功再删旧正文；换上的有一份写不进去就恢复已经写好的、报错
    let mut written: Vec<(usize, cache::Manifest)> = Vec::new();
    for &i in &with_candidate {
        let promote = chosen.contains(&i);
        let before = slots[i].manifest.clone();
        let s = &mut slots[i];
        if promote {
            if s.current {
                tracing::info!("规则集 {}：换成下载的新版本", s.tag);
            }
            s.manifest.current = s.manifest.candidate.take();
        } else {
            s.manifest.candidate = None;
        }
        match cache.write_manifest(&s.manifest) {
            Ok(()) => written.push((i, before)),
            Err(e) if promote => {
                for (_, old) in &written {
                    if let Err(e) = cache.write_manifest(old) {
                        tracing::error!("规则集 {}：恢复缓存的清单失败: {e:#}", old.tag);
                    }
                }
                return Err(e.context(format!("规则集 {}：换上新版本", s.tag)));
            }
            Err(e) => tracing::warn!("规则集 {}：更新缓存的清单失败: {e:#}", s.tag),
        }
    }
    for (i, _) in &written {
        cache.collect(&slots[*i].manifest);
    }
    Ok(tunnel)
}

impl Inputs {
    /// 下载还没有可用版本的远程规则集，启动、重载之前用：准备本身不联网。有一份没下载成功就报错。
    /// 必须在 tokio 运行时里调用。
    pub async fn download_missing(
        &self,
        cancel: tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<()> {
        self.download_with(&bootstrap_dialer(&self.config), cancel, false)
            .await
    }

    /// 同 [`download_missing`](Self::download_missing)，用 `dialer` 建连接：重载时是正在运行的实例的。
    pub(crate) async fn download_missing_via(
        &self,
        dialer: &Dialer,
        cancel: tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<()> {
        self.download_with(dialer, cancel, true).await
    }

    async fn download_with(
        &self,
        dialer: &Dialer,
        cancel: tokio_util::sync::CancellationToken,
        live: bool,
    ) -> anyhow::Result<()> {
        let request = UpdateRequest {
            tags: None,
            all: false,
            hosted: false,
            // 随后的准备就要检查
            verify: false,
            cancel,
        };
        let report = update_with(self, dialer, request, &Net, live).await?;
        if report.ready {
            return Ok(());
        }
        let failed: Vec<String> = report
            .items
            .iter()
            .filter_map(|i| i.error.as_ref().map(|e| format!("规则集 {}：{e}", i.tag)))
            .chain(report.check_error)
            .collect();
        bail!("远程规则集没准备好：{}", failed.join("；"));
    }

    /// 更新远程规则集（docs/design/rule-set.md 7.5）：不需要实例、不开隧道也行，下载的只写成候选版本，
    /// 下次启动的本地准备再换上。必须在 tokio 运行时里调用。
    pub async fn update_resources(
        &self,
        request: UpdateRequest<'_>,
    ) -> anyhow::Result<UpdateReport> {
        update(self, request).await
    }

    /// 远程规则集的状态（磁盘上的版本），不联网。
    pub fn resource_status(&self) -> anyhow::Result<Vec<SetStatus>> {
        status(self)
    }
}

/// 更新的结果（docs/design/rule-set.md 7.5）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct UpdateReport {
    pub items: Vec<ItemResult>,
    /// 下次启动的本地准备会成功：每份都有可用的版本，整份检查通过（没要求检查时只看前一条）。
    pub ready: bool,
    /// 还没有可用版本的。
    pub missing: Vec<String>,
    /// 整份检查不过的原因。
    pub check_error: Option<String>,
    /// 下载了、但下次启动不会换上的新版本（和其余名单合起来检查不过），启动时丢掉，照旧用当前版本。
    pub rejected: Vec<String>,
}

/// 更新哪些。
pub struct UpdateRequest<'a> {
    /// 只更新这些 tag，None 是全部。
    pub tags: Option<&'a [String]>,
    /// false：只下没有可用版本的；true：全部（有版本的带 If-None-Match）。
    pub all: bool,
    /// 和随后的启动一样（检查走同一条 build）。
    pub hosted: bool,
    /// 下载完再整份检查一遍下次启动能不能成功（`check_error`、`rejected`）。紧接着就启动的不用：启动的本地准备
    /// 本来就要检查，这里再建一遍只是白费。
    pub verify: bool,
    pub cancel: tokio_util::sync::CancellationToken,
}

/// 取消了的更新：没有复核，`missing` 是开始下载前的那一份。
fn cancelled(items: Vec<ItemResult>, missing: Vec<String>) -> UpdateReport {
    UpdateReport {
        items,
        ready: false,
        missing,
        check_error: Some(CANCELLED.into()),
        rejected: Vec::new(),
    }
}

/// 更新（docs/design/rule-set.md 7.5）：不需要实例，联网下载选中的名单，只写成候选；
/// 最后做一次只读的整份检查，告诉调用方下次启动能不能用。
async fn update(inputs: &Inputs, req: UpdateRequest<'_>) -> anyhow::Result<UpdateReport> {
    update_with(inputs, &bootstrap_dialer(&inputs.config), req, &Net, false).await
}

/// 实例还没启动时下载用的 [`Dialer`]。Linux 上有 tproxy 入站（或者 TUN 的自动路由）时打上内核自己 socket
/// 的标记：用户给 tproxy 写的防火墙规则一直在，不打标记的连接会被接管进还没有的监听，下载失败、实例启动不了
/// （docs/design/tproxy.md 3.1）。
fn bootstrap_dialer(config: &Config) -> Dialer {
    #[cfg(target_os = "linux")]
    if config
        .inbounds
        .iter()
        .any(crate::config::InboundConfig::protects_sockets)
    {
        return Dialer::new(std::sync::Arc::new(crate::platform::Marker));
    }
    let _ = config;
    Dialer::default()
}

/// `live`：有实例正在运行。它的 WireGuard 正用着同一把私钥、同一个端口，下载用的临时对象不能再起一个。
async fn update_with(
    inputs: &Inputs,
    dialer: &Dialer,
    req: UpdateRequest<'_>,
    fetcher: &dyn Fetcher,
    live: bool,
) -> anyhow::Result<UpdateReport> {
    if remotes(&inputs.config).is_empty() {
        return Ok(UpdateReport {
            items: Vec::new(),
            ready: true,
            missing: Vec::new(),
            check_error: None,
            rejected: Vec::new(),
        });
    }
    let files = source(inputs)?;
    let lock = lock_path(files);
    let cache = Cache::open(&files.cache)?;
    let slots = load_slots(inputs, &cache)?;
    let wanted = |s: &Slot| {
        req.tags.is_none_or(|t| t.contains(&s.tag))
            && (req.all || (!s.current && s.candidate.is_none()))
    };
    let targets: Vec<String> = slots
        .iter()
        .filter(|s| wanted(s))
        .map(|s| s.tag.clone())
        .collect();
    if let Some(tags) = req.tags
        && let Some(unknown) = tags.iter().find(|t| !slots.iter().any(|s| &&s.tag == t))
    {
        bail!("没有远程规则集 `{unknown}`");
    }
    // 取消时报这一份：已取消就不重读、不复核，但"还缺哪些"不能说成空的
    let missing_before = missing(&slots);
    if req.cancel.is_cancelled() {
        return Ok(cancelled(
            targets.into_iter().map(ItemResult::cancelled).collect(),
            missing_before,
        ));
    }
    let mut items = Vec::new();
    if !targets.is_empty() {
        // 临时运行时对象只用来下载：没有可用当前版本的当作待下载。建不起来（要更新的那份旧版本在新配置下
        // 检查不过）就把这次要更新的也当作待下载再建一次；先按原样建，免得去掉能用的名单后形成拨号环
        let pending = |with_targets: bool| -> Overrides {
            slots
                .iter()
                .filter(|s| !s.current || (with_targets && targets.contains(&s.tag)))
                .map(|s| (s.tag.clone(), Override::Pending))
                .collect()
        };
        let build = |overrides: &Overrides| build_with(inputs, dialer, req.hosted, overrides, None);
        let temp = build(&pending(false))
            .or_else(|_| build(&pending(true)))
            .context("准备下载远程规则集")?;
        if live {
            temp.stop_endpoints();
        }
        // 同时在内存里的正文合计不超过名单原文的合计上限
        let budget = BodyBudget::new(TOTAL_SOURCE_LIMIT);
        let (temp, cancel) = (&temp, &req.cancel);
        let ctx = FetchCtx {
            dns: temp.dns(),
            cache: &cache,
            lock: &lock,
            fetcher,
            budget: &budget,
            cancel,
        };
        let ctx = &ctx;
        let mut jobs: Vec<Pin<Box<dyn Future<Output = ItemResult> + Send + '_>>> = Vec::new();
        for set in temp.remote_sets() {
            if !targets.contains(&set.tag) {
                continue;
            }
            jobs.push(Box::pin(fetch_one(set, ctx, true)));
        }
        // 每份单独出结果：一份失败不影响其他份
        items = stream::iter(jobs)
            .buffer_unordered(PREPARE_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
        // 连接还要告诉对方关闭：等它们做完
        temp.shutdown().await;
        for item in &items {
            match &item.error {
                None => {}
                Some(e) => tracing::warn!("规则集 {}：下载失败: {e}", item.tag),
            }
        }
    }
    // 只读的整份检查：下次启动的本地准备会不会成功。取消了就不查、不重读（尽快返回）
    if req.cancel.is_cancelled() {
        return Ok(cancelled(items, missing_before));
    }
    let slots = load_slots(inputs, &cache)?;
    let missing = missing(&slots);
    let (check_error, rejected) = if missing.is_empty() && req.verify {
        let checker = Checker {
            inputs,
            dialer,
            hosted: req.hosted,
            carry: None,
        };
        // 只读的检查：建出来的运行时对象马上放掉
        match checker.decide(&slots, true).map(|(chosen, _)| chosen) {
            Ok(chosen) => {
                let rejected = (0..slots.len())
                    .filter(|i| slots[*i].candidate.is_some() && !chosen.contains(i))
                    .map(|i| slots[i].tag.clone())
                    .collect();
                (None, rejected)
            }
            Err(e) => {
                // 没有能启动的组合：同启动时一样，丢掉没有当前版本的那些候选，下次更新重新下载（上游可能已经改好）
                // 先在锁内重读、再查一遍：等锁期间别的进程可能已经把组合修好了，那就不删
                if let Ok(_lock) = cache::lock_async(&lock, &req.cancel).await
                    && let Ok(slots) = load_slots(inputs, &cache)
                    && checker.decide(&slots, true).is_err()
                {
                    for s in slots.iter().filter(|s| !s.current && s.candidate.is_some()) {
                        let url = &s.manifest.url;
                        if let Ok(mut m) = cache.manifest(&s.tag, url)
                            && m.candidate.as_ref().map(|v| &v.sha256)
                                == s.manifest.candidate.as_ref().map(|v| &v.sha256)
                        {
                            m.candidate = None;
                            if let Err(e) = cache.commit(&m) {
                                tracing::warn!("规则集 {}：更新缓存的清单失败: {e:#}", s.tag);
                            }
                        }
                    }
                }
                (Some(format!("{e:#}")), Vec::new())
            }
        }
    } else {
        (None, Vec::new())
    };
    let missing = if check_error.is_some() && !req.cancel.is_cancelled() {
        // 丢掉的那些又缺了
        missing_after(inputs, &cache).unwrap_or(missing)
    } else {
        missing
    };
    Ok(UpdateReport {
        items,
        ready: missing.is_empty() && check_error.is_none(),
        missing,
        check_error,
        rejected,
    })
}

/// 一个版本的状态。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct VersionStatus {
    pub size: u64,
    pub fetched_at: u64,
    pub validated_at: u64,
}

/// 一份远程名单的状态（磁盘上的，不是隧道正在用的）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct SetStatus {
    pub tag: String,
    /// 去掉查询串。
    pub url: String,
    /// 秒。
    pub interval: u64,
    pub detour: Option<String>,
    pub current: Option<VersionStatus>,
    pub candidate: Option<VersionStatus>,
    pub checked_at: Option<u64>,
    pub error: Option<String>,
    /// 预计下次检查（Unix 秒）：隧道没开时没人刷新，失败后还有退避。
    pub due: Option<u64>,
}

/// 所有远程名单的状态：不联网、不建运行时对象。
fn status(inputs: &Inputs) -> anyhow::Result<Vec<SetStatus>> {
    let remotes = remotes(&inputs.config);
    if remotes.is_empty() {
        return Ok(Vec::new());
    }
    let cache = Cache::open(&source(inputs)?.cache)?;
    remotes
        .into_iter()
        .map(|(c, url)| {
            let parsed = RemoteUrl::parse(url).with_context(|| format!("规则集 {}：url", c.tag))?;
            let interval = check_interval(c.interval)?;
            let m = cache.manifest(&c.tag, url)?;
            let version = |v: &Option<Version>| {
                v.as_ref().and_then(|v| {
                    cache
                        .size(v)
                        .filter(|_| cache.intact(v, SOURCE_LIMIT))
                        .map(|size| VersionStatus {
                            size,
                            fetched_at: v.fetched_at,
                            validated_at: v.validated_at,
                        })
                })
            };
            let current = version(&m.current);
            let candidate = version(&m.candidate);
            let due = candidate
                .as_ref()
                .or(current.as_ref())
                .map(|v| v.validated_at.saturating_add(interval.as_secs()));
            Ok(SetStatus {
                tag: c.tag.clone(),
                url: parsed.display(),
                interval: interval.as_secs(),
                detour: c.detour.clone(),
                current,
                candidate,
                checked_at: m.checked_at,
                error: m.error,
                due,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
