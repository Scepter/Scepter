//! 远程规则集（docs/design/rule-set.md 7.4、7.5）：URL、下载、更新、启动前的准备、运行中的刷新。
//!
//! - 更新（[`update`]）：App、CLI 在启动前联网下载，只写成候选版本，不需要实例。
//! - 准备（[`prepare_local`]）：启动前，不联网。把候选和其余名单整份检查，通过的提升为当前版本；
//!   有名单一个可用的版本都没有就报错（要先更新）。
//! - `build`：只读缓存里的当前版本（见 `ruleset::load_remote`）。
//! - 刷新（[`refresh`]）：运行中按间隔下载，只写候选版本，下次启动时的准备再检查、提升。
//!
//! App 和扩展会同时用同一个缓存目录，写缓存都在跨进程的锁里（[`cache::lock`]）。

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use futures_util::{StreamExt, stream};
use tokio::time::Instant;

use super::cache::{self, Cache, Version};
use super::http::{self, BodyBudget, Response};
use crate::build::build_with;
use crate::config::{Config, RuleSetConfig};
use crate::dial::Dialer;
use crate::dns::Dns;
use crate::outbound::Outbound;
use crate::ruleset::{Override, Overrides, RuleSet, SOURCE_LIMIT, TOTAL_SOURCE_LIMIT};
use crate::session::{Address, Dial};
use crate::storage::fs::CANCELLED;
use crate::storage::{FileSource, Inputs};
use crate::transport::tls;
use crate::tunnel::Tunnel;

/// 没写 `interval` 时多久刷新一次。
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// `interval` 最少多少。
const MIN_INTERVAL: Duration = Duration::from_secs(3600);
/// 一次下载从拨号到读完最多多久。
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
/// 准备时同时下载几份。
const PREPARE_CONCURRENCY: usize = 6;
/// 刷新失败后的退避：从 1 分钟开始翻倍，最多 1 小时（也不超过 interval）。
const BACKOFF_START: Duration = Duration::from_secs(60);
const BACKOFF_MAX: Duration = Duration::from_secs(3600);

pub fn check_interval(interval: Option<Duration>) -> anyhow::Result<Duration> {
    let interval = interval.unwrap_or(DEFAULT_INTERVAL);
    if interval < MIN_INTERVAL {
        bail!("最少 1h");
    }
    Ok(interval)
}

/// 检查过的 `https://` 地址。
#[derive(Clone, Debug)]
pub struct RemoteUrl {
    host: String,
    port: u16,
    /// 路径和查询串，至少是 `/`。
    path: String,
}

impl RemoteUrl {
    pub fn parse(url: &str) -> anyhow::Result<Self> {
        let Some(rest) = url.strip_prefix("https://") else {
            bail!("只支持 https://");
        };
        if url.bytes().any(|b| b <= b' ' || b == 0x7f) {
            bail!("不能有空白和控制字符");
        }
        if url.contains('#') {
            bail!("不能有 #片段");
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, path) = rest.split_at(end);
        if authority.contains('@') {
            bail!("不能写用户名密码");
        }
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let Some((ip, after)) = v6.split_once(']') else {
                bail!("IPv6 地址少了 ]");
            };
            ip.parse::<std::net::Ipv6Addr>()
                .map_err(|_| anyhow::anyhow!("IPv6 地址写法不对"))?;
            (ip.to_string(), after)
        } else {
            match authority.find(':') {
                Some(i) => (authority[..i].to_string(), &authority[i..]),
                None => (authority.to_string(), ""),
            }
        };
        let port = match port {
            "" => 443,
            p => p
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p != 0)
                .ok_or_else(|| anyhow::anyhow!("端口写法不对"))?,
        };
        if host.is_empty() {
            bail!("没有主机名");
        }
        if !host.contains(':') {
            tls::check_server_name(&host).context("主机名")?;
        }
        let path = if path.is_empty() {
            "/".to_string()
        } else if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_string()
        };
        Ok(RemoteUrl { host, port, path })
    }

    /// `Host` 头：IPv6 加方括号，非默认端口带上。
    fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    /// 日志、报错里用：去掉查询串（里面可能有 token）。
    pub fn display(&self) -> String {
        let path = self.path.split('?').next().unwrap_or("/");
        format!("https://{}{path}", self.host_header())
    }
}

/// `build` 时绑定好的一份远程名单：刷新直接用它的出站。
pub struct RemoteSet {
    pub tag: String,
    /// 配置里原样的 URL（缓存的键用它）。
    pub raw: String,
    pub url: RemoteUrl,
    pub interval: Duration,
    /// `detour`，没写时是直连模式的目标。
    pub outbound: Outbound,
}

impl RemoteSet {
    pub fn new(c: &RuleSetConfig, url: &str, outbound: Outbound) -> anyhow::Result<Self> {
        Ok(RemoteSet {
            tag: c.tag.clone(),
            raw: url.to_string(),
            url: RemoteUrl::parse(url)?,
            interval: check_interval(c.interval)?,
            outbound,
        })
    }
}

/// 运行时对象里的远程名单：绑定、缓存目录和跨进程锁文件。
pub struct Remotes {
    pub sets: Vec<RemoteSet>,
    pub cache_dir: PathBuf,
    pub lock: PathBuf,
}

/// 下载一次：经出站拨到 URL 的主机（域名交给出站），TLS，GET。正文从 `budget` 里扣。
async fn download(
    set: &RemoteSet,
    dns: &Dns,
    etag: Option<&str>,
    budget: &BodyBudget,
) -> anyhow::Result<Response> {
    let attempt = async {
        let picked = set.outbound.pick()?;
        let dst = Address::from_host(&set.url.host, set.url.port);
        // 内核自己拨号：没有入站，也没有路由时的解析结果
        let dial = Dial {
            dst: &dst,
            inbound: None,
            resolved: None,
        };
        let stream = picked
            .connect(dial, dns)
            .await
            .with_context(|| format!("经 {} 连接", picked.node.tag))?;
        let mut stream = tls::connect_https(stream, &set.url.host)
            .await
            .context("TLS")?;
        let host = set.url.host_header();
        let req = http::Request {
            host: &host,
            path: &set.url.path,
            if_none_match: etag,
        };
        http::get(&mut stream, &req, SOURCE_LIMIT, budget)
            .await
            .context("HTTP")
    };
    tokio::time::timeout(DOWNLOAD_TIMEOUT, attempt)
        .await
        .map_err(|_| anyhow::anyhow!("超时（{} 秒）", DOWNLOAD_TIMEOUT.as_secs()))?
}

/// 怎么下载：正式是 [`Net`]（经出站、TLS、GET），测试里换成假的。
pub(crate) trait Fetcher: Sync {
    fn fetch<'a>(
        &'a self,
        set: &'a RemoteSet,
        dns: &'a Dns,
        etag: Option<&'a str>,
        budget: &'a BodyBudget,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>>;
}

/// 真的下载。
pub(crate) struct Net;

impl Fetcher for Net {
    fn fetch<'a>(
        &'a self,
        set: &'a RemoteSet,
        dns: &'a Dns,
        etag: Option<&'a str>,
        budget: &'a BodyBudget,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>> {
        Box::pin(download(set, dns, etag, budget))
    }
}

/// 下载下来、检查过的正文。
struct Fetched {
    text: String,
    etag: Option<String>,
    /// 永远不会命中、加载时会跳过的条目数（[`RuleSet::check`]）。
    skipped: usize,
}

/// 正文要是 UTF-8、能按名单格式整份解析（只检查，不建索引）。返回正文和跳过的条目数。
fn check_body(body: Vec<u8>) -> anyhow::Result<(String, usize)> {
    let text = String::from_utf8(body).context("不是 UTF-8")?;
    let skipped = RuleSet::check(&text)?;
    Ok((text, skipped))
}

/// 缓存目录的跨进程锁文件（docs/design/rule-set.md 7.5）：放在资源目录里，不会被系统清理。
pub fn lock_path(files: &FileSource) -> PathBuf {
    files.resources.join(".scepter-cache.lock")
}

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
        build_with(self.inputs, self.dialer, self.hosted, &overrides)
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
pub(crate) fn prepare_local(
    inputs: &Inputs,
    dialer: &Dialer,
    hosted: bool,
    cancel: &tokio_util::sync::CancellationToken,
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
        let tunnel = build_with(inputs, dialer, hosted, &Overrides::new())?;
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

/// 一份名单这次下载的结果。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ItemResult {
    pub tag: String,
    pub ok: bool,
    /// 有了新的候选版本。
    pub changed: bool,
    pub error: Option<String>,
}

impl ItemResult {
    fn cancelled(tag: String) -> Self {
        ItemResult {
            tag,
            ok: false,
            changed: false,
            error: Some(CANCELLED.into()),
        }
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

/// 下载一份时用的：DNS、缓存、跨进程锁文件、怎么下载、正文额度、取消。
struct FetchCtx<'a> {
    dns: &'a Dns,
    cache: &'a Cache,
    lock: &'a std::path::Path,
    fetcher: &'a dyn Fetcher,
    budget: &'a BodyBudget,
    cancel: &'a tokio_util::sync::CancellationToken,
}

/// 下载一份、在锁内合并进清单（更新、刷新共用）。`conditional`：有可用的最新版本时带它的 ETag。
/// 下载前记下基准（当时最新的版本的摘要）；下完加锁重读：最新的版本变了就作废这次结果，也不记失败。
/// 读写缓存、检查原文这些同步的工作都在阻塞线程上做（[`blocking`]）。
async fn fetch_one(set: &RemoteSet, ctx: &FetchCtx<'_>, conditional: bool) -> ItemResult {
    let FetchCtx {
        dns,
        cache,
        lock,
        fetcher,
        budget,
        cancel,
    } = *ctx;
    let latest = {
        let (cache, tag, raw) = (cache.clone(), set.tag.clone(), set.raw.clone());
        blocking(move || {
            let m = cache.manifest(&tag, &raw)?;
            Ok(latest(&cache, &m).cloned())
        })
        .await
    };
    let latest = match latest {
        Ok(v) => v,
        Err(e) => {
            return ItemResult {
                tag: set.tag.clone(),
                ok: false,
                changed: false,
                error: Some(format!("{e:#}")),
            };
        }
    };
    let base = latest.as_ref().map(|v| v.sha256.clone());
    let etag = latest.filter(|_| conditional).and_then(|v| v.etag);
    // 下载、检查都在锁外
    // 正文从共用的额度里扣了多少：这一份用完（写进缓存或者丢掉）就还
    let mut taken = 0;
    let downloaded: anyhow::Result<Option<Fetched>> = async {
        match fetcher.fetch(set, dns, etag.as_deref(), budget).await? {
            Response::NotModified => Ok(None),
            Response::Ok { body, etag } => {
                taken = body.len();
                let (text, skipped) = blocking(move || check_body(body)).await?;
                Ok(Some(Fetched {
                    text,
                    etag,
                    skipped,
                }))
            }
        }
    }
    .await;
    let item = merge(set, cache, lock, base, downloaded, cancel).await;
    budget.release(taken);
    item
}

/// 最新的可用版本：正文还对得上的候选，没有就是正文还对得上的当前版本。
fn latest<'m>(cache: &Cache, m: &'m cache::Manifest) -> Option<&'m Version> {
    m.candidate
        .as_ref()
        .filter(|v| cache.intact(v, SOURCE_LIMIT))
        .or_else(|| m.current.as_ref().filter(|v| cache.intact(v, SOURCE_LIMIT)))
}

/// 在阻塞线程上跑一段同步的工作：读写缓存（整份核对正文、写正文和清单、fsync）、检查下载的原文。
/// 不占着运行时的工作线程：iOS 的扩展只有两个，刷新一份几 MiB 的名单这些加起来几十毫秒，
/// 在工作线程上跑的话，期间排在这个线程上的转发、DNS 应答都要等。
async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    match tokio::task::spawn_blocking(work).await {
        Ok(result) => result,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => Err(anyhow::anyhow!("后台任务没有完成: {e}")),
    }
}

/// 在锁内把一次下载的结果合并进清单（[`fetch_one`] 的后半）。锁跟着阻塞线程上的那段工作，做完才放：
/// 调用方这时被取消（停止实例、取消更新），已经开始的合并照样做完。
async fn merge(
    set: &RemoteSet,
    cache: &Cache,
    lock: &std::path::Path,
    base: Option<String>,
    downloaded: anyhow::Result<Option<Fetched>>,
    cancel: &tokio_util::sync::CancellationToken,
) -> ItemResult {
    let failed = |e: anyhow::Error| ItemResult {
        tag: set.tag.clone(),
        ok: false,
        changed: false,
        error: Some(format!("{e:#}")),
    };
    let lock = match cache::lock_async(lock, cancel).await {
        Ok(lock) => lock,
        Err(e) => return failed(e),
    };
    let (cache, tag, raw) = (cache.clone(), set.tag.clone(), set.raw.clone());
    blocking(move || {
        let _lock = lock;
        merge_locked(&cache, &tag, &raw, base, downloaded)
    })
    .await
    .unwrap_or_else(failed)
}

fn merge_locked(
    cache: &Cache,
    tag: &str,
    raw: &str,
    base: Option<String>,
    downloaded: anyhow::Result<Option<Fetched>>,
) -> anyhow::Result<ItemResult> {
    let result = |ok, changed, error: Option<String>| ItemResult {
        tag: tag.to_string(),
        ok,
        changed,
        error,
    };
    let mut m = cache.manifest(tag, raw)?;
    let now_latest = latest(cache, &m).map(|v| v.sha256.clone());
    // 基准的正文还在不在（候选或当前版本里有一份对得上）
    let base_present = base.as_ref().is_some_and(|b| {
        [&m.candidate, &m.current]
            .into_iter()
            .flatten()
            .any(|v| &v.sha256 == b && cache.intact(v, SOURCE_LIMIT))
    });
    match (&base, &now_latest) {
        (Some(_), _) if !base_present => {
            // 基准的正文这期间没了（被清掉了）：不是别人发布了新版本。200 照常写；304 续期不了，要重新下载
            if matches!(downloaded, Ok(None)) {
                bail!("缓存的正文没了，要重新下载");
            }
        }
        _ if now_latest != base => {
            // 别的进程这期间发布了新版本：这次的结果作废，也不记失败
            return Ok(result(true, false, None));
        }
        _ => {}
    }
    let now = cache::now();
    m.checked_at = Some(now);
    let item = match &downloaded {
        Err(e) => {
            m.error = Some(format!("{e:#}"));
            result(false, false, m.error.clone())
        }
        Ok(None) => {
            m.error = None;
            // 304：续期最新的那一份
            let v = match m
                .candidate
                .as_mut()
                .filter(|v| Some(&v.sha256) == base.as_ref())
            {
                Some(v) => Some(v),
                None => m
                    .current
                    .as_mut()
                    .filter(|v| Some(&v.sha256) == base.as_ref()),
            };
            if let Some(v) = v {
                v.validated_at = now;
            }
            result(true, false, None)
        }
        Ok(Some(Fetched {
            text,
            etag,
            skipped,
        })) => {
            m.error = None;
            // 同样的内容、正文完整时不重写，丢了就补上
            let written = cache.write_body(tag, raw, text.as_bytes())?;
            let stamp = |v: &mut Version| {
                v.etag = etag.clone();
                v.validated_at = now;
            };
            let changed = if m
                .current
                .as_ref()
                .is_some_and(|v| v.sha256 == written.sha256)
            {
                // 和当前版本一样：不要候选了
                m.candidate = None;
                stamp(m.current.as_mut().expect("刚判断过"));
                false
            } else if let Some(v) = m.candidate.as_mut().filter(|v| v.sha256 == written.sha256) {
                stamp(v);
                false
            } else {
                let mut v = written;
                v.fetched_at = now;
                stamp(&mut v);
                m.candidate = Some(v);
                let note = match skipped {
                    0 => String::new(),
                    n => format!("，{n} 个永远不会命中的条目加载时跳过"),
                };
                tracing::info!(
                    "规则集 {tag}：已下载新版本（{} 字节{note}），下次启动生效",
                    text.len()
                );
                true
            };
            result(true, changed, None)
        }
    };
    cache.commit(&m)?;
    Ok(item)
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
pub async fn update(inputs: &Inputs, req: UpdateRequest<'_>) -> anyhow::Result<UpdateReport> {
    update_with(inputs, &bootstrap_dialer(&inputs.config), req, &Net).await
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

async fn update_with(
    inputs: &Inputs,
    dialer: &Dialer,
    req: UpdateRequest<'_>,
    fetcher: &dyn Fetcher,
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
        let build = |overrides: &Overrides| build_with(inputs, dialer, req.hosted, overrides);
        let temp = build(&pending(false))
            .or_else(|_| build(&pending(true)))
            .context("准备下载远程规则集")?;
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
            jobs.push(Box::pin(async move {
                let job = fetch_one(set, ctx, true);
                tokio::select! {
                    item = job => item,
                    _ = cancel.cancelled() => ItemResult::cancelled(set.tag.clone()),
                }
            }));
        }
        // 每份单独出结果：一份失败不影响其他份
        items = stream::iter(jobs)
            .buffer_unordered(PREPARE_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;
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
pub fn status(inputs: &Inputs) -> anyhow::Result<Vec<SetStatus>> {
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

/// 运行中的刷新：一个串行任务，到点下载，只写候选版本（下次启动时本地准备再检查、提升）。
/// 失败退避；换网（`Tunnel::reset`）时退避中的立即重试。
pub async fn refresh(tunnel: Arc<Tunnel>) {
    let Some(remotes) = tunnel.remotes() else {
        return;
    };
    let mut resets = tunnel.shared().reset_receiver();
    let start = Instant::now();
    let now = cache::now();
    // 每份名单：下次什么时候、连续失败几次。第一次的等待限制在 0..=interval：
    // 系统时间被调过时，清单里的时间可能在将来
    let mut plan: Vec<(Instant, u32)> = remotes
        .sets
        .iter()
        .map(|set| {
            let due = Cache::open(&remotes.cache_dir)
                .and_then(|c| c.manifest(&set.tag, &set.raw))
                .ok()
                .and_then(|m| m.candidate.or(m.current))
                .map(|v| v.validated_at.saturating_add(set.interval.as_secs()))
                .unwrap_or(now);
            let wait = Duration::from_secs(due.saturating_sub(now)).min(set.interval);
            (start.checked_add(wait).unwrap_or(start), 0)
        })
        .collect();
    let never = tokio_util::sync::CancellationToken::new();
    loop {
        let (i, at) = plan
            .iter()
            .enumerate()
            .min_by_key(|(_, (at, _))| *at)
            .map(|(i, (at, _))| (i, *at))
            .expect("至少一份");
        tokio::select! {
            _ = tokio::time::sleep_until(at) => {}
            changed = resets.changed() => {
                if changed.is_err() {
                    return;
                }
                // 换网：失败退避中的提前到现在
                let now = Instant::now();
                for p in plan.iter_mut().filter(|p| p.1 > 0) {
                    p.0 = now;
                }
                continue;
            }
        }
        let set = &remotes.sets[i];
        // 每次重新打开：缓存目录可能被系统清掉了（iOS 的 Caches），打开时重建
        let item = match Cache::open(&remotes.cache_dir) {
            Ok(cache) => {
                let budget = BodyBudget::new(SOURCE_LIMIT);
                {
                    let ctx = FetchCtx {
                        dns: tunnel.dns(),
                        cache: &cache,
                        lock: &remotes.lock,
                        fetcher: &Net,
                        budget: &budget,
                        cancel: &never,
                    };
                    fetch_one(set, &ctx, true).await
                }
            }
            Err(e) => ItemResult {
                tag: set.tag.clone(),
                ok: false,
                changed: false,
                error: Some(format!("{e:#}")),
            },
        };
        let now = Instant::now();
        match item.error {
            None => plan[i] = (now.checked_add(set.interval).unwrap_or(now), 0),
            Some(e) => {
                let failures = plan[i].1 + 1;
                let wait = backoff(failures, set.interval);
                tracing::warn!(
                    "规则集 {}：刷新失败，{} 秒后重试: {e}",
                    set.tag,
                    wait.as_secs()
                );
                plan[i] = (now.checked_add(wait).unwrap_or(now), failures);
            }
        }
    }
}

/// 第 `failures` 次失败后等多久：1 分钟起翻倍，±10% 抖动，不超过 1 小时和 `interval`。
fn backoff(failures: u32, interval: Duration) -> Duration {
    let cap = BACKOFF_MAX.min(interval);
    let base = BACKOFF_START
        .saturating_mul(1u32 << failures.saturating_sub(1).min(16))
        .min(cap);
    let mut r = [0u8; 2];
    let _ = getrandom::fill(&mut r);
    // [-10%, +10%]
    let permille = i64::from(u16::from_le_bytes(r) % 201) - 100;
    let ms = base.as_millis() as i64;
    Duration::from_millis((ms + ms * permille / 1000).max(1000) as u64).min(cap)
}

#[cfg(test)]
mod tests;
