//! 远程规则集（docs/design/rule-set.md 7.4、7.5）：URL、下载、更新、启动前的准备、运行中的刷新。
//!
//! - 更新（[`update`]）：App、CLI 在启动前联网下载，只写成候选版本，不需要实例。
//! - 准备（[`prepare_local`]）：启动前，不联网。把候选和其余名单整份检查，通过的提升为当前版本；
//!   有名单一个可用的版本都没有就报错（要先更新）。
//! - `build`：只读缓存里的当前版本（见 `ruleset::load_remote`）。
//! - 刷新（[`refresh`]）：运行中按间隔下载，只写候选版本，下次启动时的准备再检查、提升。
//!
//! App 和扩展会同时用同一个缓存目录，写缓存都在跨进程的锁里（[`cache::Lock`]）。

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
use crate::config::build::build_with;
use crate::config::{Config, RuleSetConfig};
use crate::control::Selections;
use crate::dial::Dialer;
use crate::dns::Dns;
use crate::outbound::Outbound;
use crate::ruleset::{Override, Overrides, RuleSet, SOURCE_LIMIT, TOTAL_SOURCE_LIMIT};
use crate::session::{Address, Dial};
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

/// 缓存目录的跨进程锁文件（docs/design/rule-set.md 7.5）：放在资源目录里（不会被系统清理），没有时放缓存目录里。
pub fn lock_path(config: &Config) -> Option<PathBuf> {
    match (&config.resource_dir, &config.cache_dir) {
        (Some(dir), _) => Some(dir.join(".scepter-cache.lock")),
        (None, Some(dir)) => Some(dir.join(".lock")),
        (None, None) => None,
    }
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
fn load_slots(config: &Config, cache: &Cache) -> anyhow::Result<Vec<Slot>> {
    remotes(config)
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
    config: &'a Config,
    dialer: &'a Dialer,
    selections: &'a Selections,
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
        crate::config::build::build_with(
            self.config,
            self.dialer,
            self.selections,
            self.hosted,
            &overrides,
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
fn missing_after(config: &Config, cache: &Cache) -> anyhow::Result<Vec<String>> {
    Ok(missing(&load_slots(config, cache)?))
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
    config: &Config,
    dialer: &Dialer,
    selections: &Selections,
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
        let tunnel = build_with(config, dialer, selections, hosted, &Overrides::new())?;
        live()?;
        Ok(tunnel)
    };
    if remotes(config).is_empty() {
        return build();
    }
    let (Some(dir), Some(lock)) = (config.cache_dir.as_deref(), lock_path(config)) else {
        bail!("配置里有 url 规则集，但宿主没给缓存目录");
    };
    let cache = Cache::open(dir)?;
    let _lock = cache::Lock::acquire(&lock, cancel)?;
    let mut slots = load_slots(config, &cache)?;
    let lacking = missing(&slots);
    if !lacking.is_empty() {
        bail!(
            "规则集 {} 还没下载（在 App 的「规则集」里更新）",
            lacking.join("、")
        );
    }
    let checker = Checker {
        config,
        dialer,
        selections,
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
    pub selections: &'a Selections,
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
    let lock = match cache::Lock::acquire_async(lock, cancel).await {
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

pub(super) const CANCELLED: &str = "已取消";

/// 更新（docs/design/rule-set.md 7.5）：不需要实例，联网下载选中的名单，只写成候选；
/// 最后做一次只读的整份检查，告诉调用方下次启动能不能用。
pub async fn update(config: &Config, req: UpdateRequest<'_>) -> anyhow::Result<UpdateReport> {
    update_with(config, &bootstrap_dialer(config), req, &Net).await
}

/// 实例还没启动时下载用的 [`Dialer`]。Linux 上配置要接管流量（tproxy、TUN 的自动路由）时打上内核自己 socket
/// 的标记：上次 tproxy 被强杀留下的防火墙规则还在时，不打标记的连接会被接管进已经不存在的监听，下载失败、
/// 实例启动不了，也就没机会清掉那些规则（docs/design/tproxy.md 3.4）。上次是 tproxy、这次换成 TUN 也一样。
fn bootstrap_dialer(config: &Config) -> Dialer {
    #[cfg(target_os = "linux")]
    if config
        .inbounds
        .iter()
        .any(crate::instance::protects_sockets)
    {
        return Dialer::new(std::sync::Arc::new(crate::platform::Marker));
    }
    let _ = config;
    Dialer::default()
}

async fn update_with(
    config: &Config,
    dialer: &Dialer,
    req: UpdateRequest<'_>,
    fetcher: &dyn Fetcher,
) -> anyhow::Result<UpdateReport> {
    if remotes(config).is_empty() {
        return Ok(UpdateReport {
            items: Vec::new(),
            ready: true,
            missing: Vec::new(),
            check_error: None,
            rejected: Vec::new(),
        });
    }
    let (Some(dir), Some(lock)) = (config.cache_dir.as_deref(), lock_path(config)) else {
        bail!("配置里有 url 规则集，但宿主没给缓存目录");
    };
    let cache = Cache::open(dir)?;
    let slots = load_slots(config, &cache)?;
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
        let build = |overrides: &Overrides| {
            build_with(config, dialer, req.selections, req.hosted, overrides)
        };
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
    let slots = load_slots(config, &cache)?;
    let missing = missing(&slots);
    let (check_error, rejected) = if missing.is_empty() && req.verify {
        let checker = Checker {
            config,
            dialer,
            selections: req.selections,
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
                if let Ok(_lock) = cache::Lock::acquire_async(&lock, &req.cancel).await
                    && let Ok(slots) = load_slots(config, &cache)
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
        missing_after(config, &cache).unwrap_or(missing)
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
pub fn status(config: &Config) -> anyhow::Result<Vec<SetStatus>> {
    let remotes = remotes(config);
    if remotes.is_empty() {
        return Ok(Vec::new());
    }
    let Some(dir) = config.cache_dir.as_deref() else {
        bail!("配置里有 url 规则集，但宿主没给缓存目录");
    };
    let cache = Cache::open(dir)?;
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
    let mut resets = tunnel.reset_receiver();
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
mod tests {
    use super::*;
    use crate::config::Defaults;
    use std::sync::Mutex;

    const LIST: &str = "rule-set-version: 1\nentries:\n  domain: [+.a.test]\n";
    const LIST2: &str = "rule-set-version: 1\nentries:\n  domain: [+.b.test]\n";
    /// 只有网段：被 DNS 规则引用时 build 报错（"DNS 规则只看域名条目"）
    const ONLY_IP: &str = "rule-set-version: 1\nentries:\n  ip-cidr: 10.0.0.0/8\n";

    fn url(tag: &str) -> String {
        format!("https://lists.test/{tag}.yaml")
    }

    /// `n` 个正则（每个不同）的名单。
    fn regexes(n: usize, salt: &str) -> String {
        let mut text = String::from("rule-set-version: 1\nentries:\n  domain-regex:\n");
        for i in 0..n {
            text.push_str(&format!("    - '^{salt}{i}\\.test$'\n"));
        }
        text
    }

    /// 几份 url 名单（`https://lists.test/<tag>.yaml`），第一份被 DNS 规则引用（命中的问 `hit`，见 [`hits`]）。
    /// 缓存目录、资源目录都在临时目录里。
    fn setup(name: &str, tags: &[&str]) -> (PathBuf, Config) {
        let dir =
            std::env::temp_dir().join(format!("scepter-remote-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sets: Vec<String> = tags
            .iter()
            .map(|t| format!("{{ tag: {t}, url: '{}' }}", url(t)))
            .collect();
        let text = format!(
            "dns:\n  servers: [{{ tag: hit, address: 'udp://127.0.0.1:9' }}, {{ tag: miss, address: 'udp://127.0.0.1:8' }}]\n  rules:\n    - {{ match: {{ rule-set: {} }}, server: hit }}\n  final: miss\n\
             inbounds: []\noutbounds: [{{ tag: direct, type: direct }}]\n\
             rule-sets: [{}]\nroute: {{ rules: [], final: direct }}\n",
            tags[0],
            sets.join(", ")
        );
        let defaults = Defaults::default()
            .with_cache_dir(dir.join("cache"))
            .with_resource_dir(dir.join("res"));
        std::fs::create_dir_all(dir.join("res")).unwrap();
        let config = Config::parse_with(&text, &defaults).unwrap();
        (dir, config)
    }

    type Hook = Box<dyn Fn() + Send + Sync>;

    /// 假的下载：按 tag 给出准备好的应答（每份一次），记下每次带的 ETag；`hook` 在下载"期间"跑（模拟别的进程）。
    struct Fake {
        replies: Mutex<Vec<(&'static str, anyhow::Result<Response>)>>,
        etags: Mutex<Vec<Option<String>>>,
        hook: Option<Hook>,
    }

    impl Fake {
        fn new(replies: Vec<(&'static str, anyhow::Result<Response>)>) -> Self {
            Fake {
                replies: Mutex::new(replies),
                etags: Mutex::new(Vec::new()),
                hook: None,
            }
        }
    }

    impl Fetcher for Fake {
        fn fetch<'a>(
            &'a self,
            set: &'a RemoteSet,
            _: &'a Dns,
            etag: Option<&'a str>,
            _: &'a BodyBudget,
        ) -> Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>> {
            self.etags.lock().unwrap().push(etag.map(Into::into));
            let mut replies = self.replies.lock().unwrap();
            let i = replies
                .iter()
                .position(|(tag, _)| *tag == set.tag)
                .unwrap_or_else(|| panic!("{} 多下载了一次", set.tag));
            let reply = replies.remove(i).1;
            if let Some(hook) = &self.hook {
                hook();
            }
            Box::pin(async move { reply })
        }
    }

    fn ok(text: &str, etag: Option<&str>) -> anyhow::Result<Response> {
        Ok(Response::Ok {
            body: text.as_bytes().to_vec(),
            etag: etag.map(Into::into),
        })
    }

    async fn update(config: &Config, fake: &Fake, all: bool) -> UpdateReport {
        let req = UpdateRequest {
            selections: &Selections::new(),
            tags: None,
            all,
            hosted: false,
            verify: true,
            cancel: Default::default(),
        };
        update_with(config, &Dialer::default(), req, fake)
            .await
            .unwrap()
    }

    /// 启动前的本地准备，返回要启动的那份运行时对象。
    fn start(config: &Config) -> anyhow::Result<Tunnel> {
        prepare_local(
            config,
            &Dialer::default(),
            &Selections::new(),
            false,
            &Default::default(),
        )
    }

    /// 要启动的运行时对象里，第一份名单（DNS 规则引用的那份）有没有 `name`。
    fn hits(tunnel: &Tunnel, name: &str) -> bool {
        let query = crate::dns::Query {
            domain: name,
            inbound: None,
            purpose: crate::dns::Purpose::Route,
            qtype: None,
        };
        tunnel.dns().pick_why(&query).unwrap().0.tag == "hit"
    }

    fn manifest(config: &Config, tag: &str) -> cache::Manifest {
        Cache::open(config.cache_dir.as_deref().unwrap())
            .unwrap()
            .manifest(tag, &url(tag))
            .unwrap()
    }

    fn current_text(config: &Config, tag: &str) -> String {
        let cache = Cache::open(config.cache_dir.as_deref().unwrap()).unwrap();
        let m = manifest(config, tag);
        String::from_utf8(
            cache
                .read(m.current.as_ref().unwrap(), SOURCE_LIMIT)
                .unwrap()
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn download_is_separate_from_start() {
        let (dir, config) = setup("first", &["a"]);
        // 没下载过：启动（本地准备）不联网，直接报错
        let e = format!("{:#}", start(&config).err().unwrap());
        assert!(e.contains("还没下载") && e.contains("a"), "{e}");
        // 下载失败：逐份报，不 ready，清单记下错误
        let r = update(
            &config,
            &Fake::new(vec![("a", Err(anyhow::anyhow!("连不上")))]),
            false,
        )
        .await;
        assert!(
            !r.ready
                && r.missing == ["a"]
                && r.items[0].error.as_deref().unwrap().contains("连不上")
        );
        assert!(manifest(&config, "a").error.unwrap().contains("连不上"));
        // 下载的不是名单
        let r = update(&config, &Fake::new(vec![("a", ok("<html>", None))]), false).await;
        assert!(!r.items[0].ok);
        // 成功：只写成候选，ready；错误清掉
        let r = update(
            &config,
            &Fake::new(vec![("a", ok(LIST, Some("\"v1\"")))]),
            false,
        )
        .await;
        assert!(r.ready && r.items[0].changed, "{r:?}");
        let m = manifest(&config, "a");
        assert!(m.current.is_none() && m.candidate.is_some() && m.error.is_none());
        // 启动时换上
        let tunnel = start(&config).unwrap();
        let m = manifest(&config, "a");
        assert_eq!(m.current.as_ref().unwrap().etag.as_deref(), Some("\"v1\""));
        assert!(m.candidate.is_none());
        assert!(hits(&tunnel, "a.test"));
        // missing 范围：有版本的不再下载
        let r = update(&config, &Fake::new(vec![]), false).await;
        assert!(r.ready && r.items.is_empty());
        // 状态
        let st = status(&config).unwrap();
        assert_eq!(st[0].tag, "a");
        assert_eq!(st[0].url, url("a"));
        assert_eq!(st[0].current.as_ref().unwrap().size, LIST.len() as u64);
        assert!(st[0].candidate.is_none() && st[0].error.is_none() && st[0].due.is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 名单里有永远不会命中的条目（`domain` 写成 URL、IP，`ip-cidr` 整个是 IPv4 映射地址）：下载、启动都照常，
    /// 这些条目跳过，不连累整份名单。
    #[tokio::test]
    async fn unmatchable_entries_do_not_reject_the_list() {
        let (dir, config) = setup("unmatchable", &["a"]);
        let list = "rule-set-version: 1\nentries:\n  domain: [+.a.test, 'a.test:443', '1.1.1.1']\n  ip-cidr: ['::ffff:0:0/96']\n";
        let r = update(&config, &Fake::new(vec![("a", ok(list, None))]), false).await;
        assert!(r.ready && r.items[0].ok && r.items[0].changed, "{r:?}");
        let tunnel = start(&config).unwrap();
        assert!(hits(&tunnel, "x.a.test") && !hits(&tunnel, "b.test"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn candidates_are_checked_before_promotion() {
        let (dir, config) = setup("promote", &["a"]);
        update(&config, &Fake::new(vec![("a", ok(LIST, None))]), false).await;
        start(&config).unwrap();
        // all：304 只更新时间；内容一样不留候选；新内容成为候选（当前版本不变）
        update(
            &config,
            &Fake::new(vec![("a", Ok(Response::NotModified))]),
            true,
        )
        .await;
        update(&config, &Fake::new(vec![("a", ok(LIST, None))]), true).await;
        assert!(manifest(&config, "a").candidate.is_none());
        let r = update(
            &config,
            &Fake::new(vec![("a", ok(LIST2, Some("\"v2\"")))]),
            true,
        )
        .await;
        assert!(r.ready && r.items[0].changed);
        // 有候选时条件请求按候选的 ETag
        let fake = Fake::new(vec![("a", Ok(Response::NotModified))]);
        update(&config, &fake, true).await;
        assert_eq!(fake.etags.lock().unwrap()[0].as_deref(), Some("\"v2\""));
        // 启动：检查通过，换上
        let tunnel = start(&config).unwrap();
        assert_eq!(current_text(&config, "a"), LIST2);
        assert!(hits(&tunnel, "b.test") && !hits(&tunnel, "a.test"));
        // 新版本只有网段：更新时就报"不会换上"（下次启动照旧用当前版本）；启动时丢掉候选，当前版本不动
        let r = update(&config, &Fake::new(vec![("a", ok(ONLY_IP, None))]), true).await;
        assert!(r.ready && r.rejected == ["a"], "{r:?}");
        start(&config).unwrap();
        assert!(manifest(&config, "a").candidate.is_none());
        assert_eq!(current_text(&config, "a"), LIST2);
        // 当前版本的正文丢了：304 之前就不带条件；收到同样的内容时把正文补回来
        let cache = Cache::open(config.cache_dir.as_deref().unwrap()).unwrap();
        let v = manifest(&config, "a").current.unwrap();
        std::fs::remove_file(
            config
                .cache_dir
                .as_deref()
                .unwrap()
                .join("rule-sets")
                .join(&v.file),
        )
        .unwrap();
        let fake = Fake::new(vec![("a", ok(LIST2, None))]);
        update(&config, &fake, true).await;
        assert_eq!(fake.etags.lock().unwrap()[0], None);
        assert!(cache.intact(&v, SOURCE_LIMIT));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 两份候选各自和对方的当前版本合起来都没超限，但两份候选合起来超过正则上限（64）：只能换上其中一份。
    #[tokio::test]
    async fn promotion_checks_the_combination_that_is_committed() {
        let (dir, config) = setup("combo", &["a", "b"]);
        update(
            &config,
            &Fake::new(vec![
                ("a", ok(&regexes(20, "a"), None)),
                ("b", ok(&regexes(20, "b"), None)),
            ]),
            false,
        )
        .await;
        start(&config).unwrap();
        update(
            &config,
            &Fake::new(vec![
                ("a", ok(&regexes(40, "A"), None)),
                ("b", ok(&regexes(40, "B"), None)),
            ]),
            true,
        )
        .await;
        let tunnel = start(&config).unwrap();
        assert_eq!(current_text(&config, "a"), regexes(40, "A"));
        assert_eq!(current_text(&config, "b"), regexes(20, "b"));
        // 要启动的就是换上的那组
        assert!(hits(&tunnel, "a30.test"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 必需的那组自己不过，加上一份让条目变少的候选反而能过：必需的 c 20 条；a 从 45 降到 10，b 从 1 涨到 40。
    #[tokio::test]
    async fn a_shrinking_candidate_can_rescue_the_required_ones() {
        let (dir, config) = setup("shrink", &["a", "b", "c"]);
        update(
            &config,
            &Fake::new(vec![
                ("a", ok(&regexes(45, "a"), None)),
                ("b", ok(&regexes(1, "b"), None)),
                ("c", ok(&regexes(1, "c"), None)),
            ]),
            false,
        )
        .await;
        start(&config).unwrap();
        let tags = ["a".to_string(), "b".to_string()];
        let req = UpdateRequest {
            selections: &Selections::new(),
            tags: Some(&tags),
            all: true,
            hosted: false,
            verify: true,
            cancel: Default::default(),
        };
        let fake = Fake::new(vec![
            ("a", ok(&regexes(10, "A"), None)),
            ("b", ok(&regexes(40, "B"), None)),
        ]);
        update_with(&config, &Dialer::default(), req, &fake)
            .await
            .unwrap();
        // c 的当前版本没了，重新下载到 20 条（必需）
        let cache = Cache::open(config.cache_dir.as_deref().unwrap()).unwrap();
        let mut c = manifest(&config, "c");
        c.current = None;
        cache.commit(&c).unwrap();
        update(
            &config,
            &Fake::new(vec![("c", ok(&regexes(20, "C"), None))]),
            false,
        )
        .await;
        let tunnel = start(&config).unwrap();
        assert_eq!(current_text(&config, "a"), regexes(10, "A"));
        assert_eq!(current_text(&config, "b"), regexes(1, "b"));
        assert_eq!(current_text(&config, "c"), regexes(20, "C"));
        // 回退时逐个试过几个组合，要启动的是最后选中的那组
        assert!(hits(&tunnel, "a5.test") && !hits(&tunnel, "a30.test"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 坏的候选（a 只有网段，DNS 规则引用它）：不挡住 b 的下载；启动时丢掉，之后重新下载。
    #[tokio::test]
    async fn bad_candidates_do_not_block_and_are_redownloaded() {
        let (dir, config) = setup("blocked", &["a", "b"]);
        let r = update(
            &config,
            &Fake::new(vec![
                ("a", ok(ONLY_IP, None)),
                ("b", Err(anyhow::anyhow!("超时"))),
            ]),
            false,
        )
        .await;
        assert_eq!(r.missing, ["b"]);
        // b 照样去下载（临时对象里 a 是待下载，不读它的坏候选）
        let fake = Fake::new(vec![("b", ok(LIST2, None))]);
        let r = update(&config, &fake, false).await;
        assert!(fake.replies.lock().unwrap().is_empty(), "b 被下载了");
        // 没有能启动的组合：更新时就丢掉没有当前版本的候选（CLI 在启动前就退出，等不到启动时清理），又算缺了
        assert!(!r.ready && r.check_error.is_some(), "{r:?}");
        assert!(r.missing.contains(&"a".to_string()), "{r:?}");
        assert!(manifest(&config, "a").candidate.is_none());
        assert!(format!("{:#}", start(&config).err().unwrap()).contains("还没下载"));
        // 上游改好了：重新下载两份，能启动
        let r = update(
            &config,
            &Fake::new(vec![("a", ok(LIST, None)), ("b", ok(LIST2, None))]),
            false,
        )
        .await;
        assert!(r.ready, "{r:?}");
        assert!(hits(&start(&config).unwrap(), "a.test"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 条件请求发出后正文被清掉了：304 不能当成"别人更新了"，要报错（下次不带条件重下）。
    #[tokio::test]
    async fn a_vanished_base_is_not_mistaken_for_a_newer_version() {
        let (dir, config) = setup("vanished", &["a"]);
        update(
            &config,
            &Fake::new(vec![("a", ok(LIST, Some("\"v1\"")))]),
            false,
        )
        .await;
        start(&config).unwrap();
        let cache_dir = config.cache_dir.clone().unwrap();
        let file = manifest(&config, "a").current.unwrap().file;
        let mut fake = Fake::new(vec![("a", Ok(Response::NotModified))]);
        fake.hook = Some(Box::new(move || {
            std::fs::remove_file(cache_dir.join("rule-sets").join(&file)).unwrap();
        }));
        let r = update(&config, &fake, true).await;
        assert!(
            !r.items[0].ok && r.items[0].error.as_deref().unwrap().contains("重新下载"),
            "{r:?}"
        );
        // 再更新：没有可用的版本了，不带条件
        let fake = Fake::new(vec![("a", ok(LIST, Some("\"v1\"")))]);
        let r = update(&config, &fake, true).await;
        assert_eq!(fake.etags.lock().unwrap()[0], None);
        assert!(r.ready, "{r:?}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 下载期间别的进程发布了新版本：这次的结果作废（不盖掉别人的），也不记失败（codex 审查的场景）。
    #[tokio::test]
    async fn results_against_an_outdated_base_are_discarded() {
        let (dir, config) = setup("stale", &["a"]);
        update(&config, &Fake::new(vec![("a", ok(LIST, None))]), false).await;
        start(&config).unwrap();
        let cache_dir = config.cache_dir.clone().unwrap();
        let other = move || {
            // 另一个进程这时写进了一个候选
            let cache = Cache::open(&cache_dir).unwrap();
            let mut m = cache.manifest("a", &url("a")).unwrap();
            let mut v = cache.write_body("a", &url("a"), LIST2.as_bytes()).unwrap();
            v.etag = Some("\"other\"".into());
            m.candidate = Some(v);
            cache.commit(&m).unwrap();
        };
        let mut fake = Fake::new(vec![("a", ok(&regexes(3, "x"), Some("\"mine\"")))]);
        fake.hook = Some(Box::new(other));
        let r = update(&config, &fake, true).await;
        assert!(r.items[0].ok && !r.items[0].changed, "{r:?}");
        let m = manifest(&config, "a");
        assert_eq!(m.candidate.unwrap().etag.as_deref(), Some("\"other\""));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// 读写缓存、检查原文都在阻塞线程上做：单线程的运行时上，下载一份名单的同时别的任务照常跑。
    /// 假的下载、锁都是立刻就绪的，这些工作要是在运行时的线程上做，整个 `fetch_one` 一次都不让出。
    #[tokio::test]
    async fn heavy_work_leaves_the_runtime_free() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (dir, config) = setup("blocking", &["a"]);
        let mut text = String::from("rule-set-version: 1\nentries:\n  domain:\n");
        for i in 0..20_000 {
            text.push_str(&format!("    - +.host{i}.example.com\n"));
        }
        let pending = Overrides::from([("a".to_string(), Override::Pending)]);
        let temp = build_with(
            &config,
            &Dialer::default(),
            &Selections::new(),
            false,
            &pending,
        )
        .unwrap();
        let cache = Cache::open(config.cache_dir.as_deref().unwrap()).unwrap();
        let fake = Fake::new(vec![("a", ok(&text, None))]);
        let (budget, lock) = (BodyBudget::new(SOURCE_LIMIT), lock_path(&config).unwrap());
        let ctx = FetchCtx {
            dns: temp.dns(),
            cache: &cache,
            lock: &lock,
            fetcher: &fake,
            budget: &budget,
            cancel: &Default::default(),
        };
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticker = tokio::spawn({
            let ticks = ticks.clone();
            async move {
                loop {
                    ticks.fetch_add(1, Ordering::Relaxed);
                    tokio::task::yield_now().await;
                }
            }
        });
        let item = fetch_one(&temp.remote_sets()[0], &ctx, true).await;
        ticker.abort();
        assert!(item.ok && item.changed, "{item:?}");
        assert!(
            ticks.load(Ordering::Relaxed) > 0,
            "同一个运行时上的任务被卡住了"
        );
        assert!(manifest(&config, "a").candidate.is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn urls() {
        let u =
            RemoteUrl::parse("https://assets.oxio.uno/rules/geo/geosite/scepter/tiktok@!cn.yaml")
                .unwrap();
        assert_eq!((u.host.as_str(), u.port), ("assets.oxio.uno", 443));
        assert_eq!(u.path, "/rules/geo/geosite/scepter/tiktok@!cn.yaml");
        let u = RemoteUrl::parse("https://a.example:8443?token=x").unwrap();
        assert_eq!((u.port, u.path.as_str()), (8443, "/?token=x"));
        assert_eq!(u.display(), "https://a.example:8443/");
        let u = RemoteUrl::parse("https://[2001:db8::1]/x").unwrap();
        assert_eq!(u.host_header(), "[2001:db8::1]");
        for bad in [
            "http://a.example/x",
            "https://user:pw@a.example/x",
            "https://a.example/x#y",
            "https://a.example:0/x",
            "https://a.example:99999/x",
            "https:///x",
            "https://a b/x",
            "https://[::1/x",
        ] {
            assert!(RemoteUrl::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn intervals_and_backoff() {
        assert_eq!(check_interval(None).unwrap(), DEFAULT_INTERVAL);
        assert!(check_interval(Some(Duration::from_secs(59 * 60))).is_err());
        let hour = Duration::from_secs(3600);
        let b1 = backoff(1, DEFAULT_INTERVAL);
        assert!(
            b1 >= Duration::from_secs(54) && b1 <= Duration::from_secs(66),
            "{b1:?}"
        );
        let b20 = backoff(20, DEFAULT_INTERVAL);
        assert!(b20 <= hour, "{b20:?}");
        assert!(backoff(20, hour) <= hour);
        assert!(backoff(30, DEFAULT_INTERVAL) <= hour);
    }
}
