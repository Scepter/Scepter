//! 下载一份远程名单，在跨进程的锁里合并进缓存的清单（更新、运行中的刷新共用）。只写候选版本。

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use anyhow::{Context, bail};

use crate::dns::Dns;
use crate::resource::cache::{Cache, Version};
use crate::resource::http::{BodyBudget, Response};
use crate::resource::remote::RemoteSet;
use crate::resource::{cache, http};
use crate::ruleset::{RuleSet, SOURCE_LIMIT};
use crate::session::{Address, Dial};
use crate::storage::fs::CANCELLED;
use crate::transport::tls;

/// 一次下载从拨号到读完最多多久。
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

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
    pub(crate) fn cancelled(tag: String) -> Self {
        ItemResult {
            tag,
            ok: false,
            changed: false,
            error: Some(CANCELLED.into()),
        }
    }
}

/// 下载一份时用的：DNS、缓存、跨进程锁文件、怎么下载、正文额度、取消。
pub(crate) struct FetchCtx<'a> {
    pub(crate) dns: &'a Dns,
    pub(crate) cache: &'a Cache,
    pub(crate) lock: &'a std::path::Path,
    pub(crate) fetcher: &'a dyn Fetcher,
    pub(crate) budget: &'a BodyBudget,
    pub(crate) cancel: &'a tokio_util::sync::CancellationToken,
}

/// 下载一份、在锁内合并进清单（更新、刷新共用）。`conditional`：有可用的最新版本时带它的 ETag。
/// 下载前记下基准（当时最新的版本的摘要）；下完加锁重读：最新的版本变了就作废这次结果，也不记失败。
/// 读写缓存、检查原文这些同步的工作都在阻塞线程上做（[`blocking`]）。
pub(crate) async fn fetch_one(
    set: &RemoteSet,
    ctx: &FetchCtx<'_>,
    conditional: bool,
) -> ItemResult {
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
