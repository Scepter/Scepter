//! 远程规则集的来源（docs/design/rule-set.md 7.4）：URL、下载绑定，和运行中的刷新（[`refresh`]）：
//! 按间隔下载，只写候选版本，下次启动时的准备（[`prepare`](crate::prepare)）再检查、提升。
//! `build` 只读缓存里的当前版本（见 `ruleset::load_remote`）。
//!
//! App 和扩展会同时用同一个缓存目录，写缓存都在跨进程的锁里（[`cache::lock`]）。

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::sync::watch;
use tokio::time::Instant;

use super::cache::{self, Cache};
use super::fetch::{FetchCtx, ItemResult, Net, fetch_one};
use super::http::BodyBudget;
use crate::config::RuleSetConfig;
use crate::dns::Dns;
use crate::outbound::Outbound;
use crate::ruleset::SOURCE_LIMIT;
use crate::storage::FileSource;
use crate::transport::tls;

/// 没写 `interval` 时多久刷新一次。
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// `interval` 最少多少。
const MIN_INTERVAL: Duration = Duration::from_secs(3600);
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
    pub(super) host: String,
    pub(super) port: u16,
    /// 路径和查询串，至少是 `/`。
    pub(super) path: String,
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
    pub(super) fn host_header(&self) -> String {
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

/// 缓存目录的跨进程锁文件（docs/design/rule-set.md 7.5）：放在资源目录里，不会被系统清理。
pub fn lock_path(files: &FileSource) -> PathBuf {
    files.resources.join(".scepter-cache.lock")
}

/// 运行中的刷新：一个串行任务，到点下载，只写候选版本（下次启动时本地准备再检查、提升）。
/// 失败退避；换网（`Live::reset`）时退避中的立即重试。
/// `cancel` 触发后尽快返回，正在写的缓存写完；要等它返回，不要直接取消任务。
pub async fn refresh(
    remotes: Arc<Remotes>,
    dns: Arc<Dns>,
    mut resets: watch::Receiver<()>,
    cancel: tokio_util::sync::CancellationToken,
) {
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
    loop {
        let (i, at) = plan
            .iter()
            .enumerate()
            .min_by_key(|(_, (at, _))| *at)
            .map(|(i, (at, _))| (i, *at))
            .expect("至少一份");
        tokio::select! {
            () = cancel.cancelled() => return,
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
                        dns: &dns,
                        cache: &cache,
                        lock: &remotes.lock,
                        fetcher: &Net,
                        budget: &budget,
                        cancel: &cancel,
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
        if cancel.is_cancelled() {
            return;
        }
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
