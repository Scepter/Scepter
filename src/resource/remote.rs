//! 远程名单从哪来（docs/design/rule-set.md 7.1）：地址、多久更新一次、经哪个出站下载。

use std::time::Duration;

use anyhow::{Context, bail};

use super::cache::cache_key;
use crate::config::RuleSetConfig;
use crate::outbound::Outbound;
use crate::transport::tls;

/// 没写 `interval` 时多久更新一次。
const DEFAULT_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// `interval` 最少多少。
const MIN_INTERVAL: Duration = Duration::from_secs(3600);
/// 失败后的退避：从 1 分钟开始翻倍，最多 1 小时（也不超过 interval）。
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

/// `build` 时绑定好的一份远程名单。
pub struct Remote {
    /// 是 [`RuleSets`](crate::ruleset::RuleSets) 里的第几份。
    pub index: usize,
    pub tag: String,
    /// 缓存里的键。
    pub key: String,
    pub url: RemoteUrl,
    pub interval: Duration,
    /// 配置里写的 `detour`。
    pub detour: Option<String>,
    /// `detour` 的出站，没写时是直连模式的目标。
    pub outbound: Outbound,
}

impl Remote {
    pub fn new(
        index: usize,
        c: &RuleSetConfig,
        url: &str,
        outbound: Outbound,
    ) -> anyhow::Result<Self> {
        Ok(Remote {
            index,
            tag: c.tag.clone(),
            key: cache_key(&c.tag, url),
            url: RemoteUrl::parse(url)?,
            interval: check_interval(c.interval)?,
            detour: c.detour.clone(),
            outbound,
        })
    }
}

/// 第 `failures` 次失败后等多久：1 分钟起翻倍，±10% 抖动，不超过 1 小时和 `interval`。
pub(super) fn backoff(failures: u32, interval: Duration) -> Duration {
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
