//! 下载一份远程名单：只管取回来，不知道怎么用、怎么存。

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use anyhow::Context;

use super::http::{self, BodyBudget, Response};
use super::remote::Remote;
use crate::dns::Dns;
use crate::ruleset::SOURCE_LIMIT;
use crate::session::{Address, Dial};
use crate::transport::tls;

/// 一次下载从拨号到读完最多多久。
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);

pub type Fetching<'a> = Pin<Box<dyn Future<Output = anyhow::Result<Response>> + Send + 'a>>;

/// 怎么下载：正式是 [`Net`]，测试里换成假的。正文从 `budget` 里扣，用完由调用方还。
pub trait Fetcher: Send + Sync {
    fn fetch<'a>(
        &'a self,
        remote: &'a Remote,
        dns: &'a Dns,
        etag: Option<&'a str>,
        budget: &'a BodyBudget,
    ) -> Fetching<'a>;
}

/// 经出站拨到 URL 的主机（域名交给出站），TLS，GET。
pub struct Net;

impl Fetcher for Net {
    fn fetch<'a>(
        &'a self,
        remote: &'a Remote,
        dns: &'a Dns,
        etag: Option<&'a str>,
        budget: &'a BodyBudget,
    ) -> Fetching<'a> {
        Box::pin(async move {
            tokio::time::timeout(DOWNLOAD_TIMEOUT, download(remote, dns, etag, budget))
                .await
                .map_err(|_| anyhow::anyhow!("超时（{} 秒）", DOWNLOAD_TIMEOUT.as_secs()))?
        })
    }
}

async fn download(
    remote: &Remote,
    dns: &Dns,
    etag: Option<&str>,
    budget: &BodyBudget,
) -> anyhow::Result<Response> {
    let url = &remote.url;
    let picked = remote.outbound.pick()?;
    let dst = Address::from_host(&url.host, url.port);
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
    let mut stream = tls::connect_https(stream, &url.host).await.context("TLS")?;
    let host = url.host_header();
    let request = http::Request {
        host: &host,
        path: &url.path,
        if_none_match: etag,
    };
    http::get(&mut stream, &request, SOURCE_LIMIT, budget)
        .await
        .context("HTTP")
}
