//! 内核自己解析的结果，和 A、AAAA 两族怎么等、怎么合并。

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::timeout;

use super::message::RecordType;
use super::server::Server;
use super::upstream::{IpResult, Pending, add};
use crate::dial::Late;

/// 拨号前解析时，一种记录查到后再等另一种多久。RFC 8305 的 Resolution Delay 是 50ms。
pub const LATE_FAMILY_WAIT: Duration = Duration::from_millis(50);

/// 解析结果，记着它是问哪个服务器得到的（设计里的 `resolved_by`）。
#[derive(Debug)]
pub struct Resolved {
    /// 不重复，A 记录的在前。AAAA 里的 IPv4 映射地址（`::ffff:a.b.c.d`）不要，见 [`is_mapped`]。
    /// 路由规则有一个命中就算命中。[`Dns::lookup`] 的结果至少有一个；路由的（[`Dns::resolve`]）可能是空的：
    /// 查过的那几种上游都明确回答了没有，这时还记着是哪个服务器回答的，拨号复用时补查别的那种还问它。
    pub ips: Vec<IpAddr>,
    pub server: Arc<Server>,
    /// 还没查过的那种记录（路由只查规则用得到的地址族，见 [`Dns::resolve`]）。拨号复用这个结果时补查它。
    pub missing: Option<RecordType>,
}

impl Resolved {
    /// 合上补查到的另一种记录（同一个服务器）。还缺哪种由调用方按自己查过的算，见 route.rs。
    pub fn merge(&mut self, other: Resolved) {
        for ip in other.ips {
            add(&mut self.ips, &[], ip);
        }
        // A 记录的在前
        self.ips.sort_by_key(|ip| ip.is_ipv6());
    }
}

/// 合起 A、AAAA 的结果：有一种成功就行，都失败时返回 A 的错误。
pub(super) fn resolved(
    server: &Arc<Server>,
    domain: &str,
    v4: IpResult,
    v6: IpResult,
) -> io::Result<Resolved> {
    let mut ips = Vec::new();
    let mut error = None;
    for result in [v4, v6] {
        match result {
            Ok(found) => {
                for &ip in found.iter() {
                    add(&mut ips, &[], ip);
                }
            }
            Err(e) => {
                error.get_or_insert(e);
            }
        }
    }
    tracing::debug!("{domain} @{} -> {ips:?}", server.tag);
    if ips.is_empty() {
        return Err(error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{domain} 没有解析结果"))
        }));
    }
    Ok(Resolved {
        ips,
        server: server.clone(),
        missing: None,
    })
}

/// 晚到的那种记录查到的 IP，去掉 `known` 里已经有的。查询失败时是空的。
pub(super) fn late_ips(pending: Pending, known: Vec<IpAddr>, domain: Arc<str>) -> Late {
    Box::pin(async move {
        match pending.await {
            Ok(found) => {
                let mut ips = Vec::new();
                for &ip in found.iter() {
                    add(&mut ips, &known, ip);
                }
                tracing::debug!("{domain} 晚到的结果 {ips:?}");
                ips
            }
            Err(e) => {
                tracing::debug!("{domain} 晚到的查询失败: {e}");
                Vec::new()
            }
        }
    })
}

/// 同时等 A、AAAA 两个查询，返回 `(A, AAAA, 没等到的那个)`。一个先查到 IP 时，另一个最多再等 `wait`，
/// 超时就当它没有记录，把还没查完的它交回去。先回来的是空结果或错误时，照常等另一个。
pub(super) async fn both<F>(mut v4: F, mut v6: F, wait: Duration) -> (IpResult, IpResult, Option<F>)
where
    F: Future<Output = IpResult> + Unpin,
{
    // 先轮询 A：名额不够时（`dns-inflight` 很小）总是先发 A，行为不因随机的轮询顺序而不同
    tokio::select! {
        biased;
        first = &mut v4 => {
            let (late, pending) = late(&first, v6, wait).await;
            (first, late, pending)
        }
        first = &mut v6 => {
            let (late, pending) = late(&first, v4, wait).await;
            (late, first, pending)
        }
    }
}

pub(super) async fn late<F>(first: &IpResult, mut other: F, wait: Duration) -> (IpResult, Option<F>)
where
    F: Future<Output = IpResult> + Unpin,
{
    match first {
        Ok(ips) if !ips.is_empty() => match timeout(wait, &mut other).await {
            Ok(result) => (result, None),
            Err(_) => (Ok(Arc::from([])), Some(other)),
        },
        _ => (other.await, None),
    }
}
