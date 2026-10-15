use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::task::JoinSet;

use crate::config::{DirectResolveConfig, POLICY, Reuse};
use crate::dns::{Dns, Purpose, Query, Server};
use crate::session::{Address, Metadata};

/// 直连：本机直接连目标。
pub struct Direct {
    tag: String,
    /// 拨号时问哪个 DNS 服务器。None = 按分流表查。
    server: Option<Arc<Server>>,
    reuse: Reuse,
}

impl Direct {
    pub fn new(tag: &str, config: &DirectResolveConfig, dns: &Dns) -> anyhow::Result<Self> {
        let server = match config.server.as_str() {
            POLICY => None,
            tag => Some(dns.server(tag)?),
        };
        Ok(Direct {
            tag: tag.to_string(),
            server,
            reuse: config.reuse,
        })
    }

    pub async fn connect(&self, meta: &Metadata, dns: &Dns) -> io::Result<TcpStream> {
        let (domain, port) = match &meta.dst {
            Address::Ip(addr) => return TcpStream::connect(addr).await,
            Address::Domain(domain, port) => (domain, *port),
        };
        let query = Query {
            domain,
            inbound: &meta.inbound,
            purpose: Purpose::Dial(&self.tag),
        };
        // 先算出"这次该问谁"，再和路由时的 resolved_by 比较
        let server = match &self.server {
            Some(server) => server,
            None => dns.pick(&query),
        };
        if let Some(resolved) = &meta.resolved {
            let reuse = match self.reuse {
                Reuse::Always => true,
                Reuse::Never => false,
                Reuse::SameUpstream => Arc::ptr_eq(&resolved.server, server),
            };
            if reuse {
                // 只连路由判断时用的那个 IP（第一个）。如果让所有 IP 竞速，
                // 最后连上的可能是另一个 IP，"判断用的 IP = 实际连接的 IP"就不成立了
                let ip = resolved.ips[0];
                tracing::debug!("{domain} 复用路由时 @{} 解析出的 {ip}", resolved.server.tag);
                return connect_any(&[ip], port).await;
            }
        }
        let resolved = dns.lookup(server, domain).await?;
        connect_any(&resolved.ips, port).await
    }
}

/// 两次尝试之间最多等多久（RFC 8305 建议 250ms）。
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// 从多个候选 IP 里连上一个（Happy Eyeballs，RFC 8305 的简化版）。
///
/// 先连第一个；ATTEMPT_DELAY 内没有结果就不再等它，同时开始连下一个，谁先连上用谁。
/// 某个尝试失败时立刻开始下一个。IPv4 和 IPv6 交替排列，
/// 这样一种协议不通时，另一种协议最多只晚 ATTEMPT_DELAY 开始。
pub async fn connect_any(ips: &[IpAddr], port: u16) -> io::Result<TcpStream> {
    let mut queue = interleave(ips).into_iter();
    let mut attempts = JoinSet::new();
    let first = queue.next().expect("Resolved 保证至少有一个 IP");
    attempts.spawn(TcpStream::connect(SocketAddr::new(first, port)));

    // 循环里 attempts 始终不为空：每次有尝试结束，要么返回，要么补上下一个
    loop {
        tokio::select! {
            Some(joined) = attempts.join_next() => {
                let err = match joined.expect("连接任务不会 panic") {
                    // 返回时 attempts 被丢弃，其余还在进行的尝试会被自动取消
                    Ok(stream) => return Ok(stream),
                    Err(e) => e,
                };
                match queue.next() {
                    Some(ip) => {
                        attempts.spawn(TcpStream::connect(SocketAddr::new(ip, port)));
                    }
                    // 全部失败，返回最后一个错误
                    None if attempts.is_empty() => return Err(err),
                    None => {}
                }
            }
            _ = tokio::time::sleep(ATTEMPT_DELAY), if !queue.as_slice().is_empty() => {
                let ip = queue.next().expect("刚检查过不为空");
                attempts.spawn(TcpStream::connect(SocketAddr::new(ip, port)));
            }
        }
    }
}

/// 把 IP 按 v4/v6 交替排列，以解析结果里第一个 IP 的协议开头，同协议内保持原顺序。
/// 例如 [v6a, v6b, v4a] → [v6a, v4a, v6b]
fn interleave(ips: &[IpAddr]) -> Vec<IpAddr> {
    let Some(first) = ips.first() else {
        return Vec::new();
    };
    let first_is_v6 = first.is_ipv6();
    let (primary, secondary): (Vec<IpAddr>, Vec<IpAddr>) =
        ips.iter().partition(|ip| ip.is_ipv6() == first_is_v6);
    let mut secondary = secondary.into_iter();
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    for ip in primary {
        out.push(ip);
        out.extend(secondary.next());
    }
    out.extend(secondary);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleave_families() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let input = vec![ip("::1"), ip("::2"), ip("::3"), ip("1.1.1.1")];
        let expected = vec![ip("::1"), ip("1.1.1.1"), ip("::2"), ip("::3")];
        assert_eq!(interleave(&input), expected);
        assert_eq!(interleave(&[]), Vec::<IpAddr>::new());
    }
}
