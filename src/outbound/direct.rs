use std::io;
use std::sync::Arc;

use tokio::net::TcpStream;

use crate::config::{DirectResolveConfig, POLICY, Reuse};
use crate::dial;
use crate::dns::{Dns, Purpose, Query, Server};
use crate::session::{Address, Metadata};

/// 直连：本机直接连目标。
pub struct Direct {
    /// 拨号时问哪个 DNS 服务器。None = 按分流表查。
    server: Option<Arc<Server>>,
    reuse: Reuse,
}

impl Direct {
    pub fn new(config: &DirectResolveConfig, dns: &Dns) -> anyhow::Result<Self> {
        let server = match config.server.as_str() {
            POLICY => None,
            tag => Some(dns.server(tag)?),
        };
        Ok(Direct {
            server,
            reuse: config.reuse,
        })
    }

    /// `tag` 是这个出站自己的 tag，DNS 分流表用它判断"哪个出站在问"。
    pub async fn connect(&self, tag: &str, meta: &Metadata, dns: &Dns) -> io::Result<TcpStream> {
        let (domain, port) = match &meta.dst {
            Address::Ip(addr) => return dial::tcp(*addr).await,
            Address::Domain(domain, port) => (domain, *port),
        };
        let query = Query {
            domain,
            inbound: &meta.inbound,
            purpose: Purpose::Dial(tag),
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
                // 所有 IP 一起竞速，不只连命中规则的那个：规则判断的是这个域名该走哪个出站
                tracing::debug!("{domain} 复用路由时 @{} 的解析结果", resolved.server.tag);
                return dial::tcp_any(&resolved.ips, port).await;
            }
        }
        let resolved = dns.lookup(server, domain).await?;
        dial::tcp_any(&resolved.ips, port).await
    }
}
