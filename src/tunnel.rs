//! Tunnel：把入站、路由、出站串起来。入站只需要调用 `connect`。

use std::collections::{HashMap, HashSet};
use std::io;
use std::time::Duration;

use anyhow::bail;
use tokio::net::TcpStream;

use crate::config::{Config, InboundConfig};
use crate::dns::Dns;
use crate::outbound::Outbound;
use crate::route::Router;
use crate::session::Metadata;

/// 从开始路由到连接建立，最多花多久。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Tunnel {
    router: Router,
    outbounds: HashMap<String, Outbound>,
    dns: Dns,
}

impl Tunnel {
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        let dns = Dns::new(&config.dns)?;

        let mut outbounds = HashMap::new();
        for c in &config.outbounds {
            let (tag, outbound) = Outbound::new(c, &dns)?;
            if outbounds.insert(tag.clone(), outbound).is_some() {
                bail!("出站 tag `{tag}` 重复");
            }
        }

        let mut inbounds = HashSet::new();
        for c in &config.inbounds {
            let InboundConfig::Socks { tag, .. } = c;
            if !inbounds.insert(tag.as_str()) {
                bail!("入站 tag `{tag}` 重复");
            }
        }

        let router = Router::new(&config.route);
        // 加载时就检查规则引用的出站存不存在，而不是等连接来了才报错
        for tag in router.outbound_tags() {
            if !outbounds.contains_key(tag) {
                bail!("路由引用了不存在的出站 `{tag}`");
            }
        }
        for tag in dns.outbound_tags() {
            if !outbounds.contains_key(tag) {
                bail!("DNS 规则引用了不存在的出站 `{tag}`");
            }
        }

        for tag in router.inbound_tags().chain(dns.inbound_tags()) {
            if !inbounds.contains(tag) {
                bail!("规则引用了不存在的入站 `{tag}`");
            }
        }

        Ok(Tunnel {
            router,
            outbounds,
            dns,
        })
    }

    /// 整个过程（路由时的解析、出站的解析、TCP 连接、代理握手）共用一个时限。
    pub async fn connect(&self, meta: &mut Metadata) -> io::Result<TcpStream> {
        match tokio::time::timeout(CONNECT_TIMEOUT, self.route_and_connect(meta)).await {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("连接 {} 超时", meta.dst),
            )),
        }
    }

    async fn route_and_connect(&self, meta: &mut Metadata) -> io::Result<TcpStream> {
        let tag = self.router.route(meta, &self.dns).await;
        let m = &*meta;
        match &m.resolved {
            Some(r) => tracing::info!(
                "[{}] {} => {} ({:?} @{}) -> {tag}",
                m.inbound,
                m.source,
                m.dst,
                r.ips,
                r.server.tag
            ),
            None => tracing::info!("[{}] {} => {} -> {tag}", m.inbound, m.source, m.dst),
        }
        // new() 已检查过，这里一定存在
        self.outbounds[tag].connect(meta, &self.dns).await
    }
}
