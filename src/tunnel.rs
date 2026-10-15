//! Tunnel：把入站、路由、出站串起来。入站只需要调用 `connect`。

use std::collections::HashMap;
use std::io;

use anyhow::bail;
use tokio::net::TcpStream;

use crate::config::Config;
use crate::dns::Dns;
use crate::outbound::Outbound;
use crate::route::Router;
use crate::session::Metadata;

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

        Ok(Tunnel {
            router,
            outbounds,
            dns,
        })
    }

    pub async fn connect(&self, meta: &mut Metadata) -> io::Result<TcpStream> {
        let tag = self.router.route(meta, &self.dns).await;
        let m = &*meta;
        match &m.resolved {
            Some(r) => tracing::info!(
                "[{}] {} => {} ({} @{}) -> {tag}",
                m.inbound,
                m.source,
                m.dst,
                r.ips[0],
                r.server.tag
            ),
            None => tracing::info!("[{}] {} => {} -> {tag}", m.inbound, m.source, m.dst),
        }
        // new() 已检查过，这里一定存在
        self.outbounds[tag].connect(meta, &self.dns).await
    }
}
