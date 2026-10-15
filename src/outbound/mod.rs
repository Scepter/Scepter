//! 出站：把连接真正发出去。
//!
//! 种类用 enum 而不是 trait：出站种类是内核自己定的，enum 写起来最简单，
//! 也不用处理 async trait 的装箱问题。种类多了以后再考虑换。
//! 返回值是通用的 [`Stream`]：以后的 TLS、代理协议、detour 都不是 `TcpStream`。

mod direct;
mod socks;

use std::io;

use anyhow::Context;

use crate::config::OutboundConfig;
use crate::dial::Stream;
use crate::dns::Dns;
use crate::session::Metadata;

pub use direct::Direct;
pub use socks::Socks;

pub struct Outbound {
    pub tag: String,
    kind: Kind,
}

enum Kind {
    Direct(Direct),
    Socks(Socks),
}

impl Outbound {
    pub fn new(config: &OutboundConfig, dns: &Dns) -> anyhow::Result<Self> {
        let (tag, kind) = match config {
            OutboundConfig::Direct { tag, resolve } => {
                let direct = Direct::new(resolve, dns);
                (tag, direct.map(Kind::Direct))
            }
            OutboundConfig::Socks {
                tag,
                server,
                server_resolve,
            } => {
                let socks = Socks::new(server, server_resolve.as_deref(), dns);
                (tag, socks.map(Kind::Socks))
            }
        };
        Ok(Outbound {
            tag: tag.clone(),
            kind: kind.with_context(|| format!("出站 {tag} 配置错误"))?,
        })
    }

    pub async fn connect(&self, meta: &Metadata, dns: &Dns) -> io::Result<Stream> {
        match &self.kind {
            Kind::Direct(o) => Ok(Box::new(o.connect(&self.tag, meta, dns).await?)),
            Kind::Socks(o) => Ok(Box::new(o.connect(meta, dns).await?)),
        }
    }
}
