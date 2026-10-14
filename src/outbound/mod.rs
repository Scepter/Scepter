//! 出站：把连接真正发出去。
//!
//! 用 enum 而不是 trait：出站种类是内核自己定的，enum 写起来最简单，
//! 也不用处理 async trait 的装箱问题。种类多了以后再考虑换。

mod direct;
mod socks;

use std::io;

use tokio::net::TcpStream;

use crate::config::OutboundConfig;
use crate::dns::Dns;
use crate::session::{Address, Metadata};

pub use direct::Direct;
pub use socks::Socks;

pub enum Outbound {
    Direct(Direct),
    Socks(Socks),
}

impl Outbound {
    pub fn new(config: &OutboundConfig) -> anyhow::Result<(String, Self)> {
        Ok(match config {
            OutboundConfig::Direct { tag } => (tag.clone(), Outbound::Direct(Direct)),
            OutboundConfig::Socks { tag, server } => {
                let server = Address::parse(server)
                    .map_err(|e| anyhow::anyhow!("出站 {tag} 的 server `{server}` 不合法: {e}"))?;
                (tag.clone(), Outbound::Socks(Socks::new(server)))
            }
        })
    }

    pub async fn connect(&self, meta: &Metadata, dns: &Dns) -> io::Result<TcpStream> {
        match self {
            Outbound::Direct(o) => o.connect(meta, dns).await,
            Outbound::Socks(o) => o.connect(meta, dns).await,
        }
    }
}
