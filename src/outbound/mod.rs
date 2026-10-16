//! 出站：把连接真正发出去。
//!
//! 种类用 enum 而不是 trait：出站种类是内核自己定的，enum 写起来最简单，
//! 也不用处理 async trait 的装箱问题。种类多了以后再考虑换。
//! 返回值是通用的 [`Stream`]：以后的 TLS、代理协议、detour 都不是 `TcpStream`。
//! UDP 返回的是 [`Packet`]，和流分开：要保留报文边界，每个包都带地址。

mod direct;
mod socks;

use std::io;

use anyhow::Context;

use crate::config::OutboundConfig;
use crate::dial::{Packet, Stream};
use crate::dns::Dns;
use crate::session::{Address, Metadata};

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
                username,
                password,
            } => {
                let socks = Socks::new(
                    server,
                    server_resolve.as_deref(),
                    username.as_deref(),
                    password.as_deref(),
                    dns,
                );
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

    /// 建一个 UDP 报文通道。同一个来源经过这个出站的所有 flow 共用它（见 tunnel/udp.rs）。
    pub async fn connect_packet(&self, dns: &Dns) -> io::Result<Packet> {
        match &self.kind {
            Kind::Direct(o) => o.connect_packet().await,
            Kind::Socks(o) => o.connect_packet(dns).await,
        }
    }

    /// 一个 UDP flow 的包可以发往哪些地址，按优先顺序，至少一个。direct 要先把域名解析成 IP；
    /// 代理原样把域名交给上游。
    pub async fn packet_targets(&self, meta: &Metadata, dns: &Dns) -> io::Result<Vec<Address>> {
        match &self.kind {
            Kind::Direct(o) => o.packet_targets(&self.tag, meta, dns).await,
            Kind::Socks(_) => Ok(vec![meta.dst.clone()]),
        }
    }
}
