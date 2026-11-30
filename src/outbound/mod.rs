//! 出站：把连接真正发出去。
//!
//! 出站分两种（[`Outbound`]）：真正拨号的节点（[`Node`]），和从成员里挑一个的分组（[`Group`]）。
//! 路由的结果可以是分组，执行时先用 [`Outbound::pick`] 一路选到节点，拨号只在节点上进行，
//! 见 docs/design/groups.md。
//!
//! 节点的种类用 enum 而不是 trait：种类是内核自己定的，enum 写起来最简单，
//! 也不用处理 async trait 的装箱问题。种类多了以后再考虑换。
//! 返回值是通用的 [`Stream`]：以后的 TLS、代理协议、detour 都不是 `TcpStream`。
//! UDP 返回的是 [`Packet`]，和流分开：要保留报文边界，每个包都带地址。

mod direct;
mod group;
mod server;
mod socks;
mod trojan;

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;

use crate::config::OutboundConfig;
use crate::dial::{Budget, Dialer, Packet, Stream};
use crate::dns::Dns;
use crate::session::{Address, Dial};

pub use direct::Direct;
pub use group::{Group, GroupInfo, GroupSpec, Kind as GroupKind, MemberInfo, Picked};
pub use socks::Socks;
pub use trojan::Trojan;

/// 路由的结果、分组的成员都是它。clone 只是复制一个 `Arc`。
#[derive(Clone)]
pub enum Outbound {
    Node(Arc<Node>),
    Group(Arc<Group>),
}

impl Outbound {
    pub fn tag(&self) -> &str {
        match self {
            Outbound::Node(node) => &node.tag,
            Outbound::Group(group) => group.tag(),
        }
    }

    /// 配置里的 `type`。
    pub fn kind(&self) -> &'static str {
        match self {
            Outbound::Node(node) => match node.kind {
                Kind::Direct(_) => "direct",
                Kind::Socks(_) => "socks",
                Kind::Trojan(_) => "trojan",
            },
            Outbound::Group(group) => group.kind(),
        }
    }

    /// 选到实际拨号的节点。一条 TCP 连接、一个 UDP flow 只调用一次，之后只用选出来的节点，
    /// 期间切换选择也不影响它。只读内存里的状态，不等网络。
    pub fn pick(&self) -> io::Result<Picked> {
        let mut groups = Vec::new();
        let mut current = self.clone();
        // build 检查过不成环，一定会走到节点
        loop {
            match current {
                Outbound::Node(node) => return Ok(Picked { node, groups }),
                Outbound::Group(group) => {
                    current = group.choose()?;
                    groups.push(group);
                }
            }
        }
    }
}

impl Outbound {
    /// 现在选中的节点。只读：不算"用到"分组，面板、重新计算、健康检查用它。
    pub fn peek_node(&self) -> Arc<Node> {
        let mut current = self.clone();
        loop {
            match current {
                Outbound::Node(node) => return node,
                Outbound::Group(group) => current = group.peek(),
            }
        }
    }
}

/// 真正拨号的出站。
pub struct Node {
    pub tag: String,
    kind: Kind,
}

enum Kind {
    Direct(Direct),
    Socks(Socks),
    Trojan(Trojan),
}

impl Node {
    /// `config` 不能是分组，分组在 config::build 里单独建。
    pub fn new(config: &OutboundConfig, dns: &Dns, dialer: &Dialer) -> anyhow::Result<Self> {
        let (tag, kind) = match config {
            OutboundConfig::Direct { tag, resolve } => {
                let direct = Direct::new(resolve, dns, dialer);
                (tag, direct.map(Kind::Direct))
            }
            OutboundConfig::Socks(config) => (
                &config.tag,
                Socks::new(config, dns, dialer).map(Kind::Socks),
            ),
            OutboundConfig::Trojan(config) => (
                &config.tag,
                Trojan::new(config, dns, dialer).map(Kind::Trojan),
            ),
            OutboundConfig::Selector(_)
            | OutboundConfig::UrlTest(_)
            | OutboundConfig::Fallback(_)
            | OutboundConfig::LoadBalance(_) => {
                unreachable!("分组 {} 不是节点", config.tag())
            }
        };
        Ok(Node {
            tag: tag.clone(),
            kind: kind.with_context(|| format!("出站 {tag} 配置错误"))?,
        })
    }

    pub async fn connect(&self, dial: Dial<'_>, dns: &Dns) -> io::Result<Stream> {
        match &self.kind {
            Kind::Direct(o) => Ok(Box::new(o.connect(&self.tag, dial, dns).await?)),
            Kind::Socks(o) => Ok(Box::new(o.connect(dial.dst, dns).await?)),
            Kind::Trojan(o) => o.connect(dial.dst, dns).await,
        }
    }

    /// 建一个 UDP 报文通道。同一个来源经过这个出站的所有 flow 共用它（见 tunnel/udp/mapping.rs）。
    /// - `to`：通道只给一个 flow 用时它发往的地址，直连按它挑出站的网卡（见 [`Dialer::udp_unconnected`](crate::dial::Dialer::udp_unconnected)）；
    /// - `first`：建通道的那个 flow 的目标，trojan 写进请求头（有的服务器会看它）；
    /// - `budget`：`limits.udp-buffer`。流上的通道读到大的帧时，先按它申请额度再收。
    pub async fn connect_packet(
        &self,
        dns: &Dns,
        to: Option<SocketAddr>,
        first: &Address,
        budget: &Budget,
    ) -> io::Result<Packet> {
        match &self.kind {
            Kind::Direct(o) => o.connect_packet(to).await,
            Kind::Socks(o) => o.connect_packet(dns).await,
            Kind::Trojan(o) => o.connect_packet(dns, first, budget).await,
        }
    }

    /// 一个 UDP flow 的包可以发往哪些地址，按优先顺序，至少一个。direct 要先把域名解析成 IP；
    /// 代理原样把域名交给上游。
    pub async fn packet_targets(&self, dial: Dial<'_>, dns: &Dns) -> io::Result<Vec<Address>> {
        match &self.kind {
            Kind::Direct(o) => o.packet_targets(&self.tag, dial, dns).await,
            Kind::Socks(_) => Ok(vec![dial.dst.clone()]),
            // 关掉了 UDP 的节点在这里就拒绝，不占通道名额、不握手
            Kind::Trojan(o) if !o.udp() => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("出站 {} 没有开 UDP", self.tag),
            )),
            Kind::Trojan(_) => Ok(vec![dial.dst.clone()]),
        }
    }
}
