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
mod framed;
mod group;
mod grpc;
mod hysteria2;
pub mod ping;
mod server;
mod socks;
mod stack;
mod trojan;
mod vision;
mod vless;
pub mod wgaccept;
mod wgstack;
pub mod wireguard;

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, Weak};

use anyhow::Context;

use crate::config::{EndpointConfig, LimitsConfig, NodeConfig};
use crate::dial::{Budget, Dialer, Packet, Stream};
use crate::dns::Dns;
use crate::session::{Address, Dial};

pub use direct::Direct;
pub use group::{Group, GroupInfo, GroupSpec, Kind as GroupKind, MemberInfo, Picked};
pub use hysteria2::Hysteria2;
pub use ping::EchoBackend;
pub use server::{DnsDep, How, Lookup, Via};
pub use socks::Socks;
pub use trojan::Trojan;
pub use vless::Vless;
pub use wireguard::WireGuard;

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
            Outbound::Node(node) => node.type_name,
            Outbound::Group(group) => group.kind(),
        }
    }

    /// 选到实际拨号的节点。一条 TCP 连接、一个 UDP flow 只调用一次，之后只用选出来的节点，
    /// 期间切换选择也不影响它。只读内存里的状态，不等网络。
    ///
    /// 选到的节点写了 detour 时，接着对 detour 选，一直到没有 detour 的节点（[`Picked::via`]）：整条路径一次选定。
    pub fn pick(&self) -> io::Result<Picked> {
        let mut groups = Vec::new();
        let mut current = self.clone();
        // build 检查过不成环，一定会走到节点
        loop {
            match current {
                Outbound::Node(node) => {
                    let via = node.detour_path(false)?;
                    return Ok(Picked { node, groups, via });
                }
                Outbound::Group(group) => {
                    current = group.choose()?;
                    groups.push(group);
                }
            }
        }
    }
}

impl Outbound {
    /// 弱引用：DNS 服务器指向它的 detour 用（docs/design/dns-detour.md 第 3 节）。出站里有强引用指回 DNS 服务器
    /// （`server-resolver`、direct 的 `resolve.server`），强引用回去会成环，停止后释放不掉。
    pub fn downgrade(&self) -> WeakOutbound {
        match self {
            Outbound::Node(node) => WeakOutbound::Node(Arc::downgrade(node)),
            Outbound::Group(group) => WeakOutbound::Group(Arc::downgrade(group)),
        }
    }

    /// 同 [`pick`](Self::pick)，但不算"用到"分组：不刷新自动分组的活跃时间、不让 load-balance 轮转。
    /// 健康检查里经 DNS detour 选节点时用，不然分组会被自己的探测一直维持在活跃状态。
    /// detour 路径同样只读地选。
    pub fn peek(&self) -> io::Result<Picked> {
        let mut groups = Vec::new();
        let mut current = self.clone();
        loop {
            match current {
                Outbound::Node(node) => {
                    let via = node.detour_path(true)?;
                    return Ok(Picked { node, groups, via });
                }
                Outbound::Group(group) => {
                    current = group.peek();
                    groups.push(group);
                }
            }
        }
    }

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

/// [`Outbound`] 的弱引用。
#[derive(Clone)]
pub enum WeakOutbound {
    Node(Weak<Node>),
    Group(Weak<Group>),
}

impl WeakOutbound {
    pub fn upgrade(&self) -> Option<Outbound> {
        match self {
            WeakOutbound::Node(node) => node.upgrade().map(Outbound::Node),
            WeakOutbound::Group(group) => group.upgrade().map(Outbound::Group),
        }
    }
}

/// 真正拨号的出站。
pub struct Node {
    pub tag: String,
    /// 配置里的 `type`。
    type_name: &'static str,
    kind: Kind,
    /// 配置里的 `detour`：经过哪个出站连到自己的服务器（docs/design/layers.md）。
    detour: Option<String>,
    /// 建完所有出站后绑定（可以引用后面的分组）。弱引用：出站之间不能有 `Arc` 的环，强引用由 `Tunnel` 持有。
    detour_target: OnceLock<WeakOutbound>,
}

/// 节点能向上转发什么、转发时要下一跳（detour）提供什么（docs/design/layers.md 第 4 节）。
/// 只看本地的实现和配置：服务器那边支不支持要到连上才知道。build 按它检查 detour 链（config/graph.rs）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carriage {
    /// 转发 TCP 要下一跳提供什么。每个节点都能转发 TCP。
    pub tcp: Lower,
    /// 转发 UDP 要下一跳提供什么；`None` 是不转发 UDP（配置里关掉了）。
    pub udp: Option<Lower>,
}

/// 对下一跳的要求：`stream` 要它能转发 TCP（承载流），`packet` 要它能转发 UDP（承载报文）。
/// 没有 detour 时由本机 socket 提供，两样都有。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lower {
    pub stream: bool,
    pub packet: bool,
}

impl Lower {
    pub const NONE: Lower = Lower {
        stream: false,
        packet: false,
    };
    pub const STREAM: Lower = Lower {
        stream: true,
        packet: false,
    };
    pub const PACKET: Lower = Lower {
        stream: false,
        packet: true,
    };
    pub const BOTH: Lower = Lower {
        stream: true,
        packet: true,
    };
}

enum Kind {
    Direct(Direct),
    Socks(Socks),
    Trojan(Trojan),
    Vless(Vless),
    Hysteria2(Arc<Hysteria2>),
    WireGuard(Arc<WireGuard>),
}

/// 有运行状态（socket、连接、后台任务）的出站：换网时丢掉状态，停止时回收。
pub trait Runtime: Send + Sync {
    /// 网络变了：丢掉连接和 socket，下一次用时重建。
    fn reset(&self);

    /// 实例被直接 drop：同步地关掉一切、之后不再建（可能不在 tokio 运行时里，不能起任务）。
    fn stop_now(&self);

    /// 停止：同 [`reset`](Self::reset)，返回要等它退出的任务。
    fn shutdown(&self) -> Vec<tokio::task::JoinHandle<()>>;
}

impl Node {
    pub fn new(
        config: &NodeConfig,
        dns: &Arc<Dns>,
        dialer: &Dialer,
        limits: &LimitsConfig,
        budget: &Budget,
    ) -> anyhow::Result<Self> {
        let (kind, detour) = match config {
            NodeConfig::Direct(c) => (
                Direct::new(&c.resolve, dns, dialer).map(Kind::Direct),
                &None,
            ),
            NodeConfig::Socks(c) => (
                Socks::new(c, dns, dialer, limits).map(Kind::Socks),
                &c.detour,
            ),
            NodeConfig::Trojan(c) => (
                Trojan::new(c, dns, dialer, limits).map(Kind::Trojan),
                &c.detour,
            ),
            NodeConfig::Vless(c) => (
                Vless::new(c, dns, dialer, limits).map(Kind::Vless),
                &c.detour,
            ),
            NodeConfig::Hysteria2(c) => (
                Hysteria2::new(c, dns, dialer, limits, budget)
                    .map(|h| Kind::Hysteria2(Arc::new(h))),
                &c.detour,
            ),
        };
        Self::with(config.tag(), config.kind(), kind, detour)
    }

    /// 端点的出站侧。
    pub fn endpoint(
        config: &EndpointConfig,
        dns: &Arc<Dns>,
        dialer: &Dialer,
        limits: &LimitsConfig,
        budget: &Budget,
    ) -> anyhow::Result<Self> {
        let (kind, detour) = match config {
            EndpointConfig::Wireguard(c) => (
                WireGuard::new(c, dns, dialer, limits, budget)
                    .map(|wg| Kind::WireGuard(Arc::new(wg))),
                &c.detour,
            ),
        };
        Self::with(config.tag(), config.kind(), kind, detour)
    }

    fn with(
        tag: &str,
        type_name: &'static str,
        kind: anyhow::Result<Kind>,
        detour: &Option<String>,
    ) -> anyhow::Result<Self> {
        Ok(Node {
            tag: tag.to_string(),
            type_name,
            kind: kind.with_context(|| format!("{tag} 配置错误"))?,
            detour: detour.clone(),
            detour_target: OnceLock::new(),
        })
    }

    /// 配置里的 `detour`（出站的 tag）。
    pub fn detour(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    /// 绑定 detour 指向的出站（建完所有出站、检查过拨号依赖图之后，见 config::build）。
    pub fn bind_detour(&self, target: &Outbound) {
        let _ = self.detour_target.set(target.downgrade());
        if let Kind::WireGuard(wg) = &self.kind {
            wg.bind_detour(target);
        }
    }

    /// 对 detour 选出路径（`peek`：只读地选，不算"用到"分组）。没写 detour 是 None。
    /// 写了但出站已经没了（实例正在停止）时报错，不退回直连：那样会悄悄绕开用户要的路径。
    /// WireGuard 端点的路径按运行定下（[`WireGuard::detour_path`]）：一次运行上的所有流走同一条。
    pub fn detour_path(&self, peek: bool) -> io::Result<Option<Box<Picked>>> {
        if let Kind::WireGuard(wg) = &self.kind {
            return wg.detour_path(peek);
        }
        let Some(tag) = &self.detour else {
            return Ok(None);
        };
        let target = self
            .detour_target
            .get()
            .and_then(WeakOutbound::upgrade)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotConnected,
                    format!("出站 {} 的 detour `{tag}` 不可用", self.tag),
                )
            })?;
        let picked = if peek { target.peek()? } else { target.pick()? };
        Ok(Some(Box::new(picked)))
    }

    /// 经 `via` 拨 `dial.dst`。`via` 是这个节点的 detour 选出的路径（[`Picked::via`]），没有 detour 的节点是 `Local`。
    pub async fn connect(&self, via: Via<'_>, dial: Dial<'_>, dns: &Dns) -> io::Result<Stream> {
        match &self.kind {
            Kind::Direct(o) => Ok(Box::new(o.connect(&self.tag, dial, dns).await?)),
            Kind::Socks(o) => o.connect(via, dial.dst, dns).await,
            Kind::Trojan(o) => o.connect(via, dial.dst, dns).await,
            Kind::Vless(o) => o.connect(via, dial.dst, dns).await,
            Kind::Hysteria2(o) => o.connect(via, dial.dst, dns).await,
            // 字节流来源（socks、direct 入站、DNS、健康检查）走用户态协议栈；TUN 的 TCP 走包级直通
            Kind::WireGuard(o) => Ok(Box::new(o.connect_tcp(via, dial, dns).await?)),
        }
    }

    /// 能 ping（承载 ICMP Echo）的话是它的后端，不能的话是原因。代理协议（socks、trojan、vless）不能
    /// （docs/design/icmp.md 第 3 节）。
    pub fn echo(&self) -> Result<Arc<dyn EchoBackend>, &'static str> {
        match &self.kind {
            Kind::Direct(o) => o.pinger(),
            Kind::WireGuard(o) => Ok(o.clone()),
            Kind::Socks(_) | Kind::Trojan(_) | Kind::Vless(_) | Kind::Hysteria2(_) => {
                Err("代理协议不能承载 ICMP")
            }
        }
    }

    /// 有运行状态的话是它：随换网 reset、随停止回收。direct 的 ping 出口用到时才登记（tunnel/runtimes.rs）。
    /// 新加有连接、后台任务的协议要在这里登记，所以不用通配。
    pub fn runtime(&self) -> Option<Arc<dyn Runtime>> {
        match &self.kind {
            Kind::Hysteria2(o) => Some(o.clone()),
            // 有 grpc 传输层时是它的连接池
            Kind::Socks(o) => o.stack().runtime(),
            Kind::Trojan(o) => o.stack().runtime(),
            Kind::Vless(o) => o.stack().runtime(),
            Kind::WireGuard(o) => Some(o.clone()),
            Kind::Direct(_) => None,
        }
    }

    /// 能转发什么、要下一跳提供什么，见 [`Carriage`]。
    pub fn carriage(&self) -> Carriage {
        let (tcp, udp) = match &self.kind {
            Kind::Direct(_) => (Lower::NONE, Some(Lower::NONE)),
            // UDP ASSOCIATE：控制连接是流，中继的包是报文
            Kind::Socks(_) => (Lower::STREAM, Some(Lower::BOTH)),
            // UDP 也封在流里
            Kind::Trojan(o) => (Lower::STREAM, o.udp().then_some(Lower::STREAM)),
            Kind::Vless(o) => (Lower::STREAM, o.udp().then_some(Lower::STREAM)),
            // 都在 QUIC 上，关了 UDP 也一样要报文
            Kind::Hysteria2(o) => (Lower::PACKET, o.udp().then_some(Lower::PACKET)),
            Kind::WireGuard(_) => (Lower::PACKET, Some(Lower::PACKET)),
        };
        Carriage { tcp, udp }
    }

    fn check_udp(&self) -> io::Result<()> {
        match self.carriage().udp {
            Some(_) => Ok(()),
            None => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("出站 {} 没有开 UDP", self.tag),
            )),
        }
    }

    /// 是 WireGuard 端点的话是它（TUN 的 TCP 对它走包级直通）。
    pub fn wireguard(&self) -> Option<&Arc<WireGuard>> {
        match &self.kind {
            Kind::WireGuard(o) => Some(o),
            _ => None,
        }
    }

    /// 是不是 direct 节点。
    pub fn is_direct(&self) -> bool {
        matches!(self.kind, Kind::Direct(_))
    }

    /// ping 的目标是域名（fake-ip 换回的）时实际 ping 哪个 IP，和客户端 ping 的那个同一种（`v6`）。
    /// 只对 [`echo`](Self::echo) 返回 Some 的节点调用。
    pub async fn echo_target(&self, dial: Dial<'_>, dns: &Dns, v6: bool) -> io::Result<IpAddr> {
        match &self.kind {
            Kind::Direct(o) => o.echo_target(&self.tag, dial, dns, v6).await,
            Kind::WireGuard(o) => {
                o.prepare(dns).await?;
                o.echo_target(dial, dns, v6).await
            }
            Kind::Socks(_) | Kind::Trojan(_) | Kind::Vless(_) | Kind::Hysteria2(_) => {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("出站 {} 不支持 ICMP", self.tag),
                ))
            }
        }
    }

    /// 拨号时要问的 DNS 服务器。检查 DNS 拨号依赖成环用（docs/design/dns-detour.md 第 3 节）。
    /// direct 没有：经过它发 DNS 查询时目标是上游的 IP，不用解析。
    pub fn dns_deps(&self) -> Vec<DnsDep> {
        match &self.kind {
            Kind::Direct(_) => Vec::new(),
            Kind::Socks(o) => o.stack().dns_deps(),
            Kind::Trojan(o) => o.stack().dns_deps(),
            Kind::Vless(o) => o.stack().dns_deps(),
            Kind::Hysteria2(o) => o.dns_deps(),
            Kind::WireGuard(o) => o.dns_deps(),
        }
    }

    /// 建一个 UDP 报文通道。同一个来源经过这个出站的所有 flow 共用它（见 tunnel/udp/mapping.rs）。
    /// - `to`：通道只给一个 flow 用时它发往的地址，直连按它挑出站的网卡（见 [`Dialer::udp_unconnected`](crate::dial::Dialer::udp_unconnected)）；
    /// - `first`：建通道的那个 flow 的目标，trojan、vless 发给服务器（有的会看它）；
    /// - `budget`：`limits.udp-buffer`。流上的通道读到大的帧时，先按它申请额度再收。
    pub async fn connect_packet(
        &self,
        via: Via<'_>,
        dns: &Dns,
        to: Option<SocketAddr>,
        first: &Address,
        budget: &Budget,
    ) -> io::Result<Packet> {
        // 关掉了 UDP 的节点：DNS 的 detour 直接建通道，不经过 packet_targets，这里也要拒绝
        self.check_udp()?;
        match &self.kind {
            Kind::Direct(o) => o.connect_packet(to).await,
            Kind::Socks(o) => o.connect_packet(via, dns, budget).await,
            Kind::Trojan(o) => o.connect_packet(via, dns, first, budget).await,
            Kind::Vless(o) => o.connect_packet(via, dns, first, budget).await,
            Kind::Hysteria2(o) => o.connect_packet(via, dns, budget).await,
            Kind::WireGuard(o) => o.connect_packet(via, dns).await,
        }
    }

    /// 一个 UDP flow 的包可以发往哪些地址，按优先顺序，至少一个。direct 要先把域名解析成 IP；
    /// 代理原样把域名交给上游。
    pub async fn packet_targets(&self, dial: Dial<'_>, dns: &Dns) -> io::Result<Vec<Address>> {
        // 关掉了 UDP 的节点在这里就拒绝，不占通道名额、不握手
        self.check_udp()?;
        match &self.kind {
            Kind::Direct(o) => o.packet_targets(&self.tag, dial, dns).await,
            // 代理原样把域名交给上游
            Kind::Socks(_) | Kind::Trojan(_) | Kind::Vless(_) | Kind::Hysteria2(_) => {
                Ok(vec![dial.dst.clone()])
            }
            Kind::WireGuard(o) => {
                let ip = o.resolve_target(dial, dns, None).await?;
                Ok(vec![Address::from_ip(ip, dial.dst.port())])
            }
        }
    }
}

impl Picked {
    /// 这条路径上节点的 detour 路径（作为 [`Via`]）。
    pub fn via(&self) -> Via<'_> {
        match &self.via {
            Some(picked) => Via::Detour(picked),
            None => Via::Local,
        }
    }

    /// 经整条路径拨号，见 [`Node::connect`]。
    pub async fn connect(&self, dial: Dial<'_>, dns: &Dns) -> io::Result<Stream> {
        self.node.connect(self.via(), dial, dns).await
    }

    /// 经整条路径建报文通道，见 [`Node::connect_packet`]。
    pub async fn connect_packet(
        &self,
        dns: &Dns,
        to: Option<SocketAddr>,
        first: &Address,
        budget: &Budget,
    ) -> io::Result<Packet> {
        self.node
            .connect_packet(self.via(), dns, to, first, budget)
            .await
    }
}
