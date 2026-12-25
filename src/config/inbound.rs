//! 入站，和托管模式下 App 要给网卡做的设置。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::IpNet;
use serde::Deserialize;

use super::Config;
use super::de::one_or_more;
use super::dns::DnsServerKind;

/// 托管模式下 App 要给网卡做的设置（iOS 上是 NEPacketTunnelNetworkSettings）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedTun {
    /// 网卡地址和网段，IPv4、IPv6 各最多一个。
    pub address: Vec<IpNet>,
    pub mtu: u16,
    /// 开了 `system-dns` 时，系统 DNS 要设成这些地址（网卡地址的下一个）；没开时为空。
    pub dns: Vec<IpAddr>,
    /// 要进网卡的路由。开了 `auto-route` 时是 `address` 里有的那种 IP 的默认路由；没开时是 fake-ip 地址池里
    /// `address` 有的那种 IP 的网段（只接管假 IP），没有 fake-ip 时为空（只有网卡自己的网段进来，和桌面上一样）。
    pub routes: Vec<IpNet>,
    /// 不进网卡的网段：`route-exclude` 里 `address` 有的那种 IP 的部分。没开 `auto-route` 时为空。
    pub route_exclude: Vec<IpNet>,
}

impl Config {
    /// 托管模式下 App 要给网卡做的设置。配置已经按托管模式检查过（`build_with` 的 `hosted`）。
    pub(crate) fn hosted_tun(&self) -> HostedTun {
        let tun = self
            .inbounds
            .iter()
            .find_map(|i| match i {
                InboundConfig::Tun(tun) => Some(tun),
                _ => None,
            })
            .expect("按托管模式检查过：正好一个 TUN 入站");
        let dns = if tun.system_dns {
            tun.address
                .iter()
                .map(|net| tun_peer(net).expect("按托管模式检查过"))
                .collect()
        } else {
            Vec::new()
        };
        let has_family = |net: &IpNet| {
            tun.address
                .iter()
                .any(|a| a.addr().is_ipv4() == net.addr().is_ipv4())
        };
        let (routes, route_exclude) = if tun.auto_route {
            let routes = tun
                .address
                .iter()
                .map(|net| {
                    let any = match net {
                        IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        IpNet::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    };
                    IpNet::new(any, 0).expect("前缀 0 合法")
                })
                .collect();
            let exclude = tun
                .route_exclude
                .iter()
                .copied()
                .filter(has_family)
                .collect();
            (routes, exclude)
        } else {
            let fake = self
                .dns
                .servers
                .iter()
                .filter(|s| s.kind == Some(DnsServerKind::FakeIp))
                .flat_map(|s| {
                    let v4 = s.inet4_range.map(|n| IpNet::V4(n.trunc()));
                    let v6 = s.inet6_range.map(|n| IpNet::V6(n.trunc()));
                    v4.into_iter().chain(v6)
                })
                .filter(has_family)
                .collect();
            (fake, Vec::new())
        };
        HostedTun {
            address: tun.address.clone(),
            mtu: tun.mtu(),
            dns,
            routes,
            route_exclude,
        }
    }
}

/// `type` 字段决定是哪一种入站。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum InboundConfig {
    Socks {
        tag: String,
        listen: SocketAddr,
    },
    /// 不握手，TCP 和 UDP 原样交给路由，目标是监听地址本身。当 DNS 服务器用时配一条 hijack-dns 规则。
    Direct {
        tag: String,
        listen: SocketAddr,
    },
    /// TUN 网卡：接管路由到这块网卡上的所有 TCP/UDP 流量。
    Tun(TunConfig),
    /// 透明代理（只有 Linux）：防火墙用 TPROXY 交来的 TCP/UDP，目标是客户端原来要去的地址。
    /// 内核只打开监听，防火墙规则和策略路由由用户自己写（docs/design/tproxy.md 第 3 节）。
    Tproxy {
        tag: String,
        /// TCP 和 UDP 同一个地址。`[::]` 同时收 IPv4 和 IPv6。
        listen: SocketAddr,
    },
}

/// 哪些流量进网卡由系统路由表决定。默认内核不改路由表（只有网卡自己的网段），
/// 开了 `auto-route` 才把默认路由指向网卡。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TunConfig {
    pub tag: String,
    /// 网卡自己的地址，IPv4、IPv6 各最多一个。网段里要有网卡地址的下一个地址：
    /// 转发 TCP 时用它当源地址，`system-dns` 也在这个地址上。
    #[serde(default = "default_tun_address", deserialize_with = "one_or_more")]
    pub address: Vec<IpNet>,
    /// 把系统 DNS 设成 `address` 的下一个地址，发往那里 53 端口的查询直接交给 DNS 模块
    /// （隐含一条最前面的 hijack-dns 规则）。macOS 上内核自己打开网卡时还不支持；
    /// 托管模式下由 App 设置系统 DNS（iOS 上是 NEDNSSettings）。
    #[serde(default)]
    pub system_dns: bool,
    /// 把系统的默认路由指向网卡，`address` 里有的那种 IP 全部进网卡（本机网段除外）。
    /// 内核自己连出去的 socket 会绑定物理网卡（Linux 上是打标记），不会绕回网卡。
    /// 托管模式下由 App 按 [`HostedTun`] 给的路由装进系统，NE 进程自己的 socket 本来就不进隧道。
    #[serde(default)]
    pub auto_route: bool,
    /// 开了 `auto-route` 时不进网卡的网段。
    #[serde(default, deserialize_with = "one_or_more")]
    pub route_exclude: Vec<IpNet>,
    /// 开了 `auto-route` 时，网卡接不住的流量不让走：`address` 里没有 IPv6 时禁止 IPv6；
    /// Windows 上开了 `system-dns` 时，禁止发往其他网卡 DNS 服务器的查询（Windows 会同时问所有网卡的 DNS）。
    /// 内核自己的 socket 不受影响。代价见 docs/design/tun.md。
    #[serde(default)]
    pub strict_route: bool,
    /// 网卡的 MTU，1280 到 65535。大的 MTU 让系统少切分 TCP 段、少分片 UDP 包，
    /// 系统发出去时还会按真实网络重新切分，所以桌面上默认用 9000。
    /// `None` 是没写：经过 [`Config`] 解析时已经按 [`Defaults::tun_mtu`] 补上，用的时候读 [`mtu()`](Self::mtu)。
    #[serde(default)]
    pub mtu: Option<u16>,
}

/// 桌面上 tun 的默认 MTU，见 [`TunConfig::mtu`]。
pub(super) const DESKTOP_TUN_MTU: u16 = 9000;

impl TunConfig {
    /// 网卡的 MTU。没写又没经过 [`Config`] 补齐时（直接反序列化 `TunConfig`）按桌面默认值。
    pub fn mtu(&self) -> u16 {
        self.mtu.unwrap_or(DESKTOP_TUN_MTU)
    }
}

pub(super) fn default_tun_address() -> Vec<IpNet> {
    vec!["172.19.0.1/30".parse().expect("合法的网段")]
}

/// TUN 网段里网卡地址的下一个：转发 TCP 时当作源地址，开了 `system-dns` 时也是 DNS 地址。
/// 网段放不下时返回 None，[`build`](crate::build) 检查配置时会报错。
pub fn tun_peer(net: &IpNet) -> Option<IpAddr> {
    let next = match net {
        IpNet::V4(n) => IpAddr::V4(Ipv4Addr::from_bits(n.addr().to_bits().checked_add(1)?)),
        IpNet::V6(n) => IpAddr::V6(Ipv6Addr::from_bits(n.addr().to_bits().checked_add(1)?)),
    };
    // IPv4 网段最后一个是广播地址（/31、/32 没有）
    let broadcast = matches!(net, IpNet::V4(n) if n.prefix_len() < 31 && next == n.broadcast());
    (net.contains(&next) && !broadcast).then_some(next)
}

impl InboundConfig {
    pub fn tag(&self) -> &str {
        match self {
            InboundConfig::Socks { tag, .. }
            | InboundConfig::Direct { tag, .. }
            | InboundConfig::Tun(TunConfig { tag, .. })
            | InboundConfig::Tproxy { tag, .. } => tag,
        }
    }

    /// 监听端口的入站（socks、direct、tproxy）在配置里写的地址：direct 出站不连它们，
    /// 见 [`Dialer::own_listener`](crate::dial::Dialer::own_listener)。
    pub(crate) fn listen(&self) -> Option<SocketAddr> {
        match self {
            InboundConfig::Socks { listen, .. }
            | InboundConfig::Direct { listen, .. }
            | InboundConfig::Tproxy { listen, .. } => Some(*listen),
            InboundConfig::Tun(_) => None,
        }
    }

    /// 要不要内核自己的 socket 防回环（`platform::Network`）：开了 auto-route 的 TUN，tproxy。
    #[cfg(desktop)]
    pub(crate) fn protects_sockets(&self) -> bool {
        match self {
            InboundConfig::Tun(tun) => tun.auto_route,
            InboundConfig::Tproxy { .. } => cfg!(target_os = "linux"),
            InboundConfig::Socks { .. } | InboundConfig::Direct { .. } => false,
        }
    }
}
