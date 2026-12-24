//! 节点（`outbounds`）：各协议的出站，以及分组、路由、detour 能引用的目标 [`Target`]。

use std::time::Duration;

use serde::Deserialize;

use super::de::{mapping, present_bandwidth, present_duration, present_map};
use super::endpoint::EndpointConfig;
use super::group::GroupConfig;
use super::secret::Secret;
use super::transport::{TlsConfig, TransportConfig};

/// 节点：`outbounds` 里的一项，描述怎么连到一个出口。分组在 [`GroupConfig`]，端点在 [`EndpointConfig`]，
/// 三者共用一个名字空间（[`Target`]），路由、分组成员、detour 都按 tag 引用。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum NodeConfig {
    Direct(DirectConfig),
    Socks(Box<SocksOutboundConfig>),
    /// trojan，可以叠 WebSocket，见 docs/design/trojan.md。
    Trojan(Box<TrojanOutboundConfig>),
    /// vless，见 docs/design/vless.md。
    Vless(Box<VlessOutboundConfig>),
    /// Hysteria 2（QUIC），见 docs/design/hysteria2.md。
    Hysteria2(Box<Hysteria2OutboundConfig>),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DirectConfig {
    pub tag: String,
    #[serde(default, deserialize_with = "mapping")]
    pub resolve: DirectResolveConfig,
}

impl NodeConfig {
    pub fn tag(&self) -> &str {
        match self {
            NodeConfig::Direct(c) => &c.tag,
            NodeConfig::Socks(c) => &c.tag,
            NodeConfig::Trojan(c) => &c.tag,
            NodeConfig::Vless(c) => &c.tag,
            NodeConfig::Hysteria2(c) => &c.tag,
        }
    }

    /// 配置里的 `type`。
    pub fn kind(&self) -> &'static str {
        match self {
            NodeConfig::Direct(_) => "direct",
            NodeConfig::Socks(_) => "socks",
            NodeConfig::Trojan(_) => "trojan",
            NodeConfig::Vless(_) => "vless",
            NodeConfig::Hysteria2(_) => "hysteria2",
        }
    }
}

/// 一个可以被路由、分组成员、detour 引用的目标：节点、端点或分组（共用一个名字空间）。
#[derive(Clone, Copy, Debug)]
pub enum Target<'a> {
    Node(&'a NodeConfig),
    Endpoint(&'a EndpointConfig),
    Group(&'a GroupConfig),
}

impl<'a> Target<'a> {
    pub fn tag(self) -> &'a str {
        match self {
            Target::Node(c) => c.tag(),
            Target::Endpoint(c) => c.tag(),
            Target::Group(c) => c.tag(),
        }
    }

    /// 配置里的 `type`。
    pub fn kind(self) -> &'static str {
        match self {
            Target::Node(c) => c.kind(),
            Target::Endpoint(c) => c.kind(),
            Target::Group(c) => c.kind(),
        }
    }
}

/// 上游 socks5 代理，`server` 写成 `host:port`。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SocksOutboundConfig {
    pub tag: String,
    pub server: String,
    /// `server` 是域名时用哪个 DNS 服务器解析它。不写时按分流表选（purpose=node）。
    #[serde(default)]
    pub server_resolver: Option<String>,
    /// 用户名密码认证（RFC 1929），两个要么都写，要么都不写。
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<Secret>,
    /// 经过哪个出站连到 `server`，不写是本机直接连。见 docs/design/layers.md。
    /// 写成 `null` 报错：不能悄悄变成直连。
    #[serde(default)]
    pub detour: Option<String>,
    /// 不写就不套 TLS。
    /// 写成 `null` 报错（不当成没写）。
    #[serde(default, deserialize_with = "present_map")]
    pub tls: Option<TlsConfig>,
    /// 不写就直接跑在（TLS 或裸的）流上。
    #[serde(default, deserialize_with = "present_map")]
    pub transport: Option<TransportConfig>,
}

/// trojan 出站，见 docs/design/trojan.md 第 1 节。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TrojanOutboundConfig {
    pub tag: String,
    pub server: String,
    /// 同 socks：`server` 是域名时用哪个 DNS 服务器解析它，不写时按分流表选。
    /// 动态 ECH 没写 `tls.ech.resolver` 时只继承这里写出来的；两个都没写时按 ECH 的查询名另外查分流表。
    #[serde(default)]
    pub server_resolver: Option<String>,
    pub password: Secret,
    /// 是否经过它转发 UDP。
    #[serde(default = "yes")]
    pub udp: bool,
    /// 经过哪个出站连到 `server`，不写是本机直接连。见 docs/design/layers.md。
    /// 写成 `null` 报错：不能悄悄变成直连。
    #[serde(default)]
    pub detour: Option<String>,
    /// 必须写，`enabled` 也要写：明文 trojan 要明确写 `enabled: false`，不替你决定加不加密。
    #[serde(deserialize_with = "mapping")]
    pub tls: TlsConfig,
    /// 不写就直接跑在（TLS 或裸的）流上。
    #[serde(default, deserialize_with = "present_map")]
    pub transport: Option<TransportConfig>,
}

/// vless 出站，见 docs/design/vless.md 第 1 节。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VlessOutboundConfig {
    pub tag: String,
    pub server: String,
    /// 同 trojan：`server` 是域名时用哪个 DNS 服务器解析它，不写时按分流表选。
    #[serde(default)]
    pub server_resolver: Option<String>,
    /// 用户的 UUID，相当于密码。
    pub uuid: Secret,
    /// 不写就是普通的 vless。写了要开 TLS，不能有 `transport`。
    /// 写成 `null` 报错（不当成没写）。
    #[serde(default)]
    pub flow: Option<VlessFlow>,
    /// 是否经过它转发 UDP。
    #[serde(default = "yes")]
    pub udp: bool,
    /// 经过哪个出站连到 `server`，不写是本机直接连。见 docs/design/layers.md。
    /// 写成 `null` 报错：不能悄悄变成直连。
    #[serde(default)]
    pub detour: Option<String>,
    /// 必须写，`enabled` 也要写，理由同 trojan：vless 自己不加密。
    #[serde(deserialize_with = "mapping")]
    pub tls: TlsConfig,
    /// 不写就直接跑在（TLS 或裸的）流上。
    #[serde(default, deserialize_with = "present_map")]
    pub transport: Option<TransportConfig>,
}

/// vless 的 `flow`，名字是协议规定的。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum VlessFlow {
    #[serde(rename = "xtls-rprx-vision")]
    Vision,
}

/// hysteria2 出站，见 docs/design/hysteria2.md 第 1 节。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Hysteria2OutboundConfig {
    pub tag: String,
    /// `host:port`。端口跳跃时这个端口也在跳跃的范围里。
    pub server: String,
    /// 同 trojan：`server` 是域名时用哪个 DNS 服务器解析它，不写时按分流表选。
    #[serde(default)]
    pub server_resolver: Option<String>,
    /// 认证用的密码（`Hysteria-Auth` 头）。
    pub password: Secret,
    /// 是否经过它转发 UDP。服务器不支持时也不能转发（认证时它会说）。
    #[serde(default = "yes")]
    pub udp: bool,
    /// 上行带宽（`50 mbps`），写了且服务器同意时按它固定速率发（Brutal），不写用 BBR 自己探测。
    #[serde(default, deserialize_with = "present_bandwidth")]
    pub up: Option<u64>,
    /// 下行带宽，告诉服务器按它发给我们；不写是 0（让服务器自己探测）。
    #[serde(default, deserialize_with = "present_bandwidth")]
    pub down: Option<u64>,
    /// 端口跳跃：除了 `server` 的端口，还可以用哪些（`20000-50000`、`443,8443,9000-9100`）。
    #[serde(default)]
    pub hop_ports: Option<String>,
    /// 多久换一次端口，默认 30s，最短 5s。只有写了 `hop-ports` 才能写。
    #[serde(default, deserialize_with = "present_duration")]
    pub hop_interval: Option<Duration>,
    /// 混淆。不写就不混淆。
    #[serde(default, deserialize_with = "present_map")]
    pub obfs: Option<ObfsConfig>,
    /// QUIC 的 TLS（docs/design/tls.md 第 6 节）。不写用默认（内置根证书、校验 server 的主机名）。
    #[serde(default, deserialize_with = "present_map")]
    pub tls: Option<TlsConfig>,
    /// QUIC 的 UDP 包经过哪个出站发出，不写是本机直接发。见 docs/design/layers.md 第 8 节。
    /// 写成 `null` 报错：不能悄悄变成直连。
    #[serde(default)]
    pub detour: Option<String>,
}

/// UDP 包的混淆。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ObfsConfig {
    /// 每个包加盐、异或（docs/design/hysteria2.md 第 1 节）。
    Salamander { password: Secret },
}

fn yes() -> bool {
    true
}

/// 直连出站拨号时怎么拿到 IP。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DirectResolveConfig {
    /// `policy` = 按 DNS 分流表查（purpose=dial, outbound=自己）；也可以写某个 DNS 服务器的 tag。
    #[serde(default = "policy")]
    pub server: String,
    #[serde(default)]
    pub reuse: Reuse,
}

impl Default for DirectResolveConfig {
    fn default() -> Self {
        Self {
            server: policy(),
            reuse: Reuse::default(),
        }
    }
}

fn policy() -> String {
    POLICY.to_string()
}

/// `resolve.server` 的特殊值，所以 DNS 服务器不能叫这个名字。
pub const POLICY: &str = "policy";

/// 连接上已经有路由时解析出的 IP，直连拨号时怎么办。
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reuse {
    /// 是同一个 DNS 服务器解析的就复用，否则重新解析。
    #[default]
    SameUpstream,
    /// 有就复用。
    Always,
    /// 总是重新解析（仍然会用 DNS 缓存）。
    Never,
}
