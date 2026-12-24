//! 端点（`endpoints`，docs/design/endpoint.md）。

use std::time::Duration;

use ipnet::IpNet;
use serde::Deserialize;

use super::de::{one_or_more, present_duration};
use super::secret::Secret;
use crate::session::Network;

/// 端点（docs/design/endpoint.md）：可收发内层 IP 流量的网络端点。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum EndpointConfig {
    Wireguard(Box<WireGuardConfig>),
}

/// WireGuard 端点，docs/design/endpoint.md 第 3 节。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WireGuardConfig {
    pub tag: String,
    /// 本端的内层地址，IPv4、IPv6 各最多一个（前缀长度不用，内层源地址就是这个 IP）。
    #[serde(deserialize_with = "one_or_more")]
    pub address: Vec<IpNet>,
    /// 本端私钥（base64）。
    pub private_key: Secret,
    /// 内层 IP 包最大多大，不写是 1420（WireGuard 的常用值）。
    #[serde(default)]
    pub mtu: Option<u16>,
    /// 对端的 `server` 是域名时用哪个 DNS 服务器解析，不写时按分流表选（purpose=node）。
    #[serde(default)]
    pub server_resolver: Option<String>,
    pub peers: Vec<WireGuardPeerConfig>,
    /// 外层 UDP 监听的端口：写了才能让对端主动握手（对端可以不写 `server`，从它发来的包认地址）。
    #[serde(default)]
    pub listen_port: Option<u16>,
    /// 外层 UDP 经过哪个出站发出，不写是本机直接发。和 `listen-port` 不能同时写，每个对端都要写 `server`。
    /// 见 docs/design/layers.md 第 8 节。写成 `null` 报错：不能悄悄变成直连。
    #[serde(default)]
    pub detour: Option<String>,
    /// 允许对端主动新建哪些内层 flow（docs/design/endpoint.md 第 6 节），默认空：都不允许。
    /// 在路由之前判断，出站模式不能扩大它。这一版只接受发往端点自己内层地址的 flow。
    #[serde(default)]
    pub accept: Vec<AcceptConfig>,
}

/// 一条准入：不同字段之间是"且"，同一字段的列表内是"或"，没写的字段不限制。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AcceptConfig {
    #[serde(default, deserialize_with = "one_or_more")]
    pub network: Vec<Network>,
    /// 内层的目标端口。
    #[serde(default, deserialize_with = "one_or_more")]
    pub port: Vec<u16>,
    /// 内层的源地址（对端那边的哪些地址）。写成空列表报错：空列表等于没写、不限制，和字面意思相反。
    #[serde(default, deserialize_with = "one_or_more")]
    pub source: Vec<IpNet>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WireGuardPeerConfig {
    /// 握手的外层 UDP 地址 `host:port`。只等对端连过来（端点写了 `listen-port`）时可以不写。
    #[serde(default)]
    pub server: Option<String>,
    /// 对端公钥（base64）。
    pub public_key: String,
    #[serde(default)]
    pub pre_shared_key: Option<Secret>,
    /// 这个对端承载哪些内层地址（也是从它收到的包允许的内层源地址），至少一个。
    #[serde(deserialize_with = "one_or_more")]
    pub allowed_ips: Vec<IpNet>,
    /// 多久发一次保活包（`25s`），不写不发。
    #[serde(default, deserialize_with = "present_duration")]
    pub keepalive: Option<Duration>,
}

impl EndpointConfig {
    pub fn tag(&self) -> &str {
        match self {
            EndpointConfig::Wireguard(c) => &c.tag,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            EndpointConfig::Wireguard(_) => "wireguard",
        }
    }
}
