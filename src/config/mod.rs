//! 配置文件结构。这里只是"把 YAML 读成 Rust 结构体"；
//! 引用检查和组装运行时对象在 [`build`]。
//! 字段是 docs/dns-design/config.yaml 的一个最小子集。

pub(crate) mod build;

use std::net::SocketAddr;

use anyhow::Context;
use ipnet::IpNet;
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Config {
    pub dns: DnsConfig,
    pub inbounds: Vec<InboundConfig>,
    pub outbounds: Vec<OutboundConfig>,
    pub route: RouteConfig,
}

impl Config {
    /// 从文本解析。只收文本、不读文件：配置从哪来（文件、App 传入、远程下载）是外壳的事。
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        serde_yaml_ng::from_str(text).context("配置格式错误")
    }
}

/// `type` 字段决定是哪一种入站。
#[derive(Debug, Deserialize)]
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
    /// TUN 网卡：接管路由到这块网卡上的所有 TCP/UDP 流量。接管哪些 IP 由系统路由表决定，内核暂不修改。
    Tun {
        tag: String,
        /// 网卡自己的地址，IPv4、IPv6 各最多一个。网段里要有网卡地址的下一个地址：
        /// 转发 TCP 时用它当源地址，`system-dns` 也在这个地址上。
        #[serde(default = "default_tun_address", deserialize_with = "one_or_many")]
        address: Vec<IpNet>,
        /// 发往 `address` 下一个地址 53 端口的查询直接交给 DNS 模块（隐含一条最前面的 hijack-dns 规则）。
        /// 把系统 DNS 设置成这个地址的部分还没做，现在要手动设置。
        #[serde(default, rename = "system-dns")]
        system_dns: bool,
    },
}

fn default_tun_address() -> Vec<IpNet> {
    vec!["172.19.0.1/30".parse().expect("合法的网段")]
}

impl InboundConfig {
    pub fn tag(&self) -> &str {
        match self {
            InboundConfig::Socks { tag, .. }
            | InboundConfig::Direct { tag, .. }
            | InboundConfig::Tun { tag, .. } => tag,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum OutboundConfig {
    Direct {
        tag: String,
        #[serde(default)]
        resolve: DirectResolveConfig,
    },
    /// 上游 socks5 代理，`server` 写成 `host:port`。
    Socks {
        tag: String,
        server: String,
        /// `server` 是域名时用哪个 DNS 服务器解析它。是域名时必须写。
        #[serde(rename = "server-resolve")]
        server_resolve: Option<String>,
        /// 用户名密码认证（RFC 1929），两个要么都写，要么都不写。
        username: Option<String>,
        password: Option<String>,
    },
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsConfig {
    pub servers: Vec<DnsServerConfig>,
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    /// 所有规则都没命中时用的服务器。
    #[serde(rename = "final")]
    pub final_server: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsServerConfig {
    pub tag: String,
    /// 目前只支持 `udp://IP` 或 `udp://IP:端口`（默认 53）。
    pub address: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsRuleConfig {
    #[serde(rename = "match")]
    pub matcher: DnsMatchConfig,
    pub server: String,
}

/// 规则写法同路由：不同字段之间是"且"，同一字段的列表内是"或"。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsMatchConfig {
    #[serde(default, deserialize_with = "one_or_many")]
    pub inbound: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain: Vec<String>,
    /// 是谁在问。
    #[serde(default, deserialize_with = "one_or_many")]
    pub purpose: Vec<PurposeConfig>,
    /// 哪个出站在拨号时问。写了它，就只会匹配 purpose=dial 的查询。
    #[serde(default, deserialize_with = "one_or_many")]
    pub outbound: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PurposeConfig {
    Client,
    Route,
    Dial,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// 所有规则都没命中时用的出站。
    #[serde(rename = "final")]
    pub final_outbound: String,
}

/// 写了 `outbound`（交给出站）或 `action`（特殊处理）的规则是终点，命中就结束，两者只能写一个。
/// 都没写的规则只修改连接（`override`），然后继续往下匹配。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RuleConfig {
    #[serde(rename = "match")]
    pub matcher: MatchConfig,
    pub outbound: Option<String>,
    pub action: Option<ActionConfig>,
    /// 把目标改成这个地址（`host:port`），用来做端口转发、反向代理。后面的规则看到的是新目标。
    #[serde(rename = "override")]
    pub override_dst: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionConfig {
    /// 把这条连接当作 DNS 查询，交给 DNS 模块回答。
    HijackDns,
}

/// 同一条规则里，不同字段之间是"且"，同一字段的列表内是"或"。不写的字段不参与判断。
/// 只有一个值时可以不写成列表：`port: 53` 和 `port: [53]` 一样。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MatchConfig {
    /// 入站 tag。
    #[serde(default, deserialize_with = "one_or_many")]
    pub inbound: Vec<String>,
    /// 目标端口。
    #[serde(default, deserialize_with = "one_or_many")]
    pub port: Vec<u16>,
    /// `example.com` 只匹配它本身；`+.example.com` 匹配它本身和所有子域名。
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain: Vec<String>,
    /// 需要 IP 才能判断：目标是域名时，走到这里才解析（惰性解析）。
    #[serde(default, deserialize_with = "one_or_many")]
    pub ip_cidr: Vec<IpNet>,
}

/// 匹配条件既可以写一个值，也可以写列表。
/// 先读成 YAML 值再分情况转换，这样写错时的报错能指出具体是哪个值不对。
fn one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let value = serde_yaml_ng::Value::deserialize(deserializer)?;
    if value.is_sequence() {
        serde_yaml_ng::from_value(value).map_err(D::Error::custom)
    } else {
        serde_yaml_ng::from_value(value)
            .map(|one| vec![one])
            .map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(extra: &str) -> anyhow::Result<Config> {
        Config::parse(&format!(
            "dns: {{ servers: [], final: x }}
route: {{ final: x }}
{extra}"
        ))
    }

    #[test]
    fn one_or_many() {
        let m: DnsMatchConfig =
            serde_yaml_ng::from_str("{ purpose: dial, outbound: [a, b] }").unwrap();
        assert_eq!(m.purpose, vec![PurposeConfig::Dial]);
        assert_eq!(m.outbound, vec!["a", "b"]);
        assert!(serde_yaml_ng::from_str::<DnsMatchConfig>("{ purpose: dail }").is_err());
    }

    #[test]
    fn unknown_fields() {
        let socks_with_users =
            "inbounds: [{ tag: s, type: socks, listen: '127.0.0.1:1080', users: [] }]
outbounds: []";
        assert!(parse(socks_with_users).is_err());
        let direct_with_detour = "inbounds: []
outbounds: [{ tag: d, type: direct, detour: x }]";
        assert!(parse(direct_with_detour).is_err());
        assert!(
            parse(
                "inbounds: []
outbounds: [{ tag: d, type: direct }]"
            )
            .is_ok()
        );
    }
}
