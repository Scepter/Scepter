//! DNS 服务器和分流表。

use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;

use super::de::{one_or_more, present_map};
use super::secret::Url;
use super::transport::TlsConfig;
use crate::domain::DomainFields;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsConfig {
    pub servers: Vec<DnsServerConfig>,
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    /// 所有规则都没命中时用的服务器。不能是 fake-ip。
    #[serde(rename = "final")]
    pub final_server: String,
    /// real-ip 反查：记下客户端查询拿到的真实 IP 是哪个域名的，连接目标是这个 IP 时，
    /// 用这个域名匹配路由的域名规则（只是提示，目标还是这个 IP，见 docs/design/tun.md 4.2）。
    #[serde(default)]
    pub reverse_mapping: bool,
}

impl DnsConfig {
    /// 分流表引用的所有规则集。
    pub fn rule_sets(&self) -> std::collections::HashSet<&str> {
        self.rules
            .iter()
            .flat_map(|r| r.matcher.rule_set.iter().map(String::as_str))
            .collect()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsServerConfig {
    pub tag: String,
    /// 不写是普通的上游服务器，要写 `address`。
    #[serde(rename = "type", default)]
    pub kind: Option<DnsServerKind>,
    /// 普通上游的地址：`udp://`、`tcp://`、`tls://`、`https://` 加 IP（docs/design/dns-transport.md 第 2 节）。
    #[serde(default)]
    pub address: Option<Url>,
    /// `tls://`、`https://` 的 TLS 设置（和节点同一个块，docs/design/tls.md 第 6 节）。
    #[serde(default, deserialize_with = "present_map")]
    pub tls: Option<TlsConfig>,
    /// 查询本身从哪个出站（节点或分组）发出，不写时本机直接发。见 docs/design/dns-detour.md。
    /// 写成 `null` 报错：不能悄悄变成直连。
    #[serde(default)]
    pub detour: Option<String>,
    /// 发给这台上游的查询带上的客户端子网（ECS，RFC 7871）：网段，或者 IP（IPv4 取 /24、IPv6 取 /56）。
    /// 客户端查询里原有的 ECS 换成它。见 docs/design/dns-transport.md 第 7 节。
    #[serde(default)]
    pub client_subnet: Option<String>,
    /// fake-ip 的 IPv4 地址池。
    #[serde(default)]
    pub inet4_range: Option<Ipv4Net>,
    /// fake-ip 的 IPv6 地址池。
    #[serde(default)]
    pub inet6_range: Option<Ipv6Net>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsServerKind {
    /// 不真解析，从地址池里发假 IP，记下"假 IP ↔ 域名"。
    FakeIp,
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
    #[serde(default, deserialize_with = "one_or_more")]
    pub inbound: Vec<String>,
    /// 写法同路由规则的 `ssid`。写了它就不会命中 `node` 查询：节点用哪台服务器在加载配置时就定下来了。
    #[serde(default, deserialize_with = "one_or_more")]
    pub ssid: Vec<String>,
    /// 写法同路由规则的 `domain`；四个域名字段之间是"或"，见 [`MatchConfig::domain`]。
    #[serde(default, deserialize_with = "one_or_more")]
    pub domain: Vec<String>,
    /// 域名里含有这段文字（不分大小写，点也照样算，可以跨标签）。
    #[serde(default, deserialize_with = "one_or_more")]
    pub domain_keyword: Vec<String>,
    /// 通配符，要匹配整个域名：`*` 是任意多个字符、`?` 是一个字符，都可以是点。
    /// `*.example.com` 命中所有子域名，不命中 `example.com` 本身。
    #[serde(default, deserialize_with = "one_or_more")]
    pub domain_wildcard: Vec<String>,
    /// 正则（regex crate 的语法，关了 Unicode），不分大小写，不自动加 `^…$`。
    #[serde(default, deserialize_with = "one_or_more")]
    pub domain_regex: Vec<String>,
    /// 规则集的 tag：查询名在所列集合的域名部分里（网段不参与，DNS 选上游时还没有 IP）。
    /// 和其他字段（包括四个域名字段）是"且"，见 docs/design/rule-set.md 4.2。写了它也不会命中 `node` 查询（同 `ssid`）：名单会在运行中更新。
    #[serde(default, deserialize_with = "one_or_more")]
    pub rule_set: Vec<String>,
    /// 是谁在问。
    #[serde(default, deserialize_with = "one_or_more")]
    pub purpose: Vec<PurposeConfig>,
    /// 哪个出站在拨号时问（或哪个节点在解析自己）。写了它，就只会匹配 purpose 是 dial、node 的查询。
    #[serde(default, deserialize_with = "one_or_more")]
    pub outbound: Vec<String>,
    /// 客户端查询的记录类型。只有客户端的查询带着类型（内核自己解析时 A、AAAA 一起查），
    /// 所以写了它就要写 `purpose: client`。
    #[serde(default, deserialize_with = "one_or_more")]
    pub qtype: Vec<QtypeConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum QtypeConfig {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Ptr,
    Soa,
    Srv,
    Txt,
    Svcb,
    Https,
}

impl DnsMatchConfig {
    pub fn domains(&self) -> DomainFields<'_> {
        DomainFields {
            domain: &self.domain,
            keyword: &self.domain_keyword,
            wildcard: &self.domain_wildcard,
            regex: &self.domain_regex,
        }
    }
}

impl QtypeConfig {
    pub fn code(self) -> u16 {
        match self {
            QtypeConfig::A => 1,
            QtypeConfig::Ns => 2,
            QtypeConfig::Cname => 5,
            QtypeConfig::Soa => 6,
            QtypeConfig::Ptr => 12,
            QtypeConfig::Mx => 15,
            QtypeConfig::Txt => 16,
            QtypeConfig::Aaaa => 28,
            QtypeConfig::Srv => 33,
            QtypeConfig::Svcb => 64,
            QtypeConfig::Https => 65,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PurposeConfig {
    Client,
    Route,
    Dial,
    /// 代理节点解析自己的地址、动态 ECH 配置（没写 `server-resolver` / `tls.ech.resolver` 时）。
    Node,
}
