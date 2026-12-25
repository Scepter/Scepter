//! 路由规则和规则集。

use std::time::Duration;

use ipnet::IpNet;
use serde::Deserialize;

use super::de::{one_or_more, opt_duration_ms, present_map};
use super::secret::Url;
use crate::domain::DomainFields;
use crate::mode::Mode;
use crate::route::RejectMethod;
use crate::session::Network;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// 所有规则都没命中时用的出站。
    #[serde(rename = "final")]
    pub final_outbound: String,
    /// 启动时的出站模式。宿主保存了用户选的模式时用保存的（docs/design/mode.md 第 5 节）。
    #[serde(default)]
    pub default_mode: Mode,
    /// 全局模式交给谁（节点或分组），没写是 `final`。
    #[serde(default)]
    pub global: Option<String>,
    /// 直连模式交给谁，要是 `type: direct` 的节点。没写是第一个 direct 节点，一个也没有时内核自己建一个。
    #[serde(default)]
    pub direct: Option<String>,
}

/// 一条路由规则：命中 `match` 就执行 `action`。`route`、`hijack-dns`、`reject` 是终点，命中就结束；
/// `override`、`sniff` 只修改连接，然后从下一条继续匹配。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RuleConfig {
    #[serde(rename = "match")]
    pub matcher: MatchConfig,
    pub action: ActionConfig,
}

/// 规则的动作，按 `type` 区分，每种只能写自己的字段。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ActionConfig {
    /// 交给出站（节点、端点或分组）。写了 `override` 时先把目标改成它再交出：条件只按原目标判断一次。
    Route {
        outbound: String,
        #[serde(default, rename = "override")]
        override_dst: Option<String>,
    },
    /// 把目标改成这个地址（`host:port`），用来做端口转发、反向代理，然后继续匹配：后面的规则看到的是新目标。
    Override { target: String },
    /// 读首包，嗅出域名给后面的规则用（docs/design/sniff.md）。
    Sniff(SniffConfig),
    /// 把这条连接当作 DNS 查询，交给 DNS 模块回答。
    HijackDns {},
    /// 拒绝这条连接（UDP 是这个 flow），docs/design/reject.md。
    Reject {
        #[serde(default)]
        method: RejectMethod,
    },
}

/// 规则的 `sniff`（docs/design/sniff.md 第 2 节）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SniffConfig {
    /// 嗅哪些协议：`tls`、`http`（TCP），`quic`（UDP）。
    #[serde(deserialize_with = "one_or_more")]
    pub protocol: Vec<crate::sniff::Protocol>,
    /// 最多等多久，默认 300ms。
    #[serde(default, deserialize_with = "opt_duration_ms")]
    pub timeout: Option<Duration>,
    /// 嗅出的名字命中这些（写法同 `match.domain`）就当没嗅出，比如 ECH 的公共名。
    #[serde(default, deserialize_with = "one_or_more")]
    pub skip_domain: Vec<String>,
}

/// 同一条规则里，不同字段之间是"且"，同一字段的列表内是"或"。不写的字段不参与判断。
/// 例外是四个域名字段：它们之间也是"或"（见 [`domain`](Self::domain)）。
/// 只有一个值时可以不写成列表：`port: 53` 和 `port: [53]` 一样。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MatchConfig {
    /// 入站 tag。
    #[serde(default, deserialize_with = "one_or_more")]
    pub inbound: Vec<String>,
    /// 现在连着的 Wi-Fi 的名字，逐字节比较。不知道名字、没连 Wi-Fi、默认网卡不是 Wi-Fi 时都不命中
    /// （docs/design/network-change.md 第 3 节）。
    #[serde(default, deserialize_with = "one_or_more")]
    pub ssid: Vec<String>,
    /// `tcp`、`udp`、`icmp`（docs/design/icmp.md 第 2 节）。
    #[serde(default, deserialize_with = "one_or_more")]
    pub network: Vec<Network>,
    /// 目标端口。写了它的规则不会命中 ICMP（没有端口）。
    #[serde(default, deserialize_with = "one_or_more")]
    pub port: Vec<u16>,
    /// `example.com` 只匹配它本身；`+.example.com` 匹配它本身和所有子域名。
    /// `domain`、`domain-keyword`、`domain-wildcard`、`domain-regex` 合起来是一个条件：
    /// 有一项命中就算（不是"且"），都没写才不参与判断。写法见 docs/design/domain-match.md。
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
    /// 需要 IP 才能判断：目标是域名时，走到这里才解析（惰性解析）。
    #[serde(default, deserialize_with = "one_or_more")]
    pub ip_cidr: Vec<IpNet>,
    /// 规则集的 tag：目标在所列任何一个集合里（域名条目先判，都没命中且集合有网段时才解析）。
    /// 是一个独立的条件，和其他字段（包括域名组、`ip-cidr`）是"且"，见 docs/design/rule-set.md 4.1。
    #[serde(default, deserialize_with = "one_or_more")]
    pub rule_set: Vec<String>,
}

/// 一个规则集的声明。来源恰好写一个（docs/design/rule-set.md 第 2 节）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RuleSetConfig {
    pub tag: String,
    /// 直接写在配置里的名单：字段同文件里的 `entries`。
    #[serde(default, deserialize_with = "present_map")]
    pub inline: Option<RuleSetEntries>,
    /// 资源目录下的相对路径（文件格式见 docs/design/rule-set.md 第 3 节）。
    #[serde(default)]
    pub path: Option<String>,
    /// 远程名单（https），下载到缓存目录，下载下来的新版本下次启动生效（docs/design/rule-set.md 7.4）。
    #[serde(default)]
    pub url: Option<Url>,
    /// `url` 多久刷新一次，默认 24h，最少 1h。
    #[serde(default, deserialize_with = "opt_duration_ms")]
    pub interval: Option<Duration>,
    /// 下载 `url` 经哪个出站（节点或分组），不写用直连模式的目标。
    #[serde(default)]
    pub detour: Option<String>,
}

/// 名单的条目：五个地址字段，写法同 `match` 里的同名字段，只有一个值时可以不写成列表。
/// 任何一项命中就算（和 `match` 里域名条件与 `ip-cidr` 是"且"不同）。值在加载名单时检查。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RuleSetEntries {
    #[serde(default, deserialize_with = "one_or_more")]
    pub domain: Vec<String>,
    #[serde(default, deserialize_with = "one_or_more")]
    pub domain_keyword: Vec<String>,
    #[serde(default, deserialize_with = "one_or_more")]
    pub domain_wildcard: Vec<String>,
    #[serde(default, deserialize_with = "one_or_more")]
    pub domain_regex: Vec<String>,
    #[serde(default, deserialize_with = "one_or_more")]
    pub ip_cidr: Vec<String>,
}

impl MatchConfig {
    pub fn domains(&self) -> DomainFields<'_> {
        DomainFields {
            domain: &self.domain,
            keyword: &self.domain_keyword,
            wildcard: &self.domain_wildcard,
            regex: &self.domain_regex,
        }
    }
}
