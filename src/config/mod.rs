//! 配置文件结构。这里只是"把 YAML 读成 Rust 结构体"；
//! 引用检查和组装运行时对象在 [`build`]。
//! 字段是 docs/design/config.yaml 的一个最小子集。

pub(crate) mod build;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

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
    #[serde(default)]
    pub limits: LimitsConfig,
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
    /// TUN 网卡：接管路由到这块网卡上的所有 TCP/UDP 流量。
    Tun(TunConfig),
}

/// 哪些流量进网卡由系统路由表决定。默认内核不改路由表（只有网卡自己的网段），
/// 开了 `auto-route` 才把默认路由指向网卡。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TunConfig {
    pub tag: String,
    /// 网卡自己的地址，IPv4、IPv6 各最多一个。网段里要有网卡地址的下一个地址：
    /// 转发 TCP 时用它当源地址，`system-dns` 也在这个地址上。
    #[serde(default = "default_tun_address", deserialize_with = "one_or_many")]
    pub address: Vec<IpNet>,
    /// 把系统 DNS 设成 `address` 的下一个地址，发往那里 53 端口的查询直接交给 DNS 模块
    /// （隐含一条最前面的 hijack-dns 规则）。macOS 上还不支持。
    #[serde(default)]
    pub system_dns: bool,
    /// 把系统的默认路由指向网卡，`address` 里有的那种 IP 全部进网卡（本机网段除外）。
    /// 内核自己连出去的 socket 会绑定物理网卡（Linux 上是打标记），不会绕回网卡。
    #[serde(default)]
    pub auto_route: bool,
    /// 开了 `auto-route` 时不进网卡的网段。
    #[serde(default, deserialize_with = "one_or_many")]
    pub route_exclude: Vec<IpNet>,
    /// 开了 `auto-route` 时，网卡接不住的流量不让走：`address` 里没有 IPv6 时禁止 IPv6；
    /// Windows 上开了 `system-dns` 时，禁止发往其他网卡 DNS 服务器的查询（Windows 会同时问所有网卡的 DNS）。
    /// 内核自己的 socket 不受影响。代价见 docs/design/tun.md。
    #[serde(default)]
    pub strict_route: bool,
    /// 网卡的 MTU，1280 到 65535。大的 MTU 让系统少切分 TCP 段、少分片 UDP 包，
    /// 系统发出去时还会按真实网络重新切分，所以默认用 9000（和 sing-box 一样）。
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
}

fn default_tun_mtu() -> u16 {
    9000
}

fn default_tun_address() -> Vec<IpNet> {
    vec!["172.19.0.1/30".parse().expect("合法的网段")]
}

/// TUN 网段里网卡地址的下一个：转发 TCP 时当作源地址，开了 `system-dns` 时也是 DNS 地址。
/// 网段放不下时返回 None，[`build`] 检查配置时会报错。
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
            | InboundConfig::Tun(TunConfig { tag, .. }) => tag,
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
    Socks(SocksOutboundConfig),
}

/// 上游 socks5 代理，`server` 写成 `host:port`。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SocksOutboundConfig {
    pub tag: String,
    pub server: String,
    /// `server` 是域名时用哪个 DNS 服务器解析它。是域名时必须写。
    pub server_resolve: Option<String>,
    /// 用户名密码认证（RFC 1929），两个要么都写，要么都不写。
    pub username: Option<String>,
    pub password: Option<String>,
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

/// 资源上限，整个内核共用（不分入站）。都可以不写，默认值按桌面准备；
/// 内存紧的环境（比如 iOS 的 Network Extension）把它们调小，不用改代码。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// 最多同时有多少个 UDP NAT 映射（每个来源一个），满了丢掉新来源的包。
    /// 映射每经过一个出站就有一个通道：一个 socket 和一块 64 KiB 的收包缓冲。
    pub udp_mappings: usize,
    /// UDP 映射多久没有客户端发出的包就结束，空闲这么久的 flow 也要重新路由；socks5 的 UDP 关联同样。
    /// 只有发出的包算：full-cone 下谁都能往映射的端口发包，回包也续命的话，
    /// 外面一直发包就能让映射一直占着名额。只收不发的应用因此会在超时后断开。
    /// RFC 4787 要求不少于 2 分钟（REQ-5），只要求发出的包续命（REQ-6），建议 5 分钟（REQ-5c）。
    #[serde(deserialize_with = "duration")]
    pub udp_timeout: Duration,
    /// 排队中的 UDP 包（还没发出去的、还没交给入站的）最多占多少字节，超出就丢包。
    /// 各处的队列只限包数，包最大 64 KiB，靠这个保证最坏情况的内存。
    #[serde(deserialize_with = "size")]
    pub udp_buffer: usize,
    /// DNS 缓存最多多少条。一条是（服务器, 域名, 记录类型）。
    pub dns_cache: usize,
    /// 最多同时有多少个发给上游、还在等应答的 DNS 查询（A、AAAA 各算一个），满了排队等。
    /// 每个查询占一块 64 KiB 的收包缓冲。
    pub dns_inflight: usize,
    /// 所有入站最多同时处理多少条 TCP 连接（包括 socks5 UDP 关联的控制连接、TUN 接管的连接），
    /// 满了直接关闭新连接。
    pub tcp_connections: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            udp_mappings: 1024,
            udp_timeout: Duration::from_secs(5 * 60),
            udp_buffer: 8 << 20,
            dns_cache: 4096,
            dns_inflight: 128,
            tcp_connections: 1024,
        }
    }
}

/// 时长写成 `30s`、`5m`、`1h`。
fn duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    with_unit(&text, &[("s", 1), ("m", 60), ("h", 60 * 60)])
        .map(Duration::from_secs)
        .ok_or_else(|| D::Error::custom(format!("时长 `{text}` 要写成 30s、5m、1h 这样")))
}

/// 大小写成 `512KiB`、`8MiB`、`1GiB`。
fn size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<usize, D::Error> {
    let text = String::deserialize(deserializer)?;
    with_unit(
        &text,
        &[("KiB", 1 << 10), ("MiB", 1 << 20), ("GiB", 1 << 30)],
    )
    .and_then(|n| usize::try_from(n).ok())
    .ok_or_else(|| D::Error::custom(format!("大小 `{text}` 要写成 512KiB、8MiB 这样")))
}

/// "数字 + 单位"换算成最小单位。单位不认识、数字不合法或者溢出时返回 None。
fn with_unit(text: &str, units: &[(&str, u64)]) -> Option<u64> {
    units.iter().find_map(|&(unit, scale)| {
        text.strip_suffix(unit)?
            .parse::<u64>()
            .ok()?
            .checked_mul(scale)
    })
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
    fn limits() {
        let limits = |text: &str| {
            parse(&format!(
                "inbounds: []\noutbounds: []\nlimits: {{ {text} }}"
            ))
            .map(|c| c.limits)
        };
        let l = limits("udp-timeout: 2m, udp-buffer: 1MiB").unwrap();
        assert_eq!(l.udp_timeout, Duration::from_secs(120));
        assert_eq!(l.udp_buffer, 1 << 20);
        assert_eq!(l.dns_cache, 4096, "没写的用默认值");
        for bad in [
            "udp-timeout: 300",
            "udp-timeout: 5ms",
            "udp-buffer: 8MB",
            "udp-buffer: -1KiB",
            "udp-buffer: 99999999999GiB",
            "udp-mapping: 1",
        ] {
            assert!(limits(bad).is_err(), "{bad}");
        }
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
