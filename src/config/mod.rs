//! 配置文件结构。这里只是"把 YAML 读成 Rust 结构体"；
//! 引用检查和组装运行时对象在 [`build`]。
//! 字段是 docs/design/config.yaml 的一个最小子集。

pub(crate) mod build;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::Context;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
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
    /// 按托管模式检查整份配置（和 `Instance::start_hosted` 启动时的检查一样），
    /// 返回 App 要给网卡做的设置。App 在打开网卡之前调用。
    pub fn hosted_tun(&self) -> anyhow::Result<HostedTun> {
        build::build_hosted(self, &Default::default(), &Default::default())?;
        let tun = self
            .inbounds
            .iter()
            .find_map(|i| match i {
                InboundConfig::Tun(tun) => Some(tun),
                _ => None,
            })
            .expect("build_hosted 检查过正好一个 TUN 入站");
        let dns = if tun.system_dns {
            tun.address
                .iter()
                .map(|net| tun_peer(net).expect("build_hosted 检查过"))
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
        Ok(HostedTun {
            address: tun.address.clone(),
            mtu: tun.mtu,
            dns,
            routes,
            route_exclude,
        })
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
    /// （隐含一条最前面的 hijack-dns 规则）。macOS 上内核自己打开网卡时还不支持；
    /// 托管模式下由 App 设置系统 DNS（iOS 上是 NEDNSSettings）。
    #[serde(default)]
    pub system_dns: bool,
    /// 把系统的默认路由指向网卡，`address` 里有的那种 IP 全部进网卡（本机网段除外）。
    /// 内核自己连出去的 socket 会绑定物理网卡（Linux 上是打标记），不会绕回网卡。
    /// 托管模式下由 App 按 [`Config::hosted_tun`] 给的路由装进系统，NE 进程自己的 socket 本来就不进隧道。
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
    /// 手动选择的分组，见 docs/design/groups.md。
    Selector(SelectorConfig),
    /// 选延迟最低的成员。
    UrlTest(AutoGroupConfig),
    /// 按顺序用第一个可用的成员。
    Fallback(AutoGroupConfig),
    /// 每条新连接、每个新 UDP flow 轮流用可用的成员。
    LoadBalance(AutoGroupConfig),
}

impl OutboundConfig {
    pub fn tag(&self) -> &str {
        match self {
            OutboundConfig::Direct { tag, .. } => tag,
            OutboundConfig::Socks(c) => &c.tag,
            OutboundConfig::Selector(c) => &c.tag,
            OutboundConfig::UrlTest(c)
            | OutboundConfig::Fallback(c)
            | OutboundConfig::LoadBalance(c) => &c.tag,
        }
    }

    /// 分组的成员（点名的 tag，按书写顺序）。不是分组时为 None。
    pub fn members(&self) -> Option<&[String]> {
        match self {
            OutboundConfig::Selector(c) => Some(&c.members),
            OutboundConfig::UrlTest(c)
            | OutboundConfig::Fallback(c)
            | OutboundConfig::LoadBalance(c) => Some(&c.members),
            OutboundConfig::Direct { .. } | OutboundConfig::Socks(_) => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SelectorConfig {
    pub tag: String,
    /// 点名的出站，可以是分组，可以写在后面。重复的按第一次出现保留。
    pub members: Vec<String>,
    /// 没有保存过选择时用哪个，必须是直接成员。不写就是第一个。
    pub default: Option<String>,
}

/// url-test、fallback 和 load-balance：按健康检查的结果自动选（docs/design/groups.md 第 4、6 节）。
/// 两者字段相同，只有 url-test 能写 `tolerance`（build 检查）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AutoGroupConfig {
    pub tag: String,
    pub members: Vec<String>,
    /// 测试地址，现在只支持 `http://`。
    #[serde(default = "default_test_url")]
    pub url: String,
    /// 测试地址正常返回的状态码。
    #[serde(default = "default_expect")]
    pub expect: u16,
    #[serde(default = "default_interval", deserialize_with = "duration_ms")]
    pub interval: Duration,
    /// 一次测试最多等多久，从开始拨号到收到状态行。
    #[serde(default = "default_test_timeout", deserialize_with = "duration_ms")]
    pub timeout: Duration,
    /// 多久没有新连接经过它就停止定时测试。
    #[serde(default = "default_idle", deserialize_with = "duration_ms")]
    pub idle: Duration,
    /// url-test：新的最快成员要比现在用的快这么多才换。默认 50ms。
    #[serde(default, deserialize_with = "opt_duration_ms")]
    pub tolerance: Option<Duration>,
}

pub fn default_test_url() -> String {
    "http://www.gstatic.com/generate_204".into()
}

pub fn default_expect() -> u16 {
    204
}

pub fn default_interval() -> Duration {
    Duration::from_secs(5 * 60)
}

pub fn default_test_timeout() -> Duration {
    Duration::from_secs(5)
}

fn default_idle() -> Duration {
    Duration::from_secs(30 * 60)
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
    /// 所有规则都没命中时用的服务器。不能是 fake-ip。
    #[serde(rename = "final")]
    pub final_server: String,
    /// real-ip 反查：记下客户端查询拿到的真实 IP 是哪个域名的，连接目标是这个 IP 时，
    /// 用这个域名匹配路由的域名规则（只是提示，目标还是这个 IP，见 docs/design/tun.md 4.2）。
    #[serde(default)]
    pub reverse_mapping: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct DnsServerConfig {
    pub tag: String,
    /// 不写是普通的上游服务器，要写 `address`。
    #[serde(rename = "type")]
    pub kind: Option<DnsServerKind>,
    /// 普通上游的地址。目前只支持 `udp://IP` 或 `udp://IP:端口`（默认 53）。
    pub address: Option<String>,
    /// fake-ip 的 IPv4 地址池。
    pub inet4_range: Option<Ipv4Net>,
    /// fake-ip 的 IPv6 地址池。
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
    /// 客户端查询的记录类型。只有客户端的查询带着类型（内核自己解析时 A、AAAA 一起查），
    /// 所以写了它就要写 `purpose: client`。
    #[serde(default, deserialize_with = "one_or_many")]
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
    /// 最多同时有多少个 UDP 通道（所有映射一起）。一个映射经过几个节点就有几个通道，
    /// 每个是一个 socket 和一块 64 KiB 的收包缓冲（socks 节点还有一条控制连接）。
    /// 满了新 flow 建不了通道，丢掉它的包，已有的不受影响。切换分组、load-balance 都会让一个映射用到更多节点。
    pub udp_channels: usize,
    /// 分组的健康检查最多同时进行几个（每个是一次经过节点的 HTTP 请求）。
    pub probes: usize,
    /// fake-ip 映射表最多多少条（一个域名一条，A 和 AAAA 共用），满了回收最久没用的。
    /// 还不超过地址池能发的地址数；比地址池小得多时，回收的旧地址要过很久才会重新发出（见 dns/fakeip.rs）。
    pub fake_ip: usize,
    /// real-ip 反查最多记多少个 IP，满了挤掉最早的。
    pub reverse_mapping: usize,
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
            udp_channels: 2048,
            probes: 4,
            fake_ip: 16384,
            reverse_mapping: 4096,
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

/// 可以写到毫秒的时长：`50ms`、`5s`、`5m`、`1h`。
fn duration_ms<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    with_unit(
        &text,
        &[
            ("ms", 1),
            ("s", 1000),
            ("m", 60 * 1000),
            ("h", 60 * 60 * 1000),
        ],
    )
    .map(Duration::from_millis)
    .ok_or_else(|| D::Error::custom(format!("时长 `{text}` 要写成 50ms、5s、5m、1h 这样")))
}

fn opt_duration_ms<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Duration>, D::Error> {
    duration_ms(deserializer).map(Some)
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

    #[test]
    fn hosted_tun() {
        let config = |inbounds: &str| {
            Config::parse(&format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: {inbounds}
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
            ))
            .unwrap()
        };
        let tun = config(
            "[{ tag: t, type: tun, system-dns: true, mtu: 1500, address: [10.0.0.1/30, 'fd00::1/126'] }]",
        )
        .hosted_tun()
        .unwrap();
        assert_eq!(tun.mtu, 1500);
        assert_eq!(
            tun.dns,
            vec![
                "10.0.0.2".parse::<IpAddr>().unwrap(),
                "fd00::2".parse().unwrap()
            ]
        );
        assert!(tun.routes.is_empty(), "没开 auto-route 时不装路由");
        let tun = config("[{ tag: t, type: tun }]").hosted_tun().unwrap();
        assert_eq!(tun.address, default_tun_address());
        assert!(tun.dns.is_empty(), "没开 system-dns");

        // auto-route：只给 address 有的那种 IP 装默认路由，route-exclude 也只留这种 IP 的
        let tun = config(
            "[{ tag: t, type: tun, auto-route: true, route-exclude: [192.168.0.0/16, 'fd00::/8'] }]",
        )
        .hosted_tun()
        .unwrap();
        let nets = |v: &[&str]| {
            v.iter()
                .map(|n| n.parse::<IpNet>().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(tun.routes, nets(&["0.0.0.0/0"]));
        assert_eq!(tun.route_exclude, nets(&["192.168.0.0/16"]));
        let tun = config(
            "[{ tag: t, type: tun, auto-route: true, address: [10.0.0.1/30, 'fd00::1/126'] }]",
        )
        .hosted_tun()
        .unwrap();
        assert_eq!(tun.routes, nets(&["0.0.0.0/0", "::/0"]));

        for bad in [
            "[]",
            "[{ tag: t, type: tun }, { tag: u, type: tun, address: 10.1.0.1/30 }]",
            "[{ tag: t, type: tun, auto-route: true, strict-route: true }]",
            "[{ tag: t, type: tun, route-exclude: 192.168.0.0/16 }]",
        ] {
            assert!(config(bad).hosted_tun().is_err(), "{bad}");
        }
        // 托管模式下 TUN 之外的入站照常可以有
        let mixed = "[{ tag: t, type: tun }, { tag: s, type: socks, listen: '127.0.0.1:1080' }]";
        assert!(config(mixed).hosted_tun().is_ok());
    }

    /// fake-ip 和 TUN：没开 auto-route 的托管网卡只接管地址池（网卡有的那种 IP）；地址池不能和网卡网段、
    /// route-exclude 重叠。
    #[test]
    fn hosted_fake_ip() {
        let config = |inbounds: &str| {
            Config::parse(&format!(
                "dns:
  servers:
    - {{ tag: d, address: 'udp://1.1.1.1' }}
    - {{ tag: f, type: fake-ip, inet4-range: 198.18.0.0/15, inet6-range: 'fc00::/18' }}
  final: d
inbounds: {inbounds}
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
            ))
            .unwrap()
        };
        let tun = config("[{ tag: t, type: tun }]").hosted_tun().unwrap();
        assert_eq!(tun.routes, vec!["198.18.0.0/15".parse::<IpNet>().unwrap()]);
        let tun = config("[{ tag: t, type: tun, auto-route: true }]")
            .hosted_tun()
            .unwrap();
        assert_eq!(tun.routes, vec!["0.0.0.0/0".parse::<IpNet>().unwrap()]);
        for bad in [
            "[{ tag: t, type: tun, address: 198.19.0.1/30 }]",
            "[{ tag: t, type: tun, auto-route: true, route-exclude: 198.0.0.0/8 }]",
        ] {
            assert!(config(bad).hosted_tun().is_err(), "{bad}");
        }
    }
}
