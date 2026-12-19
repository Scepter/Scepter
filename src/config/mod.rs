//! 配置文件结构。这里只是"把 YAML 读成 Rust 结构体"；
//! 引用检查和组装运行时对象在 [`build`]。
//! 字段是 docs/design/config.yaml 的一个最小子集。

pub(crate) mod build;
mod control;
mod graph;
mod plan;
mod secret;

pub use control::{ControlApiConfig, ControlListen};
pub use plan::{GroupPreview, MemberPreview};
pub use secret::{Secret, Url, mask_url};

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer};

use crate::domain::DomainFields;
use crate::mode::{Mode, ModeInfo};
use crate::route::RejectMethod;
use crate::session::Network;

/// 解析好的配置，没写的项已经按 [`Defaults`] 补齐。只能从文本解析（[`Config::parse`]、[`Config::parse_with`]）：
/// 解析前对整份文本的检查不能绕过。
#[derive(Debug)]
pub struct Config {
    pub dns: DnsConfig,
    pub inbounds: Vec<InboundConfig>,
    /// 节点。
    pub outbounds: Vec<NodeConfig>,
    /// 端点（docs/design/endpoint.md）。出站侧和节点一样能被分组、路由、DNS detour 引用（第 4 节）。
    pub endpoints: Vec<EndpointConfig>,
    pub groups: Vec<GroupConfig>,
    pub route: RouteConfig,
    /// 规则集（docs/design/rule-set.md），路由规则和 DNS 分流表用 `rule-set` 引用。
    pub rule_sets: Vec<RuleSetConfig>,
    pub limits: LimitsConfig,
    /// Control API（docs/design/control-api.md）。没写就不开。内核只检查；服务由宿主启动（[`crate::api`]），
    /// 托管模式不起。
    pub control_api: Option<ControlApiConfig>,
    /// 资源目录：规则集的 `path` 相对它。只能由宿主给（[`Defaults::resource_dir`]），配置里不能写。
    pub resource_dir: Option<PathBuf>,
    /// 缓存目录：远程规则集（`url`）下载下来放在这里。只能由宿主给（[`Defaults::cache_dir`]）。
    pub cache_dir: Option<PathBuf>,
}

/// 配置文件里写的样子：没写的 `limits` 项、tun 的 `mtu` 还是 `None`，[`resolve`](Self::resolve) 时补齐。
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct ConfigInput {
    dns: DnsConfig,
    inbounds: Vec<InboundConfig>,
    #[serde(default)]
    outbounds: Vec<NodeConfig>,
    #[serde(default)]
    endpoints: Vec<EndpointConfig>,
    #[serde(default)]
    groups: Vec<GroupConfig>,
    route: RouteConfig,
    #[serde(default)]
    rule_sets: Vec<RuleSetConfig>,
    #[serde(default)]
    limits: LimitsInput,
    #[serde(default)]
    control_api: Option<ControlApiConfig>,
}

impl ConfigInput {
    fn resolve(mut self, defaults: &Defaults) -> Config {
        for inbound in &mut self.inbounds {
            if let InboundConfig::Tun(tun) = inbound {
                tun.mtu.get_or_insert(defaults.tun_mtu);
            }
        }
        Config {
            dns: self.dns,
            inbounds: self.inbounds,
            outbounds: self.outbounds,
            endpoints: self.endpoints,
            groups: self.groups,
            route: self.route,
            rule_sets: self.rule_sets,
            limits: self.limits.resolve(&defaults.limits),
            control_api: self.control_api,
            resource_dir: defaults.resource_dir.clone(),
            cache_dir: defaults.cache_dir.clone(),
        }
    }
}

impl Config {
    /// 所有可以引用的目标：节点、端点、分组，各按书写顺序。
    pub fn targets(&self) -> impl Iterator<Item = Target<'_>> {
        let nodes = self.outbounds.iter().map(Target::Node);
        let endpoints = self.endpoints.iter().map(Target::Endpoint);
        nodes
            .chain(endpoints)
            .chain(self.groups.iter().map(Target::Group))
    }

    /// 从文本解析，没写的项用桌面的默认值。只收文本、不读文件：配置从哪来（文件、App 传入、远程下载）是外壳的事。
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        Self::parse_with(text, &Defaults::default())
    }

    /// 从文本解析，没写的项用 `defaults`：`limits` 按项补，每个 tun 入站没写 `mtu` 时用 `defaults.tun_mtu`。
    /// 写了的照旧按写的（包括写成和桌面默认值一样的）。
    pub fn parse_with(text: &str, defaults: &Defaults) -> anyhow::Result<Self> {
        Strict::check(text).context("配置格式错误")?;
        let input: ConfigInput = serde_yaml_ng::from_str(text).context("配置格式错误")?;
        Ok(input.resolve(defaults))
    }
}

/// 解析前先整份过一遍，查两件和字段无关的事，错误带行列号：
/// - 不能有 `null`（`~`、空着）：写了却没生效比报错更难发现（比如 `detour: null` 悄悄变成本机直连），
///   必填的字符串还会被读成字面的 `"null"`。不要这一项就别写，要全匹配写 `match: {}`。
/// - 列表里不能直接套列表：配置里没有这种字段，而 serde 在带 `type` 标签的项里按字段顺序也接受序列
///   （`accept: [[]]` 会被读成什么都不限的准入）。
/// - 机密（[`SECRET_KEYS`]、`headers` 的值）只能是单个值：写成映射的话，里面的键会出现在错误的字段路径里。
#[derive(Clone, Copy, Default)]
struct Strict {
    in_list: bool,
    /// 这是一个机密的值。
    secret: bool,
    /// 这是一个映射，它的值都是机密（WebSocket 的 `headers`）。
    secret_values: bool,
}

/// 值是机密的字段（[`Secret`]）。
const SECRET_KEYS: &[&str] = &["password", "private-key", "pre-shared-key", "secret"];

impl Strict {
    /// serde_yaml 自己解析内置标签（`!!int x`）出错时，错误里带着原值（可能是口令）：这类错误只留字段路径和位置。
    fn check(text: &str) -> anyhow::Result<()> {
        serde::de::DeserializeSeed::deserialize(
            Strict::default(),
            serde_yaml_ng::Deserializer::from_str(text),
        )
        .map_err(|e| {
            let msg = e.to_string();
            let Some(i) = ["invalid value:", "invalid type:"]
                .iter()
                .find_map(|kind| msg.find(kind))
            else {
                return anyhow::Error::new(e);
            };
            let at = e
                .location()
                .map(|l| format!(" at line {} column {}", l.line(), l.column()))
                .unwrap_or_default();
            anyhow::anyhow!("{}值的写法或类型不对，这里不显示它的值{at}", &msg[..i])
        })
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for Strict {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Strict {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("值、列表或映射")
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    /// 超出 64 位的数字：配置里没有这么大的值；后面带 `type` 标签的项也缓存不了它，报错会带出原值（可能是口令）。
    fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<(), E> {
        Err(E::custom(
            "数字太大（要当字符串用就加引号），这里不显示它的值",
        ))
    }
    fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<(), E> {
        self.visit_i128(0)
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        Err(E::custom("不能写成 null，不要这一项就别写"))
    }
    /// 显式的 YAML 标签（`!!int`、`!foo`）：配置里用不到。错误里不带值：可能是口令。
    fn visit_enum<A: serde::de::EnumAccess<'de>>(self, _: A) -> Result<(), A::Error> {
        Err(A::Error::custom(
            "不支持 YAML 标签（`!` 开头的类型标注），这里不显示它的值",
        ))
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<(), E> {
        self.visit_unit()
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        if self.secret {
            return Err(A::Error::custom(SECRET_NOT_SCALAR));
        }
        if self.in_list {
            return Err(A::Error::custom("列表里不能直接套列表"));
        }
        let item = Strict {
            in_list: true,
            ..Strict::default()
        };
        while seq.next_element_seed(item)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        if self.secret {
            return Err(A::Error::custom(SECRET_NOT_SCALAR));
        }
        while let Some(StrictKey(key)) = map.next_key()? {
            let key = key.as_deref();
            map.next_value_seed(Strict {
                in_list: false,
                secret: self.secret_values || key.is_some_and(|k| SECRET_KEYS.contains(&k)),
                secret_values: key == Some("headers"),
            })?;
        }
        Ok(())
    }
}

const SECRET_NOT_SCALAR: &str = "要写成字符串（数字等要加引号），这里不显示它的值";

/// 映射的键，是字符串时记下来（判断是不是机密字段）。别的标量照常放过，null 报错。
struct StrictKey(Option<String>);

impl<'de> Deserialize<'de> for StrictKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = StrictKey;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("字段名")
            }
            fn visit_str<E>(self, v: &str) -> Result<StrictKey, E> {
                Ok(StrictKey(Some(v.to_string())))
            }
            fn visit_bool<E>(self, _: bool) -> Result<StrictKey, E> {
                Ok(StrictKey(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<StrictKey, E> {
                Ok(StrictKey(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<StrictKey, E> {
                Ok(StrictKey(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<StrictKey, E> {
                Ok(StrictKey(None))
            }
            fn visit_unit<E: serde::de::Error>(self) -> Result<StrictKey, E> {
                Err(E::custom("字段名不能是 null"))
            }
        }
        d.deserialize_any(Visitor)
    }
}

/// 配置里没写的项用什么值。和平台有关的默认值由宿主层按平台选一份（托管模式下是 `ffi/` 里的一个函数），
/// 内核里不按 `target_os` 分支，见 docs/design/platform.md「宿主接口」。
#[derive(Debug, Clone)]
pub struct Defaults {
    pub limits: LimitsConfig,
    /// tun 入站没写 `mtu` 时用它。
    pub tun_mtu: u16,
    /// 资源目录：规则集的 `path` 相对它（CLI 是主配置所在的目录，iOS 是 App Group 里的 `Library/Scepter/`）。
    /// 没有时只能用 `inline`。
    pub resource_dir: Option<PathBuf>,
    /// 缓存目录：远程规则集下载下来放在这里（CLI 是主配置所在目录下的 `.scepter-cache/`，
    /// iOS 是 App Group 里的 `Library/Caches/Scepter/`），和资源目录分开。没有时不能用 `url`。
    pub cache_dir: Option<PathBuf>,
}

impl Default for Defaults {
    /// 桌面上的默认值。
    fn default() -> Self {
        Defaults {
            limits: LimitsConfig::default(),
            tun_mtu: DESKTOP_TUN_MTU,
            resource_dir: None,
            cache_dir: None,
        }
    }
}

impl Defaults {
    /// 换成内存受限环境的 `limits`（[`LimitsConfig::constrained`]）。
    pub fn with_constrained_limits(mut self) -> Self {
        self.limits = LimitsConfig::constrained();
        self
    }

    pub fn with_tun_mtu(mut self, mtu: u16) -> Self {
        self.tun_mtu = mtu;
        self
    }

    pub fn with_resource_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.resource_dir = Some(dir.into());
        self
    }

    pub fn with_cache_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cache_dir = Some(dir.into());
        self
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
    /// 各分组启动时的状态（按配置里的书写顺序），不需要实例，也不建任何运行时对象：给 App 在隧道没运行时显示、预选
    /// （docs/design/groups.md 7.1）。规则和启动时完全相同（同一份代码），但只检查分组，
    /// 路由、DNS、TUN 的错误要到启动时才报。`selections` 和启动时传入的一样。
    pub fn preview_groups(
        &self,
        selections: &crate::Selections,
    ) -> anyhow::Result<Vec<GroupPreview>> {
        let plan = plan::plan(&plan::index(self)?, selections)?;
        let kinds = self.targets().map(|c| (c.tag(), c.kind())).collect();
        Ok(plan
            .listing
            .iter()
            .map(|&i| GroupPreview::new(&plan.groups[i], &kinds))
            .collect())
    }

    /// 启动时的出站模式和它的两个目标，给 App 在隧道没运行时显示、预选（docs/design/mode.md 第 6 节）。
    /// 目标的默认值和检查与启动时是同一份代码。`saved` 是宿主保存的模式，和启动时传入的一样。
    pub fn preview_mode(&self, saved: Option<Mode>) -> anyhow::Result<ModeInfo> {
        let targets = plan::mode_targets(&plan::index(self)?)?;
        Ok(ModeInfo {
            mode: saved.unwrap_or(self.route.default_mode),
            global: targets.global.to_string(),
            direct: targets.direct_tag().to_string(),
        })
    }

    /// 更新远程规则集（docs/design/rule-set.md 7.5）：不需要实例、不开隧道也行，下载的只写成候选版本，
    /// 下次启动的本地准备再换上。必须在 tokio 运行时里调用。
    pub async fn update_resources(
        &self,
        request: crate::resource::UpdateRequest<'_>,
    ) -> anyhow::Result<crate::resource::UpdateReport> {
        crate::resource::update(self, request).await
    }

    /// 远程规则集的状态（磁盘上的版本），不联网。
    pub fn resource_status(&self) -> anyhow::Result<Vec<crate::resource::SetStatus>> {
        crate::resource::status(self)
    }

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
    /// 透明代理（只有 Linux）：防火墙用 TPROXY 交来的 TCP/UDP，目标是客户端原来要去的地址。
    Tproxy(TproxyConfig),
}

/// 透明代理入站，见 docs/design/tproxy.md。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TproxyConfig {
    pub tag: String,
    /// TCP 和 UDP 同一个地址。`[::]` 同时收 IPv4 和 IPv6；开了 `auto-rules` 时要是未指定地址。
    pub listen: SocketAddr,
    /// 自动加防火墙规则（nftables 的 `inet scepter_tproxy` 表）和策略路由，退出时撤销。不开时由用户自己写。
    #[serde(default)]
    pub auto_rules: bool,
    /// 也接管本机发出的流量（要 `auto-rules`），没写时接管。
    #[serde(default)]
    pub local: Option<bool>,
    /// 接管从这些网卡进来的转发流量（要 `auto-rules`），空的时候不接管转发流量。
    #[serde(default, deserialize_with = "one_or_more")]
    pub interfaces: Vec<String>,
    /// 不接管的目标网段（要 `auto-rules`），在内置的保留网段（局域网、回环、组播……）之外。
    #[serde(default, deserialize_with = "one_or_more")]
    pub route_exclude: Vec<IpNet>,
}

impl TproxyConfig {
    /// 接不接管本机发出的流量。
    pub fn local(&self) -> bool {
        self.auto_rules && self.local.unwrap_or(true)
    }
}

/// 哪些流量进网卡由系统路由表决定。默认内核不改路由表（只有网卡自己的网段），
/// 开了 `auto-route` 才把默认路由指向网卡。
#[derive(Debug, Deserialize)]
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
const DESKTOP_TUN_MTU: u16 = 9000;

impl TunConfig {
    /// 网卡的 MTU。没写又没经过 [`Config`] 补齐时（直接反序列化 `TunConfig`）按桌面默认值。
    pub fn mtu(&self) -> u16 {
        self.mtu.unwrap_or(DESKTOP_TUN_MTU)
    }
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
            | InboundConfig::Tun(TunConfig { tag, .. })
            | InboundConfig::Tproxy(TproxyConfig { tag, .. }) => tag,
        }
    }
}

/// 节点：`outbounds` 里的一项，描述怎么连到一个出口。分组在 [`GroupConfig`]，端点在 [`EndpointConfig`]，
/// 三者共用一个名字空间（[`Target`]），路由、分组成员、detour 都按 tag 引用。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum NodeConfig {
    Direct(DirectConfig),
    Socks(Box<SocksOutboundConfig>),
    /// trojan，可以叠 WebSocket，见 docs/design/trojan.md。
    Trojan(Box<TrojanOutboundConfig>),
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

/// 分组：`groups` 里的一项，在成员里选一个（docs/design/groups.md）。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum GroupConfig {
    /// 手动选择。
    Selector(SelectorConfig),
    /// 选延迟最低的成员。
    UrlTest(AutoGroupConfig),
    /// 按顺序用第一个可用的成员。
    Fallback(AutoGroupConfig),
    /// 每条新连接、每个新 UDP flow 轮流用可用的成员。
    LoadBalance(AutoGroupConfig),
}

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

impl NodeConfig {
    pub fn tag(&self) -> &str {
        match self {
            NodeConfig::Direct(c) => &c.tag,
            NodeConfig::Socks(c) => &c.tag,
            NodeConfig::Trojan(c) => &c.tag,
            NodeConfig::Hysteria2(c) => &c.tag,
        }
    }

    /// 配置里的 `type`。
    pub fn kind(&self) -> &'static str {
        match self {
            NodeConfig::Direct(_) => "direct",
            NodeConfig::Socks(_) => "socks",
            NodeConfig::Trojan(_) => "trojan",
            NodeConfig::Hysteria2(_) => "hysteria2",
        }
    }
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

impl GroupConfig {
    pub fn tag(&self) -> &str {
        match self {
            GroupConfig::Selector(c) => &c.tag,
            GroupConfig::UrlTest(c) | GroupConfig::Fallback(c) | GroupConfig::LoadBalance(c) => {
                &c.tag
            }
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            GroupConfig::Selector(_) => "selector",
            GroupConfig::UrlTest(_) => "url-test",
            GroupConfig::Fallback(_) => "fallback",
            GroupConfig::LoadBalance(_) => "load-balance",
        }
    }

    /// 点名的成员，按书写顺序。
    pub fn members(&self) -> &[String] {
        match self {
            GroupConfig::Selector(c) => &c.members,
            GroupConfig::UrlTest(c) | GroupConfig::Fallback(c) | GroupConfig::LoadBalance(c) => {
                &c.members
            }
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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SelectorConfig {
    pub tag: String,
    /// 点名的目标（节点、端点或分组），可以写在后面，不能重复。
    pub members: Vec<String>,
    /// 没有保存过选择时用哪个，必须是直接成员。不写就是第一个。
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default, deserialize_with = "present_map")]
    pub ui: Option<GroupUi>,
}

/// 分组给界面用的设置（docs/design/groups.md 2.1）。内核只解析、原样交给 App，不影响路由和选择。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct GroupUi {
    /// 策略页不单独列出这个分组。它照样能被路由、被别的分组当成员选。
    #[serde(default)]
    pub hidden: bool,
}

/// url-test、fallback 和 load-balance：按健康检查的结果自动选（docs/design/groups.md 第 4、6 节）。
/// 两者字段相同，只有 url-test 能写 `tolerance`（build 检查）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AutoGroupConfig {
    pub tag: String,
    pub members: Vec<String>,
    /// 测试地址，`http://` 或 `https://`。
    #[serde(default = "default_test_url")]
    pub url: Url,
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
    #[serde(default, deserialize_with = "present_map")]
    pub ui: Option<GroupUi>,
}

pub fn default_test_url() -> Url {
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

/// TLS 客户端设置：TCP 上的节点、QUIC 上的节点、DNS 的加密上游共用这一个块，字段含义处处相同；
/// 哪些字段在哪个场景能写由场景检查（`transport::tls_config`，docs/design/tls.md 第 6 节）。
/// 所有字段写成 `null` 都报错（不当成没写）。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TlsConfig {
    /// TLS 可选的场景（TCP 上的节点）必须写，`false` 时不能再写别的字段；QUIC、加密 DNS 只能是 `true`。
    #[serde(default)]
    pub enabled: Option<bool>,
    /// SNI 和证书校验用的名字，不写由场景给（节点是 server 的主机名，DNS 是地址里的 IP）。
    #[serde(default)]
    pub server_name: Option<String>,
    /// 按偏好排序的 ALPN，不写由场景定。
    #[serde(default, deserialize_with = "present_list")]
    pub alpn: Option<Vec<String>>,
    /// 服务器身份四选一（tls.md 6.2）：只信任这些证书（PEM 文本，CA 或自签的服务器证书）。
    #[serde(default)]
    pub trusted_certificate: Option<String>,
    /// 只按服务器叶子证书（完整 DER）的 SHA-256 认，命中任一个就行。
    #[serde(default, deserialize_with = "present_list")]
    pub certificate_sha256: Option<Vec<String>>,
    /// 只按服务器叶子证书里公钥（完整 DER 的 SubjectPublicKeyInfo）的 SHA-256 认，命中任一个就行。
    #[serde(default, deserialize_with = "present_list")]
    pub public_key_sha256: Option<Vec<String>>,
    /// 不校验服务器身份。
    #[serde(default)]
    pub insecure: Option<bool>,
    /// ClientHello 照着谁的样子发：`default`（默认，BoringSSL 自己的）或 `chrome`。见 docs/design/tls.md 第 2 节。
    #[serde(default)]
    pub client_fingerprint: Option<String>,
    /// Encrypted Client Hello，见 docs/design/tls.md 第 3 节。
    #[serde(default, deserialize_with = "present_map")]
    pub ech: Option<EchConfig>,
}

/// ECH 的设置。`enabled: true` 就是"必须用上真正的 ECH"，用不上连接就失败。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EchConfig {
    /// 写了 `ech` 就必须写（`ech: {}` 不能悄悄当成没开）；`false` 时不能再写别的。
    #[serde(default)]
    pub enabled: Option<bool>,
    /// 写死的 ECHConfigList（标准 base64，含 2 字节总长度）。不写就查 DNS 的 HTTPS 记录。
    #[serde(default)]
    pub config: Option<String>,
    /// 查谁的 HTTPS 记录，默认 `tls.server-name`。
    #[serde(default)]
    pub query_name: Option<String>,
    /// 用哪个 DNS 服务器查。不写时用节点写出来的 `server-resolver`，也没写时按查询名查分流表（purpose=node），
    /// 不沿用按节点地址选出的那台。
    #[serde(default)]
    pub resolver: Option<String>,
}

/// 代理协议下面、TLS 上面的传输层。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum TransportConfig {
    Ws(WsConfig),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WsConfig {
    /// 请求路径，可以带查询串。
    #[serde(default = "root_path")]
    pub path: Url,
    /// `Host` 头，不写用 TLS 的名字。
    #[serde(default)]
    pub host: Option<String>,
    /// 其他请求头，按书写顺序发出。
    #[serde(default, deserialize_with = "ordered_map")]
    pub headers: Vec<(String, Secret)>,
    /// early data 最多放多少字节，0 是不用（docs/design/tls.md 第 4 节）。
    #[serde(default)]
    pub max_early_data: usize,
    /// early data 放在哪个请求头里（常见的约定是 `Sec-WebSocket-Protocol`）。不写就接在路径后面。
    #[serde(default)]
    pub early_data_header_name: Option<String>,
}

/// 把 YAML 的映射按书写顺序读成列表。
fn ordered_map<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<(String, Secret)>, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<(String, Secret)>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("名字到值的映射")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            // 值可能是令牌（Authorization、Cookie），读成 Secret
            let mut out = Vec::new();
            while let Some(entry) = map.next_entry()? {
                out.push(entry);
            }
            Ok(out)
        }
    }
    d.deserialize_map(Visitor)
}

fn root_path() -> Url {
    "/".into()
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
    /// 和其他字段（包括四个域名字段）是"且"，见 docs/design/rule-set.md 4.2。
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

/// 资源上限，整个内核共用（不分入站）。都可以不写：桌面上的默认值是 [`Default`]，
/// 内存受限的环境（iOS 的 Network Extension）是 [`constrained`](Self::constrained)，由宿主层选（[`Defaults`]）。
#[derive(Debug, Clone)]
pub struct LimitsConfig {
    /// 最多同时有多少个 UDP NAT 映射（每个来源一个），满了丢掉新来源的包。
    /// 映射每经过一个出站就有一个通道（一个 socket，见 `udp_channels`）。
    pub udp_mappings: usize,
    /// 所有映射一共最多记多少个 UDP flow（一个来源发往一个目标是一个）。满了先清掉超时的 flow，
    /// 还是满就丢掉发往新目标的包，已有的 flow 不受影响。每个映射另有 1024 个的上限。
    /// 桌面上默认不限，只有每个映射的上限；内存受限的环境默认 2048（[`constrained`](Self::constrained)），
    /// 否则 flow 表可以长到映射数 × 1024。
    pub udp_flows: usize,
    /// UDP 映射多久没有客户端发出的包就结束，空闲这么久的 flow 也要重新路由；socks5 的 UDP 关联同样。
    /// 只有发出的包算：full-cone 下谁都能往映射的端口发包，回包也续命的话，
    /// 外面一直发包就能让映射一直占着名额。只收不发的应用因此会在超时后断开。
    /// RFC 4787 要求不少于 2 分钟（REQ-5），只要求发出的包续命（REQ-6），建议 5 分钟（REQ-5c）。
    pub udp_timeout: Duration,
    /// 排队中的 UDP 包（还没发出去的、还没交给入站的）最多占多少字节，超出就丢包。
    /// 各处的队列只限包数，包最大 64 KiB，靠这个保证最坏情况的内存。QUIC 嗅探重组 ClientHello 收下的数据也算在里面。
    pub udp_buffer: usize,
    /// DNS 缓存最多多少条。一条是（服务器, 域名, 记录类型）。
    pub dns_cache: usize,
    /// 最多同时有多少个发给上游、还在等应答的 DNS 查询（A、AAAA 各算一个），满了排队等。
    /// 每个查询一个 UDP socket（收包缓冲是线程共用的，不随查询数涨）。
    pub dns_inflight: usize,
    /// 所有入站最多同时处理多少条 TCP 连接（包括 socks5 UDP 关联的控制连接、TUN 接管的连接），
    /// 满了直接关闭新连接。
    pub tcp_connections: usize,
    /// 最多同时有多少个 UDP 通道（所有映射一起）。一个映射经过几个节点就有几个通道，
    /// 每个是一个 socket（socks 节点还有一条控制连接和一个发送缓冲）；收包缓冲是线程共用的。
    /// 一个映射加一个 direct 通道实测约 8 KB 堆。
    /// 满了新 flow 建不了通道，丢掉它的包，已有的不受影响。切换分组、load-balance 都会让一个映射用到更多节点。
    pub udp_channels: usize,
    /// 分组的健康检查最多同时进行几个（每个是一次经过节点的 HTTP 请求）。
    pub probes: usize,
    /// fake-ip 映射表最多多少条（一个域名一条，A 和 AAAA 共用），满了回收最久没用的。
    /// 还不超过地址池能发的地址数；比地址池小得多时，回收的旧地址要过很久才会重新发出（见 dns/fakeip.rs）。
    pub fake_ip: usize,
    /// real-ip 反查最多记多少个 IP，满了挤掉最早的。
    pub reverse_mapping: usize,
    /// 连接表里最近关闭的记录留多少条（docs/design/connections.md 第 4 节）。不能在配置里写：
    /// 桌面上留得多，连接换得快时读得慢的面板也不容易出缺口；内存受限的环境留得少。
    pub connection_history: usize,
    /// 每条 QUIC 连接（hysteria2）最多缓冲多少收到、应用还没读走的数据，发送方向还没确认的数据同样多；
    /// 单个流是它的四分之一。也是吞吐的上限：窗口 / RTT。
    pub quic_window: usize,
    /// TCP 转发每个方向的缓冲最大多少。从 8 KiB 起步，一次读满了就翻倍到这个大小，空闲时缩回去（tunnel/relay.rs）：
    /// 越大每 GB 的系统调用越少、越省 CPU，只有正在大量传输的连接才用到这么大。
    /// WireGuard 用户态 TCP 每条连接的收发缓冲最大是它的 16 倍（outbound/wireguard.rs 的 `tcp_buffer`）。
    pub relay_buffer: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            udp_mappings: 1024,
            udp_flows: tokio::sync::Semaphore::MAX_PERMITS,
            udp_timeout: Duration::from_secs(5 * 60),
            udp_buffer: 8 << 20,
            dns_cache: 4096,
            dns_inflight: 128,
            tcp_connections: 1024,
            udp_channels: 2048,
            probes: 4,
            fake_ip: 16384,
            reverse_mapping: 4096,
            // 一条几百字节
            connection_history: 4096,
            quic_window: 16 << 20,
            // 桌面按 2.5 Gbit/s 算（出口的常见上限）：每 100 微秒攒下约 31 KB，64 KiB 够用；再大只在回环上省 CPU，
            // 真实链路用不到，却抬高最坏情况的内存
            relay_buffer: 64 << 10,
        }
    }
}

impl LimitsConfig {
    /// 内存受限环境的默认值：iOS 的 Network Extension 进程约 50 MB 内存上限，闲置时整个扩展约 3 MiB。
    /// 单位成本和实测见 apple/bench/README.md。名额是上限，不用不占内存。
    pub fn constrained() -> Self {
        LimitsConfig {
            // 每个 UDP 来源一个，约 6 KiB。TUN 的 system-dns 查询不占映射
            udp_mappings: 512,
            // 不限的话 flow 表能长到映射数 × 1024
            udp_flows: 2048,
            udp_timeout: Duration::from_secs(2 * 60),
            udp_buffer: 1 << 20,
            dns_cache: 512,
            // 太小时一批新域名的连接要排队；在途查询不占收包缓冲，再大主要是上游的压力
            dns_inflight: 32,
            // 每条约 20 KiB（两个方向各 8 KiB 转发缓冲；大量传输时缓冲变大，见 relay_buffer）
            tcp_connections: 192,
            // 一个映射加一个 direct 通道约 8 KiB；socks 节点的通道还多一条控制连接
            udp_channels: 768,
            // 健康检查同时进行几个；内存和耗电都紧
            probes: 2,
            // 一条两三百字节；198.18.0.0/15 能放 31 轮，回收的旧地址很久后才会重发
            fake_ip: 4096,
            reverse_mapping: 1024,
            connection_history: 256,
            // 100ms RTT 下约 300 Mbit/s；连接很少（一个节点一条），这是最坏情况的内存
            quic_window: 4 << 20,
            // 手机的链路用不到更大的；192 条连接都在大量传输时最多约 6 MiB
            relay_buffer: 16 << 10,
        }
    }
}

/// 配置里写的 `limits`，没写的项是 `None`，由 [`resolve`](Self::resolve) 用默认值补齐。
/// 各项的含义见 [`LimitsConfig`]。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct LimitsInput {
    #[serde(default)]
    udp_mappings: Option<usize>,
    #[serde(default)]
    udp_flows: Option<usize>,
    #[serde(default, deserialize_with = "present_duration")]
    udp_timeout: Option<Duration>,
    #[serde(default, deserialize_with = "present_size")]
    udp_buffer: Option<usize>,
    #[serde(default)]
    dns_cache: Option<usize>,
    #[serde(default)]
    dns_inflight: Option<usize>,
    #[serde(default)]
    tcp_connections: Option<usize>,
    #[serde(default)]
    udp_channels: Option<usize>,
    #[serde(default)]
    probes: Option<usize>,
    #[serde(default)]
    fake_ip: Option<usize>,
    #[serde(default)]
    reverse_mapping: Option<usize>,
    #[serde(default, deserialize_with = "present_size")]
    quic_window: Option<usize>,
    #[serde(default, deserialize_with = "present_size")]
    relay_buffer: Option<usize>,
}

impl LimitsInput {
    /// 没写的项用 `defaults` 的。这里逐项列出（不用 `..`），以后加了一项而忘了接上时编译不过。
    fn resolve(self, defaults: &LimitsConfig) -> LimitsConfig {
        LimitsConfig {
            udp_mappings: self.udp_mappings.unwrap_or(defaults.udp_mappings),
            udp_flows: self.udp_flows.unwrap_or(defaults.udp_flows),
            udp_timeout: self.udp_timeout.unwrap_or(defaults.udp_timeout),
            udp_buffer: self.udp_buffer.unwrap_or(defaults.udp_buffer),
            dns_cache: self.dns_cache.unwrap_or(defaults.dns_cache),
            dns_inflight: self.dns_inflight.unwrap_or(defaults.dns_inflight),
            tcp_connections: self.tcp_connections.unwrap_or(defaults.tcp_connections),
            udp_channels: self.udp_channels.unwrap_or(defaults.udp_channels),
            probes: self.probes.unwrap_or(defaults.probes),
            fake_ip: self.fake_ip.unwrap_or(defaults.fake_ip),
            reverse_mapping: self.reverse_mapping.unwrap_or(defaults.reverse_mapping),
            connection_history: defaults.connection_history,
            quic_window: self.quic_window.unwrap_or(defaults.quic_window),
            relay_buffer: self.relay_buffer.unwrap_or(defaults.relay_buffer),
        }
    }
}

fn present_duration<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Duration>, D::Error> {
    duration(deserializer).map(Some)
}

fn present_size<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<usize>, D::Error> {
    size(deserializer).map(Some)
}

/// 时长写成 `30s`、`5m`、`1h`。
fn duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    with_unit(&text, &[("s", 1), ("m", 60), ("h", 60 * 60)])
        .map(Duration::from_secs)
        .ok_or_else(|| D::Error::custom(format!("时长 `{text}` 要写成 30s、5m、1h 这样")))
}

fn present_bandwidth<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    // 不加单位的数字也读进来，报出和写错单位一样的错误（而不是"要字符串"）
    let text = match serde_yaml_ng::Value::deserialize(d)? {
        serde_yaml_ng::Value::String(text) => text,
        serde_yaml_ng::Value::Number(n) => n.to_string(),
        _ => return Err(D::Error::custom("带宽要写成 50 mbps、1 gbps 这样")),
    };
    parse_bandwidth(&text).map(Some).map_err(D::Error::custom)
}

/// 带宽写成 `50 mbps`、`1gbps`（比特每秒，十进制：1 mbps = 1 000 000 bit/s，单位不分大小写，数字和单位之间可以有空格），
/// 换算成字节每秒。不认没有单位的数字：分不清是比特还是字节。
pub fn parse_bandwidth(text: &str) -> anyhow::Result<u64> {
    let lower = text.trim().to_ascii_lowercase();
    let split = lower
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(lower.len());
    let (number, unit) = lower.split_at(split);
    let scale: u64 = match unit.trim() {
        "bps" => 1,
        "kbps" => 1_000,
        "mbps" => 1_000_000,
        "gbps" => 1_000_000_000,
        "tbps" => 1_000_000_000_000,
        _ => anyhow::bail!(
            "带宽 `{text}` 要写成 50 mbps、1 gbps 这样（bps、kbps、mbps、gbps、tbps，比特每秒）"
        ),
    };
    let bits = number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .with_context(|| format!("带宽 `{text}` 不是合法的数字"))?;
    let bytes = bits / 8;
    if bits > 0 && bytes == 0 {
        anyhow::bail!("带宽 `{text}` 太小（不到 1 字节每秒）");
    }
    Ok(bytes)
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

/// 设置块（结构体）只能写成映射：带 `type` 标签的项里 serde 按字段顺序也接受序列（`tls: [false]` 会被当成
/// `enabled: false`），绕过"按名字写字段"的规则。直接写在映射里的结构体字段不用它（serde_yaml 自己就拒绝序列）。
fn mapping<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let value = serde_yaml_ng::Value::deserialize(deserializer)?;
    if !value.is_mapping() {
        return Err(D::Error::custom("要写成映射（{ 字段: 值 }）"));
    }
    serde_yaml_ng::from_value(value).map_err(D::Error::custom)
}

/// 可以不写的设置块，同 [`mapping`]。
fn present_map<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    mapping(deserializer).map(Some)
}

/// 可以不写的"一个值或非空列表"。
fn present_list<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    one_or_more(deserializer).map(Some)
}

/// 同 [`one_or_many`]，但写出来的列表不能是空的。条件里"没写"是不限制，`[]` 容易被当成"谁都不行"，
/// 反过来又会意外扩大匹配范围；不要这一项就别写。配置里所有"一个值或列表"的字段都用它。
fn one_or_more<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let list = one_or_many(deserializer)?;
    if list.is_empty() {
        return Err(D::Error::custom("不能是空列表（不限制就不写这个字段）"));
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 密码写成了不加引号的数字：加载失败，但错误里没有密码（错误会进日志）。
    /// 整份配置的调试输出不带机密和地址里可能的令牌（加载失败、调试日志都会格式化它）。
    #[test]
    fn secrets_not_in_debug() {
        let text = "dns:
  servers:
    - { tag: d, address: 'https://1.1.1.1/dns-query?key=S-DNS' }
  final: d
inbounds: []
outbounds:
  - { tag: s, type: socks, server: '1.2.3.4:1080', username: u, password: S-SOCKS }
  - tag: t
    type: trojan
    server: '1.2.3.4:443'
    password: S-TROJAN
    tls: { enabled: false }
    transport: { type: ws, path: '/ws?token=S-PATH', headers: { X-Key: S-HEADER } }
  - { tag: h, type: hysteria2, server: '1.2.3.4:443', password: S-HY2,
      obfs: { type: salamander, password: S-OBFS } }
groups:
  - { tag: g, type: url-test, members: [s], url: 'https://u:S-USER@check.example/?k=S-PROBE' }
endpoints:
  - tag: w
    type: wireguard
    address: 10.0.0.2/32
    private-key: S-WG
    peers: [{ server: '1.2.3.4:51820', public-key: k, pre-shared-key: S-PSK, allowed-ips: 0.0.0.0/0 }]
rule-sets:
  - { tag: r, url: 'https://lists.example/r.yaml?sig=S-LIST' }
route: { final: s }";
        let debug = format!("{:?}", Config::parse(text).unwrap());
        assert!(!debug.contains("S-"), "{debug}");
    }

    #[test]
    fn secret_not_in_error() {
        let text = "dns: { servers: [], final: x }
inbounds: []
outbounds: [{ tag: t, type: trojan, server: '1.2.3.4:443', password: 98765432, tls: { enabled: false } }]
route: { final: t }";
        let e = format!("{:#}", Config::parse(text).expect_err("数字密码要报错"));
        assert!(!e.contains("98765432"), "{e}");
        assert!(e.contains("引号"), "{e}");
        // ws 请求头的值也一样
        let text = "dns: { servers: [], final: x }
inbounds: []
outbounds: [{ tag: t, type: trojan, server: '1.2.3.4:443', password: p, tls: { enabled: false },
  transport: { type: ws, headers: { X-Key: 55667788 } } }]
route: { final: t }";
        let e = format!("{:#}", Config::parse(text).expect_err("数字值要报错"));
        assert!(!e.contains("55667788"), "{e}");
    }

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

    /// 动作按 `type` 解码，每种只收自己的字段。
    #[test]
    fn actions() {
        let action = |text: &str| serde_yaml_ng::from_str::<ActionConfig>(text);
        assert!(matches!(
            action("{ type: route, outbound: x, override: 'a.example:443' }").unwrap(),
            ActionConfig::Route {
                override_dst: Some(_),
                ..
            }
        ));
        assert!(matches!(
            action("{ type: hijack-dns }").unwrap(),
            ActionConfig::HijackDns {}
        ));
        assert!(matches!(
            action("{ type: reject }").unwrap(),
            ActionConfig::Reject {
                method: RejectMethod::Default
            }
        ));
        assert!(matches!(
            action("{ type: sniff, protocol: tls }").unwrap(),
            ActionConfig::Sniff(_)
        ));
        for bad in [
            "{ type: hijack-dns, override: 'a.example:443' }",
            "{ type: reject, method: drop, outbound: x }",
            "{ type: override, target: 'a.example:443', outbound: x }",
            "{ type: sniff, protocol: tls, outbound: x }",
            "{ type: route }",
            "hijack-dns",
        ] {
            assert!(action(bad).is_err(), "{bad}");
        }
    }

    /// 整份配置里不能有 null，列表里不能直接套列表；错误带位置。
    #[test]
    fn strict() {
        let base = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
";
        let e = |tail: &str| format!("{:#}", parse_err(&format!("{base}{tail}")));
        for (tail, want) in [
            ("route: { final: null }", "route.final: 不能写成 null"),
            (
                "route:\n  rules:\n    - match:\n      action: { type: reject }\n  final: direct",
                "match: 不能写成 null",
            ),
            (
                "route:\n  rules:\n  final: direct",
                "route.rules: 不能写成 null",
            ),
            (
                "limits: { probes: ~ }\nroute: { final: direct }",
                "limits.probes",
            ),
            ("route: [[], direct]", "列表里不能直接套列表"),
        ] {
            let e = e(tail);
            assert!(e.contains(want) && e.contains("line"), "{tail}: {e}");
        }
        // 带 type 标签的项里，结构体也不能写成序列
        let text = base.replace("type: direct }", "type: direct, resolve: [] }");
        assert!(
            format!(
                "{:#}",
                parse_err(&format!("{text}route: {{ final: direct }}"))
            )
            .contains("映射")
        );
        let wg = "endpoints:
  - { tag: w, type: wireguard, address: 10.0.0.2/32, private-key: k, listen-port: 51820,
      peers: [{ public-key: k, allowed-ips: 10.0.0.1/32 }], accept: [[]] }
route: { final: direct }";
        assert!(e(wg).contains("列表里不能直接套列表"));
    }

    /// 预检的错误里也不能带出值（可能是口令）：超长的数字、带 YAML 标签的值、写成映射或列表的机密。
    #[test]
    fn strict_errors_hide_values() {
        let long = "123456789012345678901234567890";
        let longer = "1234567890123456789012345678901234567890123";
        for (password, value) in [
            (long, long),
            (longer, longer),
            ("!!int 98765432", "98765432"),
            ("!custom S-TAG", "S-TAG"),
            ("!!int S-INT", "S-INT"),
            ("!!bool S-BOOL", "S-BOOL"),
            ("!!float S-FLOAT", "S-FLOAT"),
            ("!!null S-NULL", "S-NULL"),
            ("{ S-KEY: 1 }", "S-KEY"),
            ("[S-ITEM]", "S-ITEM"),
        ] {
            let text = format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: s, type: socks, server: '1.2.3.4:1080', username: u, password: {password} }}]
route: {{ final: s }}"
            );
            let e = format!("{:#}", parse_err(&text));
            assert!(!e.contains(value), "{password}: {e}");
        }
        // WebSocket 头的值同样
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: s, type: socks, server: '1.2.3.4:1080',
  transport: { type: ws, headers: { X-Key: { S-HEADER: 1 } } } }]
route: { final: s }";
        let e = format!("{:#}", parse_err(text));
        assert!(!e.contains("S-HEADER") && e.contains("X-Key"), "{e}");
    }

    fn parse_err(text: &str) -> anyhow::Error {
        Config::parse(text).expect_err(text)
    }

    /// 写空列表报错，不写是不限制。
    #[test]
    fn accept_rejects_empty_list() {
        assert!(serde_yaml_ng::from_str::<AcceptConfig>("{ network: udp, source: [] }").is_err());
        let a: AcceptConfig = serde_yaml_ng::from_str("{ network: udp, port: 53 }").unwrap();
        assert!(a.source.is_empty());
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
            "udp-mappings: null",
            "udp-timeout: null",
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

    /// 宿主给的默认值只补没写的项：limits 按项补，tun 没写 mtu 时补，写了的（哪怕等于桌面默认值）照旧。
    #[test]
    fn parse_with_defaults() {
        let defaults = Defaults::default()
            .with_constrained_limits()
            .with_tun_mtu(4064);
        let text = "dns: { servers: [], final: x }
route: { final: x }
inbounds:
  - { tag: a, type: tun }
  - { tag: b, type: tun, mtu: 9000 }
outbounds: []
limits: { udp-mappings: 1024, udp-timeout: 3m }";
        let config = Config::parse_with(text, &defaults).unwrap();
        let mtus: Vec<u16> = config
            .inbounds
            .iter()
            .map(|i| match i {
                InboundConfig::Tun(tun) => tun.mtu(),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(mtus, vec![4064, 9000]);
        let l = &config.limits;
        assert_eq!(l.udp_mappings, 1024, "写了的照旧");
        assert_eq!(l.udp_timeout, Duration::from_secs(180));
        assert_eq!(l.tcp_connections, 192, "没写的用受限环境的");
        assert_eq!(l.udp_flows, 2048);

        // 没写 limits 时整份都是默认的；parse 等于桌面默认值
        let base = "dns: { servers: [], final: x }\nroute: { final: x }\noutbounds: []\n";
        let config = Config::parse_with(&format!("{base}inbounds: []"), &defaults).unwrap();
        assert_eq!(config.limits.dns_inflight, 32);
        let config = Config::parse(&format!("{base}inbounds: [{{ tag: a, type: tun }}]")).unwrap();
        assert_eq!(config.limits.dns_inflight, 128);
        assert!(matches!(&config.inbounds[0], InboundConfig::Tun(t) if t.mtu() == 9000));
    }

    /// 受限环境的默认值本身要能通过加载检查。
    #[test]
    fn constrained_limits_are_valid() {
        build::check_limits(&LimitsConfig::constrained()).unwrap();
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

    /// 按托管模式准备，返回网卡设置。
    fn hosted(config: Config) -> anyhow::Result<HostedTun> {
        let prepared =
            crate::HostedPrepared::new(config, &Default::default(), None, &Default::default())?;
        Ok(prepared.settings().clone())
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
        let tun = hosted(config(
            "[{ tag: t, type: tun, system-dns: true, mtu: 1500, address: [10.0.0.1/30, 'fd00::1/126'] }]",
        ))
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
        let tun = hosted(config("[{ tag: t, type: tun }]")).unwrap();
        assert_eq!(tun.address, default_tun_address());
        assert!(tun.dns.is_empty(), "没开 system-dns");

        // auto-route：只给 address 有的那种 IP 装默认路由，route-exclude 也只留这种 IP 的
        let tun = hosted(config(
            "[{ tag: t, type: tun, auto-route: true, route-exclude: [192.168.0.0/16, 'fd00::/8'] }]",
        ))
        .unwrap();
        let nets = |v: &[&str]| {
            v.iter()
                .map(|n| n.parse::<IpNet>().unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(tun.routes, nets(&["0.0.0.0/0"]));
        assert_eq!(tun.route_exclude, nets(&["192.168.0.0/16"]));
        let tun = hosted(config(
            "[{ tag: t, type: tun, auto-route: true, address: [10.0.0.1/30, 'fd00::1/126'] }]",
        ))
        .unwrap();
        assert_eq!(tun.routes, nets(&["0.0.0.0/0", "::/0"]));

        for bad in [
            "[]",
            "[{ tag: t, type: tun }, { tag: u, type: tun, address: 10.1.0.1/30 }]",
            "[{ tag: t, type: tun, auto-route: true, strict-route: true }]",
            "[{ tag: t, type: tun, route-exclude: 192.168.0.0/16 }]",
        ] {
            assert!(hosted(config(bad)).is_err(), "{bad}");
        }
        // 托管模式下 TUN 之外的入站照常可以有
        let mixed = "[{ tag: t, type: tun }, { tag: s, type: socks, listen: '127.0.0.1:1080' }]";
        assert!(hosted(config(mixed)).is_ok());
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
        let tun = hosted(config("[{ tag: t, type: tun }]")).unwrap();
        assert_eq!(tun.routes, vec!["198.18.0.0/15".parse::<IpNet>().unwrap()]);
        let tun = hosted(config("[{ tag: t, type: tun, auto-route: true }]")).unwrap();
        assert_eq!(tun.routes, vec!["0.0.0.0/0".parse::<IpNet>().unwrap()]);
        for bad in [
            "[{ tag: t, type: tun, address: 198.19.0.1/30 }]",
            "[{ tag: t, type: tun, auto-route: true, route-exclude: 198.0.0.0/8 }]",
        ] {
            assert!(hosted(config(bad)).is_err(), "{bad}");
        }
    }
}
