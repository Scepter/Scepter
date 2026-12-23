//! DNS 模块：一组上游服务器 + 一张分流表 + 缓存。设计见 docs/design/README.md。
//!
//! 分两层，共用同一张分流表：
//! - [`Dns::exchange`]：客户端发来的查询（purpose=client），返回完整的应答报文，原样交给客户端
//! - [`Dns::resolve`] / [`Dns::lookup`]：内核自己要 IP（路由、拨号），返回 IP 和"出自哪个服务器"
//!
//! 两层最终都通过 [`Server::exchange`] 收发报文。以后的 DoH、hosts 都是一种 Server，只换这一层。
//!
//! fake-ip 也是一种 Server（[`fakeip`]），只回答客户端的查询（加载配置时保证），在本地构造应答。
//! 连接的目标是 IP 时，[`Dns::reverse`] 按它找回域名：假 IP 查映射表，真实 IP 查 real-ip 反查表（[`reverse`]）。
//!
//! 上游可以是 `udp://`、`tcp://`、`tls://`（DoT）、`https://`（DoH），见 docs/design/dns-transport.md。
//!
//! 第一版只做设计里的最小子集：
//! - 上游地址只能写 IP，查询都从本机直接发出（还没有 `detour`）
//! - 分流表的条件：`inbound`、`domain`、`purpose`、`outbound`、`qtype`
//! - 只有内核自己的解析走缓存；客户端的查询每次都转发给上游
//!
//! 还没有：hosts 文件、DoQ、DoH3。

mod cache;
pub mod ech;
mod endpoint;
mod fakeip;
mod flight;
mod https;
mod message;
mod pool;
mod reverse;
mod stream;
#[cfg(test)]
mod transport_tests;
mod udp;

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use anyhow::{Context, bail};
use ipnet::IpNet;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::timeout;

use self::cache::Cache;
use self::endpoint::{Endpoint, Scheme};
use self::fakeip::FakeIp;
pub use self::fakeip::Lease;
use self::flight::{Drivers, Flights};
pub use self::message::RecordType;
use self::message::{ClientSubnet, Edns, Question, Rcode};
use self::pool::Slot;
use self::reverse::Reverse;
use self::stream::Route;
use crate::config::{
    DnsConfig, DnsRuleConfig, DnsServerConfig, DnsServerKind, LimitsConfig, POLICY, PurposeConfig,
    QtypeConfig, TlsConfig,
};
use crate::dial::{Budget, Dialer};
use crate::outbound::{Outbound, WeakOutbound};
use crate::protocol::vless;
use crate::rule::{Common, any_of};
use crate::ruleset::{RuleSet, RuleSets};
use crate::session::Address;
use crate::transport::tls;
use crate::transport::tls_config::{self, Scene};

/// 拨号前解析时，一种记录查到后再等另一种多久。RFC 8305 的 Resolution Delay 是 50ms。
pub const LATE_FAMILY_WAIT: Duration = Duration::from_millis(50);
/// 一个查询从排队到收到应答最多多久。名额满了排队的时间也算在里面，
/// 否则上游一直不回时，排在后面的查询会一直挂着。
const QUERY_TIMEOUT: Duration = udp::MAX_TIME.saturating_add(Duration::from_secs(1));
/// 推动在途查询的任务（[`flight::Drivers`]）最多是 `dns-inflight` 的几倍：在问的最多 `dns-inflight` 个，
/// 排队等名额的也要有任务推动，突发时（打开一个网页）在途的查询比它多。
const DRIVERS_PER_INFLIGHT: usize = 4;
/// 交给 UDP 客户端的应答最长多少字节：IPv4 的 UDP 最多 65507 字节，SOCKS 的 UDP 头还要占地方
/// （docs/design/dns-transport.md 3.2）。
const MAX_UDP_ANSWER: usize = 65000;
/// 用 UDP 发给上游的查询最长多少字节（IPv4 的 UDP 载荷上限），加 ECS 后超过的不加。
const MAX_UDP_PAYLOAD: usize = 65507;

/// 同上，经过代理时。代理协议里单个包放得最少的是 vless（8192 字节），再给包头留地方：每层最多 28 字节
/// （IPv6 目标的 vless 帧头，socks5、trojan 的更短），最多 9 层（节点和它最多 8 个 detour）。
const MAX_DETOUR_PAYLOAD: usize = vless::MAX_UDP - 28 * 9;

/// 区传送（AXFR、IXFR）：在 TCP 上应答是好几个报文，不转发，本地回 NOTIMP。
const QTYPE_IXFR: u16 = 251;
const QTYPE_AXFR: u16 = 252;
/// fake-ip 应答的 TTL（秒）。映射表保证发出去的地址在这段时间内不被回收。
/// 短一些，内核重启后应用缓存着的旧假 IP 很快就会过期重查。
const FAKE_TTL: u32 = 30;
/// 指向 fake-ip 的规则能写的 qtype。HTTPS、SVCB 由 fake-ip 回答空结果：
/// 它们的 `ipv4hint` / `ipv6hint` 带着真实 IP，转发给上游的话应用可能直接连真实 IP，绕过假 IP。
const FAKE_QTYPES: [QtypeConfig; 4] = [
    QtypeConfig::A,
    QtypeConfig::Aaaa,
    QtypeConfig::Https,
    QtypeConfig::Svcb,
];

/// 是谁在问。分流表可以按它区分。
#[derive(Clone, Copy, Debug)]
pub enum Purpose<'a> {
    /// 客户端发来的 DNS 查询（hijack-dns，以后还有 DNS 入站）。
    Client,
    /// 路由规则需要 IP 才能判断。
    Route,
    /// 出站准备连接，需要 IP。带着是哪个出站在问。
    Dial(&'a str),
    /// 代理节点解析自己：节点 `server` 的域名、动态 ECH 的 HTTPS 记录，没写 `server-resolver` / `tls.ech.resolver` 时
    /// 按分流表选（docs/design/README.md 4.6）。带着是哪个节点。
    Node(&'a str),
}

impl Purpose<'_> {
    fn kind(&self) -> PurposeConfig {
        match self {
            Purpose::Client => PurposeConfig::Client,
            Purpose::Route => PurposeConfig::Route,
            Purpose::Dial(_) => PurposeConfig::Dial,
            Purpose::Node(_) => PurposeConfig::Node,
        }
    }
}

/// 一次解析请求：查哪个域名，以及分流表判断时要用的信息。
pub struct Query<'a> {
    /// 已经 normalize（[`Address`](crate::session::Address) 构造时做了）。
    pub domain: &'a str,
    /// 连接或查询从哪个入站进来。内核自己拨号（健康检查）时为 None，写了 `inbound` 条件的规则不命中。
    pub inbound: Option<&'a str>,
    pub purpose: Purpose<'a>,
    /// 记录类型。只有客户端的查询有（内核自己解析时 A、AAAA 一起查）。
    pub qtype: Option<u16>,
}

/// 客户端的查询从哪种连接来（[`Dns::exchange`]）。决定 `udp://` 上游用 UDP 还是 TCP 问、
/// 应答要不要按 UDP 的大小检查（docs/design/dns-transport.md 3.2）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Udp,
    Tcp,
}

/// 一台 DNS 服务器：上游，或者 fake-ip。
pub struct Server {
    pub tag: String,
    /// 在配置里的序号：缓存、合并查询的 key 用它，不用每次复制 tag。
    id: usize,
    kind: Kind,
    /// 查询带上的客户端子网（ECS）。
    ecs: Option<ClientSubnet>,
    /// 查询本身从哪个出站发出（docs/design/dns-detour.md）：配置里的 tag，和建好出站以后绑上的弱引用
    /// （出站强引用着 DNS 服务器，这里强引用回去会成环；实例强持有它，见 [`Dns::bind`]）。
    detour: Option<(String, OnceLock<WeakOutbound>)>,
}

enum Kind {
    Udp {
        addr: SocketAddr,
        dialer: Dialer,
        /// 截断后重查、TCP 来的客户端查询用。
        tcp: stream::Upstream,
    },
    /// `tcp://`、`tls://`、`https://`。
    Stream {
        upstream: stream::Upstream,
        /// 加密的（DoT、DoH）：内核的查询带 OPT 和 padding。
        encrypted: bool,
    },
    /// 地址池全内核一份，[`Dns`] 上也拿着一份，给反查用。
    Fake(Arc<FakeIp>),
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.tag)
    }
}

impl Server {
    fn new(
        id: usize,
        config: &DnsServerConfig,
        limits: &LimitsConfig,
        dialer: &Dialer,
    ) -> anyhow::Result<Self> {
        let tag = &config.tag;
        if config.kind == Some(DnsServerKind::FakeIp) {
            if config.address.is_some() {
                bail!("DNS 服务器 {tag}：fake-ip 不写 address");
            }
            let fake = FakeIp::new(
                config.inet4_range,
                config.inet6_range,
                limits.fake_ip,
                Duration::from_secs(FAKE_TTL.into()),
            )
            .with_context(|| format!("DNS 服务器 {tag}"))?;
            if config.client_subnet.is_some() || config.tls.is_some() || config.detour.is_some() {
                bail!("DNS 服务器 {tag}：fake-ip 不写 client-subnet、tls、detour");
            }
            return Ok(Server {
                tag: tag.clone(),
                id,
                kind: Kind::Fake(Arc::new(fake)),
                ecs: None,
                detour: None,
            });
        }
        if config.inet4_range.is_some() || config.inet6_range.is_some() {
            bail!("DNS 服务器 {tag}：inet4-range、inet6-range 只有 type: fake-ip 才写");
        }
        let address = config
            .address
            .as_deref()
            .with_context(|| format!("DNS 服务器 {tag}：缺少 address"))?;
        let endpoint = Endpoint::parse(address).with_context(|| format!("DNS 服务器 {tag}"))?;
        let kind = upstream(&endpoint, config.tls.as_ref(), dialer)
            .with_context(|| format!("DNS 服务器 {tag}"))?;
        let ecs = config
            .client_subnet
            .as_deref()
            .map(client_subnet)
            .transpose()
            .with_context(|| format!("DNS 服务器 {tag}：client-subnet"))?;
        Ok(Server {
            tag: tag.clone(),
            id,
            kind,
            ecs,
            detour: config.detour.clone().map(|d| (d, OnceLock::new())),
        })
    }

    /// 这次交换怎么到上游：没有 detour 是直连；有的话选一次节点（docs/design/dns-detour.md 第 2 节）。
    /// 健康检查里（[`quietly`]）不算"用到"分组。
    fn route(&self) -> io::Result<Route> {
        let Some((tag, bound)) = &self.detour else {
            return Ok(Route::Direct);
        };
        let outbound = bound.get().and_then(WeakOutbound::upgrade).ok_or_else(|| {
            io::Error::other(format!(
                "DNS 服务器 {} 的 detour `{tag}` 不能用（实例已经停止）",
                self.tag
            ))
        })?;
        let picked = if is_quiet() {
            outbound.peek()?
        } else {
            outbound.pick()?
        };
        Ok(Route::Node(picked))
    }

    fn reset(&self) {
        match &self.kind {
            Kind::Udp { tcp: upstream, .. } | Kind::Stream { upstream, .. } => upstream.reset(),
            Kind::Fake(_) => {}
        }
    }

    fn close(&self) {
        match &self.kind {
            Kind::Udp { tcp: upstream, .. } | Kind::Stream { upstream, .. } => upstream.close(),
            Kind::Fake(_) => {}
        }
    }

    /// 内核自己的查询带不带 EDNS：加密的上游都带 OPT 和 padding，别的按 `plain`（3.3）。
    fn edns(&self, plain: Edns) -> Edns {
        match self.kind {
            Kind::Stream {
                encrypted: true, ..
            } => Edns::Padded,
            _ => plain,
        }
    }

    /// 用 UDP 发（`udp://` 上游、UDP 来的或者内核自己的查询）：转发的报文不能超过 UDP 的上限。
    fn over_udp(&self, via: Via) -> bool {
        matches!(self.kind, Kind::Udp { .. }) && via == Via::Udp
    }

    pub fn fake(&self) -> Option<&Arc<FakeIp>> {
        match &self.kind {
            Kind::Fake(fake) => Some(fake),
            Kind::Udp { .. } | Kind::Stream { .. } => None,
        }
    }
}

/// 构造发给上游的报文（拿到全局名额以后才调用），见 [`Upstream::send`]。不会失败：
/// 会失败的（内核查询的名字编码）在进传输层之前就做完了。
type Request<'a> = Box<dyn FnOnce() -> Vec<u8> + Send + 'a>;
/// 检查、解析应答，结果由调用方带出来，见 [`Upstream::send`]。
type Parse<'a> = &'a (dyn Fn(&[u8]) -> io::Result<()> + Sync);

/// 经过节点问上游失败时记一条日志（经过谁、哪台服务器）。
fn log_failure(server: &Server, route: &Route, result: &io::Result<()>) {
    if let (Err(e), Route::Node(_)) = (result, route) {
        tracing::debug!("DNS 服务器 {} 经 {route} 问上游失败: {e}", server.tag);
    }
}

tokio::task_local! {
    /// 健康检查的探测里为真：经 DNS detour 选分组时不算"用到"它（[`quietly`]）。
    static QUIET: bool;
}

/// 在健康检查的探测里跑 `work`：这期间经 DNS detour 选分组时只读选择，不刷新自动分组的活跃时间、
/// 不让 load-balance 轮转。不然分组会被自己的探测一直维持在活跃状态（探测要解析测试站，问的 DNS 服务器又经过这个分组）。
pub async fn quietly<F: Future>(work: F) -> F::Output {
    QUIET.scope(true, work).await
}

fn is_quiet() -> bool {
    QUIET.try_with(|q| *q).unwrap_or(false)
}

/// 解析结果，记着它是问哪个服务器得到的（设计里的 `resolved_by`）。
#[derive(Debug)]
pub struct Resolved {
    /// 不重复，A 记录的在前。AAAA 里的 IPv4 映射地址（`::ffff:a.b.c.d`）不要，见 [`is_mapped`]。
    /// 路由规则有一个命中就算命中。[`Dns::lookup`] 的结果至少有一个；路由的（[`Dns::resolve`]）可能是空的：
    /// 查过的那几种上游都明确回答了没有，这时还记着是哪个服务器回答的，拨号复用时补查别的那种还问它。
    pub ips: Vec<IpAddr>,
    pub server: Arc<Server>,
    /// 还没查过的那种记录（路由只查规则用得到的地址族，见 [`Dns::resolve`]）。拨号复用这个结果时补查它。
    pub missing: Option<RecordType>,
}

impl Resolved {
    /// 合上补查到的另一种记录（同一个服务器）。还缺哪种由调用方按自己查过的算，见 route.rs。
    pub fn merge(&mut self, other: Resolved) {
        for ip in other.ips {
            add(&mut self.ips, &[], ip);
        }
        // A 记录的在前
        self.ips.sort_by_key(|ip| ip.is_ipv6());
    }
}

/// 分流表里的一条规则。
struct Rule {
    common: Common,
    /// `rule-set`：查询名在这些集合的域名部分里（docs/design/rule-set.md 4.2）。
    sets: Vec<Arc<RuleSet>>,
    purpose: Vec<PurposeConfig>,
    outbound: Vec<String>,
    qtype: Vec<u16>,
    server: Arc<Server>,
}

impl Rule {
    fn new(
        config: &DnsRuleConfig,
        servers: &HashMap<String, Arc<Server>>,
        rule_sets: &RuleSets,
    ) -> anyhow::Result<Self> {
        let m = &config.matcher;
        let server = find(servers, &config.server)?;
        let sets = rule_sets.get(&m.rule_set).context("match.rule-set")?;
        // 选上游时还没有回答，只能看集合的域名部分；一个域名条目都没有的集合永远不会命中
        if let Some((i, set)) = sets.iter().enumerate().find(|(_, s)| !s.has_domain()) {
            bail!(
                "match.rule-set 第 {} 项：规则集 `{}` 只有网段，DNS 规则只看域名条目（选上游时还没有 IP）",
                i + 1,
                set.tag()
            );
        }
        let client_only = m.purpose == [PurposeConfig::Client];
        if !m.qtype.is_empty() && !client_only {
            bail!("写了 qtype 就要写 purpose: client（只有客户端的查询带着记录类型）");
        }
        if server.fake().is_some() {
            // fake 只回答客户端的查询：路由、拨号拿到假 IP 就全乱了（docs/design/README.md 4.1）
            if !client_only {
                bail!("指向 fake-ip 的规则要写 purpose: client");
            }
            if m.qtype.is_empty() || m.qtype.iter().any(|t| !FAKE_QTYPES.contains(t)) {
                bail!("指向 fake-ip 的规则要写 qtype，只能是 A、AAAA、HTTPS、SVCB");
            }
        }
        Ok(Rule {
            common: Common::new(&m.inbound, m.domains())?,
            sets,
            purpose: m.purpose.clone(),
            outbound: m.outbound.clone(),
            qtype: m.qtype.iter().map(|t| t.code()).collect(),
            server,
        })
    }

    fn matches(&self, query: &Query) -> bool {
        // 只有拨号、节点解析自己时才有"哪个出站在问"
        let outbound = match query.purpose {
            Purpose::Dial(outbound) | Purpose::Node(outbound) => Some(outbound),
            _ => None,
        };
        // 便宜的先判，规则集（可能是大名单）最后
        self.common.matches(query.inbound, Some(query.domain))
            && any_of(&self.purpose, |&p| p == query.purpose.kind())
            && any_of(&self.qtype, |&t| Some(t) == query.qtype)
            && (self.outbound.is_empty()
                || outbound.is_some_and(|o| self.outbound.iter().any(|t| t == o)))
            && (self.sets.is_empty() || self.sets.iter().any(|s| s.matches_domain(query.domain)))
    }
}

pub struct Dns {
    servers: HashMap<String, Arc<Server>>,
    /// 写了 detour 的服务器：（服务器 tag，detour 的 tag），按配置的顺序（检查环时报错的顺序稳定）。
    detours: Vec<(String, String)>,
    rules: Vec<Rule>,
    final_server: Arc<Server>,
    upstream: Arc<Upstream>,
    /// fake-ip 的地址池（配了 fake-ip 服务器时）。
    fake: Option<Arc<FakeIp>>,
    /// real-ip 反查表（开了 `reverse-mapping` 时）。
    reverse: Option<Reverse>,
}

/// 连接目标是 IP 时，它对应的域名（[`Dns::reverse`]）。
pub enum Reversed {
    /// 不在假 IP 段里，也没有反查记录。
    None,
    /// 假 IP：域名可信，连接的目标换成它；还有这时的映射，UDP flow 拿着它检查映射还在不在。
    /// 没有映射时为 None（已经回收，或者内核重启过），连接要拒绝。
    Fake(Option<(Arc<str>, Lease)>),
    /// 真实 IP 的反查记录：只是提示，只用来匹配域名规则。
    Hint(Arc<str>),
}

/// 真正发给上游的那部分：缓存和查询名额。拨号时没等到的查询（见 [`Late`]）要带着走，所以单独放在 Arc 里。
struct Upstream {
    cache: Cache,
    /// 在途的查询，相同的（服务器, 域名, 类型）合并成一个，见 [`flight`]。
    flights: Arc<Flights<cache::Key, FlightResult>>,
    /// 发给上游、还在等应答的查询的名额，见 [`LimitsConfig::dns_inflight`]。
    inflight: Semaphore,
    inflight_limit: usize,
    /// ECH 配置（HTTPS 记录）的缓存和在途合并，见 [`Dns::lookup_ech`]。
    ech: ech::EchCache,
    /// 推动在途查询的任务，A/AAAA 和 ECH 共用：等待者全走了也把查询查完、写进缓存，
    /// 只是有查询在排队等名额时让开（见 [`flight`]）。
    drivers: Drivers,
    /// DNS 自己（[`Dns::bind`] 时设上）：经过 detour 的节点拨号要 `&Dns`，而发查询的 future 要能放进合并查询（`'static`）。
    this: OnceLock<Weak<Dns>>,
    /// 经过 detour 的报文通道发包用的 `limits.udp-buffer` 预算（[`Dns::bind_budget`]）。
    budget: OnceLock<Budget>,
}

impl Dns {
    /// 没有规则集时（测试里）。
    #[cfg(test)]
    pub fn new(config: &DnsConfig, limits: &LimitsConfig, dialer: &Dialer) -> anyhow::Result<Self> {
        Self::with_rule_sets(config, limits, dialer, &RuleSets::default())
    }

    /// `rule_sets` 是加载好的规则集，分流表的 `rule-set` 在里面找。
    pub fn with_rule_sets(
        config: &DnsConfig,
        limits: &LimitsConfig,
        dialer: &Dialer,
        rule_sets: &RuleSets,
    ) -> anyhow::Result<Self> {
        let mut servers = HashMap::new();
        let mut fake = None;
        for (id, c) in config.servers.iter().enumerate() {
            if c.tag == POLICY {
                bail!("DNS 服务器不能叫 `{POLICY}`，这个名字留给直连出站的 resolve.server");
            }
            let server = Arc::new(Server::new(id, c, limits, dialer)?);
            if let Some(pool) = server.fake() {
                // 映射表全内核一份：两个池的话，连接反查时还得猜是哪个
                if fake.replace(pool.clone()).is_some() {
                    bail!("最多一个 fake-ip 服务器");
                }
                pool.log_capacity(&c.tag);
            }
            if servers.insert(c.tag.clone(), server).is_some() {
                bail!("DNS 服务器 tag `{}` 重复", c.tag);
            }
        }
        let rules: Vec<Rule> = config
            .rules
            .iter()
            .enumerate()
            .map(|(i, r)| {
                Rule::new(r, &servers, rule_sets)
                    .with_context(|| format!("第 {} 条 DNS 规则", i + 1))
            })
            .collect::<anyhow::Result<_>>()?;
        let final_server = find(&servers, &config.final_server)?;
        if final_server.fake().is_some() {
            bail!("dns.final 不能是 fake-ip：内核自己的解析也会落到它");
        }
        if fake.is_some() {
            warn_hints(&rules);
        }
        Ok(Dns {
            final_server,
            servers,
            rules,
            upstream: Arc::new(Upstream {
                cache: Cache::new(limits.dns_cache),
                flights: Arc::default(),
                inflight: Semaphore::new(limits.dns_inflight),
                inflight_limit: limits.dns_inflight,
                ech: ech::EchCache::default(),
                drivers: Drivers::new(
                    limits
                        .dns_inflight
                        .saturating_mul(DRIVERS_PER_INFLIGHT)
                        .min(Semaphore::MAX_PERMITS),
                ),
                this: OnceLock::new(),
                budget: OnceLock::new(),
            }),
            detours: config
                .servers
                .iter()
                .filter_map(|c| Some((c.tag.clone(), c.detour.clone()?)))
                .collect(),
            fake,
            reverse: config
                .reverse_mapping
                .then(|| Reverse::new(limits.reverse_mapping)),
        })
    }

    /// 默认网卡换了（`Tunnel::reset`）：之后的查询不合并进旧网络上还在途的。
    pub fn network_changed(&self) {
        for server in self.servers.values() {
            server.reset();
        }
        if let Some(reverse) = &self.reverse {
            reverse.network_changed();
        }
        self.upstream.cache.network_changed(false);
        self.upstream.flights.clear();
        self.upstream.ech.network_changed();
    }

    /// 写了 detour 的服务器的 tag，按配置的顺序。
    pub fn detour_sources(&self) -> impl Iterator<Item = &str> {
        self.detours.iter().map(|(server, _)| server.as_str())
    }

    /// 服务器 `tag` 经 detour 发查询要下一跳提供什么：`udp://` 要报文（截断后重查、TCP 来的查询还要流，
    /// 下一跳没有时只是这部分失败），其余都是流。
    pub fn detour_needs(&self, tag: &str) -> crate::outbound::Lower {
        match self.servers.get(tag).map(|s| &s.kind) {
            Some(Kind::Udp { .. }) => crate::outbound::Lower::PACKET,
            _ => crate::outbound::Lower::STREAM,
        }
    }

    /// 服务器 `tag` 的 detour（配置里写的出站 tag）。
    pub fn detour_of(&self, tag: &str) -> Option<&str> {
        self.detours
            .iter()
            .find(|(server, _)| server == tag)
            .map(|(_, detour)| detour.as_str())
    }

    /// 出站建好以后绑上 detour（docs/design/dns-detour.md 第 3 节），记下 DNS 自己。要先检查过拨号依赖没有环
    /// （config::build 的 `check_dns_cycles`）。服务器只弱引用它的 detour，返回这些出站，由实例强持有
    /// （只被 detour 引用的节点也要活着）。
    pub fn bind(
        self: &Arc<Self>,
        outbounds: &HashMap<String, Outbound>,
    ) -> anyhow::Result<Vec<Outbound>> {
        let mut held = Vec::new();
        for (server, detour) in &self.detours {
            let outbound = outbounds.get(detour).with_context(|| {
                format!("DNS 服务器 `{server}` 的 detour 引用了不存在的出站 `{detour}`")
            })?;
            let (_, bound) = self.servers[server]
                .detour
                .as_ref()
                .expect("detours 里的服务器都写了 detour");
            let _ = bound.set(outbound.downgrade());
            held.push(outbound.clone());
        }
        let _ = self.upstream.this.set(Arc::downgrade(self));
        Ok(held)
    }

    /// 经过 detour 的报文通道发包用的预算（`Tunnel` 建好 `limits.udp-buffer` 后设上）。
    pub fn bind_budget(&self, budget: Budget) {
        let _ = self.upstream.budget.set(budget);
    }

    /// 实例停止：关掉上游的连接，取消推动查询的任务（[`Tunnel`](crate::tunnel::Tunnel) 可能还被 `Control` 拿着，
    /// 不能等它被 drop）。
    pub fn close(&self) {
        self.upstream.drivers.close();
        for server in self.servers.values() {
            server.close();
        }
    }

    /// 运行统计，见 [`Stats`](crate::Stats)。
    pub fn fill_stats(&self, stats: &mut crate::Stats) {
        let up = &self.upstream;
        stats.dns_inflight = up.inflight_limit - up.inflight.available_permits();
        stats.dns_cache = up.cache.len();
        stats.fake_ip = self.fake.as_ref().map_or(0, |f| f.len());
        stats.reverse_mapping = self.reverse.as_ref().map_or(0, |r| r.len());
    }

    /// 按 tag 找真解析用的服务器（直连的 `resolve.server`、节点的 `server-resolver`）。
    /// 加载配置时用，找不到或者是 fake-ip 时报错。
    pub fn server(&self, tag: &str) -> anyhow::Result<Arc<Server>> {
        let server = find(&self.servers, tag)?;
        if server.fake().is_some() {
            bail!("DNS 服务器 `{tag}` 是 fake-ip，不能用来解析");
        }
        Ok(server)
    }

    /// fake-ip 地址池的网段（没有 fake-ip 服务器时为空）。加载配置时检查和 TUN 的关系。
    pub fn fake_nets(&self) -> Vec<IpNet> {
        self.fake.iter().flat_map(|f| f.nets()).collect()
    }

    /// 连接的目标是 `ip` 时，找回它对应的域名，见 [`Reversed`]。`ip` 已经规范化。
    pub fn reverse(&self, ip: IpAddr) -> Reversed {
        if let Some(fake) = &self.fake
            && fake.contains(ip)
        {
            return Reversed::Fake(fake.domain(ip));
        }
        match self.reverse.as_ref().and_then(|r| r.get(ip)) {
            Some(domain) => Reversed::Hint(domain),
            None => Reversed::None,
        }
    }

    /// 分流表里引用的出站 tag，加载配置时用来检查有没有写错。
    pub fn outbound_tags(&self) -> impl Iterator<Item = &str> {
        self.rules
            .iter()
            .flat_map(|r| r.outbound.iter().map(String::as_str))
    }

    /// 分流表里引用的入站 tag，加载配置时用来检查有没有写错。
    pub fn inbound_tags(&self) -> impl Iterator<Item = &str> {
        self.rules
            .iter()
            .flat_map(|r| r.common.inbound_tags().iter().map(String::as_str))
    }

    /// 查分流表：这个查询该问哪个服务器。只选，不解析。
    /// 直连出站要先知道"这次该问谁"，才能判断能不能复用路由时的结果。
    pub fn pick(&self, query: &Query) -> &Arc<Server> {
        self.pick_at(query).1
    }

    /// 域名能不能编码成 DNS 查询（加载配置时检查节点的 `server`）。
    pub fn check_name(domain: &str) -> anyhow::Result<()> {
        Ok(message::check_name(domain)?)
    }

    /// 和 [`pick`](Self::pick) 一样查分流表，再说明是哪一条选的（`dns.rules 第 N 条` / `dns.final`）。
    /// 加载配置时给没写 `server-resolver` 的节点选服务器用，报 DNS 拨号依赖成环时要指出是哪条规则。
    /// 域名不能编码成查询（空标签、太长）时报错，别等到第一次拨号。
    pub fn pick_why(&self, query: &Query) -> anyhow::Result<(Arc<Server>, String)> {
        message::check_name(query.domain)?;
        let (rule, server) = self.pick_at(query);
        let why = match rule {
            Some(i) => format!("dns.rules 第 {} 条", i + 1),
            None => "dns.final".to_owned(),
        };
        Ok((server.clone(), why))
    }

    /// 命中的规则（序号，没有命中时为 None）和它选的服务器。
    fn pick_at(&self, query: &Query) -> (Option<usize>, &Arc<Server>) {
        match self.rules.iter().position(|r| r.matches(query)) {
            Some(i) => (Some(i), &self.rules[i].server),
            None => (None, &self.final_server),
        }
    }

    /// 回答客户端发来的查询：按分流表选服务器。fake-ip 在本地回答；上游的话把查询转发过去，应答原样返回。
    /// 转发时换成我们自己的随机 ID，返回前再换回客户端的 ID。
    /// `via`：查询从哪种连接来。TCP 来的问 `udp://` 上游也用 TCP；UDP 来的，应答太大或者被截断时
    /// 本地回一个只有问题的 TC 应答（docs/design/dns-transport.md 3.2）。
    pub async fn exchange(&self, request: &[u8], inbound: &str, via: Via) -> io::Result<Vec<u8>> {
        let question = match message::decode_query(request) {
            Ok(question) => question,
            // 头部读得出、问题不是正好一个的：本地回 FORMERR，不让客户端干等到超时
            Err(e) => return message::format_error(request).ok_or(e),
        };
        let domain = question.domain();
        let query = Query {
            domain: &domain,
            inbound: Some(inbound),
            purpose: Purpose::Client,
            qtype: Some(question.qtype()),
        };
        let server = self.pick(&query);
        tracing::debug!("客户端查询 {domain} 问 {}", server.tag);
        if let Some(fake) = server.fake() {
            return answer_fake(fake, request, &question, &domain);
        }

        // 区传送在 TCP 上的应答是好几个报文，读完第一个就还回池的话，后面的会被下一个查询读到
        if matches!(question.qtype(), QTYPE_AXFR | QTYPE_IXFR) {
            return message::local_answer(request, Rcode::NotImp, &[], 0);
        }

        // 加不加 ECS 先定下来（Some：加了，里面是 OPT 是不是也是我们加的），只看不复制；转发的报文拿到名额以后再构造：
        // 排队的查询不多拿一份报文（docs/design/dns-transport.md 4.3）。UDP 发出去的不能超过 UDP 的上限
        let limit = if server.over_udp(via) {
            // 经过代理的 UDP 还要加代理协议的包头，单个包也可能放得更少。节点还可能经过 detour，
            // 一层层地加（docs/design/layers.md），按最长的链（节点 + 8 个 detour）留够
            match server.detour {
                Some(_) => MAX_DETOUR_PAYLOAD,
                None => MAX_UDP_PAYLOAD,
            }
        } else {
            usize::from(u16::MAX)
        };
        let ecs = server.ecs.as_ref();
        let added = ecs.and_then(|ecs| message::plan_client_subnet(request, ecs, limit));
        let generation = self.reverse.as_ref().map_or(0, Reverse::generation);
        // 回显要和实际发出去的 ECS 一样：我们加的，或者客户端自己带的
        let sent = match (ecs, added) {
            (Some(ecs), Some(_)) => Some(ecs.value()),
            _ => message::client_subnet_of(request),
        };
        // 签过名的（SIG(0) 连头部一起签）不换 ID
        let id = if message::signed(request) {
            None
        } else {
            Some(random_id()?)
        };
        let build = || {
            let mut forwarded = match (ecs, added) {
                (Some(ecs), Some(_)) => message::with_client_subnet(request, ecs, limit)
                    .expect("同一个查询，结果和上面一样"),
                _ => request.to_vec(),
            };
            if let Some(id) = id {
                message::set_id(&mut forwarded, id);
            }
            forwarded
        };
        let mut response = self
            .upstream
            .send(server, build, via, true, |response| {
                message::check_response(response, &question)?;
                if let Some(sent) = sent {
                    message::check_client_subnet(response, sent)?;
                }
                Ok(response.to_vec())
            })
            .await?;
        message::set_id(
            &mut response,
            message::id(request).expect("decode_query 检查过长度"),
        );
        // 我们加的 ECS（和 OPT）去掉，客户端看到的和它问的一样；回显的子网去不掉的不能交出去（会把配置的子网告诉客户端）
        // 加过 ECS 的截断应答：不管客户端从哪来都换成本地重建的（它后面可能是半条记录，去不掉回显的子网；
        // 截断的应答本来也没有能用的答案）
        if added.is_some()
            && message::truncated_flag(&response)
            && let Ok(inspected) = message::inspect(request)
        {
            return Ok(message::truncated(request, &inspected, &response));
        }
        if let Some(added_opt) = added {
            match message::strip_client_subnet(response, added_opt) {
                Some(stripped) => response = stripped,
                None => {
                    tracing::debug!("{domain} 的应答里去不掉加上的 ECS，回答 SERVFAIL");
                    return message::local_answer(request, Rcode::ServFail, &[], 0);
                }
            }
        }
        // 交给 UDP 客户端前检查大小。截断的应答后面可能是半条记录，也换成本地的；但签过名的放得下就原样交，
        // 重建会去掉签名，客户端验证不了
        if via == Via::Udp
            && let Ok(inspected) = message::inspect(request)
            && (response.len() > inspected.udp_limit().min(MAX_UDP_ANSWER)
                || (message::truncated_flag(&response) && !message::signed(&response)))
        {
            return Ok(message::truncated(request, &inspected, &response));
        }
        // 换过网的话，这个应答是旧网上的：照样交给客户端，但不记反查（Reverse 按查询开始时的代次核对）
        if !self.observe(&response, &question, &domain, generation) {
            return message::local_answer(request, Rcode::ServFail, &[], 0);
        }
        Ok(response)
    }

    /// 看一眼上游给客户端的应答里的 IP：开了 real-ip 反查就记下来；有落在假 IP 段里的就返回 false，
    /// 不能交给客户端，否则它连过来时会被当成映射表里别的域名。没配 fake-ip、也没开反查时不解析应答。
    fn observe(&self, response: &[u8], question: &Question, domain: &str, generation: u64) -> bool {
        if self.fake.is_none() && self.reverse.is_none() {
            return true;
        }
        // 问的不是 A、AAAA 的，错误码、截断的应答，不记，原样交给客户端。按查询里线格式的名字比对：
        // 文本的 `domain` 把不可见的字节写成了 `\DDD`，拿它去比，这类名字永远对不上，假 IP 的检查就被跳过了
        let Ok(answer) = message::decode_answer(response, question) else {
            return true;
        };
        if let Some(fake) = &self.fake
            && let Some(ip) = answer
                .ips
                .iter()
                .find(|ip| fake.contains(ip.to_canonical()))
        {
            tracing::warn!("上游给 {domain} 的地址 {ip} 落在 fake-ip 地址池里，回答 SERVFAIL");
            return false;
        }
        if let (Some(reverse), Some(ttl)) = (&self.reverse, answer.ttl) {
            reverse.insert(&answer.ips, domain, ttl, generation);
        }
        true
    }

    /// 查分流表，然后去问选中的服务器。给路由用：只查 `rtypes` 里的记录（规则的网段里出现过的地址族），
    /// 两种都要时同时查、都等回来，因为 IP 规则"有一个命中就算命中"，少一种可能选错出站。
    /// 只要一种时另一种不查：IPv4 网段只可能被 A 记录的地址命中（AAAA 里的 IPv4 映射地址不要，见 [`is_mapped`]），
    /// 规则里只有 IPv4 网段时（常见的私网分流）新域名的连接只等 A，不必等 A、AAAA 里慢的那个。
    ///
    /// 总是返回结果，记着问的是哪个服务器：查到的地址可能是空的（没有记录，或者查询失败了，失败记一条日志），
    /// 拨号复用时还要向这个服务器补查没查过的那种（[`Resolved::missing`]）。
    pub async fn resolve(&self, query: &Query<'_>, rtypes: &[RecordType]) -> Resolved {
        let server = self.pick(query).clone();
        tracing::debug!(purpose = ?query.purpose, "{} 问 {} {rtypes:?}", query.domain, server.tag);
        let name: Arc<str> = query.domain.into();
        let want = |rtype| rtypes.contains(&rtype);
        // 不查的那种是 None，和"查了、没有记录"（空的 Ok）分开
        let ask = |rtype| {
            let pending = want(rtype).then(|| self.query(&server, &name, rtype));
            async move {
                match pending {
                    Some(pending) => Some(pending.await),
                    None => None,
                }
            }
        };
        let (v4, v6) = tokio::join!(ask(RecordType::A), ask(RecordType::Aaaa));
        let mut ips = Vec::new();
        for result in [v4, v6].into_iter().flatten() {
            match result {
                Ok(found) => {
                    for &ip in found.iter() {
                        add(&mut ips, &[], ip);
                    }
                }
                Err(e) => tracing::warn!("路由解析 {} 失败: {e}", query.domain),
            }
        }
        tracing::debug!("{} @{} -> {ips:?}", query.domain, server.tag);
        Resolved {
            ips,
            server,
            missing: [RecordType::A, RecordType::Aaaa]
                .into_iter()
                .find(|&r| !want(r)),
        }
    }

    /// 拨号复用路由的结果时，补查路由没查的那种记录（[`Resolved::missing`]），问的还是路由时的服务器。
    /// 和 [`lookup`](Self::lookup) 没等到的那种一样交给拨号去等（[`Late`]）。
    pub fn late(&self, resolved: &Resolved, domain: &str, rtype: RecordType) -> Late {
        let name: Arc<str> = domain.into();
        let pending = self.query(&resolved.server, &name, rtype);
        late_ips(pending, resolved.ips.clone(), name)
    }

    /// 直接问指定的服务器，不查分流表。给拨号用：A 和 AAAA 同时查，
    /// 一种先查到 IP 时，另一种最多再等 [`LATE_FAMILY_WAIT`]，不让不响应的那种拖住连接。
    /// 没等到的那种交回给调用方（[`Late`]），拨号时接着等，查到了就加进正在进行的竞速；用不到就丢掉，
    /// 查询照样查完、写进缓存（只用空着的名额，见 [`flight`]）。`domain` 已经 normalize。
    pub async fn lookup(
        &self,
        server: &Arc<Server>,
        domain: &str,
    ) -> io::Result<(Resolved, Option<Late>)> {
        let name: Arc<str> = domain.into();
        let v4 = self.query(server, &name, RecordType::A);
        let v6 = self.query(server, &name, RecordType::Aaaa);
        let (v4, v6, pending) = both(v4, v6, LATE_FAMILY_WAIT).await;
        let resolved = resolved(server, domain, v4, v6)?;
        let late = pending.map(|pending| late_ips(pending, resolved.ips.clone(), name));
        Ok((resolved, late))
    }

    /// 查 `name` 的 HTTPS 记录里的 ECH 配置（ECHConfigList），给要连 `port` 的节点用（docs/design/tls.md 3.1）。
    /// `alpn`：节点 TLS 发的 ALPN（空 = 不发）。返回能用的配置，按优先级排好，已经过 TLS 库解析，空的就是没有。
    /// 先看缓存，同时在查同一个的合并成一个查询。
    pub async fn lookup_ech(
        &self,
        server: &Arc<Server>,
        name: &str,
        port: u16,
        alpn: &[String],
    ) -> io::Result<ech::Candidates> {
        let upstream = &self.upstream;
        // ALPN 按 TLS 的线上格式（每个 1 字节长度 + 内容）放进键：用分隔符连起来的话，
        // 含分隔符的协议名（`foo,bar`）和两个协议会撞在一起
        let mut wire = Vec::new();
        for proto in alpn {
            wire.push(proto.len().min(255) as u8);
            wire.extend(proto.as_bytes().iter().take(255));
        }
        let key: ech::Key = (server.id, name.into(), port, wire.into());
        if let Some(value) = upstream.ech.get(&key) {
            return Ok(value);
        }
        let (owner, server, query) = (upstream.clone(), server.clone(), key.clone());
        let quiet = is_quiet();
        let waiter = upstream.ech.flights.join(key, &upstream.drivers, move || {
            // 合并的查询由哪个等待者、或者推动它的任务轮询都可能：按发起者的定"算不算用到分组"（见 quietly）
            Box::pin(QUIET.scope(quiet, async move {
                owner
                    .ask_ech(&server, query)
                    .await
                    .map_err(|e| (e.kind(), e.to_string()))
            }))
        });
        waiter
            .await
            .map_err(|(kind, msg)| io::Error::new(kind, msg))
    }

    /// 查一种记录。不借用 self：没等到的要交给调用方带走。
    fn query(&self, server: &Arc<Server>, domain: &Arc<str>, rtype: RecordType) -> Pending {
        Upstream::query(&self.upstream, server, domain, rtype)
    }
}

impl Drop for Dns {
    /// 没有经过 [`close`](Self::close) 就丢掉了（实例直接被 drop）：推动查询的任务也不再留着。
    fn drop(&mut self) {
        self.upstream.drivers.close();
    }
}

/// 合并的查询给每个等待者一份结果（地址只复制引用计数）。`io::Error` 不能复制，只带着种类和消息。
type FlightResult = Result<Arc<[IpAddr]>, (io::ErrorKind, String)>;

impl Upstream {
    /// 查一种记录：先看缓存，没有的话和同时在查同一个的合并（[`flight`]），只发一个查询。
    fn query(
        self: &Arc<Self>,
        server: &Arc<Server>,
        domain: &Arc<str>,
        rtype: RecordType,
    ) -> Pending {
        let key = (server.id, domain.clone(), rtype);
        if let Some(ips) = self.cache.get(&key) {
            return Box::pin(std::future::ready(Ok(ips)));
        }
        let (upstream, server, query) = (self.clone(), server.clone(), key.clone());
        let quiet = is_quiet();
        let waiter = self.flights.join(key, &self.drivers, move || {
            // 合并的查询由哪个等待者、或者推动它的任务轮询都可能：按发起者的定"算不算用到分组"（见 quietly）
            Box::pin(QUIET.scope(quiet, async move {
                upstream
                    .ask(&server, query)
                    .await
                    .map_err(|e| (e.kind(), e.to_string()))
            }))
        });
        Box::pin(async move {
            waiter
                .await
                .map_err(|(kind, msg)| io::Error::new(kind, msg))
        })
    }

    /// 真的问上游，查到了写进缓存。
    ///
    /// AAAA 里的 IPv4 映射地址（`::ffff:a.b.c.d`）在这里就去掉，缓存、合并的查询、"先查到的那种"的判断
    /// （[`both`]）看到的都是去掉以后的：否则只有映射地址的 AAAA 先回来时会被当成"已经有地址"，
    /// 有效的 A 反而不等了。只影响内核自己的解析（路由、拨号），转发给客户端的应答原样不动。
    async fn ask(&self, server: &Server, key: cache::Key) -> IpResult {
        // 合并前看过缓存，这期间别的查询可能刚写进去
        if let Some(ips) = self.cache.get(&key) {
            return Ok(ips);
        }
        let (domain, rtype) = (&*key.1, key.2);
        // 旧网络上的应答最后才回来时，不能盖掉新网络刚查到的（见 Cache::network）
        let network = self.cache.network();
        let ecs = server.ecs.as_ref();
        // 先编码（几十字节）：名字编码不了时还没碰连接就失败，不会把借来的连接关掉
        let wire = message::encode_question(
            random_id()?,
            domain,
            rtype.code(),
            server.edns(Edns::None),
            ecs,
        )?;
        let request = move || wire;
        let mut answer = self
            .send(server, request, Via::Udp, false, |response| {
                if let Some(ecs) = ecs {
                    message::check_client_subnet(response, ecs.value())?;
                }
                message::decode_response(response, domain, rtype)
            })
            .await?;
        answer.ips.retain(|ip| !is_mapped(ip));
        let ips: Arc<[IpAddr]> = answer.ips.into();
        if let Some(ttl) = answer.ttl {
            let ttl = Duration::from_secs(ttl.into());
            self.cache.insert([(key, ips.clone())], ttl, network);
        }
        Ok(ips)
    }

    /// 真的问上游要 HTTPS 记录，查到了（或者确定没有）写进缓存。
    async fn ask_ech(&self, server: &Server, key: ech::Key) -> io::Result<ech::Candidates> {
        if let Some(value) = self.ech.get(&key) {
            return Ok(value);
        }
        if server.fake().is_some() {
            return Err(io::Error::other(format!(
                "DNS 服务器 {} 是 fake-ip，查不了 ECH 配置",
                server.tag
            )));
        }
        let network = self.ech.network();
        let (name, port) = (&key.1, key.2);
        let mut alpn: Vec<&[u8]> = Vec::new();
        let mut rest = &key.3[..];
        while let Some((&len, tail)) = rest.split_first() {
            let len = usize::from(len).min(tail.len());
            alpn.push(&tail[..len]);
            rest = &tail[len..];
        }
        let ecs = server.ecs.as_ref();
        // 同 ask：先编码，名字不对时不碰连接
        let wire = message::encode_https_query(random_id()?, name, server.edns(Edns::Plain), ecs)?;
        let request = move || wire;
        let answer = self
            .send(server, request, Via::Udp, false, |response| {
                if let Some(ecs) = ecs {
                    message::check_client_subnet(response, ecs.value())?;
                }
                message::decode_https(response, name, port, &alpn)
            })
            .await?;
        // 先让 TLS 库解析一遍，坏的去掉再缓存：全坏的按"没有"缓存（最长 60 秒），不按正结果存一天
        let value: ech::Candidates = answer
            .candidates
            .into_iter()
            .filter(|list| crate::transport::tls::ech_config_parses(list))
            .collect::<Vec<_>>()
            .into();
        if let Some(ttl) = answer.ttl {
            self.ech.insert(key, value.clone(), ttl, network);
        }
        Ok(value)
    }

    /// 把查询发给上游，`request` 在拿到全局名额以后才构造（排队的客户端查询不多拿一份报文；内核自己的查询
    /// 只有几十字节，调用前就编码好了）。整个过程一个总时限
    /// （[`QUERY_TIMEOUT`]），排队、拨号、截断后的 TCP 重查、旧连接坏了换新连接都在里面。
    ///
    /// 顺序（docs/design/dns-detour.md 第 4 节）：先等这台上游的连接名额，再**准备路径**（借空闲连接或者拨号；
    /// 经代理拨号时节点可能要解析自己的域名、查 ECH，这时不能拿着全局名额，不然 `dns-inflight: 1` 时子查询永远等不到），
    /// 路径好了才拿全局的 `dns-inflight` 名额收发。旧连接坏了要重拨、截断了要用 TCP 重查时先放掉全局名额。
    /// 直连 `udp://` 的 UDP 查询拿到全局名额后才开 socket（不用解析，也不用连接名额）。
    /// 两种名额都经 [`permit`](Self::permit)、[`slot`](Self::slot) 拿：要排队时，没人等的合并查询让开。
    /// `via`、`accept_truncated`：见 [`Via`]、[`udp::exchange`]，内核自己的查询是 UDP、假。
    ///
    /// 外面这一层是泛型的，里面（拿名额、拨号、收发）不是：解析的结果放进一个槽里带出来，构造报文的闭包装箱。
    /// 不然三种调用（A/AAAA、ECH、客户端的查询）各展开一份整串的状态机，NE 的体积多出好几百 KiB。
    async fn send<T: Send>(
        &self,
        server: &Server,
        request: impl FnOnce() -> Vec<u8> + Send,
        via: Via,
        accept_truncated: bool,
        parse: impl Fn(&[u8]) -> io::Result<T> + Sync,
    ) -> io::Result<T> {
        let parsed = std::sync::Mutex::new(None);
        let keep = |response: &[u8]| {
            *parsed.lock().unwrap() = Some(parse(response)?);
            Ok(())
        };
        let send = self.route_and_send(server, Box::new(request), via, accept_truncated, &keep);
        timeout(QUERY_TIMEOUT, send).await.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS 服务器 {} 没有应答", server.tag),
            ))
        })?;
        Ok(parsed.into_inner().unwrap().expect("成功时解析过应答"))
    }

    async fn route_and_send(
        &self,
        server: &Server,
        request: Request<'_>,
        via: Via,
        accept_truncated: bool,
        parse: Parse<'_>,
    ) -> io::Result<()> {
        match (&server.kind, via) {
            (Kind::Udp { addr, dialer, tcp }, Via::Udp) if server.detour.is_none() => {
                self.send_udp_direct(*addr, dialer, tcp, request, accept_truncated, parse)
                    .await
            }
            // 先拿这台上游的连接名额再选节点：排队期间切换了分组，用新的选择（dns-detour.md 第 4 节）
            (Kind::Udp { addr, tcp, .. }, Via::Udp) => {
                let slot = self.slot(tcp).await;
                let route = server.route()?;
                let result = self
                    .send_udp_node(*addr, tcp, &slot, &route, request, accept_truncated, parse)
                    .await;
                log_failure(server, &route, &result);
                result
            }
            (Kind::Udp { tcp: upstream, .. } | Kind::Stream { upstream, .. }, _) => {
                let slot = self.slot(upstream).await;
                let route = server.route()?;
                let result = self
                    .send_stream(upstream, &slot, &route, request, parse)
                    .await;
                log_failure(server, &route, &result);
                result
            }
            // 加载配置时保证内核自己的解析不会选到 fake-ip
            (Kind::Fake(_), _) => Err(io::Error::other(format!(
                "{} 是 fake-ip，不能用来真解析",
                server.tag
            ))),
        }
    }

    /// 直连 `udp://`：拿到全局名额后开 socket 问；内核的查询收到截断就用一次性的 TCP 连接重查（同一个名额：
    /// 直连不用解析，不会有子查询）。UDP 的查询换网后照样回答等它的人（不写缓存，见 Cache::network）；
    /// TCP 重查是在旧网上新建连接，查询开始后换过网就放弃。
    async fn send_udp_direct(
        &self,
        addr: SocketAddr,
        dialer: &Dialer,
        tcp: &stream::Upstream,
        request: Request<'_>,
        accept_truncated: bool,
        parse: Parse<'_>,
    ) -> io::Result<()> {
        let generation = tcp.generation();
        let _permit = self.permit().await;
        let request = request();
        match udp::exchange(dialer, addr, &request, accept_truncated, parse).await? {
            Some(answer) => Ok(answer),
            None => {
                tracing::debug!("{addr} 的应答被截断，用 TCP 重查");
                let once = async {
                    let stream = tcp.open(&Route::Direct, None).await?;
                    tcp.once(stream, &request).await
                };
                parse(&tcp.unless_reset(generation, once).await?)
            }
        }
    }

    /// 经过节点的 `udp://`：这次交换独占一个报文通道（dns-detour.md 第 5 节）。建通道（可能有子查询）时
    /// 拿着这台上游的连接名额、不拿全局名额；截断时先放掉全局名额，经过同一个节点建 TCP 重查。换网就放弃。
    #[allow(clippy::too_many_arguments)]
    async fn send_udp_node(
        &self,
        addr: SocketAddr,
        tcp: &stream::Upstream,
        slot: &Slot,
        route: &Route,
        request: Request<'_>,
        accept_truncated: bool,
        parse: Parse<'_>,
    ) -> io::Result<()> {
        let Route::Node(picked) = route else {
            unreachable!("写了 detour 的服务器总是经过节点")
        };
        tracing::debug!("{addr} 经 {route} 问上游");
        let dns = self.dns()?;
        let dns = &*dns;
        let budget = self
            .budget
            .get()
            .ok_or_else(|| io::Error::other("DNS 还没有 udp-buffer 预算（实例没有建好）"))?;
        tcp.guarded(slot, async {
            let target = Address::Ip(addr);
            let packet = stream::connect_node_packet(picked, addr, &target, dns, budget).await?;
            let request = {
                let _permit = self.permit().await;
                let request = request();
                let answer =
                    udp::exchange_packet(packet, addr, &request, accept_truncated, budget, parse)
                        .await?;
                if let Some(answer) = answer {
                    return Ok(answer);
                }
                request
            };
            tracing::debug!("{addr} 的应答被截断，经 {route} 用 TCP 重查");
            let stream = tcp.open(route, Some(dns)).await?;
            let _permit = self.permit().await;
            parse(&tcp.once(stream, &request).await?)
        })
        .await
    }

    /// 用连接问（`tcp://`、`tls://`、`https://`，`udp://` 上游的 TCP）。借经过同一个节点的空闲连接，没有就拨号；
    /// 借来的旧连接还没收到应答就坏了时，标准查询放掉全局名额、经过同一个节点拨一条新的再试一次。换网就放弃。
    async fn send_stream(
        &self,
        upstream: &stream::Upstream,
        slot: &Slot,
        route: &Route,
        request: Request<'_>,
        parse: Parse<'_>,
    ) -> io::Result<()> {
        // 经过节点拨号要把 `&Dns` 交给节点（解析它自己的域名、查 ECH）
        let dns = match route {
            Route::Direct => None,
            Route::Node(_) => {
                tracing::debug!("{} 经 {route} 问上游", upstream.addr());
                Some(self.dns()?)
            }
        };
        let dns = dns.as_deref();
        let mut build = Some(request);
        let mut request: Option<Vec<u8>> = None;
        upstream
            .guarded(slot, async {
                let mut pooled = upstream.take(slot, route);
                loop {
                    let reused = pooled.is_some();
                    let stream = match pooled.take() {
                        Some(stream) => stream,
                        None => upstream.open(route, dns).await?,
                    };
                    let _permit = self.permit().await;
                    if request.is_none() {
                        request = Some(build.take().expect("只构造一次")());
                    }
                    let wire = request.as_deref().expect("刚构造过");
                    match upstream.exchange_on(slot, route, stream, wire, parse).await {
                        Ok(answer) => return Ok(answer),
                        Err(stream::Failure { stale: true, .. })
                            if reused && message::is_standard_query(wire) =>
                        {
                            tracing::debug!(
                                "{} 的旧连接已经断了，经 {route} 换一条新的",
                                upstream.addr()
                            );
                        }
                        Err(stream::Failure { error, .. }) => return Err(error),
                    }
                }
            })
            .await
    }

    /// 拿一个全局的 `dns-inflight` 名额。没有空的才排队：排队期间，没人等的合并查询让开（见 [`flight`]）。
    async fn permit(&self) -> SemaphorePermit<'_> {
        if let Ok(permit) = self.inflight.try_acquire() {
            return permit;
        }
        let permit = self.drivers.queue(self.inflight.acquire()).await;
        permit.expect("信号量不会关闭")
    }

    /// 等 `upstream` 的一个连接名额，排队同 [`permit`](Self::permit)。
    async fn slot(&self, upstream: &stream::Upstream) -> Slot {
        match upstream.try_slot() {
            Some(slot) => slot,
            None => self.drivers.queue(upstream.slot()).await,
        }
    }

    /// DNS 自己（经过节点拨号时交给节点）。实例停止、DNS 被丢掉以后拿不到。
    fn dns(&self) -> io::Result<Arc<Dns>> {
        self.this
            .get()
            .and_then(Weak::upgrade)
            .ok_or_else(|| io::Error::other("DNS 已经停止"))
    }
}

/// 一种记录（A 或 AAAA）的查询结果。为空表示没有这种记录。缓存、合并的查询里的同一份，只复制引用计数。
type IpResult = io::Result<Arc<[IpAddr]>>;

/// 拨号时没等到的那种记录，还在查。查到的 IP 已经去掉了和先到的重复的；查询失败时是空的。
/// 有总时限（[`QUERY_TIMEOUT`]），不会一直等下去。丢掉它不会取消查询：查询由任务推动着查完，
/// 结果照样进缓存、借来的连接照样还回池里（有查询在排队等名额、任务满了时例外，见 [`flight`]）。
pub type Late = Pin<Box<dyn Future<Output = Vec<IpAddr>> + Send>>;

/// 合起 A、AAAA 的结果：有一种成功就行，都失败时返回 A 的错误。
fn resolved(
    server: &Arc<Server>,
    domain: &str,
    v4: IpResult,
    v6: IpResult,
) -> io::Result<Resolved> {
    let mut ips = Vec::new();
    let mut error = None;
    for result in [v4, v6] {
        match result {
            Ok(found) => {
                for &ip in found.iter() {
                    add(&mut ips, &[], ip);
                }
            }
            Err(e) => {
                error.get_or_insert(e);
            }
        }
    }
    tracing::debug!("{domain} @{} -> {ips:?}", server.tag);
    if ips.is_empty() {
        return Err(error.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("{domain} 没有解析结果"))
        }));
    }
    Ok(Resolved {
        ips,
        server: server.clone(),
        missing: None,
    })
}

/// 晚到的那种记录查到的 IP，去掉 `known` 里已经有的。查询失败时是空的。
fn late_ips(pending: Pending, known: Vec<IpAddr>, domain: Arc<str>) -> Late {
    Box::pin(async move {
        match pending.await {
            Ok(found) => {
                let mut ips = Vec::new();
                for &ip in found.iter() {
                    add(&mut ips, &known, ip);
                }
                tracing::debug!("{domain} 晚到的结果 {ips:?}");
                ips
            }
            Err(e) => {
                tracing::debug!("{domain} 晚到的查询失败: {e}");
                Vec::new()
            }
        }
    })
}

/// 是不是 IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）。内核自己的解析不要它（见 [`Upstream::ask`]）：
/// 正常的 AAAA 不会有它（RFC 4291 2.5.5.2，只在主机内部用），它能让一条 IPv6 记录把连接引到任意 IPv4 地址
/// （比如内网，DNS 重绑定常用的写法）。IPv4 地址只认 A 记录，路由时只有 IPv4 网段的规则才能只等 A（见 [`Dns::resolve`]）。
fn is_mapped(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

/// 把 IP 加进 `ips`，`ips` 和 `known` 里已经有的不加。
fn add(ips: &mut Vec<IpAddr>, known: &[IpAddr], ip: IpAddr) {
    if !ips.contains(&ip) && !known.contains(&ip) {
        ips.push(ip);
    }
}

/// 一个还在查的记录。
type Pending = Pin<Box<dyn Future<Output = IpResult> + Send>>;

/// 同时等 A、AAAA 两个查询，返回 `(A, AAAA, 没等到的那个)`。一个先查到 IP 时，另一个最多再等 `wait`，
/// 超时就当它没有记录，把还没查完的它交回去。先回来的是空结果或错误时，照常等另一个。
async fn both<F>(mut v4: F, mut v6: F, wait: Duration) -> (IpResult, IpResult, Option<F>)
where
    F: Future<Output = IpResult> + Unpin,
{
    // 先轮询 A：名额不够时（`dns-inflight` 很小）总是先发 A，行为不因随机的轮询顺序而不同
    tokio::select! {
        biased;
        first = &mut v4 => {
            let (late, pending) = late(&first, v6, wait).await;
            (first, late, pending)
        }
        first = &mut v6 => {
            let (late, pending) = late(&first, v4, wait).await;
            (late, first, pending)
        }
    }
}

async fn late<F>(first: &IpResult, mut other: F, wait: Duration) -> (IpResult, Option<F>)
where
    F: Future<Output = IpResult> + Unpin,
{
    match first {
        Ok(ips) if !ips.is_empty() => match timeout(wait, &mut other).await {
            Ok(result) => (result, None),
            Err(_) => (Ok(Arc::from([])), Some(other)),
        },
        _ => (other.await, None),
    }
}

/// `client-subnet` 的写法：网段，或者 IP（IPv4 取 /24、IPv6 取 /56）。
fn client_subnet(text: &str) -> anyhow::Result<ClientSubnet> {
    let net = match text.parse::<IpNet>() {
        Ok(net) => net,
        Err(_) => match text.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => IpNet::new(ip.into(), 24)?,
            Ok(IpAddr::V6(ip)) => IpNet::new(ip.into(), 56)?,
            Err(_) => bail!("`{text}` 不是网段或 IP"),
        },
    };
    Ok(ClientSubnet::new(net))
}

/// 按地址和 `tls` 设置建上游（docs/design/dns-transport.md 第 2、5、6 节）。
fn upstream(
    endpoint: &Endpoint,
    config: Option<&TlsConfig>,
    dialer: &Dialer,
) -> anyhow::Result<Kind> {
    let addr = endpoint.addr;
    let stream = |protocol| stream::Upstream::new(addr, dialer.clone(), protocol);
    let kind = match endpoint.scheme {
        Scheme::Udp | Scheme::Tcp if config.is_some() => bail!("只有 tls://、https:// 能写 tls"),
        Scheme::Udp => Kind::Udp {
            addr,
            dialer: dialer.clone(),
            tcp: stream(stream::Protocol::Tcp),
        },
        Scheme::Tcp => Kind::Stream {
            upstream: stream(stream::Protocol::Tcp),
            encrypted: false,
        },
        Scheme::Tls | Scheme::Https => Kind::Stream {
            upstream: stream(encrypted(endpoint, config)?),
            encrypted: true,
        },
    };
    Ok(kind)
}

/// `tls://`、`https://` 的协议：按 `tls` 设置（没写用默认的）建 TLS 连接器，DoH 再加上 Host 头和路径。
fn encrypted(endpoint: &Endpoint, config: Option<&TlsConfig>) -> anyhow::Result<stream::Protocol> {
    let addr = endpoint.addr;
    let https = endpoint.scheme == Scheme::Https;
    let default = TlsConfig::default();
    let scheme = if https { "https" } else { "tls" };
    let settings = tls_config::settings(config.unwrap_or(&default), Scene::Dns { scheme })
        .context("tls")?
        .expect("加密 DNS 的 TLS 不能关");
    // 不写 server-name 时按 IP 校验证书、不发 SNI
    let name = match settings.server_name {
        Some(name) => name.to_owned(),
        None => addr.ip().to_string(),
    };
    // RFC 7858 3.2 没有规定 ALPN，"dot" 是 IANA 登记的，服务器不选也行；DoH 只用 HTTP/1.1
    let alpn = if https { "http/1.1" } else { "dot" };
    let connector = tls::Connector::new(
        settings.trust,
        &name,
        &[alpn.to_owned()],
        if https {
            tls::Require::Http1
        } else {
            tls::Require::Any
        },
        tls::Fingerprint::Default,
    )
    .context("tls")?;
    if !https {
        return Ok(stream::Protocol::Tls(connector));
    }
    // Host 头：和 SNI 同一个名字（IPv6 加方括号），端口不是 443 时带上
    let name = name.trim_end_matches('.');
    let mut host = match name.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => name.to_owned(),
    };
    if addr.port() != 443 {
        host = format!("{host}:{}", addr.port());
    }
    let target = https::Target {
        host,
        path: endpoint.path.clone(),
    };
    Ok(stream::Protocol::Https(connector, target))
}

fn find(servers: &HashMap<String, Arc<Server>>, tag: &str) -> anyhow::Result<Arc<Server>> {
    servers
        .get(tag)
        .cloned()
        .with_context(|| format!("DNS 服务器 `{tag}` 不存在"))
}

/// 用 fake-ip 回答客户端的查询。规则保证 qtype 是 A、AAAA、HTTPS、SVCB 之一。
/// 只有没毛病的标准查询、IN 类的 A / AAAA、能当作域名用的名字才发假 IP（这种地址族没配地址池时也不发），
/// 其余回答空结果，不转发给上游（HTTPS、SVCB 的原因见 [`FAKE_QTYPES`]）。
/// 映射表满了、还都在 TTL 内时回答 SERVFAIL。
fn answer_fake(
    fake: &FakeIp,
    request: &[u8],
    question: &Question,
    domain: &str,
) -> io::Result<Vec<u8>> {
    // 带 `\DDD` 转义的名字（见 Question::domain）不能无损交给出站；根名字也不是能连的主机。
    // 查询本身有毛病（见 Inspected::acceptable）时只回错误码，先检查，不白占一个槽
    let inspected = message::inspect(request)?;
    let usable = inspected.acceptable() && !domain.is_empty() && !domain.contains('\\');
    let (rcode, ip) = match question.record_type() {
        Some(rtype) if usable => match fake.assign(domain, rtype == RecordType::Aaaa) {
            Ok(ip) => (Rcode::NoError, ip),
            Err(fakeip::Full) => {
                tracing::warn!(
                    "fake-ip 映射表满了（都在 {FAKE_TTL} 秒内发出），{domain} 回答 SERVFAIL"
                );
                (Rcode::ServFail, None)
            }
        },
        _ => (Rcode::NoError, None),
    };
    tracing::debug!("{domain} @fake-ip -> {ip:?}");
    Ok(message::answer(
        request,
        &inspected,
        rcode,
        ip.as_slice(),
        FAKE_TTL,
    ))
}

/// 有 fake-ip 时，HTTPS 和 SVCB 查询要和 A / AAAA 一起交给它，否则里面的真实 IP 提示会绕过假 IP。
/// 只看有没有指向 fake-ip 的规则覆盖它们（启发式：不管规则的其他条件）。
fn warn_hints(rules: &[Rule]) {
    for (name, code) in [("HTTPS", 65), ("SVCB", 64)] {
        if !rules
            .iter()
            .any(|r| r.server.fake().is_some() && r.qtype.contains(&code))
        {
            tracing::warn!(
                "指向 fake-ip 的规则都没有包含 {name}：这类查询会转发给上游，应答里的真实 IP 提示可能让应用绕过假 IP"
            );
        }
    }
}

/// 查询 ID 要难猜，否则别人容易伪造应答：用系统的随机数。
fn random_id() -> io::Result<u16> {
    let n = getrandom::u32().map_err(|e| io::Error::other(format!("系统随机数不可用: {e}")))?;
    Ok(n as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn dns(yaml: &str) -> Dns {
        let text = format!("{yaml}\ninbounds: []\noutbounds: []\nroute: {{ final: x }}");
        let config = Config::parse(&text).unwrap();
        Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap()
    }

    #[test]
    fn pick() {
        let dns = dns(r#"
dns:
  servers:
    - { tag: local, address: "udp://223.5.5.5" }
    - { tag: remote, address: "udp://[2606:4700::1111]:53" }
  rules:
    - match: { domain: ["+.CN."] }
      server: local
    - match: { purpose: [dial], outbound: [direct] }
      server: local
    - match: { inbound: socks-in, domain: probe.test }
      server: local
  final: remote
"#);
        let query = |domain, inbound, purpose| {
            let q = Query {
                domain,
                inbound,
                purpose,
                qtype: None,
            };
            dns.pick(&q).tag.clone()
        };
        let pick = |domain, purpose| query(domain, Some("socks-in"), purpose);
        assert_eq!(pick("a.example.cn", Purpose::Route), "local");
        assert_eq!(pick("x.com", Purpose::Route), "remote");
        assert_eq!(pick("x.com", Purpose::Dial("direct")), "local");
        assert_eq!(pick("x.com", Purpose::Dial("proxy")), "remote");
        assert_eq!(pick("x.com", Purpose::Client), "remote");
        // 内核自己拨号（健康检查）没有入站：写了 inbound 条件的规则不命中
        assert_eq!(pick("probe.test", Purpose::Dial("proxy")), "local");
        assert_eq!(query("probe.test", None, Purpose::Dial("proxy")), "remote");
        assert_eq!(query("x.com", None, Purpose::Dial("direct")), "local");
    }

    /// 分流表也认四个域名字段，和其他条件"且"；写错时报出是第几条规则、哪个字段的第几项。
    #[test]
    fn pick_domain_fields() {
        let dns = dns(r#"
dns:
  servers:
    - { tag: local, address: "udp://223.5.5.5" }
    - { tag: remote, address: "udp://1.1.1.1" }
  rules:
    - match: { purpose: route, domain-keyword: [taobao, alicdn] }
      server: local
    - match: { domain-wildcard: "*.lan", domain-regex: '^printer-\d+$' }
      server: local
    - match: { domain: ".", purpose: client }
      server: local
  final: remote
"#);
        let pick = |domain, purpose| {
            let q = Query {
                domain,
                inbound: None,
                purpose,
                qtype: None,
            };
            dns.pick(&q).tag.clone()
        };
        assert_eq!(pick("g.alicdn.com", Purpose::Route), "local");
        assert_eq!(
            pick("g.alicdn.com", Purpose::Client),
            "remote",
            "purpose 不符"
        );
        assert_eq!(pick("nas.home.lan", Purpose::Client), "local");
        assert_eq!(pick("lan", Purpose::Client), "remote");
        assert_eq!(pick("printer-12", Purpose::Client), "local");
        assert_eq!(pick("x.com", Purpose::Route), "remote");
        assert_eq!(pick("", Purpose::Client), "local", "根查询");

        let e = try_dns(
            "dns:\n  servers: [{ tag: up, address: 'udp://1.1.1.1' }]\n  rules:\n    - { match: { domain: a.com }, server: up }\n    - { match: { domain-wildcard: [ok.com, 'a/b'] }, server: up }\n  final: up",
        )
        .err()
        .expect("通配符写错要报错");
        let e = format!("{e:#}");
        assert!(
            e.contains("第 2 条 DNS 规则") && e.contains("match.domain-wildcard 第 2 项"),
            "{e}"
        );
    }

    fn try_dns(yaml: &str) -> anyhow::Result<Dns> {
        let text = format!("{yaml}\ninbounds: []\noutbounds: []\nroute: {{ final: x }}");
        let config = Config::parse(&text).unwrap();
        let sets = RuleSets::load(&config.rule_sets, crate::ruleset::Sources::default())?;
        Dns::with_rule_sets(&config.dns, &config.limits, &Dialer::default(), &sets)
    }

    /// rule-set 只看集合的域名部分，和其他条件"且"；只有网段的集合不能用在 DNS 规则里。
    #[test]
    fn pick_rule_set() {
        let dns = try_dns(
            r#"
rule-sets:
  - tag: office
    inline:
      domain: +.office.test
      domain-keyword: corp
      ip-cidr: 10.0.0.0/8
  - tag: other
    inline: { domain: other.test }
dns:
  servers:
    - { tag: local, address: "udp://223.5.5.5" }
    - { tag: remote, address: "udp://1.1.1.1" }
  rules:
    - match: { purpose: client, rule-set: office }
      server: local
    - match: { rule-set: [office, other], domain: other.test }
      server: local
  final: remote
"#,
        )
        .unwrap();
        let pick = |domain, purpose| {
            let q = Query {
                domain,
                inbound: None,
                purpose,
                qtype: None,
            };
            dns.pick(&q).tag.clone()
        };
        assert_eq!(pick("a.office.test", Purpose::Client), "local");
        assert_eq!(pick("mycorp.example", Purpose::Client), "local");
        assert_eq!(
            pick("a.office.test", Purpose::Route),
            "remote",
            "purpose 不符"
        );
        assert_eq!(pick("other.test", Purpose::Route), "local", "两个集合是或");
        assert_eq!(pick("10.1.2.3", Purpose::Client), "remote", "网段不参与");

        let e = try_dns(
            "rule-sets: [{ tag: ips, inline: { ip-cidr: 10.0.0.0/8 } }]\ndns:\n  servers: [{ tag: up, address: 'udp://1.1.1.1' }]\n  rules: [{ match: { rule-set: ips }, server: up }]\n  final: up",
        )
        .err()
        .expect("只有网段的集合要报错");
        let e = format!("{e:#}");
        assert!(
            e.contains("第 1 条 DNS 规则") && e.contains("第 1 项：规则集 `ips` 只有网段"),
            "{e}"
        );
        let e = try_dns(
            "dns:\n  servers: [{ tag: up, address: 'udp://1.1.1.1' }]\n  rules: [{ match: { rule-set: nope }, server: up }]\n  final: up",
        )
        .err()
        .expect("不存在的集合要报错");
        assert!(format!("{e:#}").contains("规则集 `nope` 不存在"));
    }

    const FAKE: &str = r#"
dns:
  servers:
    - { tag: up, address: "udp://127.0.0.1:9" }
    - { tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }
  rules:
    - match: { domain: "+.lan" }
      server: up
    - match: { purpose: client, qtype: [A, AAAA, HTTPS, SVCB] }
      server: fake
  final: up
"#;

    /// 指向 fake-ip 的规则、final、按 tag 引用都要检查。
    #[test]
    fn fake_config() {
        let base = |rule: &str, final_server: &str| {
            try_dns(&format!(
                "dns:\n  servers:\n    - {{ tag: up, address: 'udp://1.1.1.1' }}\n    - {{ tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }}\n  rules: [{rule}]\n  final: {final_server}"
            ))
        };
        let err = |r: anyhow::Result<Dns>| format!("{:#}", r.err().expect("应当报错"));
        assert!(
            base(
                "{ match: { purpose: client, qtype: [A, AAAA] }, server: fake }",
                "up"
            )
            .is_ok()
        );
        assert!(
            err(base("{ match: { qtype: A }, server: fake }", "up")).contains("purpose: client")
        );
        assert!(
            err(base(
                "{ match: { purpose: [client, route], qtype: A }, server: fake }",
                "up"
            ))
            .contains("purpose: client")
        );
        assert!(err(base("{ match: { purpose: client }, server: fake }", "up")).contains("qtype"));
        assert!(
            err(base(
                "{ match: { purpose: client, qtype: MX }, server: fake }",
                "up"
            ))
            .contains("qtype")
        );
        assert!(
            err(base("{ match: { qtype: MX }, server: up }", "up")).contains("purpose: client")
        );
        assert!(
            err(base("{ match: { domain: a.com }, server: up }", "fake")).contains("dns.final")
        );
        let dns = base("{ match: { domain: a.com }, server: up }", "up").unwrap();
        assert!(dns.server("fake").is_err());
        assert!(dns.server("up").is_ok());
        assert!(try_dns("dns: { servers: [{ tag: f, type: fake-ip }], final: f }").is_err());
        assert!(try_dns("dns: { servers: [{ tag: f, address: 'udp://1.1.1.1', inet4-range: 10.0.0.0/8 }], final: f }").is_err());
        assert!(try_dns("dns: { servers: [{ tag: u }], final: u }").is_err());
        let two = "dns: { servers: [{ tag: u, address: 'udp://1.1.1.1' }, { tag: a, type: fake-ip, inet4-range: 10.0.0.0/8 }, { tag: b, type: fake-ip, inet4-range: 11.0.0.0/8 }], final: u }";
        assert!(err(try_dns(two)).contains("最多一个"));
    }

    /// 客户端查询经过 fake-ip：A 拿假 IP，AAAA（没配 IPv6 池）和 HTTPS 拿空结果，连接时能反查回来。
    #[tokio::test]
    async fn fake_exchange() {
        let dns = try_dns(FAKE).unwrap();
        let ask = |domain: &str, rtype: u16| {
            let mut q = message::encode_query(0x4242, domain, RecordType::A).unwrap();
            let n = q.len();
            q[n - 4..n - 2].copy_from_slice(&rtype.to_be_bytes());
            q
        };
        let a = dns
            .exchange(&ask("Www.Example.com", 1), "tun-in", Via::Udp)
            .await
            .unwrap();
        assert_eq!(message::id(&a), Some(0x4242));
        let ips = message::decode_response(&a, "www.example.com", RecordType::A)
            .unwrap()
            .ips;
        assert_eq!(ips.len(), 1);
        assert!(
            matches!(dns.reverse(ips[0]), Reversed::Fake(Some((d, _))) if &*d == "www.example.com")
        );
        // 池里、但没分出去的地址：拒绝
        assert!(matches!(
            dns.reverse("198.19.0.9".parse().unwrap()),
            Reversed::Fake(None)
        ));
        assert!(matches!(
            dns.reverse("1.1.1.1".parse().unwrap()),
            Reversed::None
        ));

        let aaaa = dns
            .exchange(&ask("www.example.com", 28), "tun-in", Via::Udp)
            .await
            .unwrap();
        let got = message::decode_response(&aaaa, "www.example.com", RecordType::Aaaa).unwrap();
        assert!(got.ips.is_empty(), "没有 IPv6 池：空结果，不去问上游");
        let https = dns
            .exchange(&ask("www.example.com", 65), "tun-in", Via::Udp)
            .await
            .unwrap();
        assert_eq!(
            (https[3] & 0x0f, https[7]),
            (0, 0),
            "HTTPS：NOERROR、没有记录"
        );
    }

    /// 头部读得出、问题部分不是正好一个能读的问题的查询：本地回 FORMERR（只有头部），不让客户端干等到超时。
    /// 读不出头部的、应答报文不回答。
    #[tokio::test]
    async fn malformed_question_formerr() {
        let dns = try_dns(FAKE).unwrap();
        let query = message::encode_query(0x1234, "a.lan", RecordType::A).unwrap();
        let mut none = query[..12].to_vec();
        none[5] = 0;
        let mut two = query.clone();
        two[5] = 2;
        let cut = query[..query.len() - 2].to_vec();
        // 只带 COOKIE 的探测（RFC 7873 5.4）：没有问题，有 OPT
        let mut cookie = none.clone();
        cookie[11] = 1;
        cookie.extend_from_slice(&[
            0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8,
        ]);
        for request in [none, two, cut, cookie] {
            let answer = dns.exchange(&request, "tun-in", Via::Udp).await.unwrap();
            assert_eq!(
                answer,
                [0x12, 0x34, 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0],
                "QR RD RA，FORMERR，没有别的部分"
            );
        }
        let mut response = query.clone();
        response[2] |= 0x80;
        assert!(dns.exchange(&response, "tun-in", Via::Udp).await.is_err());
        assert!(
            dns.exchange(&query[..11], "tun-in", Via::Udp)
                .await
                .is_err()
        );
    }

    /// 上游给客户端的应答里有落在 fake-ip 地址池里的地址：回答 SERVFAIL，不交出去。名字里有要写成 `\DDD` 的字节
    /// （这里是空格）时也一样：按查询里线格式的名字比对应答，不经过文本。
    #[tokio::test]
    async fn upstream_answer_in_fake_pool() {
        // UDP 上游：什么都回答一条 A 198.18.0.5
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                let mut answer = buf[..n].to_vec();
                answer[2] |= 0x80;
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, 0, 5]);
                socket.send_to(&answer, from).await.unwrap();
            }
        });
        let dns =
            try_dns(&FAKE.replace("udp://127.0.0.1:9", &format!("udp://{upstream}"))).unwrap();
        for name in ["a.lan", "a b.lan", "\\.lan"] {
            let query = message::encode_query(0x4242, name, RecordType::A).unwrap();
            let answer = dns.exchange(&query, "tun-in", Via::Udp).await.unwrap();
            assert_eq!(answer[3] & 0x0f, Rcode::ServFail as u8, "{name}");
            assert_eq!(answer[7], 0, "{name}：没有回答记录");
        }
    }

    /// 一种先查到 IP 时，另一种最多再等 LATE_FAMILY_WAIT；先回来的是空结果时照常等。
    #[tokio::test(start_paused = true)]
    async fn late_family() {
        fn after(ms: u64, ips: &[&str]) -> Pending {
            let ips: Arc<[IpAddr]> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                Ok(ips)
            })
        }
        let ips = |(v4, v6, late): (IpResult, IpResult, Option<Pending>)| {
            (v4.unwrap().len(), v6.unwrap().len(), late.is_some())
        };

        // AAAA 在 A 之后 30ms 回来：等到了
        let got = both(
            after(10, &["1.0.0.1"]),
            after(40, &["::1"]),
            LATE_FAMILY_WAIT,
        )
        .await;
        assert_eq!(ips(got), (1, 1, false));

        // AAAA 一直不回来：50ms 后不等了，没查完的 AAAA 交回来
        let start = tokio::time::Instant::now();
        let got = both(
            after(10, &["1.0.0.1"]),
            after(4000, &["::1"]),
            LATE_FAMILY_WAIT,
        )
        .await;
        assert_eq!(ips(got), (1, 0, true));
        assert_eq!(start.elapsed(), Duration::from_millis(60));

        // A 是空结果：照常等 AAAA
        let got = both(after(10, &[]), after(4000, &["::1"]), LATE_FAMILY_WAIT).await;
        assert_eq!(ips(got), (0, 1, false));
    }

    /// 换网之前发出的查询最后才回来：它的结果照样交给等它的人，但不写进缓存，盖不掉换网后查到的。
    #[tokio::test]
    async fn stale_answer_does_not_overwrite_cache() {
        // 第一个查询晚 300ms 回答 1.1.1.1，之后的马上回答 2.2.2.2
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let upstream = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let mut first = true;
            loop {
                let (n, from) = socket.recv_from(&mut buf).await.unwrap();
                let mut answer = buf[..n].to_vec();
                answer[2] |= 0x80;
                answer[7] = 1;
                let ip = if first { [1, 1, 1, 1] } else { [2, 2, 2, 2] };
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                answer.extend_from_slice(&ip);
                let (socket, delay) = (socket.clone(), if first { 300 } else { 0 });
                first = false;
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                    socket.send_to(&answer, from).await.unwrap();
                });
            }
        });
        let dns = Arc::new(dns(&format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://{upstream}' }}], final: d }}"
        )));
        let resolve = |dns: Arc<Dns>| async move {
            let query = Query {
                domain: "c.test",
                inbound: None,
                purpose: Purpose::Route,
                qtype: None,
            };
            dns.resolve(&query, &[RecordType::A]).await.ips
        };
        let old = tokio::spawn(resolve(dns.clone()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        dns.network_changed();
        let ip = |s: &str| vec![s.parse::<IpAddr>().unwrap()];
        assert_eq!(
            resolve(dns.clone()).await,
            ip("2.2.2.2"),
            "换网后不合并进旧的查询"
        );
        assert_eq!(old.await.unwrap(), ip("1.1.1.1"), "旧的照样回答等它的人");
        assert_eq!(
            resolve(dns.clone()).await,
            ip("2.2.2.2"),
            "缓存里还是换网后的"
        );
    }
}
