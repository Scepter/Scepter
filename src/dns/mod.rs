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
//! 第一版只做设计里的最小子集：
//! - 上游服务器只支持 `udp://`，查询都从本机直接发出（还没有 `detour`）
//! - 分流表的条件：`inbound`、`domain`、`purpose`、`outbound`、`qtype`
//! - 只有内核自己的解析走缓存；客户端的查询每次都转发给上游
//!
//! 还没有：DNS 入站、DoH、hosts 文件。

mod cache;
pub mod ech;
mod fakeip;
mod flight;
mod message;
mod reverse;
mod udp;

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use ipnet::IpNet;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use self::cache::Cache;
use self::fakeip::FakeIp;
pub use self::fakeip::Lease;
use self::flight::Flights;
pub use self::message::RecordType;
use self::message::{Question, Rcode};
use self::reverse::Reverse;
use crate::config::{
    DnsConfig, DnsRuleConfig, DnsServerConfig, DnsServerKind, LimitsConfig, POLICY, PurposeConfig,
    QtypeConfig,
};
use crate::dial::Dialer;
use crate::rule::{Common, any_of};

/// 拨号前解析时，一种记录查到后再等另一种多久。mihomo 等 AAAA 100ms，RFC 8305 的 Resolution Delay 是 50ms。
pub const LATE_FAMILY_WAIT: Duration = Duration::from_millis(50);
/// 一个查询从排队到收到应答最多多久。名额满了排队的时间也算在里面，
/// 否则上游一直不回时，排在后面的查询会一直挂着。
const QUERY_TIMEOUT: Duration = udp::MAX_TIME.saturating_add(Duration::from_secs(1));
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
}

impl Purpose<'_> {
    fn kind(&self) -> PurposeConfig {
        match self {
            Purpose::Client => PurposeConfig::Client,
            Purpose::Route => PurposeConfig::Route,
            Purpose::Dial(_) => PurposeConfig::Dial,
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

/// 一台 DNS 服务器：上游，或者 fake-ip。
pub struct Server {
    pub tag: String,
    kind: Kind,
}

enum Kind {
    Udp {
        addr: SocketAddr,
        dialer: Dialer,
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
            return Ok(Server {
                tag: tag.clone(),
                kind: Kind::Fake(Arc::new(fake)),
            });
        }
        if config.inet4_range.is_some() || config.inet6_range.is_some() {
            bail!("DNS 服务器 {tag}：inet4-range、inet6-range 只有 type: fake-ip 才写");
        }
        let address = config
            .address
            .as_deref()
            .with_context(|| format!("DNS 服务器 {tag}：缺少 address"))?;
        let host = address
            .strip_prefix("udp://")
            .with_context(|| format!("DNS 服务器 {tag}：目前只支持 udp://"))?;
        // 支持 1.1.1.1、1.1.1.1:53、[2606:4700::1111]:53、2606:4700::1111
        let addr = host
            .parse::<SocketAddr>()
            .or_else(|_| {
                let ip = host.trim_start_matches('[').trim_end_matches(']');
                ip.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53))
            })
            .with_context(|| {
                format!("DNS 服务器 {tag}：地址 `{host}` 要写成 IP（暂不支持域名）")
            })?;
        Ok(Server {
            tag: tag.clone(),
            kind: Kind::Udp {
                addr,
                dialer: dialer.clone(),
            },
        })
    }

    pub fn fake(&self) -> Option<&Arc<FakeIp>> {
        match &self.kind {
            Kind::Fake(fake) => Some(fake),
            Kind::Udp { .. } => None,
        }
    }

    /// 发一个查询报文，用 `parse` 检查并解析应答，规则见 [`udp::exchange`]。
    async fn exchange<T>(
        &self,
        request: &[u8],
        parse: impl Fn(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        match &self.kind {
            Kind::Udp { addr, dialer } => udp::exchange(dialer, *addr, request, parse).await,
            // 加载配置时保证内核自己的解析不会选到 fake-ip
            Kind::Fake(_) => Err(io::Error::other(format!(
                "{} 是 fake-ip，不能用来真解析",
                self.tag
            ))),
        }
    }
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
    purpose: Vec<PurposeConfig>,
    outbound: Vec<String>,
    qtype: Vec<u16>,
    server: Arc<Server>,
}

impl Rule {
    fn new(config: &DnsRuleConfig, servers: &HashMap<String, Arc<Server>>) -> anyhow::Result<Self> {
        let m = &config.matcher;
        let server = find(servers, &config.server)?;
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
            common: Common::new(&m.inbound, &m.domain),
            purpose: m.purpose.clone(),
            outbound: m.outbound.clone(),
            qtype: m.qtype.iter().map(|t| t.code()).collect(),
            server,
        })
    }

    fn matches(&self, query: &Query) -> bool {
        // 只有拨号时才有"哪个出站在问"
        let outbound = match query.purpose {
            Purpose::Dial(outbound) => Some(outbound),
            _ => None,
        };
        self.common.matches(query.inbound, Some(query.domain))
            && any_of(&self.purpose, |&p| p == query.purpose.kind())
            && any_of(&self.qtype, |&t| Some(t) == query.qtype)
            && (self.outbound.is_empty()
                || outbound.is_some_and(|o| self.outbound.iter().any(|t| t == o)))
    }
}

pub struct Dns {
    servers: HashMap<String, Arc<Server>>,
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
    flights: Arc<Flights<FlightKey, FlightResult>>,
    /// 发给上游、还在等应答的查询的名额，见 [`LimitsConfig::dns_inflight`]。
    inflight: Semaphore,
    inflight_limit: usize,
    /// ECH 配置（HTTPS 记录）的缓存和在途合并，见 [`Dns::lookup_ech`]。
    ech: ech::EchCache,
}

impl Dns {
    pub fn new(config: &DnsConfig, limits: &LimitsConfig, dialer: &Dialer) -> anyhow::Result<Self> {
        let mut servers = HashMap::new();
        let mut fake = None;
        for c in &config.servers {
            if c.tag == POLICY {
                bail!("DNS 服务器不能叫 `{POLICY}`，这个名字留给直连出站的 resolve.server");
            }
            let server = Arc::new(Server::new(c, limits, dialer)?);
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
                Rule::new(r, &servers).with_context(|| format!("第 {} 条 DNS 规则", i + 1))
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
            }),
            fake,
            reverse: config
                .reverse_mapping
                .then(|| Reverse::new(limits.reverse_mapping)),
        })
    }

    /// 默认网卡换了（`Tunnel::reset`）：之后的查询不合并进旧网络上还在途的。
    pub fn network_changed(&self) {
        self.upstream.cache.network_changed();
        self.upstream.flights.clear();
        self.upstream.ech.network_changed();
    }

    /// 运行统计，见 [`Stats`](crate::Stats)。
    pub fn fill_stats(&self, stats: &mut crate::Stats) {
        let up = &self.upstream;
        stats.dns_inflight = up.inflight_limit - up.inflight.available_permits();
        stats.dns_cache = up.cache.len();
        stats.fake_ip = self.fake.as_ref().map_or(0, |f| f.len());
        stats.reverse_mapping = self.reverse.as_ref().map_or(0, |r| r.len());
    }

    /// 按 tag 找真解析用的服务器（直连的 `resolve.server`、节点的 `server-resolve`）。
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
        self.rules
            .iter()
            .find(|r| r.matches(query))
            .map_or(&self.final_server, |r| &r.server)
    }

    /// 回答客户端发来的查询：按分流表选服务器。fake-ip 在本地回答；上游的话把查询转发过去，应答原样返回。
    /// 转发时换成我们自己的随机 ID，返回前再换回客户端的 ID。
    pub async fn exchange(&self, request: &[u8], inbound: &str) -> io::Result<Vec<u8>> {
        let question = message::decode_query(request)?;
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

        let mut forwarded = request.to_vec();
        message::set_id(&mut forwarded, random_id());
        let mut response = self
            .upstream
            .send(server, &forwarded, |response| {
                message::check_response(response, &question)?;
                Ok(response.to_vec())
            })
            .await?;
        message::set_id(
            &mut response,
            message::id(request).expect("decode_query 检查过长度"),
        );
        if !self.observe(&response, &question, &domain) {
            return message::local_answer(request, Rcode::ServFail, &[], 0);
        }
        Ok(response)
    }

    /// 看一眼上游给客户端的应答里的 IP：开了 real-ip 反查就记下来；有落在假 IP 段里的就返回 false，
    /// 不能交给客户端，否则它连过来时会被当成映射表里别的域名。没配 fake-ip、也没开反查时不解析应答。
    fn observe(&self, response: &[u8], question: &Question, domain: &str) -> bool {
        if self.fake.is_none() && self.reverse.is_none() {
            return true;
        }
        let Some(rtype) = question.record_type() else {
            return true;
        };
        // 错误码、截断的应答不记，原样交给客户端
        let Ok(answer) = message::decode_response(response, domain, rtype) else {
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
            reverse.insert(&answer.ips, domain, ttl);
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
                    for ip in found {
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
    /// 没等到的那种交回给调用方（[`Late`]），拨号时接着等，查到了就加进正在进行的竞速。
    /// `domain` 已经 normalize。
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
        let key: ech::Key = (server.tag.as_str().into(), name.into(), port, wire.into());
        if let Some(value) = upstream.ech.get(&key) {
            return Ok(value);
        }
        let (owner, server, query) = (upstream.clone(), server.clone(), key.clone());
        let shared = upstream.ech.flights.join(key, move || {
            Box::pin(async move {
                owner
                    .ask_ech(&server, query)
                    .await
                    .map_err(|e| (e.kind(), e.to_string()))
            })
        });
        shared
            .await
            .map_err(|(kind, msg)| io::Error::new(kind, msg))
    }

    /// 查一种记录。不借用 self：没等到的要交给调用方带走。
    fn query(&self, server: &Arc<Server>, domain: &Arc<str>, rtype: RecordType) -> Pending {
        Upstream::query(&self.upstream, server, domain, rtype)
    }
}

/// 合并查询的 key：服务器、域名（已经 normalize）、记录类型。
type FlightKey = (Arc<str>, Arc<str>, RecordType);
/// 合并的查询给每个等待者一份结果。`io::Error` 不能复制，只带着种类和消息。
type FlightResult = Result<Vec<IpAddr>, (io::ErrorKind, String)>;

impl Upstream {
    /// 查一种记录：先看缓存，没有的话和同时在查同一个的合并（[`flight`]），只发一个查询。
    fn query(
        self: &Arc<Self>,
        server: &Arc<Server>,
        domain: &Arc<str>,
        rtype: RecordType,
    ) -> Pending {
        if let Some(ips) = self.cache.get(&server.tag, domain, rtype) {
            return Box::pin(std::future::ready(Ok(ips)));
        }
        let key = (server.tag.as_str().into(), domain.clone(), rtype);
        let (upstream, server, name) = (self.clone(), server.clone(), domain.clone());
        let shared = self.flights.join(key, move || {
            Box::pin(async move {
                upstream
                    .ask(&server, &name, rtype)
                    .await
                    .map_err(|e| (e.kind(), e.to_string()))
            })
        });
        Box::pin(async move {
            shared
                .await
                .map_err(|(kind, msg)| io::Error::new(kind, msg))
        })
    }

    /// 真的问上游，查到了写进缓存。
    ///
    /// AAAA 里的 IPv4 映射地址（`::ffff:a.b.c.d`）在这里就去掉，缓存、合并的查询、"先查到的那种"的判断
    /// （[`both`]）看到的都是去掉以后的：否则只有映射地址的 AAAA 先回来时会被当成"已经有地址"，
    /// 有效的 A 反而不等了。只影响内核自己的解析（路由、拨号），转发给客户端的应答原样不动。
    async fn ask(&self, server: &Server, domain: &str, rtype: RecordType) -> IpResult {
        // 合并前看过缓存，这期间别的查询可能刚写进去
        if let Some(ips) = self.cache.get(&server.tag, domain, rtype) {
            return Ok(ips);
        }
        // 旧网络上的应答最后才回来时，不能盖掉新网络刚查到的（见 Cache::network）
        let network = self.cache.network();
        let request = message::encode_query(random_id(), domain, rtype)?;
        let mut answer = self
            .send(server, &request, |response| {
                message::decode_response(response, domain, rtype)
            })
            .await?;
        answer.ips.retain(|ip| !is_mapped(ip));
        if let Some(ttl) = answer.ttl {
            self.cache
                .insert(&server.tag, domain, rtype, answer.ips.clone(), ttl, network);
        }
        Ok(answer.ips)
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
        let request = message::encode_https_query(random_id(), name)?;
        let answer = self
            .send(server, &request, |response| {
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

    /// 把查询发给上游。名额满了就排队：排队的查询还没分配收包缓冲，个数也有限
    /// （每条 TCP 连接、每个 UDP 映射同时发起的查询都有上限）。排队也算在 [`QUERY_TIMEOUT`] 里。
    async fn send<T>(
        &self,
        server: &Server,
        request: &[u8],
        parse: impl Fn(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        let send = async {
            let _permit = self.inflight.acquire().await.expect("信号量不会关闭");
            server.exchange(request, parse).await
        };
        timeout(QUERY_TIMEOUT, send).await.unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("DNS 服务器 {} 没有应答", server.tag),
            ))
        })
    }
}

/// 一种记录（A 或 AAAA）的查询结果。为空表示没有这种记录。
type IpResult = io::Result<Vec<IpAddr>>;

/// 拨号时没等到的那种记录，还在查。查到的 IP 已经去掉了和先到的重复的；查询失败时是空的。
/// 有总时限（[`QUERY_TIMEOUT`]），不会一直等下去。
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
                for ip in found {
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
                for ip in found {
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
    tokio::select! {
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
            Err(_) => (Ok(Vec::new()), Some(other)),
        },
        _ => (other.await, None),
    }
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

/// 查询 ID 要难猜，否则别人容易伪造应答。
fn random_id() -> u16 {
    random_u64() as u16
}

/// RandomState 每次创建都会换一组种子，够用了，省得为此引入 rand。
fn random_u64() -> u64 {
    RandomState::new().hash_one(())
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

    fn try_dns(yaml: &str) -> anyhow::Result<Dns> {
        let text = format!("{yaml}\ninbounds: []\noutbounds: []\nroute: {{ final: x }}");
        let config = Config::parse(&text).unwrap();
        Dns::new(&config.dns, &config.limits, &Dialer::default())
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
            .exchange(&ask("Www.Example.com", 1), "tun-in")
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
            .exchange(&ask("www.example.com", 28), "tun-in")
            .await
            .unwrap();
        let got = message::decode_response(&aaaa, "www.example.com", RecordType::Aaaa).unwrap();
        assert!(got.ips.is_empty(), "没有 IPv6 池：空结果，不去问上游");
        let https = dns
            .exchange(&ask("www.example.com", 65), "tun-in")
            .await
            .unwrap();
        assert_eq!(
            (https[3] & 0x0f, https[7]),
            (0, 0),
            "HTTPS：NOERROR、没有记录"
        );
    }

    /// 一种先查到 IP 时，另一种最多再等 LATE_FAMILY_WAIT；先回来的是空结果时照常等。
    #[tokio::test(start_paused = true)]
    async fn late_family() {
        fn after(ms: u64, ips: &[&str]) -> Pending {
            let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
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
