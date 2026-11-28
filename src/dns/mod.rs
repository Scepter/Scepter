//! DNS 模块：一组上游服务器 + 一张分流表 + 缓存。设计见 docs/design/README.md。
//!
//! 分两层，共用同一张分流表：
//! - [`Dns::exchange`]：客户端发来的查询（purpose=client），返回完整的应答报文，原样交给客户端
//! - [`Dns::resolve`] / [`Dns::lookup`]：内核自己要 IP（路由、拨号），返回 IP 和"出自哪个服务器"
//!
//! 两层最终都通过 [`Server::exchange`] 收发报文。以后的 DoH、fake-ip、hosts 都是一种 Server，
//! 只换这一层。
//!
//! 第一版只做设计里的最小子集：
//! - 服务器只支持 `udp://`，查询都从本机直接发出（还没有 `detour`）
//! - 分流表的条件：`inbound`、`domain`、`purpose`、`outbound`
//! - 只有内核自己的解析走缓存；客户端的查询每次都转发给上游
//!
//! 还没有：DNS 入站、fake-ip、DoH、hosts 文件。

mod cache;
mod message;
mod udp;

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use self::cache::Cache;
use self::message::RecordType;
use crate::config::{
    DnsConfig, DnsRuleConfig, DnsServerConfig, LimitsConfig, POLICY, PurposeConfig,
};
use crate::dial::Dialer;
use crate::rule::{Common, any_of};

/// 拨号前解析时，一种记录查到后再等另一种多久。mihomo 等 AAAA 100ms，RFC 8305 的 Resolution Delay 是 50ms。
const LATE_FAMILY_WAIT: Duration = Duration::from_millis(50);
/// 一个查询从排队到收到应答最多多久。名额满了排队的时间也算在里面，
/// 否则上游一直不回时，排在后面的查询会一直挂着。
const QUERY_TIMEOUT: Duration = udp::MAX_TIME.saturating_add(Duration::from_secs(1));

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
}

/// 一台上游 DNS 服务器。
#[derive(Debug)]
pub struct Server {
    pub tag: String,
    addr: SocketAddr,
    dialer: Dialer,
}

impl Server {
    fn new(config: &DnsServerConfig, dialer: &Dialer) -> anyhow::Result<Self> {
        let tag = &config.tag;
        let host = config
            .address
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
            addr,
            dialer: dialer.clone(),
        })
    }

    /// 发一个查询报文，用 `parse` 检查并解析应答，规则见 [`udp::exchange`]。
    async fn exchange<T>(
        &self,
        request: &[u8],
        parse: impl Fn(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        udp::exchange(&self.dialer, self.addr, request, parse).await
    }
}

/// 解析结果，记着它是问哪个服务器得到的（设计里的 `resolved_by`）。
#[derive(Debug)]
pub struct Resolved {
    /// 至少有一个，不重复，IPv4 映射的 IPv6 已经还原成 IPv4。A 记录的在前。
    /// 路由规则有一个命中就算命中。
    pub ips: Vec<IpAddr>,
    pub server: Arc<Server>,
}

/// 分流表里的一条规则。
struct Rule {
    common: Common,
    purpose: Vec<PurposeConfig>,
    outbound: Vec<String>,
    server: Arc<Server>,
}

impl Rule {
    fn new(config: &DnsRuleConfig, servers: &HashMap<String, Arc<Server>>) -> anyhow::Result<Self> {
        let m = &config.matcher;
        Ok(Rule {
            common: Common::new(&m.inbound, &m.domain),
            purpose: m.purpose.clone(),
            outbound: m.outbound.clone(),
            server: find(servers, &config.server)?,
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
            && (self.outbound.is_empty()
                || outbound.is_some_and(|o| self.outbound.iter().any(|t| t == o)))
    }
}

pub struct Dns {
    servers: HashMap<String, Arc<Server>>,
    rules: Vec<Rule>,
    final_server: Arc<Server>,
    upstream: Arc<Upstream>,
}

/// 真正发给上游的那部分：缓存和查询名额。拨号时没等到的查询（见 [`Late`]）要带着走，所以单独放在 Arc 里。
struct Upstream {
    cache: Cache,
    /// 发给上游、还在等应答的查询的名额，见 [`LimitsConfig::dns_inflight`]。
    inflight: Semaphore,
}

impl Dns {
    pub fn new(config: &DnsConfig, limits: &LimitsConfig, dialer: &Dialer) -> anyhow::Result<Self> {
        let mut servers = HashMap::new();
        for c in &config.servers {
            if c.tag == POLICY {
                bail!("DNS 服务器不能叫 `{POLICY}`，这个名字留给直连出站的 resolve.server");
            }
            if servers
                .insert(c.tag.clone(), Arc::new(Server::new(c, dialer)?))
                .is_some()
            {
                bail!("DNS 服务器 tag `{}` 重复", c.tag);
            }
        }
        let rules = config
            .rules
            .iter()
            .map(|r| Rule::new(r, &servers))
            .collect::<anyhow::Result<_>>()?;
        Ok(Dns {
            final_server: find(&servers, &config.final_server)?,
            servers,
            rules,
            upstream: Arc::new(Upstream {
                cache: Cache::new(limits.dns_cache),
                inflight: Semaphore::new(limits.dns_inflight),
            }),
        })
    }

    /// 按 tag 找服务器。加载配置时用，找不到就报错。
    pub fn server(&self, tag: &str) -> anyhow::Result<Arc<Server>> {
        find(&self.servers, tag)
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

    /// 回答客户端发来的查询：按分流表选服务器，把查询转发过去，应答原样返回。
    /// 转发时换成我们自己的随机 ID，返回前再换回客户端的 ID。
    pub async fn exchange(&self, request: &[u8], inbound: &str) -> io::Result<Vec<u8>> {
        let question = message::decode_query(request)?;
        let domain = question.domain();
        let query = Query {
            domain: &domain,
            inbound: Some(inbound),
            purpose: Purpose::Client,
        };
        let server = self.pick(&query);
        tracing::debug!("客户端查询 {domain} 问 {}", server.tag);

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
        Ok(response)
    }

    /// 查分流表，然后去问选中的服务器。给路由用：等 A 和 AAAA 都回来，
    /// 因为 IP 规则"有一个命中就算命中"，少一种可能选错出站。
    pub async fn resolve(&self, query: &Query<'_>) -> io::Result<Resolved> {
        let server = self.pick(query).clone();
        tracing::debug!(purpose = ?query.purpose, "{} 问 {}", query.domain, server.tag);
        let name: Arc<str> = query.domain.into();
        let (v4, v6) = tokio::join!(
            self.query(&server, &name, RecordType::A),
            self.query(&server, &name, RecordType::Aaaa)
        );
        resolved(&server, query.domain, v4, v6)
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
        let late = pending.map(|pending| {
            let (known, domain) = (resolved.ips.clone(), name);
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
            }) as Late
        });
        Ok((resolved, late))
    }

    /// 查一种记录。不借用 self：没等到的要交给调用方带走。
    fn query(&self, server: &Arc<Server>, domain: &Arc<str>, rtype: RecordType) -> Pending {
        let (upstream, server, domain) = (self.upstream.clone(), server.clone(), domain.clone());
        Box::pin(async move { upstream.query(&server, &domain, rtype).await })
    }
}

impl Upstream {
    /// 查一种记录，先看缓存。
    async fn query(&self, server: &Server, domain: &str, rtype: RecordType) -> IpResult {
        if let Some(ips) = self.cache.get(&server.tag, domain, rtype) {
            return Ok(ips);
        }
        let request = message::encode_query(random_id(), domain, rtype)?;
        let answer = self
            .send(server, &request, |response| {
                message::decode_response(response, domain, rtype)
            })
            .await?;
        if let Some(ttl) = answer.ttl {
            self.cache
                .insert(&server.tag, domain, rtype, answer.ips.clone(), ttl);
        }
        Ok(answer.ips)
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
    })
}

/// 把 IP 加进 `ips`，`ips` 和 `known` 里已经有的不加。
/// AAAA 里可能有 IPv4 映射的地址，还原以后可能和 A 的重复。
fn add(ips: &mut Vec<IpAddr>, known: &[IpAddr], ip: IpAddr) {
    let ip = ip.to_canonical();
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

/// 查询 ID 要难猜，否则别人容易伪造应答。
/// RandomState 每次创建都会换一组种子，够用了，省得为此引入 rand。
fn random_id() -> u16 {
    RandomState::new().hash_one(()) as u16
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
}
