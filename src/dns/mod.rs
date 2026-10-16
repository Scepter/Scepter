//! DNS 模块：一组上游服务器 + 一张分流表 + 缓存。设计见 docs/dns-design/README.md。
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
use std::pin::pin;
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
use crate::domain::{DomainPattern, normalize};

/// 拨号前解析时，一种记录查到后再等另一种多久。mihomo 等 AAAA 100ms，RFC 8305 的 Resolution Delay 是 50ms。
const LATE_FAMILY_WAIT: Duration = Duration::from_millis(50);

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
    pub domain: &'a str,
    /// 连接或查询从哪个入站进来。
    pub inbound: &'a str,
    pub purpose: Purpose<'a>,
}

/// 一台上游 DNS 服务器。
#[derive(Debug)]
pub struct Server {
    pub tag: String,
    addr: SocketAddr,
}

impl Server {
    fn new(config: &DnsServerConfig) -> anyhow::Result<Self> {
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
        })
    }

    /// 发一个查询报文，收回应答报文。只保证 ID 对得上，内容由调用方检查。
    async fn exchange(&self, request: &[u8]) -> io::Result<Vec<u8>> {
        udp::exchange(self.addr, request).await
    }
}

/// 解析结果，记着它是问哪个服务器得到的（设计里的 `resolved_by`）。
#[derive(Debug)]
pub struct Resolved {
    /// 至少有一个。IPv4 在前。路由规则有一个命中就算命中。
    pub ips: Vec<IpAddr>,
    pub server: Arc<Server>,
}

/// 分流表里的一条规则。
struct Rule {
    inbound: Vec<String>,
    domain: Vec<DomainPattern>,
    purpose: Vec<PurposeConfig>,
    outbound: Vec<String>,
    server: Arc<Server>,
}

impl Rule {
    fn new(config: &DnsRuleConfig, servers: &HashMap<String, Arc<Server>>) -> anyhow::Result<Self> {
        let m = &config.matcher;
        Ok(Rule {
            inbound: m.inbound.clone(),
            domain: m.domain.iter().map(|d| DomainPattern::parse(d)).collect(),
            purpose: m.purpose.clone(),
            outbound: m.outbound.clone(),
            server: find(servers, &config.server)?,
        })
    }

    /// `domain` 要先经过 normalize。
    fn matches(&self, query: &Query, domain: &str) -> bool {
        if !self.inbound.is_empty() && !self.inbound.iter().any(|t| t == query.inbound) {
            return false;
        }
        if !self.purpose.is_empty() && !self.purpose.contains(&query.purpose.kind()) {
            return false;
        }
        if !self.outbound.is_empty() {
            // 只有拨号时才有"哪个出站在问"
            let Purpose::Dial(outbound) = query.purpose else {
                return false;
            };
            if !self.outbound.iter().any(|t| t == outbound) {
                return false;
            }
        }
        if !self.domain.is_empty() && !self.domain.iter().any(|p| p.matches(domain)) {
            return false;
        }
        true
    }
}

pub struct Dns {
    servers: HashMap<String, Arc<Server>>,
    rules: Vec<Rule>,
    final_server: Arc<Server>,
    cache: Cache,
    /// 发给上游、还在等应答的查询的名额，见 [`LimitsConfig::dns_inflight`]。
    inflight: Semaphore,
}

impl Dns {
    pub fn new(config: &DnsConfig, limits: &LimitsConfig) -> anyhow::Result<Self> {
        let mut servers = HashMap::new();
        for c in &config.servers {
            if c.tag == POLICY {
                bail!("DNS 服务器不能叫 `{POLICY}`，这个名字留给直连出站的 resolve.server");
            }
            if servers
                .insert(c.tag.clone(), Arc::new(Server::new(c)?))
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
            cache: Cache::new(limits.dns_cache),
            inflight: Semaphore::new(limits.dns_inflight),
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
            .flat_map(|r| r.inbound.iter().map(String::as_str))
    }

    /// 查分流表：这个查询该问哪个服务器。只选，不解析。
    /// 直连出站要先知道"这次该问谁"，才能判断能不能复用路由时的结果。
    pub fn pick(&self, query: &Query) -> &Arc<Server> {
        let domain = normalize(query.domain);
        self.rules
            .iter()
            .find(|r| r.matches(query, &domain))
            .map_or(&self.final_server, |r| &r.server)
    }

    /// 回答客户端发来的查询：按分流表选服务器，把查询转发过去，应答原样返回。
    /// 转发时换成我们自己的随机 ID，返回前再换回客户端的 ID。
    pub async fn exchange(&self, request: &[u8], inbound: &str) -> io::Result<Vec<u8>> {
        let question = message::decode_query(request)?;
        let query = Query {
            domain: &question.name,
            inbound,
            purpose: Purpose::Client,
        };
        let server = self.pick(&query);
        tracing::debug!("客户端查询 {} 问 {}", question.name, server.tag);

        let mut forwarded = request.to_vec();
        message::set_id(&mut forwarded, random_id());
        let mut response = self.send(server, &forwarded).await?;
        message::check_response(&response, &question)?;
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
        self.lookup_with(&server, query.domain, None).await
    }

    /// 直接问指定的服务器，不查分流表。给拨号用：A 和 AAAA 同时查，
    /// 一种先查到 IP 时，另一种最多再等 [`LATE_FAMILY_WAIT`]，不让不响应的那种拖住连接。
    pub async fn lookup(&self, server: &Arc<Server>, domain: &str) -> io::Result<Resolved> {
        self.lookup_with(server, domain, Some(LATE_FAMILY_WAIT))
            .await
    }

    /// `wait` 为 None 时等两种都回来。
    async fn lookup_with(
        &self,
        server: &Arc<Server>,
        domain: &str,
        wait: Option<Duration>,
    ) -> io::Result<Resolved> {
        let domain = normalize(domain);
        let v4 = self.query(server, &domain, RecordType::A);
        let v6 = self.query(server, &domain, RecordType::Aaaa);
        let (v4, v6) = match wait {
            None => tokio::join!(v4, v6),
            Some(wait) => both(v4, v6, wait).await,
        };
        // 有一种成功就行；都失败时返回 A 的错误
        let mut ips = Vec::new();
        let mut error = None;
        for result in [v4, v6] {
            match result {
                Ok(found) => ips.extend(found),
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

    /// 查一种记录，先看缓存。
    async fn query(&self, server: &Server, domain: &str, rtype: RecordType) -> IpResult {
        if let Some(ips) = self.cache.get(&server.tag, domain, rtype) {
            return Ok(ips);
        }
        let request = message::encode_query(random_id(), domain, rtype)?;
        let response = self.send(server, &request).await?;
        let answer = message::decode_response(&response, domain, rtype)?;
        if let Some(ttl) = answer.ttl {
            self.cache
                .insert(&server.tag, domain, rtype, answer.ips.clone(), ttl);
        }
        Ok(answer.ips)
    }

    /// 把查询发给上游。名额满了就排队：排队的查询还没分配收包缓冲，个数也有限
    /// （每条 TCP 连接、每个 UDP 映射同时发起的查询都有上限）。
    async fn send(&self, server: &Server, request: &[u8]) -> io::Result<Vec<u8>> {
        let _permit = self.inflight.acquire().await.expect("信号量不会关闭");
        server.exchange(request).await
    }
}

/// 同时等 A、AAAA 两个查询，返回 `(A, AAAA)`。一个先查到 IP 时，另一个最多再等 `wait`，
/// 超时就当它没有记录（查询被取消，不写缓存）。先回来的是空结果或错误时，照常等另一个。
async fn both<F>(v4: F, v6: F, wait: Duration) -> (IpResult, IpResult)
where
    F: Future<Output = IpResult>,
{
    let (mut v4, mut v6) = (pin!(v4), pin!(v6));
    tokio::select! {
        first = &mut v4 => {
            let late = late(&first, v6, wait).await;
            (first, late)
        }
        first = &mut v6 => {
            let late = late(&first, v4, wait).await;
            (late, first)
        }
    }
}

async fn late(first: &IpResult, other: impl Future<Output = IpResult>, wait: Duration) -> IpResult {
    match first {
        Ok(ips) if !ips.is_empty() => timeout(wait, other).await.unwrap_or(Ok(Vec::new())),
        _ => other.await,
    }
}

/// 一种记录（A 或 AAAA）的查询结果。为空表示没有这种记录。
type IpResult = io::Result<Vec<IpAddr>>;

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
        Dns::new(&config.dns, &config.limits).unwrap()
    }

    #[test]
    fn pick() {
        let dns = dns(r#"
dns:
  servers:
    - { tag: local, address: "udp://223.5.5.5" }
    - { tag: remote, address: "udp://[2606:4700::1111]:53" }
  rules:
    - match: { domain: ["+.cn"] }
      server: local
    - match: { purpose: [dial], outbound: [direct] }
      server: local
  final: remote
"#);
        let pick = |domain, purpose| {
            let q = Query {
                domain,
                inbound: "socks-in",
                purpose,
            };
            dns.pick(&q).tag.clone()
        };
        assert_eq!(pick("A.Example.CN.", Purpose::Route), "local");
        assert_eq!(pick("x.com", Purpose::Route), "remote");
        assert_eq!(pick("x.com", Purpose::Dial("direct")), "local");
        assert_eq!(pick("x.com", Purpose::Dial("proxy")), "remote");
    }

    /// 一种先查到 IP 时，另一种最多再等 LATE_FAMILY_WAIT；先回来的是空结果时照常等。
    #[tokio::test(start_paused = true)]
    async fn late_family() {
        async fn after(ms: u64, ips: &[&str]) -> IpResult {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(ips.iter().map(|ip| ip.parse().unwrap()).collect())
        }
        let ips = |(v4, v6): (IpResult, IpResult)| (v4.unwrap().len(), v6.unwrap().len());

        // AAAA 在 A 之后 30ms 回来：等到了
        let got = both(
            after(10, &["1.0.0.1"]),
            after(40, &["::1"]),
            LATE_FAMILY_WAIT,
        )
        .await;
        assert_eq!(ips(got), (1, 1));

        // AAAA 一直不回来：50ms 后不等了
        let start = tokio::time::Instant::now();
        let got = both(
            after(10, &["1.0.0.1"]),
            after(4000, &["::1"]),
            LATE_FAMILY_WAIT,
        )
        .await;
        assert_eq!(ips(got), (1, 0));
        assert_eq!(start.elapsed(), Duration::from_millis(60));

        // A 是空结果：照常等 AAAA
        let got = both(after(10, &[]), after(4000, &["::1"]), LATE_FAMILY_WAIT).await;
        assert_eq!(ips(got), (0, 1));
    }
}
