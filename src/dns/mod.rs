//! DNS 模块：一组上游服务器 + 一张分流表 + 缓存。设计见 docs/design/README.md。
//!
//! 分两层，共用同一张分流表：
//! - [`Dns::exchange`]：客户端发来的查询（purpose=client），返回完整的应答报文，原样交给客户端
//! - [`Dns::resolve`] / [`Dns::lookup`]：内核自己要 IP（路由、拨号），返回 IP 和"出自哪个服务器"
//!
//! 两层最终都由 [`upstream`] 收发报文。以后的 hosts 也是一种 Server，只加一种 `Kind`。
//!
//! fake-ip 也是一种 Server（[`fakeip`]），只回答客户端的查询（加载配置时保证），在本地构造应答。
//! 连接的目标是 IP 时，[`Dns::reverse`] 按它找回域名：假 IP 查映射表，真实 IP 查 real-ip 反查表（[`reverse`]）。
//!
//! 上游可以是 `udp://`、`tcp://`、`tls://`（DoT）、`https://`（DoH），见 docs/design/dns-transport.md。
//!
//! 第一版只做设计里的最小子集：
//! - 上游地址只能写 IP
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
mod resolved;
mod reverse;
mod rule;
mod server;
mod stream;
#[cfg(test)]
mod transport_tests;
mod udp;
mod upstream;

pub use self::fakeip::Lease;
pub use self::message::RecordType;
pub use self::resolved::{LATE_FAMILY_WAIT, Resolved};
pub use self::rule::{Purpose, Query};
pub use self::server::Server;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::{Context, bail};
use ipnet::IpNet;
use tokio::sync::Semaphore;

use self::cache::Cache;
use self::fakeip::FakeIp;
use self::flight::Drivers;
use self::message::{Question, Rcode};
use self::resolved::{both, late_ips, resolved};
use self::reverse::Reverse;
use self::rule::{Rule, warn_hints};
use self::server::{FAKE_TTL, Kind, find};
use self::upstream::{DRIVERS_PER_INFLIGHT, Pending, Upstream, add};
use crate::budget::Budget;
use crate::config::{DnsConfig, LimitsConfig, POLICY};
use crate::dial::{Dialer, Late};
use crate::outbound::Outbound;
use crate::protocol::vless;
use crate::ruleset::{RuleSets, Table};
use crate::ssid::{Current, Ssids};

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

/// 客户端的查询从哪种连接来（[`Dns::exchange`]）。决定 `udp://` 上游用 UDP 还是 TCP 问、
/// 应答要不要按 UDP 的大小检查（docs/design/dns-transport.md 3.2）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Udp,
    Tcp,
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

pub struct Dns {
    servers: HashMap<String, Arc<Server>>,
    /// 写了 detour 的服务器：（服务器 tag，detour 的 tag），按配置的顺序（检查环时报错的顺序稳定）。
    detours: Vec<(String, String)>,
    rules: Vec<Rule>,
    /// `rules` 的 `rule-set` 条件引用的名单，内容会在运行中换。
    rule_sets: Arc<RuleSets>,
    /// 现在的 Wi-Fi，`rules` 的 `ssid` 条件用。
    ssid: Current,
    final_server: Arc<Server>,
    upstream: Arc<Upstream>,
    /// fake-ip 的地址池（配了 fake-ip 服务器时）。
    fake: Option<Arc<FakeIp>>,
    /// real-ip 反查表（开了 `reverse-mapping` 时）。
    reverse: Option<Arc<Reverse>>,
    /// 见 [`retire`](Self::retire)。
    retired: AtomicBool,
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

impl Dns {
    /// 没有规则集时（测试里）。
    #[cfg(test)]
    pub fn new(config: &DnsConfig, limits: &LimitsConfig, dialer: &Dialer) -> anyhow::Result<Self> {
        Self::with_rule_sets(
            config,
            limits,
            dialer,
            &Arc::default(),
            &mut Ssids::default(),
            None,
        )
    }

    /// `rule_sets` 是加载好的规则集，分流表的 `rule-set` 在里面找；`ssid` 条件登记到 `ssids`。
    ///
    /// `old`：重载配置时是正在运行的那一份。fake-ip 的地址池没变就共用同一个（各用各的会把同一个假 IP 发给不同的
    /// 域名）；real-ip 反查表也接着用：客户端还缓存着应答，不会马上重新查。DNS 缓存不留，它按服务器的序号记。
    pub fn with_rule_sets(
        config: &DnsConfig,
        limits: &LimitsConfig,
        dialer: &Dialer,
        rule_sets: &Arc<RuleSets>,
        ssids: &mut Ssids,
        old: Option<&Dns>,
    ) -> anyhow::Result<Self> {
        let old_fake = old.and_then(|dns| dns.fake.as_ref());
        let mut servers = HashMap::new();
        let mut fake = None;
        for (id, c) in config.servers.iter().enumerate() {
            if c.tag == POLICY {
                bail!("DNS 服务器不能叫 `{POLICY}`，这个名字留给直连出站的 resolve.server");
            }
            let server = Arc::new(Server::new(id, c, limits, dialer, old_fake)?);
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
                Rule::new(r, &servers, rule_sets, ssids)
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
            rule_sets: rule_sets.clone(),
            ssid: ssids.current(),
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
            retired: AtomicBool::new(false),
            // 容量不用比：重载时 `limits` 不能变
            reverse: config.reverse_mapping.then(|| {
                old.and_then(|dns| dns.reverse.clone())
                    .unwrap_or_else(|| Arc::new(Reverse::new(limits.reverse_mapping)))
            }),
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

    /// 重载，马上要换下来了：客户端的查询照样回答，但不再记进反查表。那张表新的配置接着用，
    /// 旧的应答不能盖掉新的记录。已经开始的查询由代次拦住，还没开始的由 `retired` 拦住。
    pub fn retire(&self) {
        self.retired.store(true, Ordering::SeqCst);
        if let Some(reverse) = &self.reverse {
            reverse.network_changed();
        }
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
            // fake-ip 写不了 detour，没有的 tag 不会来问
            Some(Kind::Stream { .. } | Kind::Fake(_)) | None => crate::outbound::Lower::STREAM,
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
    /// （build 的 `check_dns_cycles`）。服务器只弱引用它的 detour，返回这些出站，由实例强持有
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
    pub fn fill_stats(&self, stats: &mut crate::stats::Stats) {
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
        self.pick_at(query, &self.rule_sets.table()).1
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
        let (rule, server) = self.pick_at(query, &self.rule_sets.table());
        let why = match rule {
            Some(i) => format!("dns.rules 第 {} 条", i + 1),
            None => "dns.final".to_owned(),
        };
        Ok((server.clone(), why))
    }

    /// 命中的规则（序号，没有命中时为 None）和它选的服务器。
    fn pick_at(&self, query: &Query, table: &Table) -> (Option<usize>, &Arc<Server>) {
        let ssid = self.ssid.get();
        match self
            .rules
            .iter()
            .position(|r| r.matches(query, ssid, table))
        {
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
        // 先取代次再看有没有换下来，和 retire 的顺序相反：两边总有一个拦得住
        let generation = self.reverse.as_ref().map(|r| r.generation());
        let generation = generation.filter(|_| !self.retired.load(Ordering::SeqCst));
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
    fn observe(
        &self,
        response: &[u8],
        question: &Question,
        domain: &str,
        generation: Option<u64>,
    ) -> bool {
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
        if let (Some(reverse), Some(ttl), Some(generation)) =
            (&self.reverse, answer.ttl, generation)
        {
            reverse.insert(&answer.ips, domain, ttl, generation);
        }
        true
    }

    /// 查分流表，然后去问选中的服务器。给路由用：只查 `rtypes` 里的记录（规则的网段里出现过的地址族），
    /// 两种都要时同时查、都等回来，因为 IP 规则"有一个命中就算命中"，少一种可能选错出站。
    /// 只要一种时另一种不查：IPv4 网段只可能被 A 记录的地址命中（AAAA 里的 IPv4 映射地址不要，见 [`is_mapped`]），
    /// 规则里只有 IPv4 网段时（常见的私网分流）新域名的连接只等 A，不必等 A、AAAA 里慢的那个。
    ///
    /// `table`：这次路由在用的那份规则集。
    ///
    /// 总是返回结果，记着问的是哪个服务器：查到的地址可能是空的（没有记录，或者查询失败了，失败记一条日志），
    /// 拨号复用时还要向这个服务器补查没查过的那种（[`Resolved::missing`]）。
    pub async fn resolve(
        &self,
        query: &Query<'_>,
        rtypes: &[RecordType],
        table: &Table,
    ) -> Resolved {
        let server = self.pick_at(query, table).1.clone();
        self.resolve_at(server, query, rtypes).await
    }

    /// 同 [`resolve`](Self::resolve)，问指定的服务器。路由补查另一种记录时用：两次的结果要合在一起，
    /// 期间换了 Wi-Fi 也得问同一台。
    pub async fn resolve_at(
        &self,
        server: Arc<Server>,
        query: &Query<'_>,
        rtypes: &[RecordType],
    ) -> Resolved {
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
    pub(super) fn query(
        &self,
        server: &Arc<Server>,
        domain: &Arc<str>,
        rtype: RecordType,
    ) -> Pending {
        Upstream::query(&self.upstream, server, domain, rtype)
    }
}

impl Drop for Dns {
    /// 没有经过 [`close`](Self::close) 就丢掉了（实例直接被 drop）：推动查询的任务也不再留着。
    fn drop(&mut self) {
        self.upstream.drivers.close();
    }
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

/// 查询 ID 要难猜，否则别人容易伪造应答：用系统的随机数。
fn random_id() -> io::Result<u16> {
    let n = getrandom::u32().map_err(|e| io::Error::other(format!("系统随机数不可用: {e}")))?;
    Ok(n as u16)
}

#[cfg(test)]
mod tests;
