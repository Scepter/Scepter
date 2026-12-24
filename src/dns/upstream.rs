//! 真正发给上游的那部分：缓存、合并相同的在途查询、名额，按服务器的种类收发。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;

use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::timeout;

use super::cache::Cache;
use super::flight::{Drivers, Flights};
use super::message::{Edns, RecordType};
use super::pool::Slot;
use super::server::{Kind, Server, log_failure};
use super::stream::Route;
use super::{Dns, QUIET, Via, cache, ech, is_quiet, message, random_id, stream, udp};
use crate::budget::Budget;
use crate::dial::Dialer;
use crate::session::Address;

/// 一个查询从排队到收到应答最多多久。名额满了排队的时间也算在里面，
/// 否则上游一直不回时，排在后面的查询会一直挂着。
pub(super) const QUERY_TIMEOUT: Duration = udp::MAX_TIME.saturating_add(Duration::from_secs(1));

/// 推动在途查询的任务（[`flight::Drivers`]）最多是 `dns-inflight` 的几倍：在问的最多 `dns-inflight` 个，
/// 排队等名额的也要有任务推动，突发时（打开一个网页）在途的查询比它多。
pub(super) const DRIVERS_PER_INFLIGHT: usize = 4;

/// 构造发给上游的报文（拿到全局名额以后才调用），见 [`Upstream::send`]。不会失败：
/// 会失败的（内核查询的名字编码）在进传输层之前就做完了。
type Request<'a> = Box<dyn FnOnce() -> Vec<u8> + Send + 'a>;

/// 检查、解析应答，结果由调用方带出来，见 [`Upstream::send`]。
type Parse<'a> = &'a (dyn Fn(&[u8]) -> io::Result<()> + Sync);

/// 真正发给上游的那部分：缓存和查询名额。拨号时没等到的查询（见 [`Late`]）要带着走，所以单独放在 Arc 里。
pub(super) struct Upstream {
    pub(super) cache: Cache,
    /// 在途的查询，相同的（服务器, 域名, 类型）合并成一个，见 [`flight`]。
    pub(super) flights: Arc<Flights<cache::Key, FlightResult>>,
    /// 发给上游、还在等应答的查询的名额，见 [`LimitsConfig::dns_inflight`]。
    pub(super) inflight: Semaphore,
    pub(super) inflight_limit: usize,
    /// ECH 配置（HTTPS 记录）的缓存和在途合并，见 [`Dns::lookup_ech`]。
    pub(super) ech: ech::EchCache,
    /// 推动在途查询的任务，A/AAAA 和 ECH 共用：等待者全走了也把查询查完、写进缓存，
    /// 只是有查询在排队等名额时让开（见 [`flight`]）。
    pub(super) drivers: Drivers,
    /// DNS 自己（[`Dns::bind`] 时设上）：经过 detour 的节点拨号要 `&Dns`，而发查询的 future 要能放进合并查询（`'static`）。
    pub(super) this: OnceLock<Weak<Dns>>,
    /// 经过 detour 的报文通道发包用的 `limits.udp-buffer` 预算（[`Dns::bind_budget`]）。
    pub(super) budget: OnceLock<Budget>,
}

/// 合并的查询给每个等待者一份结果（地址只复制引用计数）。`io::Error` 不能复制，只带着种类和消息。
type FlightResult = Result<Arc<[IpAddr]>, (io::ErrorKind, String)>;

impl Upstream {
    /// 查一种记录：先看缓存，没有的话和同时在查同一个的合并（[`flight`]），只发一个查询。
    pub(super) fn query(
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
    pub(super) async fn ask_ech(
        &self,
        server: &Server,
        key: ech::Key,
    ) -> io::Result<ech::Candidates> {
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
    pub(super) async fn send<T: Send>(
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
pub(super) type IpResult = io::Result<Arc<[IpAddr]>>;

/// 是不是 IPv4 映射的 IPv6 地址（`::ffff:a.b.c.d`）。内核自己的解析不要它（见 [`Upstream::ask`]）：
/// 正常的 AAAA 不会有它（RFC 4291 2.5.5.2，只在主机内部用），它能让一条 IPv6 记录把连接引到任意 IPv4 地址
/// （比如内网，DNS 重绑定常用的写法）。IPv4 地址只认 A 记录，路由时只有 IPv4 网段的规则才能只等 A（见 [`Dns::resolve`]）。
fn is_mapped(ip: &IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

/// 把 IP 加进 `ips`，`ips` 和 `known` 里已经有的不加。
pub(super) fn add(ips: &mut Vec<IpAddr>, known: &[IpAddr], ip: IpAddr) {
    if !ips.contains(&ip) && !known.contains(&ip) {
        ips.push(ip);
    }
}

/// 一个还在查的记录。
pub(super) type Pending = Pin<Box<dyn Future<Output = IpResult> + Send>>;
