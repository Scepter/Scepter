//! 一台 DNS 服务器：从配置建出来（地址、TLS、ECS、detour），和经哪条路到上游。收发在 [`super::upstream`]。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use std::{fmt, io};

use anyhow::{Context, bail};
use ipnet::IpNet;

use super::endpoint::{Endpoint, Scheme};
use super::fakeip::FakeIp;
use super::message::{ClientSubnet, Edns};
use super::stream::Route;
use super::{Via, https, is_quiet, stream};
use crate::config::{DnsServerConfig, DnsServerKind, LimitsConfig, TlsConfig};
use crate::dial::Dialer;
use crate::outbound::WeakOutbound;
use crate::transport::tls_config::Scene;
use crate::transport::{tls, tls_config};

/// fake-ip 应答的 TTL（秒）。映射表保证发出去的地址在这段时间内不被回收。
/// 短一些，内核重启后应用缓存着的旧假 IP 很快就会过期重查。
pub(super) const FAKE_TTL: u32 = 30;

/// 一台 DNS 服务器：上游，或者 fake-ip。
pub struct Server {
    pub tag: String,
    /// 在配置里的序号：缓存、合并查询的 key 用它，不用每次复制 tag。
    pub(super) id: usize,
    pub(super) kind: Kind,
    /// 查询带上的客户端子网（ECS）。
    pub(super) ecs: Option<ClientSubnet>,
    /// 查询本身从哪个出站发出（docs/design/dns-detour.md）：配置里的 tag，和建好出站以后绑上的弱引用
    /// （出站强引用着 DNS 服务器，这里强引用回去会成环；实例强持有它，见 [`Dns::bind`]）。
    pub(super) detour: Option<(String, OnceLock<WeakOutbound>)>,
}

pub(super) enum Kind {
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
    pub(super) fn new(
        id: usize,
        config: &DnsServerConfig,
        limits: &LimitsConfig,
        dialer: &Dialer,
        old_fake: Option<&Arc<FakeIp>>,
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
                kind: Kind::Fake(match old_fake {
                    Some(old) if old.same_pool(&fake) => old.clone(),
                    _ => Arc::new(fake),
                }),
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
    pub(super) fn route(&self) -> io::Result<Route> {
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

    pub(super) fn reset(&self) {
        match &self.kind {
            Kind::Udp { tcp: upstream, .. } | Kind::Stream { upstream, .. } => upstream.reset(),
            Kind::Fake(_) => {}
        }
    }

    pub(super) fn close(&self) {
        match &self.kind {
            Kind::Udp { tcp: upstream, .. } | Kind::Stream { upstream, .. } => upstream.close(),
            Kind::Fake(_) => {}
        }
    }

    /// 内核自己的查询带不带 EDNS：加密的上游都带 OPT 和 padding，别的按 `plain`（3.3）。
    pub(super) fn edns(&self, plain: Edns) -> Edns {
        match self.kind {
            Kind::Stream {
                encrypted: true, ..
            } => Edns::Padded,
            _ => plain,
        }
    }

    /// 用 UDP 发（`udp://` 上游、UDP 来的或者内核自己的查询）：转发的报文不能超过 UDP 的上限。
    pub(super) fn over_udp(&self, via: Via) -> bool {
        matches!(self.kind, Kind::Udp { .. }) && via == Via::Udp
    }

    pub fn fake(&self) -> Option<&Arc<FakeIp>> {
        match &self.kind {
            Kind::Fake(fake) => Some(fake),
            Kind::Udp { .. } | Kind::Stream { .. } => None,
        }
    }
}

/// 经过节点问上游失败时记一条日志（经过谁、哪台服务器）。
pub(super) fn log_failure(server: &Server, route: &Route, result: &io::Result<()>) {
    if let (Err(e), Route::Node(_)) = (result, route) {
        tracing::debug!("DNS 服务器 {} 经 {route} 问上游失败: {e}", server.tag);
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
pub(super) fn upstream(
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

pub(super) fn find(
    servers: &HashMap<String, Arc<Server>>,
    tag: &str,
) -> anyhow::Result<Arc<Server>> {
    servers
        .get(tag)
        .cloned()
        .with_context(|| format!("DNS 服务器 `{tag}` 不存在"))
}
