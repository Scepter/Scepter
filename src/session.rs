//! 一条连接在内核里流转时携带的信息。

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, bail};

use crate::dns::{Dns, Purpose};

/// 目标地址：可能是 IP，也可能是还没解析的域名。
#[derive(Clone, Debug)]
pub enum Address {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Address {
    /// 解析 `host:port` 形式的字符串，例如 `1.2.3.4:80`、`[::1]:80`、`example.com:443`。
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        if let Ok(addr) = s.parse::<SocketAddr>() {
            return Ok(Address::Ip(addr));
        }
        let (host, port) = s.rsplit_once(':').context("缺少端口，应为 host:port")?;
        let port = port.parse().context("端口不合法")?;
        if host.is_empty() {
            bail!("缺少主机名");
        }
        Ok(Address::Domain(host.to_string(), port))
    }

    pub fn port(&self) -> u16 {
        match self {
            Address::Ip(addr) => addr.port(),
            Address::Domain(_, port) => *port,
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Ip(addr) => write!(f, "{addr}"),
            Address::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// 连接的元数据。入站创建它，路由和出站读取（路由可能补上解析结果）。
#[derive(Debug)]
pub struct Metadata {
    /// 从哪个入站进来（入站的 tag）。DNS 规则和路由规则都可能用到。
    pub inbound: String,
    /// 客户端地址。
    pub source: SocketAddr,
    /// 客户端想去哪。
    pub dst: Address,
    /// 路由时为了匹配 IP 规则解析出的 IP。direct 出站会直接复用它。
    /// 以后加上多个 DNS 上游时，这里还要记录 resolved_by（由哪台服务器解析）。
    pub resolved: Option<IpAddr>,
    /// 是否已经尝试过解析（失败也算），避免每条 IP 规则都重新解析一次。
    resolve_attempted: bool,
}

impl Metadata {
    pub fn new(inbound: String, source: SocketAddr, dst: Address) -> Self {
        Self {
            inbound,
            source,
            dst,
            resolved: None,
            resolve_attempted: false,
        }
    }

    /// 取目标 IP：目标本来就是 IP 就直接用；是域名就解析一次并记下来。
    /// 只有路由规则真正需要 IP 时才会调用，这就是"惰性解析"。
    pub async fn ip(&mut self, dns: &Dns) -> Option<IpAddr> {
        let domain = match &self.dst {
            Address::Ip(addr) => return Some(addr.ip()),
            Address::Domain(domain, _) => domain,
        };
        if !self.resolve_attempted {
            self.resolve_attempted = true;
            match dns.resolve(domain, Purpose::Route).await {
                Ok(ips) => self.resolved = ips.first().copied(),
                Err(e) => tracing::warn!("路由解析 {domain} 失败: {e}"),
            }
        }
        self.resolved
    }
}
