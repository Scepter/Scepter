//! 一条连接在内核里流转时携带的信息。

use std::fmt;
use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, bail};

use crate::dns::{Dns, Purpose, Query, Resolved};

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
            return Ok(Address::from_ip(addr.ip(), addr.port()));
        }
        let (host, port) = s.rsplit_once(':').context("缺少端口，应为 host:port")?;
        let port = port.parse().context("端口不合法")?;
        if host.is_empty() {
            bail!("缺少主机名");
        }
        Ok(Address::from_host(host.to_string(), port))
    }

    /// IP 地址统一用它构造：把 IPv4 映射的 IPv6（`::ffff:1.2.3.4`）还原成 IPv4，
    /// 否则 IPv4 的 ip-cidr 规则匹配不上。
    pub fn from_ip(ip: IpAddr, port: u16) -> Self {
        Address::Ip(SocketAddr::new(ip.to_canonical(), port))
    }

    /// 主机名。有的客户端会把 IP 当成域名发过来（比如 socks5 里地址类型写域名、内容是 "1.2.3.4"），
    /// 这种情况按 IP 处理，不去查 DNS。
    pub fn from_host(host: String, port: u16) -> Self {
        match host.parse::<IpAddr>() {
            Ok(ip) => Address::from_ip(ip, port),
            Err(_) => Address::Domain(host, port),
        }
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
    /// 路由时为了匹配 IP 规则解析出的结果，带着是哪个服务器解析的。
    /// direct 出站按自己的 `reuse` 设置决定要不要复用它。
    pub resolved: Option<Resolved>,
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
    /// 只有路由规则真正需要 IP 时才会调用，这就是"惰性解析"。解析失败时为空。
    pub async fn ips(&mut self, dns: &Dns) -> Vec<IpAddr> {
        let domain = match &self.dst {
            Address::Ip(addr) => return vec![addr.ip()],
            Address::Domain(domain, _) => domain,
        };
        if !self.resolve_attempted {
            self.resolve_attempted = true;
            let query = Query {
                domain,
                inbound: &self.inbound,
                purpose: Purpose::Route,
            };
            match dns.resolve(&query).await {
                Ok(resolved) => self.resolved = Some(resolved),
                Err(e) => tracing::warn!("路由解析 {domain} 失败: {e}"),
            }
        }
        self.resolved
            .as_ref()
            .map_or_else(Vec::new, |r| r.ips.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_address() {
        let ip = |a: &Address| match a {
            Address::Ip(addr) => Some(*addr),
            Address::Domain(..) => None,
        };
        // IPv4 映射的 IPv6 还原成 IPv4
        let mapped = Address::parse("[::ffff:127.0.0.1]:80").unwrap();
        assert_eq!(ip(&mapped), Some("127.0.0.1:80".parse().unwrap()));
        // 写成域名的 IP 按 IP 处理
        let host = Address::from_host("10.0.0.1".into(), 443);
        assert_eq!(ip(&host), Some("10.0.0.1:443".parse().unwrap()));
        assert!(ip(&Address::parse("example.com:443").unwrap()).is_none());
    }
}
