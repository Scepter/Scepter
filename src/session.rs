//! 一条连接在内核里流转时携带的信息。

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, bail};

use crate::dns::{Lease, Resolved};
use crate::domain::normalize;

/// 目标地址：可能是 IP，也可能是还没解析的域名。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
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
        Ok(Address::from_host(host, port))
    }

    /// IP 地址统一用它构造：把 IPv4 映射的 IPv6（`::ffff:1.2.3.4`）还原成 IPv4，
    /// 否则 IPv4 的 ip-cidr 规则匹配不上。
    pub fn from_ip(ip: IpAddr, port: u16) -> Self {
        Address::Ip(SocketAddr::new(ip.to_canonical(), port))
    }

    /// 主机名。有的客户端会把 IP 当成域名发过来（比如 socks5 里地址类型写域名、内容是 "1.2.3.4"），
    /// 这种情况按 IP 处理，不去查 DNS。域名在这里 normalize 一次，路由、DNS 都直接用。
    pub fn from_host(host: &str, port: u16) -> Self {
        match host.parse::<IpAddr>() {
            Ok(ip) => Address::from_ip(ip, port),
            Err(_) => Address::Domain(normalize(host), port),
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

/// 传输层协议。也是路由规则的 `network` 条件的取值。
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Tcp,
    /// 一个 UDP flow：同一个来源发往同一个目标的一串包。
    Udp,
    /// 一次 ping 会话：同一个来源用同一个 Echo ID 发往同一个目标的一串 Echo（docs/design/icmp.md 第 4 节）。
    /// 没有端口：目标是 `Address::Ip`，端口写 0，显示时不带端口。
    Icmp,
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
            Network::Icmp => "icmp",
        })
    }
}

/// 连接的元数据。入站创建它，路由和出站读取（路由可能补上解析结果）。
/// 只放数据：解析由路由负责（见 route.rs），这里只记结果。
#[derive(Debug)]
pub struct Metadata {
    /// 从哪个入站进来（入站的 tag）。DNS 规则和路由规则都可能用到。
    pub inbound: Arc<str>,
    pub network: Network,
    /// 客户端地址。
    pub source: SocketAddr,
    /// 客户端想去哪。
    pub dst: Address,
    /// 路由时为了匹配 IP 规则解析出的结果，带着是哪个服务器解析的。
    /// direct 出站按自己的 `reuse` 设置决定要不要复用它。
    pub resolved: Option<Resolved>,
    /// 目标是 IP 时，它可能对应的域名（real-ip 反查）。只是提示：只给路由的域名规则用，
    /// 出站还是连这个 IP（docs/design/tun.md 4.2）。
    pub domain_hint: Option<Arc<str>>,
    /// 目标是假 IP、换回了域名时，反查到的映射。UDP flow 按假 IP 记，后面的包不再反查，
    /// 靠它发现映射被回收了（见 dns/fakeip.rs）。
    pub fake: Option<Lease>,
    /// ping 的 Echo ID（同一对地址上并行的 ping 靠它区分），连接表显示用。别的网络是 None。
    pub echo_id: Option<u16>,
}

/// 出站拨号要的信息。正常流量从 [`Metadata`] 来（[`Metadata::dial`]）；
/// 内核自己发起的拨号（健康检查）没有入站、也没有路由时的解析结果。
#[derive(Clone, Copy)]
pub struct Dial<'a> {
    pub dst: &'a Address,
    /// 从哪个入站进来。内核自己拨号时为 None，带 `inbound` 条件的 DNS 规则不会命中它。
    pub inbound: Option<&'a str>,
    /// 路由时的解析结果，见 [`Metadata::resolved`]。
    pub resolved: Option<&'a Resolved>,
}

impl Metadata {
    pub fn dial(&self) -> Dial<'_> {
        Dial {
            dst: &self.dst,
            inbound: Some(&self.inbound),
            resolved: self.resolved.as_ref(),
        }
    }

    pub fn new(inbound: Arc<str>, network: Network, source: SocketAddr, dst: Address) -> Self {
        Self {
            inbound,
            network,
            source,
            dst,
            resolved: None,
            domain_hint: None,
            fake: None,
            echo_id: None,
        }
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
        let host = Address::from_host("10.0.0.1", 443);
        assert_eq!(ip(&host), Some("10.0.0.1:443".parse().unwrap()));
        // 域名 normalize
        assert_eq!(
            Address::parse("Example.COM.:443").unwrap(),
            Address::Domain("example.com".into(), 443)
        );
    }
}
