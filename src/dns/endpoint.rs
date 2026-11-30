//! 上游服务器的地址：`udp://`、`tcp://`、`tls://`、`https://` 加 IP（docs/design/dns-transport.md 第 2 节）。

use std::net::{IpAddr, SocketAddr};

use anyhow::{Context, bail};

/// 用什么协议问上游。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Udp,
    Tcp,
    /// DNS over TLS（RFC 7858）。
    Tls,
    /// DNS over HTTPS（RFC 8484），只用 HTTP/1.1。
    Https,
}

impl Scheme {
    fn default_port(self) -> u16 {
        match self {
            Scheme::Udp | Scheme::Tcp => 53,
            Scheme::Tls => 853,
            Scheme::Https => 443,
        }
    }

    /// 要不要 TLS（能不能写 `tls` 设置）。
    pub fn encrypted(self) -> bool {
        matches!(self, Scheme::Tls | Scheme::Https)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub scheme: Scheme,
    pub addr: SocketAddr,
    /// DoH 请求的路径（含查询串），以 `/` 开头。别的协议是空的。
    pub path: String,
}

/// DoH 不写路径时用的路径（RFC 8484 的示例，各家公共 DoH 都用它）。
const DEFAULT_PATH: &str = "/dns-query";

impl Endpoint {
    pub fn parse(address: &str) -> anyhow::Result<Self> {
        let (scheme, rest) = address
            .split_once("://")
            .context("地址要写成 udp://、tcp://、tls:// 或 https:// 加 IP")?;
        let scheme = match scheme {
            "udp" => Scheme::Udp,
            "tcp" => Scheme::Tcp,
            "tls" => Scheme::Tls,
            "https" => Scheme::Https,
            _ => bail!("不认识 `{scheme}://`，只支持 udp://、tcp://、tls://、https://"),
        };
        // 请求行和 Host 头里原样发出去的部分，不能有空白、控制字符
        if let Some(c) = rest.chars().find(|c| !c.is_ascii_graphic()) {
            bail!("地址里有不能用的字符 {c:?}");
        }
        if rest.contains('#') {
            bail!("地址不能带 `#`");
        }
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let (host, path) = rest.split_at(split);
        if host.contains('@') {
            bail!("地址不能带用户名、密码");
        }
        let path = match scheme {
            Scheme::Https if path.is_empty() => DEFAULT_PATH.to_owned(),
            Scheme::Https if path.starts_with('/') => path.to_owned(),
            Scheme::Https => bail!("路径要以 `/` 开头"),
            _ if path.is_empty() => String::new(),
            _ => bail!("只有 https:// 能写路径"),
        };
        let addr = socket_addr(host, scheme)?;
        if addr.port() == 0 {
            bail!("端口不能是 0");
        }
        Ok(Endpoint { scheme, addr, path })
    }
}

/// 支持 `1.1.1.1`、`1.1.1.1:53`、`[2606:4700::1111]`、`[2606:4700::1111]:53`；
/// `udp://`、`tcp://`、`tls://` 的 IPv6 不带端口时也可以不加方括号（和第一版一样）。
fn socket_addr(host: &str, scheme: Scheme) -> anyhow::Result<SocketAddr> {
    let port = scheme.default_port();
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'))
        && let Ok(ip) = ip.parse::<std::net::Ipv6Addr>()
    {
        return Ok(SocketAddr::new(ip.into(), port));
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) if scheme == Scheme::Https => {
            bail!("https:// 里的 IPv6 要加方括号：`[{host}]`")
        }
        Ok(ip) => Ok(SocketAddr::new(ip, port)),
        Err(_) => {
            bail!("地址 `{host}` 要写成 IP（暂不支持域名）。要按域名校验证书，写 tls.server-name")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(address: &str) -> (Scheme, String, String) {
        let e = Endpoint::parse(address).unwrap();
        (e.scheme, e.addr.to_string(), e.path)
    }

    fn err(address: &str) -> String {
        format!("{:#}", Endpoint::parse(address).unwrap_err())
    }

    #[test]
    fn schemes_and_ports() {
        assert_eq!(
            ok("udp://1.1.1.1"),
            (Scheme::Udp, "1.1.1.1:53".into(), "".into())
        );
        assert_eq!(ok("tcp://1.1.1.1:5353").1, "1.1.1.1:5353");
        assert_eq!(ok("tls://1.1.1.1").1, "1.1.1.1:853");
        assert_eq!(
            ok("https://1.1.1.1"),
            (Scheme::Https, "1.1.1.1:443".into(), "/dns-query".into())
        );
        assert_eq!(ok("https://1.1.1.1:8443/q?a=1&b").2, "/q?a=1&b");
        assert_eq!(ok("https://1.1.1.1/").2, "/");
    }

    #[test]
    fn ipv6() {
        // 第一版的写法都还认
        assert_eq!(ok("udp://2606:4700::1111").1, "[2606:4700::1111]:53");
        assert_eq!(ok("udp://[2606:4700::1111]").1, "[2606:4700::1111]:53");
        assert_eq!(ok("udp://[2606:4700::1111]:54").1, "[2606:4700::1111]:54");
        assert_eq!(ok("tls://2606:4700::1111").1, "[2606:4700::1111]:853");
        assert_eq!(ok("https://[::1]/x").1, "[::1]:443");
        assert!(err("https://::1/x").contains("方括号"));
    }

    #[test]
    fn rejects() {
        assert!(err("1.1.1.1").contains("udp://"));
        assert!(err("quic://1.1.1.1").contains("不认识"));
        assert!(err("udp://dns.google").contains("tls.server-name"));
        assert!(err("https://dns.google/dns-query").contains("要写成 IP"));
        assert!(err("udp://1.1.1.1/x").contains("只有 https://"));
        assert!(err("tcp://1.1.1.1?x").contains("只有 https://"));
        assert!(err("https://u:p@1.1.1.1").contains("用户名"));
        assert!(err("https://1.1.1.1/a#b").contains('#'));
        assert!(err("https://1.1.1.1/a b").contains("字符"));
        assert!(err("https://1.1.1.1/a\r\nX: y").contains("字符"));
        assert!(err("udp://1.1.1.1:0").contains("端口"));
        assert!(err("udp://1.1.1.1:99999").contains("要写成 IP"));
        assert!(err("https://1.1.1.1?x").contains("`/`"));
    }
}
