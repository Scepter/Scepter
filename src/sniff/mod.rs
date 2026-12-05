//! 嗅探：从连接的首包里取出客户端要访问的域名（docs/design/sniff.md）。
//!
//! 这里只有解析：输入客户端发的字节，输出嗅出的域名、还要更多数据，或者不是这种协议。
//! 什么时候嗅、读多少、等多久、结果怎么用，由路由和入站决定（route.rs、tunnel）。

mod http;
mod quic;
mod tls;

use std::fmt;
use std::time::Duration;

use serde::Deserialize;

use crate::domain::{DomainMatcher, normalize};
use crate::session::Network;

pub use self::quic::Quic;

/// 首包默认最多等多久（和 sing-box 一样）。
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(300);
/// `timeout` 最多能写多长。
pub const MAX_TIMEOUT: Duration = Duration::from_secs(2);

/// 一条嗅探规则（配置里的 `sniff`）。
pub struct Rule {
    pub protocols: Protocols,
    pub timeout: Duration,
    /// 嗅出的名字命中它就当没嗅出。
    pub skip: DomainMatcher,
}

impl Rule {
    /// 嗅出的域名能不能用。
    pub fn accepts(&self, found: &Found) -> bool {
        self.skip.is_empty() || !self.skip.matches(&found.domain)
    }
}

/// 能嗅的协议（配置里 `protocol` 的取值）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// TLS ClientHello 的 SNI（TCP）。
    Tls,
    /// HTTP/1 请求的 Host（TCP）。
    Http,
    /// QUIC Initial 里 ClientHello 的 SNI（UDP）。
    Quic,
}

impl Protocol {
    fn bit(self) -> u8 {
        1 << self as u8
    }

    /// 这种协议跑在哪种网络上。
    fn network(self) -> Network {
        match self {
            Protocol::Tls | Protocol::Http => Network::Tcp,
            Protocol::Quic => Network::Udp,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Protocol::Tls => "tls",
            Protocol::Http => "http",
            Protocol::Quic => "quic",
        })
    }
}

/// 一组协议，一个字节的位集。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Protocols(u8);

impl Protocols {
    pub fn contains(self, protocol: Protocol) -> bool {
        self.0 & protocol.bit() != 0
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// 只留跑在 `network` 上的。
    pub fn on(self, network: Network) -> Protocols {
        let mut kept = Protocols::default();
        for p in [Protocol::Tls, Protocol::Http, Protocol::Quic] {
            if self.contains(p) && p.network() == network {
                kept.0 |= p.bit();
            }
        }
        kept
    }
}

impl FromIterator<Protocol> for Protocols {
    fn from_iter<I: IntoIterator<Item = Protocol>>(iter: I) -> Self {
        Protocols(iter.into_iter().fold(0, |bits, p| bits | p.bit()))
    }
}

/// 嗅探的结果。
#[derive(Debug, PartialEq, Eq)]
pub enum Sniffed {
    /// 嗅出了域名（已经 normalize）。
    Found(Found),
    /// 像是这种协议，但数据还不够：再多给一些。
    More,
    /// 不是要嗅的协议，或者里面没有能用的域名。
    No,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    pub protocol: Protocol,
    pub domain: String,
}

/// TCP 的首段数据（从连接开头起、读到现在的全部字节）里有没有域名。`protocols` 里的 TCP 协议挨个试：
/// 有一个嗅出就是它；都不是才是 [`Sniffed::No`]；否则还要更多。
pub fn stream(data: &[u8], protocols: Protocols) -> Sniffed {
    let mut more = false;
    type Parser = fn(&[u8]) -> Parsed;
    let tries: [(Protocol, Parser); 2] = [
        (Protocol::Tls, tls::stream),
        (Protocol::Http, http::request),
    ];
    for (protocol, parse) in tries {
        if !protocols.contains(protocol) {
            continue;
        }
        match parse(data) {
            Parsed::Host(domain) => return Sniffed::Found(Found { protocol, domain }),
            Parsed::More => more = true,
            Parsed::No => {}
        }
    }
    if more { Sniffed::More } else { Sniffed::No }
}

/// 各个解析器的结果：主机名已经用 [`domain`] 检查过、normalize 过，写法不对的算 `No`。
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Host(String),
    More,
    No,
}

/// 嗅出的主机名能不能当域名用：ASCII 字母、数字、`-`、`_`、`.`，不超过 253 字节，每段 1 到 63 字节，不是 IP。
/// SNI、Host 都是客户端随便写的，写法不对的不要（不会被规则匹配到，还会进日志、连接表）。
fn domain(host: &[u8]) -> Option<String> {
    let host = host.strip_suffix(b".").unwrap_or(host);
    if host.is_empty()
        || host.len() > 253
        || !host
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let host = std::str::from_utf8(host).ok()?;
    if host
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
        || host.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return None;
    }
    Some(normalize(host))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains() {
        assert_eq!(domain(b"Example.COM.").as_deref(), Some("example.com"));
        assert_eq!(domain(b"a_b-c.test").as_deref(), Some("a_b-c.test"));
        assert_eq!(domain(b"localhost").as_deref(), Some("localhost"));
        for bad in [
            &b""[..],
            b".",
            b"1.2.3.4",
            b"a..b",
            b".a",
            b"a b",
            b"a:443",
            b"[::1]",
            "例子.test".as_bytes(),
        ] {
            assert_eq!(domain(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
        assert_eq!(domain(&[b'a'; 254]), None);
        assert_eq!(domain(&[b'a'; 64]), None);
        assert!(domain(&[b'a'; 63]).is_some());
    }

    #[test]
    fn protocols() {
        let all: Protocols = [Protocol::Tls, Protocol::Http, Protocol::Quic]
            .into_iter()
            .collect();
        assert_eq!(
            all.on(Network::Tcp),
            [Protocol::Tls, Protocol::Http].into_iter().collect()
        );
        assert_eq!(all.on(Network::Udp), [Protocol::Quic].into_iter().collect());
        assert!(all.on(Network::Icmp).is_empty());
    }

    #[test]
    fn stream_tries_each() {
        let tls_and_http: Protocols = [Protocol::Tls, Protocol::Http].into_iter().collect();
        let request = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        assert_eq!(
            stream(request, tls_and_http),
            Sniffed::Found(Found {
                protocol: Protocol::Http,
                domain: "a.test".into()
            })
        );
        // 只开 TLS 时，HTTP 请求不是要嗅的
        assert_eq!(
            stream(request, [Protocol::Tls].into_iter().collect()),
            Sniffed::No
        );
        // 前缀还分不出来：两种都还可能
        assert_eq!(stream(b"G", tls_and_http), Sniffed::More);
        assert_eq!(stream(b"\x16\x03", tls_and_http), Sniffed::More);
        assert_eq!(stream(b"SSH-2.0-x\r\n", tls_and_http), Sniffed::No);
    }
}
