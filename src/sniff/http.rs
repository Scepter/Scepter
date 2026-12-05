//! HTTP/1 请求的 Host（RFC 9112 3.2）。

use super::{Parsed, domain};

/// 认得的请求方法（RFC 9110 9.3）。先比方法：别的协议的首包大多在这里就分出来了，
/// 不会因为凑巧都是 token 字符而一直等更多数据。
const METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];
/// 请求头最多看这么多个，再多的请求不嗅了。
const MAX_HEADERS: usize = 64;

/// 从连接开头的字节里找请求的 Host。
pub(super) fn request(data: &[u8]) -> Parsed {
    let method = METHODS.iter().find(|m| {
        let n = m.len().min(data.len());
        data[..n] == m[..n]
    });
    match method {
        None => return Parsed::No,
        Some(m) if data.len() < m.len() => return Parsed::More,
        Some(_) => {}
    }
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(data) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Parsed::More,
        Err(_) => return Parsed::No,
    }
    // Host 要恰好一个（RFC 9112 3.2），多了不知道接收方认哪个
    let mut hosts = request
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("host"));
    let (Some(host), None) = (hosts.next(), hosts.next()) else {
        return Parsed::No;
    };
    let Some(host) = authority_host(host.value.trim_ascii()) else {
        return Parsed::No;
    };
    // absolute-form、CONNECT 的请求目标里有 authority，接收方以它为准：和 Host 不一样的不猜
    let target = request.path.unwrap_or("");
    let authority = match request.method {
        Some("CONNECT") => Some(target),
        _ => target
            .split_once("://")
            .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or("")),
    };
    if let Some(authority) = authority {
        let named = authority_host(authority.as_bytes());
        if !named.is_some_and(|h| h.eq_ignore_ascii_case(host)) {
            return Parsed::No;
        }
    }
    domain(host).map_or(Parsed::No, Parsed::Host)
}

/// `host[:port]` 里的 host。端口只能是数字；`[...]` 是 IPv6 地址，不是域名；带用户信息的不要。
fn authority_host(authority: &[u8]) -> Option<&[u8]> {
    if authority.contains(&b'@') {
        return None;
    }
    match authority.iter().rposition(|&b| b == b':') {
        Some(i) => {
            let port = &authority[i + 1..];
            (!port.is_empty() && port.len() <= 5 && port.iter().all(u8::is_ascii_digit))
                .then_some(&authority[..i])
        }
        None => Some(authority),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(s: &str) -> Parsed {
        Parsed::Host(s.into())
    }

    #[test]
    fn hosts() {
        assert_eq!(
            request(b"GET / HTTP/1.1\r\nHost: A.Test\r\n\r\n"),
            host("a.test")
        );
        assert_eq!(
            request(b"POST /x HTTP/1.1\r\nUser-Agent: t\r\nhost:  a.test:8080 \r\n\r\nbody"),
            host("a.test")
        );
        assert_eq!(
            request(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n"),
            host("a.test")
        );
        assert_eq!(
            request(b"GET http://A.test:80/x?y HTTP/1.1\r\nHost: a.test\r\n\r\n"),
            host("a.test")
        );
    }

    #[test]
    fn needs_more() {
        let full = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        for n in 0..full.len() {
            assert_eq!(request(&full[..n]), Parsed::More, "前 {n} 字节");
        }
    }

    #[test]
    fn not_http_or_no_domain() {
        for data in [
            &b"\x16\x03\x01"[..],
            b"SSH-2.0-OpenSSH\r\n",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
            b"GETX / HTTP/1.1\r\n",
            b"GET / HTTP/1.0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a b\r\n\r\n",
            b"GET / HTTP/1.1\r\nBad Header\r\n\r\n",
            // 两个 Host
            b"GET / HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
            // 端口不是数字、带用户信息
            b"GET / HTTP/1.1\r\nHost: a.test:x\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: u@a.test\r\n\r\n",
            // 请求目标里的 authority 和 Host 不一样
            b"GET http://b.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
            b"CONNECT b.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n",
        ] {
            assert_eq!(
                request(data),
                Parsed::No,
                "{}",
                String::from_utf8_lossy(data)
            );
        }
    }
}
