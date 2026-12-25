//! 上游传输的端到端测试（docs/design/dns-transport.md 第 8 节）：本机的 UDP + TCP 假上游，
//! rustls 做的 DoT、DoH 服务端（独立于我们用的 BoringSSL），手写的 HTTP/1.1。

use crate::dns::message::Edns;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::tests::no_sets;
use super::*;
use crate::config::Config;

fn dns(yaml: &str) -> Dns {
    let text = format!("{yaml}\ninbounds: []\noutbounds: []\nroute: {{ final: x }}");
    let config = Config::parse(&text).unwrap();
    Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap()
}

/// 问题部分在报文里的结尾（名字不压缩）。
fn question_end(query: &[u8]) -> usize {
    let mut pos = 12;
    while query[pos] != 0 {
        pos += 1 + usize::from(query[pos]);
    }
    pos + 5
}

fn qtype(query: &[u8]) -> u16 {
    let end = question_end(query);
    u16::from_be_bytes([query[end - 4], query[end - 3]])
}

/// 回答查询：A 查询回答 1.2.3.4（TTL 60），别的没有记录。查询的附加部分（OPT，含 ECS）原样回显，
/// 像支持 ECS 的服务器那样。`tc` 时只回头和问题、置上 TC。
fn answer(query: &[u8], tc: bool) -> Vec<u8> {
    let end = question_end(query);
    let mut a = query[..end].to_vec();
    a[2] |= 0x80;
    a[3] = 0x80;
    if tc {
        a[2] |= 0x02;
        a[10..12].fill(0);
        return a;
    }
    if qtype(query) == 1 {
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    }
    a.extend_from_slice(&query[end..]);
    a
}

/// 客户端的 A 查询。
fn client_query(id: u16, domain: &str) -> Vec<u8> {
    message::encode_question(id, domain, 1, Edns::None, None).unwrap()
}

fn query<'a>(domain: &'a str) -> Query<'a> {
    Query {
        domain,
        inbound: None,
        purpose: Purpose::Route,
        qtype: None,
    }
}

async fn resolve_a(dns: &Dns, domain: &str) -> Vec<IpAddr> {
    dns.resolve(&query(domain), &[RecordType::A], &no_sets())
        .await
        .ips
}

fn ip(s: &str) -> Vec<IpAddr> {
    vec![s.parse().unwrap()]
}

/// 同一个端口上的 UDP 和 TCP 假上游。UDP 一律回答截断的应答；TCP 回答完整的。记着各收到几个查询、几条 TCP 连接。
struct Plain {
    addr: SocketAddr,
    udp: Arc<AtomicUsize>,
    tcp_connections: Arc<AtomicUsize>,
    tcp_queries: Arc<Mutex<Vec<Vec<u8>>>>,
}

async fn plain() -> Plain {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = UdpSocket::bind(addr).await.unwrap();
    let udp = Arc::new(AtomicUsize::new(0));
    let tcp_connections = Arc::new(AtomicUsize::new(0));
    let tcp_queries = Arc::new(Mutex::new(Vec::new()));
    let count = udp.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            socket
                .send_to(&answer(&buf[..n], true), from)
                .await
                .unwrap();
        }
    });
    let (connections, queries) = (tcp_connections.clone(), tcp_queries.clone());
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            connections.fetch_add(1, Ordering::SeqCst);
            let queries = queries.clone();
            tokio::spawn(async move {
                while let Ok(q) = stream::read_frame(&mut s).await {
                    queries.lock().unwrap().push(q.clone());
                    stream::write_frame(&mut s, &answer(&q, false))
                        .await
                        .unwrap();
                }
            });
        }
    });
    Plain {
        addr,
        udp,
        tcp_connections,
        tcp_queries,
    }
}

/// UDP 截断后用 TCP 重查：只用一个查询名额（`dns-inflight: 1` 时不自锁），一次性的连接。
#[tokio::test]
async fn truncated_udp_falls_back_to_tcp() {
    let up = plain().await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{}' }}], final: d }}\nlimits: {{ dns-inflight: 1 }}",
        up.addr
    ));
    assert_eq!(resolve_a(&dns, "a.test").await, ip("1.2.3.4"));
    assert_eq!(up.udp.load(Ordering::SeqCst), 1);
    assert_eq!(up.tcp_connections.load(Ordering::SeqCst), 1);

    // UDP 来的客户端查询：截断的应答换成本地的 TC（只有头和问题），不在内核里换 TCP
    let request = client_query(0x4242, "b.test");
    let response = dns.exchange(&request, "in", Via::Udp).await.unwrap();
    assert_eq!(
        response,
        message::truncated(&request, &message::inspect(&request).unwrap(), &[])
    );
    assert!(message::truncated_flag(&response));
    assert_eq!(up.tcp_connections.load(Ordering::SeqCst), 1);

    // TCP 来的：直接用 TCP 问，UDP 不再多收
    let udp_before = up.udp.load(Ordering::SeqCst);
    let response = dns.exchange(&request, "in", Via::Tcp).await.unwrap();
    assert_eq!(&response[..2], &[0x42, 0x42]);
    assert_eq!(response[7], 1, "完整的应答");
    assert_eq!(up.udp.load(Ordering::SeqCst), udp_before);
    // 再问一次复用连接
    dns.exchange(&request, "in", Via::Tcp).await.unwrap();
    assert_eq!(up.tcp_connections.load(Ordering::SeqCst), 2);
}

/// `tcp://`：连接复用；内核的查询不带 OPT（明文上游）。
#[tokio::test]
async fn tcp_upstream_reuses_connection() {
    let up = plain().await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{}' }}], final: d }}",
        up.addr
    ));
    assert_eq!(resolve_a(&dns, "a.test").await, ip("1.2.3.4"));
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert_eq!(up.tcp_connections.load(Ordering::SeqCst), 1);
    assert_eq!(up.udp.load(Ordering::SeqCst), 0);
    let q = up.tcp_queries.lock().unwrap()[0].clone();
    assert_eq!(&q[10..12], &[0, 0], "没有 OPT");

    // 换网：旧连接不再用
    dns.network_changed();
    assert_eq!(resolve_a(&dns, "c.test").await, ip("1.2.3.4"));
    assert_eq!(up.tcp_connections.load(Ordering::SeqCst), 2);
    // 停止：池关掉，之后的查询还能问（用完就关）
    dns.close();
    assert_eq!(resolve_a(&dns, "d.test").await, ip("1.2.3.4"));
}

/// 名字编码不了（空标签、标签超过 63 字节）的内核查询在碰连接之前就失败：池里的空闲连接不会被借走关掉，
/// 也不会为它新建连接。入站给的域名只 normalize 过，客户端能反复这样请求。
#[tokio::test]
async fn unencodable_name_keeps_pooled_connection() {
    let up = plain().await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{}' }}], final: d }}",
        up.addr
    ));
    assert_eq!(resolve_a(&dns, "a.test").await, ip("1.2.3.4"));
    let server = dns.server("d").unwrap();
    for bad in ["a..test".to_owned(), format!("{}.test", "x".repeat(64))] {
        let Err(e) = dns.lookup(&server, &bad).await else {
            panic!("{bad} 应当失败")
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{bad}");
    }
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert_eq!(
        up.tcp_connections.load(Ordering::SeqCst),
        1,
        "一直用池里的那条"
    );
    assert_eq!(up.tcp_queries.lock().unwrap().len(), 2);
}

/// ECS（docs/design/dns-transport.md 第 7 节）：内核的查询（明文上游也带上 OPT）带上配置的子网；
/// 客户端的查询没带 ECS 时加上，应答里再去掉（连同我们加的 OPT）；客户端自己带了的不动。
#[tokio::test]
async fn client_subnet() {
    let up = plain().await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{}', client-subnet: 1.2.3.4 }}], final: d }}",
        up.addr
    ));
    assert_eq!(
        resolve_a(&dns, "a.test").await,
        ip("1.2.3.4"),
        "回显的一样，接受"
    );
    let ecs = [0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3];
    let kernel = up.tcp_queries.lock().unwrap()[0].clone();
    assert_eq!(&kernel[10..12], &[0, 1]);
    assert!(kernel.ends_with(&ecs));

    // 客户端没带 OPT：转发时加上 OPT 和 ECS，应答里都去掉
    let request = client_query(7, "b.test");
    let response = dns.exchange(&request, "in", Via::Tcp).await.unwrap();
    let forwarded = up.tcp_queries.lock().unwrap()[1].clone();
    assert!(forwarded.ends_with(&ecs));
    assert_eq!(&response[10..12], &[0, 0], "应答里没有 OPT");
    assert_eq!(response.len(), request.len() + 16, "只有一条回答");

    // 客户端带了 OPT、没有 ECS：只加 ECS，应答里去掉 ECS、留着 OPT
    let mut with_opt = request.clone();
    with_opt[11] = 1;
    with_opt.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
    let response = dns.exchange(&with_opt, "in", Via::Tcp).await.unwrap();
    assert!(up.tcp_queries.lock().unwrap()[2].ends_with(&ecs));
    assert!(response.ends_with(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]));

    // 客户端自己带了 ECS（这里是 /0：别用我的子网）：原样转发，回显的也是它自己的
    let mut own = request.clone();
    own[11] = 1;
    own.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 8, 0, 8, 0, 4, 0, 1, 0, 0]);
    let response = dns.exchange(&own, "in", Via::Tcp).await.unwrap();
    let forwarded = up.tcp_queries.lock().unwrap()[3].clone();
    assert_eq!(forwarded[2..], own[2..], "只换了 ID");
    assert!(response.ends_with(&[0, 8, 0, 4, 0, 1, 0, 0]));
}

/// 上游回显的 ECS 不是我们发的：在回答别的子网的问题，内核不能用（更不能缓存）。
#[tokio::test]
async fn wrong_client_subnet_echo_rejected() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                while let Ok(q) = stream::read_frame(&mut s).await {
                    let mut a = answer(&q, false);
                    // 地址最后一个字节改掉：别的子网
                    let n = a.len();
                    a[n - 1] ^= 1;
                    stream::write_frame(&mut s, &a).await.unwrap();
                }
            });
        }
    });
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}', client-subnet: 1.2.3.0/24 }}], final: d }}"
    ));
    assert!(resolve_a(&dns, "a.test").await.is_empty());
}

/// 一个 CA 和它签的服务器证书（`sans` 里能解析成 IP 的是 IP SAN）。
fn issue(sans: &[&str], alpn: &[&[u8]]) -> (String, tokio_rustls::TlsAcceptor) {
    let (ca, _, acceptor) = issue_leaf(sans, alpn);
    (ca, acceptor)
}

/// 同 [`issue`]，另外给出服务器证书的 DER（算指纹用）。
fn issue_leaf(sans: &[&str], alpn: &[&[u8]]) -> (String, Vec<u8>, tokio_rustls::TlsAcceptor) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let leaf =
        rcgen::CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    (
        ca.pem(),
        leaf.der().to_vec(),
        tokio_rustls::TlsAcceptor::from(Arc::new(config)),
    )
}

/// 服务端看到的一条 TLS 连接：SNI、ALPN。
#[derive(Debug, Default, Clone)]
struct Seen {
    sni: Option<String>,
    alpn: Option<Vec<u8>>,
}

/// DoT 服务端。记着每条连接的 SNI、ALPN 和收到的查询。
async fn dot(
    acceptor: tokio_rustls::TlsAcceptor,
) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (seen, queries) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    );
    let (seen2, queries2) = (seen.clone(), queries.clone());
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, seen, queries) = (acceptor.clone(), seen2.clone(), queries2.clone());
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    return;
                };
                let conn = s.get_ref().1;
                seen.lock().unwrap().push(Seen {
                    sni: conn.server_name().map(str::to_owned),
                    alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
                });
                while let Ok(q) = stream::read_frame(&mut s).await {
                    queries.lock().unwrap().push(q.clone());
                    stream::write_frame(&mut s, &answer(&q, false))
                        .await
                        .unwrap();
                }
            });
        }
    });
    (addr, seen, queries)
}

#[tokio::test]
async fn dot_with_ip_san_and_server_name() {
    // 证书只有 IP SAN：不写 server-name，不发 SNI
    let (ca, acceptor) = issue(&["127.0.0.1"], &[b"dot"]);
    let (addr, seen, queries) = dot(acceptor).await;
    let ca = format!("{ca:?}");
    let ip_san = dns(&format!(
        "dns:\n  servers:\n    - tag: d\n      address: 'tls://{addr}'\n      tls:\n        trusted-certificate: {ca}\n  final: d"
    ));
    assert_eq!(resolve_a(&ip_san, "a.test").await, ip("1.2.3.4"));
    assert_eq!(resolve_a(&ip_san, "b.test").await, ip("1.2.3.4"));
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "复用连接");
    assert_eq!(seen[0].sni, None);
    assert_eq!(seen[0].alpn.as_deref(), Some(&b"dot"[..]));
    // 加密上游：带 OPT 和 padding，补齐到 128 字节
    let q = queries.lock().unwrap()[0].clone();
    assert_eq!(q.len() % 128, 0);
    assert!(message::inspect(&q).unwrap().acceptable());

    // 域名证书：写 server-name，发 SNI；名字不对时连不上
    let (ca, acceptor) = issue(&["dns.test"], &[]);
    let (addr, seen, _) = dot(acceptor).await;
    let ca = format!("{ca:?}");
    let config = |name: &str| {
        format!(
            "dns:\n  servers:\n    - tag: d\n      address: 'tls://{addr}'\n      tls:\n        server-name: {name}\n        trusted-certificate: {ca}\n  final: d"
        )
    };
    let good = dns(&config("dns.test"));
    assert_eq!(resolve_a(&good, "a.test").await, ip("1.2.3.4"));
    assert_eq!(seen.lock().unwrap()[0].sni.as_deref(), Some("dns.test"));
    let bad = dns(&config("other.test"));
    assert!(resolve_a(&bad, "a.test").await.is_empty());
}

/// 证书指纹（tls.md 6.2）：只按指纹认，名字对不上也行；对不上时握手失败，一条查询都不发。
#[tokio::test]
async fn dot_and_doh_certificate_sha256() {
    let (_, leaf, acceptor) = issue_leaf(&["dns.test"], &[b"dot"]);
    let (addr, _, queries) = dot(acceptor).await;
    let digest = boring::hash::hash(boring::hash::MessageDigest::sha256(), &leaf).unwrap();
    let pin: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let config = |scheme: &str, addr: SocketAddr, pin: &str| {
        format!(
            "dns:\n  servers:\n    - tag: d\n      address: '{scheme}://{addr}'\n      tls:\n        server-name: other.test\n        certificate-sha256: '{pin}'\n  final: d"
        )
    };
    let good = dns(&config("tls", addr, &pin));
    assert_eq!(resolve_a(&good, "a.test").await, ip("1.2.3.4"));
    assert_eq!(queries.lock().unwrap().len(), 1);
    let (_, _, acceptor) = issue_leaf(&["dns.test"], &[b"dot"]);
    let (addr, _, queries) = dot(acceptor).await;
    let bad = dns(&config("tls", addr, &pin));
    assert!(resolve_a(&bad, "a.test").await.is_empty());
    assert!(queries.lock().unwrap().is_empty(), "指纹对不上时不能发查询");

    let (_, leaf, acceptor) = issue_leaf(&["dns.test"], &[b"http/1.1"]);
    let (addr, _, requests) = doh(acceptor, None, false).await;
    let digest = boring::hash::hash(boring::hash::MessageDigest::sha256(), &leaf).unwrap();
    let pin: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let good = dns(&config("https", addr, &pin));
    assert_eq!(resolve_a(&good, "a.test").await, ip("1.2.3.4"));
    let (_, _, acceptor) = issue_leaf(&["dns.test"], &[b"http/1.1"]);
    let (addr, _, requests_bad) = doh(acceptor, None, false).await;
    let bad = dns(&config("https", addr, &pin));
    assert!(resolve_a(&bad, "a.test").await.is_empty());
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert!(
        requests_bad.lock().unwrap().is_empty(),
        "指纹对不上时不能发查询"
    );
}

/// DoH 服务端看到的一个请求。
#[derive(Debug, Clone)]
struct Request {
    head: String,
    body: Vec<u8>,
}

/// DoH 服务端（手写的 HTTP/1.1）。`age`：应答带的 Age 头。`close_after_reply`：每个应答后不说一声就关连接
/// （像服务器关掉空闲连接），下一个查询拿到的旧连接是断的。
async fn doh(
    acceptor: tokio_rustls::TlsAcceptor,
    age: Option<u32>,
    close_after_reply: bool,
) -> (SocketAddr, Arc<AtomicUsize>, Arc<Mutex<Vec<Request>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let (connections2, requests2) = (connections.clone(), requests.clone());
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            connections2.fetch_add(1, Ordering::SeqCst);
            let (acceptor, requests) = (acceptor.clone(), requests2.clone());
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = Vec::new();
                loop {
                    let head_end = loop {
                        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break p + 4;
                        }
                        let mut chunk = [0u8; 1024];
                        match s.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    };
                    let head = String::from_utf8(buf[..head_end].to_vec()).unwrap();
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.strip_prefix("Content-Length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    while buf.len() < head_end + len {
                        let mut chunk = [0u8; 1024];
                        let n = s.read(&mut chunk).await.unwrap();
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let body = buf[head_end..head_end + len].to_vec();
                    buf.drain(..head_end + len);
                    let reply = answer(&body, false);
                    requests.lock().unwrap().push(Request { head, body });
                    let age = age.map(|a| format!("Age: {a}\r\n")).unwrap_or_default();
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n{age}Content-Length: {}\r\n\r\n",
                        reply.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(&reply);
                    s.write_all(&out).await.unwrap();
                    s.flush().await.unwrap();
                    if close_after_reply {
                        let _ = s.shutdown().await;
                        return;
                    }
                }
            });
        }
    });
    (addr, connections, requests)
}

fn doh_config(addr: SocketAddr, path: &str, ca: &str) -> String {
    let ca = format!("{ca:?}");
    format!(
        "dns:\n  servers:\n    - tag: d\n      address: 'https://{addr}{path}'\n      tls:\n        server-name: dns.test\n        trusted-certificate: {ca}\n  final: d"
    )
}

#[tokio::test]
async fn doh_request_and_reuse() {
    let (ca, acceptor) = issue(&["dns.test"], &[b"h2", b"http/1.1"]);
    let (addr, connections, requests) = doh(acceptor, None, false).await;
    let dns = dns(&doh_config(addr, "/q?x=1", &ca));
    assert_eq!(resolve_a(&dns, "a.test").await, ip("1.2.3.4"));
    let request = client_query(0x5151, "b.test");
    let response = dns.exchange(&request, "in", Via::Udp).await.unwrap();
    assert_eq!(&response[..2], &[0x51, 0x51], "换回客户端的 ID");
    assert_eq!(connections.load(Ordering::SeqCst), 1, "复用连接");

    let requests = requests.lock().unwrap().clone();
    let first = &requests[0];
    assert!(
        first.head.starts_with("POST /q?x=1 HTTP/1.1\r\n"),
        "{}",
        first.head
    );
    assert!(
        first
            .head
            .contains(&format!("\r\nHost: dns.test:{}\r\n", addr.port()))
    );
    assert!(
        first
            .head
            .contains("\r\nContent-Type: application/dns-message\r\n")
    );
    assert!(
        first
            .head
            .contains("\r\nAccept: application/dns-message\r\n")
    );
    assert_eq!(&first.body[..2], &[0, 0], "DoH 的 ID 是 0");
    assert_eq!(first.body.len() % 128, 0, "内核的查询带 padding");
    assert_eq!(&requests[1].body[..2], &[0, 0]);
    assert_eq!(
        requests[1].body.len(),
        request.len(),
        "客户端的查询原样转发"
    );
}

/// Age：TTL 减去它。
#[tokio::test]
async fn doh_age() {
    let (ca, acceptor) = issue(&["dns.test"], &[]);
    let (addr, _, _) = doh(acceptor, Some(45), false).await;
    let dns = dns(&doh_config(addr, "", &ca));
    let request = client_query(1, "a.test");
    let response = dns.exchange(&request, "in", Via::Tcp).await.unwrap();
    let end = question_end(&request);
    // 回答记录：指针 2 + 类型 2 + 类别 2，然后是 TTL
    assert_eq!(&response[end + 6..end + 10], &15u32.to_be_bytes());
}

/// 服务器关掉了空闲连接：从池里拿到的旧连接是断的，换新连接再试一次，查询照样成功。
#[tokio::test]
async fn doh_stale_connection_retried() {
    let (ca, acceptor) = issue(&["dns.test"], &[]);
    let (addr, connections, _) = doh(acceptor, None, true).await;
    let dns = dns(&doh_config(addr, "", &ca));
    assert_eq!(resolve_a(&dns, "a.test").await, ip("1.2.3.4"));
    // 等服务器的关闭到达
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[test]
fn config_errors() {
    let err = |server: &str| {
        let text = format!(
            "dns: {{ servers: [{server}], final: d }}\ninbounds: []\noutbounds: []\nroute: {{ final: x }}"
        );
        let config = Config::parse(&text).unwrap();
        match Dns::new(&config.dns, &config.limits, &Dialer::default()) {
            Ok(_) => panic!("{server} 应该报错"),
            Err(e) => format!("{e:#}"),
        }
    };
    assert!(
        err("{ tag: d, address: 'udp://1.1.1.1', tls: { server-name: a.test } }")
            .contains("只有 tls://")
    );
    assert!(
        err("{ tag: d, address: 'tls://1.1.1.1', tls: { server-name: 'a b' } }").contains("tls")
    );
    assert!(
        err("{ tag: d, address: 'quic://1.1.1.1' }").contains("udp://、tcp://、tls://、https://")
    );
    assert!(
        err("{ tag: d, address: 'udp://1.1.1.1', client-subnet: x }").contains("client-subnet")
    );
    assert!(
        err("{ tag: d, type: fake-ip, inet4-range: 10.0.0.0/8, client-subnet: 1.2.3.0/24 }")
            .contains("client-subnet")
    );
}

/// TCP 假上游，第 `n` 条连接（从 0 开始）上的每个查询用 `respond(n, 查询)` 回答：Some 是原样写回的字节
/// （含长度前缀），None 是不回答、一直挂着。返回地址和连接数。
async fn scripted(respond: fn(usize, &[u8]) -> Option<Vec<u8>>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let n = count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                while let Ok(q) = stream::read_frame(&mut s).await {
                    match respond(n, &q) {
                        Some(bytes) => s.write_all(&bytes).await.unwrap(),
                        None => std::future::pending::<()>().await,
                    }
                }
            });
        }
    });
    (addr, connections)
}

fn framed(message: &[u8]) -> Vec<u8> {
    let mut out = (message.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(message);
    out
}

/// 应答的 ID、问题都对，但记录读不下去（A 记录 3 字节）：这条连接不再用，下一个查询另开一条。
#[tokio::test]
async fn malformed_answer_drops_connection() {
    let (addr, connections) = scripted(|n, q| {
        let mut a = answer(q, false);
        if n == 0 {
            let end = question_end(q);
            a[end + 11] = 3;
            a.truncate(end + 15);
        }
        Some(framed(&a))
    })
    .await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}"
    ));
    assert!(resolve_a(&dns, "a.test").await.is_empty());
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

/// TCP 假上游：A 马上回答 1.2.3.4；AAAA 过 `aaaa_delay` 才回答 ::1（TTL 都是 60）。返回地址、
/// 收到的查询的类型、连接数。
async fn slow_aaaa(aaaa_delay: Duration) -> (SocketAddr, Arc<Mutex<Vec<u16>>>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let qtypes = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (seen, count) = (qtypes.clone(), connections.clone());
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let seen = seen.clone();
            tokio::spawn(async move {
                while let Ok(q) = stream::read_frame(&mut s).await {
                    seen.lock().unwrap().push(qtype(&q));
                    let mut a = answer(&q, false);
                    if qtype(&q) == 28 {
                        tokio::time::sleep(aaaa_delay).await;
                        a.truncate(question_end(&q));
                        a[7] = 1;
                        a.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                        a.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
                    }
                    if stream::write_frame(&mut s, &a).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, qtypes, connections)
}

/// 拨号用不到晚到的那一族、把 `Late` 丢掉时，查询照样查完：结果进缓存，连接还回池里。
/// 不然它跟着最后一个等待者一起被取消，AAAA 永远进不了缓存，之后每次拨号都要再等它 50ms、再拆一条连接。
#[tokio::test]
async fn abandoned_late_family_finishes() {
    let (addr, qtypes, connections) = slow_aaaa(Duration::from_millis(300)).await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}"
    ));
    let server = dns.server("d").unwrap();
    let (resolved, late) = dns.lookup(&server, "a.test").await.unwrap();
    assert_eq!(resolved.ips, ip("1.2.3.4"));
    assert!(late.is_some(), "AAAA 还没回来");
    drop(late);
    tokio::time::sleep(Duration::from_millis(600)).await;

    let (resolved, late) = dns.lookup(&server, "a.test").await.unwrap();
    assert!(late.is_none(), "两种都在缓存里");
    assert_eq!(resolved.ips, [ip("1.2.3.4"), ip("::1")].concat());
    assert_eq!(*qtypes.lock().unwrap(), [1, 28], "AAAA 只问了一次");
    // 两条连接都还回了池里
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert_eq!(resolve_a(&dns, "c.test").await, ip("1.2.3.4"));
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

/// 等待的人在收到半个应答时走了，这期间没有别的查询排队：查询照样收完，结果进缓存，连接还回池里，
/// 下一个查询接着用它；它占着的全局名额（`dns-inflight: 1`）也在查完时还回去。
#[tokio::test]
async fn waiter_leaves_mid_answer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                // 每个应答先发一半，过 300ms 再发另一半
                while let Ok(q) = stream::read_frame(&mut s).await {
                    let a = framed(&answer(&q, false));
                    let (head, tail) = a.split_at(a.len() / 2);
                    s.write_all(head).await.unwrap();
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    s.write_all(tail).await.unwrap();
                }
            });
        }
    });
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}\nlimits: {{ dns-inflight: 1 }}"
    ));
    let left = tokio::time::timeout(Duration::from_millis(100), resolve_a(&dns, "a.test")).await;
    assert!(left.is_err());
    tokio::time::sleep(Duration::from_millis(400)).await;
    let started = std::time::Instant::now();
    assert_eq!(resolve_a(&dns, "a.test").await, ip("1.2.3.4"));
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "查完写进了缓存"
    );
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert_eq!(connections.load(Ordering::SeqCst), 1, "连接还回了池里");
}

/// 客户端的查询（不起推动任务）在收到半个应答时被取消：连接随之关掉，名额还回去，下一个查询另开连接照常回答。
#[tokio::test]
async fn client_cancel_mid_answer() {
    let (addr, connections) = scripted(|n, q| {
        let a = framed(&answer(q, false));
        // 第一条连接只发一半，然后挂着
        Some(if n == 0 { a[..a.len() / 2].to_vec() } else { a })
    })
    .await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}\nlimits: {{ dns-inflight: 1 }}"
    ));
    let cancelled = tokio::time::timeout(
        Duration::from_millis(200),
        dns.exchange(&client_query(1, "a.test"), "in", Via::Tcp),
    )
    .await;
    assert!(cancelled.is_err());
    let started = std::time::Instant::now();
    let response = dns
        .exchange(&client_query(2, "b.test"), "in", Via::Tcp)
        .await
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(1), "名额还回去了");
    assert_eq!(&response[response.len() - 4..], &[1, 2, 3, 4]);
    assert_eq!(connections.load(Ordering::SeqCst), 2, "半截的连接没有再用");
}

/// UDP 假上游：每个查询用 `respond(查询)` 回答，None 是不回答。
async fn scripted_udp(respond: fn(&[u8]) -> Option<Vec<u8>>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            if let Some(reply) = respond(&buf[..n]) {
                socket.send_to(&reply, from).await.unwrap();
            }
        }
    });
    addr
}

/// 依次解析 `names`，拨号用不到的 `Late` 都丢掉。每个都要很快查到 A：不能因为前面没人等了的 AAAA 多等。
async fn lookups_drop_late(dns: &Dns, names: &[&str]) {
    let server = dns.server("d").unwrap();
    for name in names {
        let started = std::time::Instant::now();
        let (resolved, late) = dns.lookup(&server, name).await.unwrap();
        assert_eq!(resolved.ips, ip("1.2.3.4"));
        assert!(late.is_some(), "上游不回答 AAAA");
        drop(late);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{name} 等了没人等的查询: {:?}",
            started.elapsed()
        );
    }
}

/// 等待的人都走了的查询（拨号丢掉的 `Late`）只用空着的名额：上游一直不回答 AAAA、`dns-inflight: 2` 时，
/// 新域名的查询一排队，没人等的 AAAA 就让开，不用等它们问到超时（约 4 秒）。
#[tokio::test]
async fn abandoned_query_yields_inflight() {
    let addr = scripted_udp(|q| (qtype(q) == 1).then(|| answer(q, false))).await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{addr}' }}], final: d }}\nlimits: {{ dns-inflight: 2 }}"
    ));
    lookups_drop_late(&dns, &["a.test", "b.test", "c.test"]).await;
}

/// 同上，流式上游的连接名额（每台 4 个）：没人等的 AAAA 占着全部连接名额时，新的查询一排队它们就让开。
#[tokio::test]
async fn abandoned_query_yields_connection_slot() {
    let (addr, _) = scripted(|_, q| (qtype(q) == 1).then(|| framed(&answer(q, false)))).await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}"
    ));
    lookups_drop_late(&dns, &["a.test", "b.test", "c.test", "d.test", "e.test"]).await;
}

/// 等待的人在收到半个应答时走了，接着有别的查询要排队（`dns-inflight: 1`）：没人等的查询马上让开，
/// 读了一半的连接随它关掉、不再用；下一个查询另开一条连接照常回答，不用等它到总时限。
#[tokio::test]
async fn abandoned_mid_answer_yields() {
    let (addr, connections) = scripted(|n, q| {
        let a = framed(&answer(q, false));
        Some(if n == 0 { a[..a.len() / 2].to_vec() } else { a })
    })
    .await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}\nlimits: {{ dns-inflight: 1 }}"
    ));
    let left = tokio::time::timeout(Duration::from_millis(200), resolve_a(&dns, "a.test")).await;
    assert!(left.is_err());
    let started = std::time::Instant::now();
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "等了没人等的查询: {:?}",
        started.elapsed()
    );
    assert_eq!(
        connections.load(Ordering::SeqCst),
        2,
        "读了一半的连接没有再用"
    );
}

/// A 查询的应答：问的名字有两个指向不同名字的 CNAME（RFC 2181 10.1 不允许）。报文本身完全正确。
fn conflicting_cname(query: &[u8]) -> Vec<u8> {
    let end = question_end(query);
    let mut a = query[..end].to_vec();
    a[2] |= 0x80;
    a[3] = 0x80;
    a[7] = 2;
    for target in [b"\x01x\x00", b"\x01y\x00"] {
        a.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 3]);
        a.extend_from_slice(target);
    }
    a
}

/// 格式正确、只是不合 CNAME 规则的应答是服务器的回答，不是坏包：UDP 上马上失败，不丢掉它接着等到超时；
/// 连接上的照样还回池里，不会每查一个这样的名字就拆一条连接。
#[tokio::test]
async fn cname_rule_violation_is_an_answer() {
    let addr = scripted_udp(|q| Some(conflicting_cname(q))).await;
    let udp = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{addr}' }}], final: d }}"
    ));
    let started = std::time::Instant::now();
    assert!(resolve_a(&udp, "a.test").await.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "当成坏包等到了超时: {:?}",
        started.elapsed()
    );

    let (addr, connections) = scripted(|_, q| Some(framed(&conflicting_cname(q)))).await;
    let tcp = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}"
    ));
    for name in ["a.test", "b.test", "c.test"] {
        assert!(resolve_a(&tcp, name).await.is_empty());
    }
    assert_eq!(connections.load(Ordering::SeqCst), 1, "连接还回了池里");
}

/// 换网：旧网上没回答的查询马上放弃，让出全局名额（`dns-inflight: 1`），新网上的查询不用等它超时。
#[tokio::test]
async fn network_change_releases_inflight() {
    let (addr, connections) = scripted(|n, q| (n > 0).then(|| framed(&answer(q, false)))).await;
    let dns = Arc::new(dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}\nlimits: {{ dns-inflight: 1 }}"
    )));
    let old = tokio::spawn({
        let dns = dns.clone();
        async move { resolve_a(&dns, "a.test").await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    dns.network_changed();
    let started = std::time::Instant::now();
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert!(old.await.unwrap().is_empty());
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

/// 客户端的查询：应答的头和问题都对、但记录的长度超出报文，不能交给客户端，连接也不再用。
#[tokio::test]
async fn malformed_forwarded_answer() {
    let (addr, connections) = scripted(|n, q| {
        let mut a = answer(q, false);
        if n == 0 {
            let end = question_end(q);
            a[end + 11] = 9;
        }
        Some(framed(&a))
    })
    .await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}' }}], final: d }}"
    ));
    let request = client_query(3, "a.test");
    assert!(dns.exchange(&request, "in", Via::Tcp).await.is_err());
    assert!(dns.exchange(&request, "in", Via::Tcp).await.is_ok());
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

/// 签过名的查询（SIG(0) 连头部一起签）：ID 不换，也不加 ECS。
#[tokio::test]
async fn signed_query_untouched() {
    let up = plain().await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{}', client-subnet: 1.2.3.0/24 }}], final: d }}",
        up.addr
    ));
    let mut request = client_query(0x7777, "a.test");
    request[11] = 1;
    request.extend_from_slice(&[0, 0, 24, 0, 255, 0, 0, 0, 0, 0, 0]);
    dns.exchange(&request, "in", Via::Tcp).await.unwrap();
    assert_eq!(up.tcp_queries.lock().unwrap()[0], request);
}

/// 加了 ECS 的查询收到截断的应答：UDP 客户端照样拿到本地的 TC，不会等到超时。
#[tokio::test]
async fn truncated_with_client_subnet() {
    let up = plain().await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{}', client-subnet: 1.2.3.0/24 }}], final: d }}",
        up.addr
    ));
    let request = client_query(5, "a.test");
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        dns.exchange(&request, "in", Via::Udp),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(message::truncated_flag(&response));
    assert_eq!(&response[10..12], &[0, 0], "客户端没带 OPT，TC 应答也没有");
}

/// 截断后用 TCP 重查的时候换了网：放弃，让出全局名额（`dns-inflight: 1`），新网上的查询不用等它超时。
#[tokio::test]
async fn network_change_cancels_tcp_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = UdpSocket::bind(addr).await.unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            socket
                .send_to(&answer(&buf[..n], true), from)
                .await
                .unwrap();
        }
    });
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let first = count.fetch_add(1, Ordering::SeqCst) == 0;
            tokio::spawn(async move {
                while let Ok(q) = stream::read_frame(&mut s).await {
                    if first {
                        std::future::pending::<()>().await;
                    }
                    stream::write_frame(&mut s, &answer(&q, false))
                        .await
                        .unwrap();
                }
            });
        }
    });
    let dns = Arc::new(dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{addr}' }}], final: d }}\nlimits: {{ dns-inflight: 1 }}"
    )));
    let old = tokio::spawn({
        let dns = dns.clone();
        async move { resolve_a(&dns, "a.test").await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    dns.network_changed();
    let started = std::time::Instant::now();
    assert_eq!(resolve_a(&dns, "b.test").await, ip("1.2.3.4"));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    assert!(old.await.unwrap().is_empty());
}

/// 加过 ECS 的查询收到截断的应答、上游还回显了 ECS：TCP 来的客户端也拿到本地重建的 TC，看不到配置的子网。
#[tokio::test]
async fn truncated_echo_not_leaked_over_tcp() {
    let (addr, _) = scripted(|_, q| {
        let mut a = answer(q, false);
        a[2] |= 0x02;
        Some(framed(&a))
    })
    .await;
    let dns = dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'tcp://{addr}', client-subnet: 1.2.3.0/24 }}], final: d }}"
    ));
    let request = client_query(9, "a.test");
    let response = dns.exchange(&request, "in", Via::Tcp).await.unwrap();
    assert!(message::truncated_flag(&response));
    assert_eq!(&response[6..12], &[0, 0, 0, 0, 0, 0], "只有问题");
    assert_eq!(response.len(), request.len());
}

/// 最小的 socks5 服务端（只有 CONNECT、不认证）：记下每个 CONNECT 的目标，转发到 `forward`（不管目标是什么）。
/// `stall` 时握手到一半就不动了（模拟卡在代理握手）。
async fn socks5(forward: SocketAddr, stall: bool) -> (SocketAddr, Arc<Mutex<Vec<SocketAddr>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let targets = Arc::new(Mutex::new(Vec::new()));
    let seen = targets.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 3];
                s.read_exact(&mut head).await.unwrap();
                if stall {
                    std::future::pending::<()>().await;
                }
                s.write_all(&[5, 0]).await.unwrap();
                let mut req = [0u8; 4];
                s.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[..2], &[5, 1], "只支持 CONNECT");
                let target = match req[3] {
                    1 => {
                        let mut a = [0u8; 6];
                        s.read_exact(&mut a).await.unwrap();
                        SocketAddr::from((
                            [a[0], a[1], a[2], a[3]],
                            u16::from_be_bytes([a[4], a[5]]),
                        ))
                    }
                    t => panic!("目标类型 {t}"),
                };
                seen.lock().unwrap().push(target);
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let mut up = tokio::net::TcpStream::connect(forward).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    (addr, targets)
}

/// 整个实例（DNS + 出站），经过 detour 时要用 `Tunnel` 建（绑定 detour、预算）。
fn tunnel(dns: &str, outbounds: &str) -> Arc<crate::tunnel::Tunnel> {
    let text = format!(
        "{dns}\ninbounds: []\noutbounds: [{{ tag: direct, type: direct }}, {outbounds}]\nroute: {{ final: direct }}"
    );
    let config = Config::parse(&text).unwrap();
    Arc::new(crate::build::build(&config, &Dialer::default()).unwrap())
}

/// DoT 经过 socks 节点：节点收到的 CONNECT 目标是 DNS 上游的 IP:端口；TLS 是 DNS 服务器自己的（内层的 SNI 是
/// DNS 的 server-name，按 DNS 的 CA 验证），连接按节点复用。
#[tokio::test]
async fn dot_via_socks() {
    let (ca, acceptor) = issue(&["dns.test"], &[b"dot"]);
    let (dot_addr, seen, _) = dot(acceptor).await;
    let (proxy, targets) = socks5(dot_addr, false).await;
    let ca = format!("{ca:?}");
    let t = tunnel(
        &format!(
            "dns:\n  servers:\n    - tag: d\n      address: 'tls://192.0.2.53'\n      detour: a\n      tls:\n        server-name: dns.test\n        trusted-certificate: {ca}\n  final: d"
        ),
        &format!("{{ tag: a, type: socks, server: '{proxy}' }}"),
    );
    let dns = t.dns();
    assert_eq!(resolve_a(dns, "a.test").await, ip("1.2.3.4"));
    assert_eq!(resolve_a(dns, "b.test").await, ip("1.2.3.4"));
    assert_eq!(
        *targets.lock().unwrap(),
        ["192.0.2.53:853".parse().unwrap()],
        "复用连接"
    );
    assert_eq!(seen.lock().unwrap()[0].sni.as_deref(), Some("dns.test"));
}

/// 换网时还卡在代理握手的交换马上结束（让出名额），不等到 5 秒的总时限。
#[tokio::test]
async fn network_change_cancels_proxy_dial() {
    let (proxy, _) = socks5("127.0.0.1:9".parse().unwrap(), true).await;
    let t = tunnel(
        "dns: { servers: [{ tag: d, address: 'tcp://192.0.2.53', detour: a }], final: d }",
        &format!("{{ tag: a, type: socks, server: '{proxy}' }}"),
    );
    let old = tokio::spawn({
        let t = t.clone();
        async move { resolve_a(t.dns(), "a.test").await }
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let started = std::time::Instant::now();
    t.dns().network_changed();
    assert!(old.await.unwrap().is_empty());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "旧的交换没有及时结束"
    );
}
