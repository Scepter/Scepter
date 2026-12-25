use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use super::connections::Reason;
use super::tcp::*;
use super::*;
use crate::mode::Mode;
use crate::route::RejectMethod;
use crate::session::Network;
use crate::session::{Address, Metadata};

/// reset 关掉正在转发的连接，之后的连接不受之前的 reset 影响。
#[tokio::test]
async fn reset_closes_connections() {
    let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
    let config = crate::config::Config::parse(text).unwrap();
    let tunnel = Arc::new(crate::build::build(&config, &Default::default()).unwrap());
    let serve = |tunnel: Arc<Tunnel>| {
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
        let (mut client, client_end) = tokio::io::duplex(64);
        let (remote, remote_end) = tokio::io::duplex(64);
        tokio::spawn(async move {
            // 两头都开着、不发东西，连接自己不会结束
            let _ends = (client_end, remote_end);
            let connected = Connected {
                peer: Peer::Remote(Box::new(remote)),
                conn: tunnel.shared.open_record(&meta),
            };
            tunnel.serve(&mut meta, connected, &mut client).await
        })
    };
    let first = serve(tunnel.clone());
    tokio::task::yield_now().await;
    tunnel.reset();
    let e = first.await.unwrap().unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);

    let second = serve(tunnel.clone());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!second.is_finished(), "之前的 reset 不算");
    second.abort();
}

/// 登记之后、开始转发之前（拨号期间）换了网：一开始转发就以 network-changed 结束，不会漏掉。
#[tokio::test]
async fn reset_before_serve_closes() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(dns, "[]");
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
    let (mut client, _client_end) = tokio::io::duplex(64);
    let (remote, _remote_end) = tokio::io::duplex(64);
    let connected = Connected {
        peer: Peer::Remote(Box::new(remote)),
        conn: tunnel.shared.open_record(&meta),
    };
    tunnel.reset();
    let served = tokio::time::timeout(
        Duration::from_secs(5),
        tunnel.serve(&mut meta, connected, &mut client),
    )
    .await
    .expect("登记之后的换网漏掉了");
    let e = served.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
    assert!(needs_reset(&e), "客户端不能把没收完的当成完整的");
    let page = tunnel.shared.connections().read(0, 16, false);
    assert_eq!(
        page.connections.last().unwrap().reason,
        Some(Reason::NetworkChanged)
    );
}

/// 远端关了写方向、本地客户端不关也不写：半关闭空闲到点后结束，名额还回来，记成 idle（不算出错）。
#[tokio::test(start_paused = true)]
async fn half_closed_connection_ends_idle() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(dns, "[]");
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
    let (mut client, mut user) = tokio::io::duplex(64);
    let (remote, mut far) = tokio::io::duplex(64);
    let connected = Connected {
        peer: Peer::Remote(Box::new(remote)),
        conn: tunnel.shared.open_record(&meta),
    };
    let serving = {
        let tunnel = tunnel.clone();
        tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
    };
    far.shutdown().await.unwrap();
    let mut got = Vec::new();
    user.read_to_end(&mut got).await.unwrap();
    serving.await.unwrap().unwrap();
    let page = tunnel.shared.connections().read(0, 16, false);
    let info = page.connections.last().unwrap();
    assert_eq!(
        (info.reason, info.error.as_deref()),
        (Some(Reason::Idle), None)
    );
}

/// 反过来：客户端发完请求关了写方向、远端一直不回。到点同样记成 idle，但客户端还在等回复：serve 返回
/// 要入站发 RST 的错误（needs_reset），客户端不会把空的回复当成完整的。
#[tokio::test(start_paused = true)]
async fn half_closed_cut_resets_waiting_client() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(dns, "[]");
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
    let (mut client, mut user) = tokio::io::duplex(64);
    let (remote, mut far) = tokio::io::duplex(64);
    let connected = Connected {
        peer: Peer::Remote(Box::new(remote)),
        conn: tunnel.shared.open_record(&meta),
    };
    let serving = {
        let tunnel = tunnel.clone();
        tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
    };
    user.write_all(b"req").await.unwrap();
    user.shutdown().await.unwrap();
    let mut got = Vec::new();
    far.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"req");
    let e = serving.await.unwrap().unwrap_err();
    assert!(needs_reset(&e), "{e}");
    let page = tunnel.shared.connections().read(0, 16, false);
    let info = page.connections.last().unwrap();
    assert_eq!(
        (info.reason, info.error.as_deref()),
        (Some(Reason::Idle), None)
    );
}

/// 换网时发给客户端的方向已经完成（客户端收到了 EOF）：记成换网，但不用 RST，回复是完整的。
#[tokio::test]
async fn reset_after_reply_is_done() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(dns, "[]");
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new("in".into(), Network::Tcp, addr, Address::Ip(addr));
    let (mut client, mut user) = tokio::io::duplex(64);
    let (remote, mut far) = tokio::io::duplex(64);
    let connected = Connected {
        peer: Peer::Remote(Box::new(remote)),
        conn: tunnel.shared.open_record(&meta),
    };
    let serving = {
        let tunnel = tunnel.clone();
        tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
    };
    far.write_all(b"done").await.unwrap();
    far.shutdown().await.unwrap();
    let mut got = Vec::new();
    user.read_to_end(&mut got).await.unwrap();
    assert_eq!(got, b"done");
    tunnel.reset();
    let e = serving.await.unwrap().unwrap_err();
    assert!(!needs_reset(&e), "{e}");
    let page = tunnel.shared.connections().read(0, 16, false);
    let info = page.connections.last().unwrap();
    assert_eq!(info.reason, Some(Reason::NetworkChanged));
}

/// 一读就报这个错。
struct FailingRead(Option<io::Error>);

impl tokio::io::AsyncRead for FailingRead {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Err(self.0.take().expect("只读一次")))
    }
}

/// 转发到一半出错，客户端要看到 RST；TLS 对端没发 close_notify 就关了的照旧正常关。
#[test]
fn cut_needs_reset() {
    use crate::transport::tls::NoCloseNotify;
    let run = |e: io::Error| {
        let (_client, mut a) = tokio::io::duplex(64);
        let mut b = tokio::io::join(FailingRead(Some(e)), tokio::io::sink());
        let mut relay = std::pin::pin!(relay::copy_bidirectional(
            &mut a,
            &mut b,
            relay::START,
            std::future::pending()
        ));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match relay.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(result) => result.unwrap_err(),
            std::task::Poll::Pending => panic!("应该出错"),
        }
    };
    assert!(needs_reset(&run(io::ErrorKind::ConnectionReset.into())));
    // 别的层报的截断（gRPC 没有收尾、ws 没有关闭帧……）
    assert!(needs_reset(&run(io::ErrorKind::UnexpectedEof.into())));
    let e = io::Error::new(io::ErrorKind::UnexpectedEof, NoCloseNotify);
    assert!(!needs_reset(&run(e)));
}

/// 假上游：A 回答 `v4`，AAAA 回答 `v6`（None 是没有记录），记下问过的记录类型。
async fn recording_dns(
    v4: Option<[u8; 4]>,
    v6: Option<std::net::Ipv6Addr>,
) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<u16>>>) {
    recording_dns_with(v4, v6, Duration::ZERO, false).await
}

/// 同 [`recording_dns`]，A 的应答晚 `a_delay` 才发；`aaaa_fails` 时 AAAA 回答 SERVFAIL。
async fn recording_dns_with(
    v4: Option<[u8; 4]>,
    v6: Option<std::net::Ipv6Addr>,
    a_delay: Duration,
    aaaa_fails: bool,
) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<u16>>>) {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = asked.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let query = buf[..n].to_vec();
            let query = &query[..];
            let qtype = u16::from_be_bytes([query[n - 4], query[n - 3]]);
            record.lock().unwrap().push(qtype);
            let mut answer = query.to_vec();
            answer[2] |= 0x80;
            if qtype == 28 && aaaa_fails {
                answer[3] = (answer[3] & 0xf0) | 2;
            }
            let rdata: Option<Vec<u8>> = match qtype {
                1 => v4.map(|ip| ip.to_vec()),
                28 => v6.map(|ip| ip.octets().to_vec()),
                _ => None,
            };
            if let Some(rdata) = rdata {
                answer[7] = 1;
                answer.extend_from_slice(&[0xc0, 0x0c]);
                answer.extend_from_slice(&qtype.to_be_bytes());
                answer.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
                answer.extend_from_slice(&rdata);
            }
            let (socket, delay) = (
                socket.clone(),
                if qtype == 1 { a_delay } else { Duration::ZERO },
            );
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                socket.send_to(&answer, from).await.unwrap();
            });
        }
    });
    (addr, asked)
}

fn tunnel_with(dns: std::net::SocketAddr, rules: &str) -> Arc<Tunnel> {
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: []
outbounds: [{{ tag: a, type: direct }}, {{ tag: b, type: direct }}, {{ tag: c, type: direct }}]
route:
  rules: {rules}
  final: c"
    );
    let config = crate::config::Config::parse(&text).unwrap();
    Arc::new(crate::build::build(&config, &Default::default()).unwrap())
}

/// `host` 和入站收到的一样经过 [`Address::from_host`]（规范化大小写、末尾的点）。
async fn route_to(tunnel: &Tunnel, host: &str) -> (String, Metadata) {
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new(
        "in".into(),
        Network::Tcp,
        addr,
        Address::from_host(host, 443),
    );
    let conn = tunnel
        .shared
        .connections()
        .open(&meta, Arc::new(Notify::new()));
    let Ok(Target::Forward(picked)) = tunnel.route(&mut meta, conn.handle()).await else {
        panic!("应该转发")
    };
    (picked.node.tag.to_string(), meta)
}

/// 四个域名字段：之间是"或"；只看域名的规则不解析；域名条件没过时，同一条规则的 ip-cidr 也不会去解析。
#[tokio::test]
async fn route_domain_fields() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
    let tunnel = tunnel_with(
        dns,
        r"[{ match: { domain-keyword: cdn, ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: a } },
               { match: { domain-wildcard: '*.w.test' }, action: { type: route, outbound: b } },
               { match: { domain: exact.test, domain-regex: '^r[0-9]+\.test$' }, action: { type: route, outbound: a } },
               { match: { domain-keyword: kw }, action: { type: route, outbound: b } }]",
    );
    for (domain, outbound) in [
        ("x.y.w.test", "b"),
        ("X.Y.W.Test.", "b"),
        ("KW.example.", "b"),
        ("Exact.Test.", "a"),
        ("10.9.9.9", "c"),
        ("w.test", "c"),
        ("R12.test", "a"),
        ("r12.test.cn", "c"),
        ("exact.test", "a"),
        ("other.test", "c"),
    ] {
        assert_eq!(route_to(&tunnel, domain).await.0, outbound, "{domain}");
    }
    assert!(asked.lock().unwrap().is_empty(), "只看域名，没有解析");
    let (outbound, meta) = route_to(&tunnel, "mycdn.test").await;
    assert_eq!(outbound, "a", "关键字命中后才为 ip-cidr 解析");
    assert_eq!(*asked.lock().unwrap(), vec![1]);
    assert!(meta.resolved.is_some());

    // 目标是 IP、没有反查到的域名时，域名条件不命中：连 `*` 也不命中（不能把 IP 的文字交给域名匹配）
    let any = tunnel_with(
        dns,
        "[{ match: { domain-wildcard: '*' }, action: { type: route, outbound: b } }]",
    );
    assert_eq!(route_to(&any, "10.9.9.9").await.0, "c");
    assert_eq!(route_to(&any, "a.test").await.0, "b");
}

/// 规则里只有 IPv4 网段：路由只查 A，AAAA 留给拨号补查（Resolved::missing）。
#[tokio::test]
async fn route_queries_only_needed_family() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: a } }]",
    );
    let (outbound, meta) = route_to(&tunnel, "x.test").await;
    assert_eq!(outbound, "a");
    assert_eq!(*asked.lock().unwrap(), vec![1], "只问了 A");
    let resolved = meta.resolved.unwrap();
    assert_eq!(resolved.missing, Some(crate::dns::RecordType::Aaaa));
}

/// 一条规则里两种网段都有：A、AAAA 同时查，两个都等。
#[tokio::test]
async fn route_queries_both_families_in_one_rule() {
    let (dns, asked) = recording_dns(Some([1, 1, 1, 1]), Some("fd00::1".parse().unwrap())).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { ip-cidr: [10.0.0.0/8, 'fd00::/8'] }, action: { type: route, outbound: a } }]",
    );
    let (outbound, meta) = route_to(&tunnel, "y.test").await;
    assert_eq!(outbound, "a", "AAAA 的地址命中");
    let mut asked = asked.lock().unwrap().clone();
    asked.sort();
    assert_eq!(asked, vec![1, 28]);
    let resolved = meta.resolved.unwrap();
    assert_eq!(resolved.missing, None);
    assert_eq!(
        resolved.ips[0],
        "1.1.1.1".parse::<std::net::IpAddr>().unwrap(),
        "A 的在前"
    );
}

/// 前面的规则只有 IPv6 网段、没命中，后面的规则要 IPv4：这时才补查 A，和先查到的合在一起。
#[tokio::test]
async fn route_adds_family_for_later_rule() {
    let (dns, asked) =
        recording_dns(Some([10, 1, 2, 3]), Some("2001:db8::1".parse().unwrap())).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { ip-cidr: 'fd00::/8' }, action: { type: route, outbound: a } }, { match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: b } }]",
    );
    let (outbound, meta) = route_to(&tunnel, "w.test").await;
    assert_eq!(outbound, "b");
    assert_eq!(*asked.lock().unwrap(), vec![28, 1], "先 AAAA，再补 A");
    let resolved = meta.resolved.unwrap();
    assert_eq!(resolved.missing, None);
    let ips: Vec<std::net::IpAddr> =
        vec!["10.1.2.3".parse().unwrap(), "2001:db8::1".parse().unwrap()];
    assert_eq!(resolved.ips, ips, "合在一起，A 的在前");
}

/// 规则集：`ips` 只有 IPv4 网段，`names` 只有域名，`both` 两种 IPv6 网段加域名。
const SETS: &str = r#"rule-sets:
  - { tag: ips, inline: { ip-cidr: 10.0.0.0/8 } }
  - { tag: names, inline: { domain: +.n.test, domain-wildcard: 'w?.test' } }
  - { tag: v6, inline: { ip-cidr: fd00::/8, domain: v6.test } }
  - { tag: dual, inline: { ip-cidr: [10.0.0.0/8, fd00::/8] } }
  - { tag: eleven, inline: { ip-cidr: 11.0.0.0/8 } }
"#;

fn tunnel_with_sets(dns: std::net::SocketAddr, rules: &str) -> Arc<Tunnel> {
    let text = format!(
        "{SETS}dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: []
outbounds: [{{ tag: a, type: direct }}, {{ tag: b, type: direct }}, {{ tag: c, type: direct }}]
route:
  rules: {rules}
  final: c"
    );
    let config = crate::config::Config::parse(&text).unwrap();
    Arc::new(crate::build::build(&config, &Default::default()).unwrap())
}

/// 集合的域名条目先判：有一个集合命中就不解析（不管集合的顺序）；都没命中时才只为集合里有的地址族解析。
#[tokio::test]
async fn rule_set_domains_before_ips() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
    for rules in [
        "[{ match: { rule-set: [ips, names] }, action: { type: route, outbound: a } }]",
        "[{ match: { rule-set: [names, ips] }, action: { type: route, outbound: a } }]",
    ] {
        let tunnel = tunnel_with_sets(dns, rules);
        assert_eq!(route_to(&tunnel, "x.N.test.").await.0, "a");
        assert_eq!(route_to(&tunnel, "w7.test").await.0, "a");
        assert!(asked.lock().unwrap().is_empty(), "域名命中，没有解析");
    }
    let tunnel = tunnel_with_sets(
        dns,
        "[{ match: { rule-set: [ips, names] }, action: { type: route, outbound: a } }]",
    );
    let (outbound, meta) = route_to(&tunnel, "other.test").await;
    assert_eq!(outbound, "a", "A 记录落在 ips 里");
    assert_eq!(
        *asked.lock().unwrap(),
        vec![1],
        "集合只有 IPv4 网段，只查 A"
    );
    assert_eq!(
        meta.resolved.unwrap().missing,
        Some(crate::dns::RecordType::Aaaa)
    );
    assert_eq!(
        route_to(&tunnel, "10.9.9.9").await.0,
        "a",
        "目标本来就是 IP"
    );
    assert_eq!(route_to(&tunnel, "11.0.0.1").await.0, "c");

    // 只有域名的集合没命中：不解析，不命中
    asked.lock().unwrap().clear();
    let tunnel = tunnel_with_sets(
        dns,
        "[{ match: { rule-set: names }, action: { type: route, outbound: a } }]",
    );
    assert_eq!(route_to(&tunnel, "other.test").await.0, "c");
    assert!(asked.lock().unwrap().is_empty());
}

/// rule-set 是独立的条件，和其他字段"且"；和 ip-cidr 各自判断，可以由不同的 IP 满足。
#[tokio::test]
async fn rule_set_and_other_fields() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
    let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { domain: a.n.test, rule-set: v6 }, action: { type: route, outbound: a } },
              { match: { port: 80, rule-set: names }, action: { type: route, outbound: a } },
              { match: { ip-cidr: 10.0.0.0/8, rule-set: v6 }, action: { type: route, outbound: b } }]",
        );
    // 第一条：domain 命中但 v6 集合的域名没命中，要看网段；第三条：A 命中 ip-cidr、AAAA 命中集合
    let (outbound, meta) = route_to(&tunnel, "a.n.test").await;
    assert_eq!(outbound, "a", "domain 命中，AAAA 落在 v6 里");
    assert_eq!(*asked.lock().unwrap(), vec![28]);
    assert_eq!(
        meta.resolved.unwrap().missing,
        Some(crate::dns::RecordType::A)
    );
    asked.lock().unwrap().clear();
    let (outbound, _) = route_to(&tunnel, "x.test").await;
    assert_eq!(outbound, "b", "ip-cidr 和集合由不同的 IP 满足");
    let sorted = |asked: &std::sync::Mutex<Vec<u16>>| {
        let mut v = asked.lock().unwrap().clone();
        v.sort();
        v
    };
    assert_eq!(sorted(&asked), vec![1, 28], "两个条件要的地址族一次查");
}

/// ip-cidr 要 IPv6、集合要 IPv4：A、AAAA 同时发（A 的应答还没回来时两个都已经问了）。
#[tokio::test]
async fn rule_set_queries_families_concurrently() {
    let (dns, asked) = recording_dns_with(
        Some([10, 1, 2, 3]),
        Some("fd00::1".parse().unwrap()),
        Duration::from_millis(500),
        false,
    )
    .await;
    let tunnel = tunnel_with_sets(
        dns,
        "[{ match: { ip-cidr: 'fd00::/8', rule-set: ips }, action: { type: route, outbound: a } }]",
    );
    let route = tokio::spawn({
        let tunnel = tunnel.clone();
        async move { route_to(&tunnel, "x.test").await.0 }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut early = asked.lock().unwrap().clone();
    early.sort();
    assert_eq!(early, vec![1, 28], "A 还没回答时 AAAA 已经发出");
    assert_eq!(route.await.unwrap(), "a");
}

/// 集合的 IPv4 已经查过、确定不命中：整条不命中，不为 ip-cidr 再补查 AAAA。
#[tokio::test]
async fn rule_set_known_miss_skips_query() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
    let tunnel = tunnel_with_sets(
            dns,
            "[{ match: { ip-cidr: 12.0.0.0/8 }, action: { type: route, outbound: a } },
              { match: { ip-cidr: 'fd00::/8', rule-set: eleven }, action: { type: route, outbound: b } }]",
        );
    assert_eq!(route_to(&tunnel, "x.test").await.0, "c");
    assert_eq!(*asked.lock().unwrap(), vec![1], "没有为第二条补查 AAAA");
}

/// 端口不符时含网段的集合不触发解析；已有的地址够判断时不再补查另一种。
#[tokio::test]
async fn rule_set_resolves_only_when_needed() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), Some("fd00::1".parse().unwrap())).await;
    let tunnel = tunnel_with_sets(
        dns,
        "[{ match: { port: 80, rule-set: ips }, action: { type: route, outbound: a } },
              { match: { ip-cidr: 11.0.0.0/8 }, action: { type: route, outbound: a } },
              { match: { rule-set: dual }, action: { type: route, outbound: b } }]",
    );
    let (outbound, meta) = route_to(&tunnel, "x.test").await;
    assert_eq!(outbound, "b");
    assert_eq!(
        *asked.lock().unwrap(),
        vec![1],
        "第一条端口不符不解析；第二条查了 A，第三条用已有的 A 命中，不补查 AAAA"
    );
    assert_eq!(
        meta.resolved.unwrap().missing,
        Some(crate::dns::RecordType::Aaaa)
    );

    // 端口不符、没有别的规则要 IP：一次都不查
    asked.lock().unwrap().clear();
    let tunnel = tunnel_with_sets(
        dns,
        "[{ match: { port: 80, rule-set: [ips, dual] }, action: { type: route, outbound: a } }]",
    );
    assert_eq!(route_to(&tunnel, "x.test").await.0, "c");
    assert!(asked.lock().unwrap().is_empty());

    // 强制模式下只是交给出站的集合规则不看，不解析（forced_scan）
    let tunnel = tunnel_with_sets(
        dns,
        "[{ match: { rule-set: dual }, action: { type: route, outbound: a } }]",
    );
    let (_, rule, _) = decide(&tunnel, Mode::Global, "x.test:443").await;
    assert_eq!(rule, "mode=global");
    assert!(asked.lock().unwrap().is_empty());
}

/// AAAA 里的 IPv4 映射地址不算：不能拿它命中 IPv4 网段，也不能命中包含它的 IPv6 网段（也不会拿它去连）。
#[tokio::test]
async fn mapped_aaaa_is_ignored() {
    let (dns, _) = recording_dns(None, Some("::ffff:10.1.2.3".parse().unwrap())).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { ip-cidr: ['::/0', 10.0.0.0/8] }, action: { type: route, outbound: a } }]",
    );
    let (outbound, meta) = route_to(&tunnel, "z.test").await;
    assert_eq!(outbound, "c");
    let resolved = meta.resolved.expect("上游回答了，记着是谁回答的");
    assert!(resolved.ips.is_empty(), "两种都没有可用的地址");
    assert_eq!(resolved.missing, None);
}

/// 按 `mode` 路由到 `dst`，返回动作、规则名和路由后的目标。
async fn decide(tunnel: &Tunnel, mode: Mode, dst: &str) -> (String, String, Address) {
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new(
        "in".into(),
        Network::Tcp,
        addr,
        Address::parse(dst).unwrap(),
    );
    tunnel.router.set_mode(mode);
    let (action, rule) = tunnel.router.route(&mut meta, &tunnel.dns).await;
    (action.to_string(), rule.to_string(), meta.dst)
}

/// 嗅探规则（docs/design/sniff.md）：目标是 IP、网络对得上才停；续判时嗅出的提示参与后面的域名规则
/// （覆盖反查的），`skip-domain` 命中的不要；之后的嗅探规则不再停；目标是域名的不停。
/// 强制模式下嗅探规则不延长扫描范围。
#[tokio::test]
async fn route_stops_at_sniff() {
    use crate::sniff::{Found, Protocol};
    let tunnel = tunnel_with(
            "127.0.0.1:1".parse().unwrap(),
            "[{ match: { network: udp }, action: { type: sniff, protocol: quic } },
              { match: { network: tcp }, action: { type: sniff, protocol: [tls, quic], skip-domain: +.cdn.test } },
              { match: { domain: x.test }, action: { type: route, outbound: a } },
              { match: { network: tcp }, action: { type: sniff, protocol: http } },
              { match: { network: tcp, port: 1 }, action: { type: route, outbound: b } }]",
        );
    let conn = tunnel.shared.connections().open(
        &Metadata::new(
            "in".into(),
            Network::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            Address::parse("1.1.1.1:443").unwrap(),
        ),
        Arc::new(Notify::new()),
    );
    let handle = conn.handle().clone();
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    let paused = |dst: &str| {
        Metadata::new(
            "in".into(),
            Network::Tcp,
            "127.0.0.1:1".parse().unwrap(),
            Address::parse(dst).unwrap(),
        )
    };
    let found = |domain: &str| Found {
        protocol: Protocol::Tls,
        domain: domain.into(),
    };
    let chain = |target: &io::Result<Target>| match target {
        Ok(Target::Forward(picked)) => picked.node.tag.clone(),
        _ => panic!("应该交给出站"),
    };

    // 第一条只对 UDP：停在第二条，只嗅 TCP 上的 tls
    let mut meta = paused("1.1.1.1:443");
    let Ok(Target::Sniff(p)) = tunnel.route(&mut meta, &handle).await else {
        panic!("应该停在嗅探")
    };
    assert_eq!(p.protocols(), [Protocol::Tls].into_iter().collect());
    let target = tunnel
        .resume_until(&mut meta, &handle, p, Some(found("x.test")), deadline)
        .await;
    assert_eq!(chain(&target), "a");
    assert_eq!(meta.domain_hint.as_deref(), Some("x.test"));

    // 没嗅出：后面的嗅探规则不再停，落到 final
    let mut meta = paused("1.1.1.1:443");
    let Ok(Target::Sniff(p)) = tunnel.route(&mut meta, &handle).await else {
        panic!()
    };
    let target = tunnel
        .resume_until(&mut meta, &handle, p, None, deadline)
        .await;
    assert_eq!(chain(&target), "c");

    // skip-domain 命中：当没嗅出
    let mut meta = paused("1.1.1.1:443");
    let Ok(Target::Sniff(p)) = tunnel.route(&mut meta, &handle).await else {
        panic!()
    };
    let target = tunnel
        .resume_until(&mut meta, &handle, p, Some(found("a.cdn.test")), deadline)
        .await;
    assert_eq!(chain(&target), "c");
    assert_eq!(meta.domain_hint, None);

    // 目标是域名：不停
    let mut meta = paused("x.test:443");
    assert_eq!(chain(&tunnel.route(&mut meta, &handle).await), "a");

    // 强制模式：嗅探规则不延长扫描范围，直接是模式的出站
    tunnel.router.set_mode(Mode::Global);
    let mut meta = paused("1.1.1.1:443");
    assert_eq!(chain(&tunnel.route(&mut meta, &handle).await), "c");
    tunnel.router.set_mode(Mode::Rule);
    drop(conn);
}

/// 强制模式：终点规则交给出站时换成模式的出站（global 默认 = final，direct 默认 = 第一个 direct 节点），
/// 劫持照常；最后一条劫持之后的规则不看，不会为 ip-cidr 解析域名。
#[tokio::test]
async fn forced_modes_replace_forward_only() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { port: 53 }, action: { type: hijack-dns } },
              { match: { domain: x.test }, action: { type: route, outbound: b } },
              { match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: b } }]",
    );
    let label = |mode, dst| {
        let tunnel = &tunnel;
        async move {
            let (action, rule, _) = decide(tunnel, mode, dst).await;
            (action, rule)
        }
    };
    let pair = |a: &str, r: &str| (a.to_string(), r.to_string());
    assert_eq!(
        label(Mode::Rule, "x.test:443").await,
        pair("b", "#2 domain=x.test")
    );
    assert_eq!(
        label(Mode::Global, "x.test:443").await,
        pair("c", "mode=global")
    );
    assert_eq!(
        label(Mode::Direct, "x.test:443").await,
        pair("a", "mode=direct")
    );
    assert_eq!(
        label(Mode::Global, "y.test:443").await,
        pair("c", "mode=global")
    );
    assert!(
        asked.lock().unwrap().is_empty(),
        "强制模式不看 ip-cidr 规则"
    );
    assert_eq!(
        label(Mode::Global, "y.test:53").await,
        pair("hijack-dns", "#1 port=53")
    );
    assert_eq!(
        label(Mode::Rule, "y.test:443").await,
        pair("b", "#3 ip-cidr=10.0.0.0/8")
    );
    assert_eq!(*asked.lock().unwrap(), vec![1]);
}

/// 第一条终点规则获胜：交给出站的规则写在同条件的劫持前面时，强制模式下也是它结束匹配（换成模式的出站），
/// 被遮住的劫持不会因为换了模式而生效。
#[tokio::test]
async fn forced_mode_keeps_rule_order() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { port: 53 }, action: { type: route, outbound: b } }, { match: { port: 53 }, action: { type: hijack-dns } }]",
    );
    let (action, rule, _) = decide(&tunnel, Mode::Global, "x.test:53").await;
    assert_eq!((action.as_str(), rule.as_str()), ("c", "mode=global"));
}

/// 强制模式下改写照常：`override + outbound` 先改写目标，再交给模式的出站。
#[tokio::test]
async fn forced_mode_keeps_override() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { port: 80 }, action: { type: route, outbound: b, override: 'z.test:81' } }]",
    );
    let (action, rule, dst) = decide(&tunnel, Mode::Global, "x.test:80").await;
    assert_eq!((action.as_str(), rule.as_str()), ("c", "mode=global"));
    assert_eq!(dst, Address::parse("z.test:81").unwrap());
}

/// ICMP：写了 port、override、hijack-dns 的规则整条跳过（不改写、不结束）；network 条件区分 TCP、UDP、ICMP；
/// 强制模式下直接是模式的出站，不为前缀里的 ip-cidr 解析。
#[tokio::test]
async fn icmp_routing() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
    let tunnel = tunnel_with(
            dns,
            "[{ match: { domain: p.test }, action: { type: override, target: 'q.test:80' } },
              { match: { domain: [p.test, q.test] }, action: { type: hijack-dns } },
              { match: { port: 0 }, action: { type: route, outbound: a } },
              { match: { network: tcp, domain: p.test }, action: { type: route, outbound: a } },
              { match: { ip-cidr: 10.0.0.0/8, network: [udp, icmp] }, action: { type: route, outbound: b } }]",
        );
    let route = |mode, network, dst: &str| {
        let tunnel = &tunnel;
        let dst = Address::parse(dst).unwrap();
        async move {
            let addr = "127.0.0.1:1".parse().unwrap();
            let mut meta = Metadata::new("in".into(), network, addr, dst);
            tunnel.router.set_mode(mode);
            let (action, rule) = tunnel.router.route(&mut meta, &tunnel.dns).await;
            (action.to_string(), rule.to_string(), meta.dst)
        }
    };
    let (action, rule, dst) = route(Mode::Rule, Network::Icmp, "p.test:0").await;
    assert_eq!(
        (action.as_str(), rule.as_str()),
        ("b", "#5 network=udp,icmp ip-cidr=10.0.0.0/8")
    );
    assert_eq!(dst, Address::parse("p.test:0").unwrap(), "ICMP 不改写");
    // TCP 照常改写、劫持
    let (action, _, dst) = route(Mode::Rule, Network::Tcp, "p.test:80").await;
    assert_eq!(action, "hijack-dns");
    assert_eq!(dst, Address::parse("q.test:80").unwrap());
    assert_eq!(*asked.lock().unwrap(), vec![1]);
    // 强制模式：不看规则，不解析
    let (action, rule, _) = route(Mode::Global, Network::Icmp, "r.test:0").await;
    assert_eq!((action.as_str(), rule.as_str()), ("c", "mode=global"));
    assert_eq!(*asked.lock().unwrap(), vec![1]);
}

/// ping 域名（fake-ip 换回的）时取同一种 IP：另一种先到也要等需要的那种，不能当成没有地址。
#[tokio::test]
async fn echo_target_waits_for_family() {
    let (dns, _) = recording_dns_with(
        Some([10, 9, 8, 7]),
        Some("2001:db8::7".parse().unwrap()),
        Duration::from_millis(300),
        false,
    )
    .await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { domain: v.test }, action: { type: route, outbound: a } }]",
    );
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new(
        "in".into(),
        Network::Icmp,
        addr,
        Address::parse("v.test:0").unwrap(),
    );
    let conn = tunnel
        .shared
        .connections()
        .open(&meta, Arc::new(Notify::new()));
    let Ok(Target::Forward(picked)) = tunnel.route(&mut meta, conn.handle()).await else {
        panic!("应该交给 a");
    };
    assert_eq!(
        picked.node.echo().is_ok(),
        cfg!(unix),
        "Unix 上 direct 能 ping"
    );
    let v4 = picked
        .node
        .echo_target(meta.dial(), &tunnel.dns, false)
        .await
        .unwrap();
    assert_eq!(v4, "10.9.8.7".parse::<std::net::IpAddr>().unwrap());
    let v6 = picked
        .node
        .echo_target(meta.dial(), &tunnel.dns, true)
        .await
        .unwrap();
    assert_eq!(v6, "2001:db8::7".parse::<std::net::IpAddr>().unwrap());
}

/// 回环保护只对端点：普通入站和出站同名（入站叫 a、出站也叫 a）照常能连。
#[tokio::test]
async fn same_name_inbound_outbound_is_not_a_loop() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(dns, "[]");
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new(
        "c".into(),
        Network::Tcp,
        addr,
        Address::parse("192.0.2.1:80").unwrap(),
    );
    let conn = tunnel
        .shared
        .connections()
        .open(&meta, Arc::new(Notify::new()));
    assert!(matches!(
        tunnel.route(&mut meta, conn.handle()).await,
        Ok(Target::Forward(_))
    ));
}

/// reject 在规则模式下拒绝；全局、直连模式下和交给出站一样换成模式的出站，不会掉进后面被它遮住的劫持
/// （docs/design/reject.md 第 3 节）。
#[tokio::test]
async fn forced_modes_replace_reject() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { domain: x.test }, action: { type: reject } },
              { match: { domain: y.test }, action: { type: reject, method: drop } },
              { match: { port: 53 }, action: { type: hijack-dns } }]",
    );
    let label = |mode, dst| {
        let tunnel = &tunnel;
        async move {
            let (action, rule, _) = decide(tunnel, mode, dst).await;
            (action, rule)
        }
    };
    let pair = |a: &str, r: &str| (a.to_string(), r.to_string());
    assert_eq!(
        label(Mode::Rule, "x.test:53").await,
        pair("reject", "#1 domain=x.test")
    );
    assert_eq!(
        label(Mode::Rule, "y.test:443").await,
        pair("reject(drop)", "#2 domain=y.test")
    );
    assert_eq!(
        label(Mode::Global, "x.test:53").await,
        pair("c", "mode=global")
    );
    assert_eq!(
        label(Mode::Direct, "y.test:443").await,
        pair("a", "mode=direct")
    );
    // 没被拒绝的照常劫持
    assert_eq!(
        label(Mode::Global, "z.test:53").await,
        pair("hijack-dns", "#3 port=53")
    );
}

/// reject 不延长强制模式扫描的前缀：后面的 ip-cidr 规则、reject 规则都不看，不在本地解析。
#[tokio::test]
async fn reject_does_not_extend_forced_scan() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { port: 53 }, action: { type: hijack-dns } },
              { match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: b } },
              { match: { domain: ads.test }, action: { type: reject } }]",
    );
    let (action, rule, _) = decide(&tunnel, Mode::Global, "ads.test:443").await;
    assert_eq!((action.as_str(), rule.as_str()), ("c", "mode=global"));
    assert!(
        asked.lock().unwrap().is_empty(),
        "强制模式不看 ip-cidr 规则"
    );
}

fn connect_meta(dst: &str) -> Metadata {
    let addr = "127.0.0.1:1".parse().unwrap();
    Metadata::new(
        "in".into(),
        Network::Tcp,
        addr,
        Address::parse(dst).unwrap(),
    )
}

/// 被拒绝的 TCP 连接：不拨号，connect 返回拒绝；连接表记 `rejected`、`chain` 是动作名、字节 0/0（下行已知），
/// 统计记下策略拒绝的次数。
#[tokio::test]
async fn connect_rejected() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { domain: x.test }, action: { type: reject } },
              { match: { domain: y.test }, action: { type: reject, method: drop } }]",
    );
    let mut meta = connect_meta("x.test:443");
    let connected = tunnel.connect(&mut meta).await.unwrap();
    assert_eq!(connected.rejected(), Some(RejectMethod::Default));
    let (mut client, _peer) = tokio::io::duplex(64);
    tunnel
        .serve(&mut meta, connected, &mut client)
        .await
        .unwrap();

    let page = tunnel.shared.connections().read(0, 16, false);
    let info = page.connections.last().unwrap();
    assert_eq!(info.reason, Some(Reason::Rejected));
    assert_eq!(info.chain, ["reject"]);
    assert_eq!((info.upload, info.download), (0, Some(0)));
    assert_eq!(info.error, None);

    let mut meta = connect_meta("y.test:443");
    let connected = tunnel.connect(&mut meta).await.unwrap();
    assert_eq!(connected.rejected(), Some(RejectMethod::Drop));
    // 没走到 serve 就结束的也是 rejected
    drop(connected);
    let page = tunnel.shared.connections().read(0, 16, false);
    let info = page.connections.last().unwrap();
    assert_eq!(info.reason, Some(Reason::Rejected));
    assert_eq!(info.chain, ["reject(drop)"]);

    let stats = tunnel.stats();
    assert_eq!((stats.route_rejects, stats.route_drops), (2, 1));
    assert_eq!(stats.tcp_drop_wait_rejects, 0);
}

/// 同时在等的 drop 连接满了（tcp-connections / 8，至少 1），新的改成立即拒绝；等的结束后名额还回来。
#[tokio::test]
async fn drop_waits_are_limited() {
    assert_eq!(super::shared::drop_wait_limit(1), 1);
    assert_eq!(super::shared::drop_wait_limit(192), 24);
    assert_eq!(super::shared::drop_wait_limit(1024), 32);
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { port: 1 }, action: { type: reject, method: drop } }]",
    );
    let first = tunnel.connect(&mut connect_meta("x.test:1")).await.unwrap();
    assert_eq!(first.rejected(), Some(RejectMethod::Drop));
    // 桌面默认 1024 个名额，最多 32 个在等
    let mut waiting = vec![first];
    for _ in 1..32 {
        waiting.push(tunnel.connect(&mut connect_meta("x.test:1")).await.unwrap());
    }
    let over = tunnel.connect(&mut connect_meta("x.test:1")).await.unwrap();
    assert_eq!(over.rejected(), Some(RejectMethod::Default));
    let stats = tunnel.stats();
    assert_eq!((stats.route_drops, stats.tcp_drop_wait_rejects), (33, 1));
    waiting.pop();
    let again = tunnel.connect(&mut connect_meta("x.test:1")).await.unwrap();
    assert_eq!(again.rejected(), Some(RejectMethod::Drop));
}

/// drop 的连接挂到上限才结束，收到数据不续期；客户端关闭时提前结束；被宿主关闭时记 `closed`。
#[tokio::test(start_paused = true)]
async fn drop_waits_until_limit() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { port: 1 }, action: { type: reject, method: drop } }]",
    );
    let serve = |tunnel: Arc<Tunnel>| {
        let (client, mut peer) = tokio::io::duplex(64);
        let task = tokio::spawn(async move {
            let mut client = client;
            let mut meta = connect_meta("x.test:1");
            let connected = tunnel.connect(&mut meta).await.unwrap();
            tunnel.serve(&mut meta, connected, &mut client).await
        });
        let writer = tokio::spawn(async move {
            // 一直发数据也不续期
            for _ in 0..40 {
                if peer.write_all(b"ping").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            peer
        });
        (task, writer)
    };
    let start = tokio::time::Instant::now();
    let (task, _writer) = serve(tunnel.clone());
    task.await.unwrap().unwrap();
    assert_eq!(start.elapsed(), DROP_WAIT);
    assert_eq!(tunnel.stats().upload, 0, "读出的数据不算流量");

    // 客户端关闭：马上结束
    let start = tokio::time::Instant::now();
    let (client, peer) = tokio::io::duplex(64);
    drop(peer);
    let mut meta = connect_meta("x.test:1");
    let connected = tunnel.connect(&mut meta).await.unwrap();
    let mut client = client;
    tunnel
        .serve(&mut meta, connected, &mut client)
        .await
        .unwrap();
    assert!(start.elapsed() < Duration::from_secs(1));

    // 被宿主关闭
    let (task, _writer) = serve(tunnel.clone());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let id = tunnel
        .shared
        .connections()
        .read(0, 64, false)
        .connections
        .last()
        .unwrap()
        .id;
    tunnel.shared.connections().close(id);
    task.await.unwrap().unwrap();
    let page = tunnel.shared.connections().read(0, 64, false);
    let info = page.connections.iter().rev().find(|c| c.id == id).unwrap();
    assert_eq!(info.reason, Some(Reason::Closed));
}

/// drop 的等待从判决起算：connect 之后、serve 之前换了网，serve 马上以 `network-changed` 结束，名额还回来。
#[tokio::test(start_paused = true)]
async fn drop_wait_starts_at_verdict() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { port: 1 }, action: { type: reject, method: drop } }]",
    );
    let free = tunnel.shared.drop_waits.available();
    let mut meta = connect_meta("x.test:1");
    let connected = tunnel.connect(&mut meta).await.unwrap();
    assert_eq!(tunnel.shared.drop_waits.available(), free - 1);
    tunnel.reset();
    let (mut client, _peer) = tokio::io::duplex(64);
    let start = tokio::time::Instant::now();
    tunnel
        .serve(&mut meta, connected, &mut client)
        .await
        .unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
    let page = tunnel.shared.connections().read(0, 16, false);
    assert_eq!(
        page.connections.last().unwrap().reason,
        Some(Reason::NetworkChanged)
    );
    assert_eq!(tunnel.shared.drop_waits.available(), free);

    // 截止时间也从判决起算：connect 之后过了 20 秒才 serve，只再等 10 秒
    let mut meta = connect_meta("x.test:1");
    let connected = tunnel.connect(&mut meta).await.unwrap();
    tokio::time::sleep(Duration::from_secs(20)).await;
    let start = tokio::time::Instant::now();
    tunnel
        .serve(&mut meta, connected, &mut client)
        .await
        .unwrap();
    assert_eq!(start.elapsed(), DROP_WAIT - Duration::from_secs(20));
}

/// 直连复用路由的结果时，补查路由没查的 AAAA（问同一个服务器）：IPv4 连不上时靠它连上。
/// IPv4 先连上时用不着它（可能根本不发 AAAA），所以这里让 IPv4 连不上。
#[tokio::test]
async fn dial_adds_missing_family() {
    let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
        return; // 没有 IPv6 环回的机器上跳过
    };
    let port = listener.local_addr().unwrap().port();
    if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
        return; // 碰巧 IPv4 的同一个端口上有服务
    }
    let (dns, asked) = recording_dns(Some([127, 0, 0, 1]), Some("::1".parse().unwrap())).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { ip-cidr: 127.0.0.0/8 }, action: { type: route, outbound: a } }]",
    );
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new(
        "in".into(),
        Network::Tcp,
        addr,
        Address::Domain("v.test".into(), port),
    );
    let peer = tunnel.connect(&mut meta).await.expect("靠补查的 AAAA 连上");
    assert!(matches!(peer.peer, Peer::Remote(_)));
    listener.accept().await.unwrap();
    assert_eq!(
        *asked.lock().unwrap(),
        vec![1, 28],
        "路由只问 A，拨号补问 AAAA"
    );
}

/// 很多连接同时访问同一个新域名：上游只收到一个查询（合并），大家拿到同一个结果。
#[tokio::test]
async fn concurrent_routes_share_query() {
    let (dns, asked) = recording_dns(Some([10, 1, 2, 3]), None).await;
    let tunnel = tunnel_with(
        dns,
        "[{ match: { ip-cidr: 10.0.0.0/8 }, action: { type: route, outbound: a } }]",
    );
    let routes = (0..10).map(|_| route_to(&tunnel, "same.test"));
    for (outbound, _) in futures_util::future::join_all(routes).await {
        assert_eq!(outbound, "a");
    }
    assert_eq!(*asked.lock().unwrap(), vec![1]);
}

/// 拨号时 AAAA 先回来、里面只有 IPv4 映射地址，有效的 A 晚到：照样连上（不能把"有映射地址"当成已经有地址）。
#[tokio::test]
async fn mapped_aaaa_first_does_not_drop_slow_a() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (dns, _) = recording_dns_with(
        Some([127, 0, 0, 1]),
        Some("::ffff:127.0.0.1".parse().unwrap()),
        Duration::from_millis(200),
        false,
    )
    .await;
    let tunnel = tunnel_with(dns, "[]");
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new(
        "in".into(),
        Network::Tcp,
        addr,
        Address::Domain("m.test".into(), port),
    );
    tunnel.connect(&mut meta).await.expect("等到 A 连上");
    listener.accept().await.unwrap();
}

/// 路由时的服务器对 AAAA 回答"没有"或者 SERVFAIL：结果空着也记着是它，Always 复用时向它补查 A，
/// 不去问拨号的服务器。
#[tokio::test]
async fn reuse_always_asks_route_server() {
    for aaaa_fails in [false, true] {
        reuse_always_case(aaaa_fails).await;
    }
}

async fn reuse_always_case(aaaa_fails: bool) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (route_dns, route_asked) =
        recording_dns_with(Some([127, 0, 0, 1]), None, Duration::ZERO, aaaa_fails).await;
    let (dial_dns, dial_asked) = recording_dns(None, None).await;
    let text = format!(
        "dns:
  servers: [{{ tag: r, address: 'udp://{route_dns}' }}, {{ tag: d, address: 'udp://{dial_dns}' }}]
  rules: [{{ match: {{ purpose: dial }}, server: d }}]
  final: r
inbounds: []
outbounds: [{{ tag: a, type: direct, resolve: {{ reuse: always }} }}, {{ tag: b, type: direct }}]
route:
  rules: [{{ match: {{ ip-cidr: 'fd00::/8' }}, action: {{ type: route, outbound: b }} }}]
  final: a"
    );
    let config = crate::config::Config::parse(&text).unwrap();
    let tunnel = Arc::new(crate::build::build(&config, &Default::default()).unwrap());
    let addr = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new(
        "in".into(),
        Network::Tcp,
        addr,
        Address::Domain("r.test".into(), port),
    );
    tunnel
        .connect(&mut meta)
        .await
        .expect("向路由时的服务器补查 A 连上");
    listener.accept().await.unwrap();
    assert_eq!(*route_asked.lock().unwrap(), vec![28, 1]);
    assert!(dial_asked.lock().unwrap().is_empty(), "不问拨号的服务器");
}

/// TCP 连接进连接表：命中的规则、出站链、两个方向的字节；请求关闭让转发结束，记成 closed。
#[tokio::test]
async fn tcp_connection_is_tracked_and_closable() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        while let Ok(n @ 1..) = stream.read(&mut buf).await {
            stream.write_all(&buf[..n]).await.unwrap();
        }
    });
    let (dns, _) = recording_dns(None, None).await;
    let rules = format!(
        "[{{ match: {{ port: {} }}, action: {{ type: route, outbound: a }} }}]",
        addr.port()
    );
    let tunnel = tunnel_with(dns, &rules);
    let source = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new("in".into(), Network::Tcp, source, Address::Ip(addr));
    let connected = tunnel.connect(&mut meta).await.unwrap();
    let (mut client, mut user) = tokio::io::duplex(64);
    let serving = {
        let tunnel = tunnel.clone();
        tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
    };
    user.write_all(b"hello").await.unwrap();
    let mut echo = [0u8; 5];
    user.read_exact(&mut echo).await.unwrap();

    let page = tunnel.shared.connections().read(0, 10, true);
    let c = &page.connections[0];
    assert_eq!(c.phase, "active");
    assert_eq!(
        c.rule.as_deref(),
        Some(format!("#1 port={}", addr.port()).as_str())
    );
    assert_eq!(c.chain, ["a"]);
    assert_eq!((c.upload, c.download), (5, Some(5)));
    let stats = tunnel.stats();
    assert_eq!((stats.upload, stats.download), (5, 5), "总量和这条连接一样");
    let traffic = tunnel.shared.traffic(None);
    assert_eq!((traffic.upload, traffic.download), (5, 5));
    assert_eq!(traffic.connections, stats.tcp_connections + stats.udp_flows);
    // 流水账和总量同一个口径：这一秒还在记，读到的已经结束的秒加上它不会超过总量
    let listed: u64 = traffic.buckets.iter().map(|b| b[1] + b[2]).sum();
    assert!(listed <= 10);

    assert!(tunnel.shared.connections().close(c.id));
    let e = tokio::time::timeout(Duration::from_secs(1), serving)
        .await
        .expect("关闭请求让转发结束")
        .unwrap()
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::ConnectionAborted);
    let page = tunnel.shared.connections().read(page.next, 10, true);
    assert_eq!(page.connections[0].reason, Some(Reason::Closed));
    assert_eq!(page.connections[0].error, None, "关闭不带错误文本");
    assert!(page.active.unwrap().is_empty());
}

/// 转发中的连接被 abort（内核停止）：记成 stopped，不是"还没开始转发"。
#[tokio::test]
async fn aborted_relay_is_stopped() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
        drop(stream);
    });
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(dns, "[]");
    let source = "127.0.0.1:1".parse().unwrap();
    let mut meta = Metadata::new("in".into(), Network::Tcp, source, Address::Ip(addr));
    let connected = tunnel.connect(&mut meta).await.unwrap();
    let (mut client, _user) = tokio::io::duplex(64);
    let serving = {
        let tunnel = tunnel.clone();
        tokio::spawn(async move { tunnel.serve(&mut meta, connected, &mut client).await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    tunnel.shared.connections().stopping();
    serving.abort();
    let _ = serving.await;
    let c = &tunnel.shared.connections().read(0, 10, true).connections[0];
    assert_eq!(
        (c.reason, c.error.as_deref()),
        (Some(Reason::Stopped), None)
    );
}

/// 路由失败（假 IP 没有映射这类）也留一条关闭记录，带着错误。
#[tokio::test]
async fn failed_connect_is_recorded() {
    let (dns, _) = recording_dns(None, None).await;
    let tunnel = tunnel_with(dns, "[]");
    // 端口 1 上没有服务
    let dst = Address::Ip("127.0.0.1:1".parse().unwrap());
    let mut meta = Metadata::new(
        "in".into(),
        Network::Tcp,
        "127.0.0.1:2".parse().unwrap(),
        dst,
    );
    assert!(tunnel.connect(&mut meta).await.is_err());
    let c = &tunnel.shared.connections().read(0, 10, true).connections[0];
    assert_eq!((c.phase, c.reason), ("closed", Some(Reason::Error)));
    assert_eq!(c.chain, ["c"], "路由成功了，拨号失败");
    assert!(c.error.is_some());
}
