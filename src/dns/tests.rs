use super::upstream::IpResult;
use super::*;
use crate::config::Config;
use std::time::Duration;

fn dns(yaml: &str) -> Dns {
    let text = format!("{yaml}\ninbounds: []\noutbounds: []\nroute: {{ final: x }}");
    let config = Config::parse(&text).unwrap();
    Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap()
}

#[test]
fn pick() {
    let dns = dns(r#"
dns:
  servers:
    - { tag: local, address: "udp://223.5.5.5" }
    - { tag: remote, address: "udp://[2606:4700::1111]:53" }
  rules:
    - match: { domain: ["+.CN."] }
      server: local
    - match: { purpose: [dial], outbound: [direct] }
      server: local
    - match: { inbound: socks-in, domain: probe.test }
      server: local
  final: remote
"#);
    let query = |domain, inbound, purpose| {
        let q = Query {
            domain,
            inbound,
            purpose,
            qtype: None,
        };
        dns.pick(&q).tag.clone()
    };
    let pick = |domain, purpose| query(domain, Some("socks-in"), purpose);
    assert_eq!(pick("a.example.cn", Purpose::Route), "local");
    assert_eq!(pick("x.com", Purpose::Route), "remote");
    assert_eq!(pick("x.com", Purpose::Dial("direct")), "local");
    assert_eq!(pick("x.com", Purpose::Dial("proxy")), "remote");
    assert_eq!(pick("x.com", Purpose::Client), "remote");
    // 内核自己拨号（健康检查）没有入站：写了 inbound 条件的规则不命中
    assert_eq!(pick("probe.test", Purpose::Dial("proxy")), "local");
    assert_eq!(query("probe.test", None, Purpose::Dial("proxy")), "remote");
    assert_eq!(query("x.com", None, Purpose::Dial("direct")), "local");
}

/// 分流表的 `ssid`：跟着 Wi-Fi 变；节点解析自己时不看它（加载配置时就定下来了）。
#[test]
fn pick_ssid() {
    let build = |matcher: &str| {
        let text = format!(
            "dns:
  servers:
    - {{ tag: local, address: 'udp://223.5.5.5' }}
    - {{ tag: remote, address: 'udp://1.1.1.1' }}
  rules: [{{ match: {matcher}, server: local }}]
  final: remote
inbounds: []
outbounds: []
route: {{ final: x }}"
        );
        let config = Config::parse(&text).unwrap();
        let mut ssids = Ssids::default();
        let sets = Arc::default();
        let dialer = Dialer::default();
        Dns::with_rule_sets(
            &config.dns,
            &config.limits,
            &dialer,
            &sets,
            &mut ssids,
            None,
        )
        .map(|dns| (dns, ssids))
    };
    let (dns, ssids) = build("{ ssid: Home }").unwrap();
    let pick = |purpose| {
        let q = Query {
            domain: "a.test",
            inbound: None,
            purpose,
            qtype: None,
        };
        dns.pick(&q).tag.clone()
    };
    assert_eq!(pick(Purpose::Client), "remote");
    assert!(ssids.set(Some("Home")));
    assert_eq!(pick(Purpose::Client), "local");
    assert_eq!(pick(Purpose::Dial("direct")), "local");
    assert_eq!(pick(Purpose::Node("hk")), "remote");
    assert!(ssids.set(None));
    assert_eq!(pick(Purpose::Client), "remote");

    let error = |matcher| format!("{:#}", build(matcher).map(drop).unwrap_err());
    let e = error("{ ssid: Home, purpose: node }");
    assert!(e.contains("第 1 条 DNS 规则") && e.contains("node"), "{e}");
    let e = error("{ ssid: [Home, ''] }");
    assert!(e.contains("match.ssid 第 2 项"), "{e}");
}

/// 分流表也认四个域名字段，和其他条件"且"；写错时报出是第几条规则、哪个字段的第几项。
#[test]
fn pick_domain_fields() {
    let dns = dns(r#"
dns:
  servers:
    - { tag: local, address: "udp://223.5.5.5" }
    - { tag: remote, address: "udp://1.1.1.1" }
  rules:
    - match: { purpose: route, domain-keyword: [taobao, alicdn] }
      server: local
    - match: { domain-wildcard: "*.lan", domain-regex: '^printer-\d+$' }
      server: local
    - match: { domain: ".", purpose: client }
      server: local
  final: remote
"#);
    let pick = |domain, purpose| {
        let q = Query {
            domain,
            inbound: None,
            purpose,
            qtype: None,
        };
        dns.pick(&q).tag.clone()
    };
    assert_eq!(pick("g.alicdn.com", Purpose::Route), "local");
    assert_eq!(
        pick("g.alicdn.com", Purpose::Client),
        "remote",
        "purpose 不符"
    );
    assert_eq!(pick("nas.home.lan", Purpose::Client), "local");
    assert_eq!(pick("lan", Purpose::Client), "remote");
    assert_eq!(pick("printer-12", Purpose::Client), "local");
    assert_eq!(pick("x.com", Purpose::Route), "remote");
    assert_eq!(pick("", Purpose::Client), "local", "根查询");

    let e = try_dns(
            "dns:\n  servers: [{ tag: up, address: 'udp://1.1.1.1' }]\n  rules:\n    - { match: { domain: a.com }, server: up }\n    - { match: { domain-wildcard: [ok.com, 'a/b'] }, server: up }\n  final: up",
        )
        .err()
        .expect("通配符写错要报错");
    let e = format!("{e:#}");
    assert!(
        e.contains("第 2 条 DNS 规则") && e.contains("match.domain-wildcard 第 2 项"),
        "{e}"
    );
}

/// 没有规则集时的那张空表。
pub(super) fn no_sets() -> Table {
    RuleSets::default().table()
}

fn try_dns(yaml: &str) -> anyhow::Result<Dns> {
    let text = format!("{yaml}\ninbounds: []\noutbounds: []\nroute: {{ final: x }}");
    let config = Config::parse(&text).unwrap();
    let sets = RuleSets::load(
        &config.rule_sets,
        &config.dns.rule_sets(),
        &Default::default(),
    )?
    .into();
    Dns::with_rule_sets(
        &config.dns,
        &config.limits,
        &Dialer::default(),
        &sets,
        &mut Default::default(),
        None,
    )
}

/// rule-set 只看集合的域名部分，和其他条件"且"；只有网段的集合不能用在 DNS 规则里。
#[test]
fn pick_rule_set() {
    let dns = try_dns(
        r#"
rule-sets:
  - tag: office
    inline:
      domain: +.office.test
      domain-keyword: corp
      ip-cidr: 10.0.0.0/8
  - tag: other
    inline: { domain: other.test }
dns:
  servers:
    - { tag: local, address: "udp://223.5.5.5" }
    - { tag: remote, address: "udp://1.1.1.1" }
  rules:
    - match: { purpose: client, rule-set: office }
      server: local
    - match: { rule-set: [office, other], domain: other.test }
      server: local
  final: remote
"#,
    )
    .unwrap();
    let pick = |domain, purpose| {
        let q = Query {
            domain,
            inbound: None,
            purpose,
            qtype: None,
        };
        dns.pick(&q).tag.clone()
    };
    assert_eq!(pick("a.office.test", Purpose::Client), "local");
    assert_eq!(pick("mycorp.example", Purpose::Client), "local");
    assert_eq!(
        pick("a.office.test", Purpose::Route),
        "remote",
        "purpose 不符"
    );
    assert_eq!(pick("other.test", Purpose::Route), "local", "两个集合是或");
    assert_eq!(pick("10.1.2.3", Purpose::Client), "remote", "网段不参与");
    // 名单会在运行中更新，节点用哪台服务器不能跟着变
    assert_eq!(pick("other.test", Purpose::Node("n")), "remote");
    let e = try_dns(
        "rule-sets: [{ tag: a, inline: { domain: a.test } }]
dns:
  servers: [{ tag: up, address: 'udp://1.1.1.1' }]
  rules: [{ match: { rule-set: a, purpose: node }, server: up }]
  final: up",
    )
    .err()
    .expect("永远不会命中的规则要报错");
    assert!(format!("{e:#}").contains("rule-set 不能和 purpose: node"));

    let e = try_dns(
            "rule-sets: [{ tag: ips, inline: { ip-cidr: 10.0.0.0/8 } }]\ndns:\n  servers: [{ tag: up, address: 'udp://1.1.1.1' }]\n  rules: [{ match: { rule-set: ips }, server: up }]\n  final: up",
        )
        .err()
        .expect("只有网段的集合要报错");
    let e = format!("{e:#}");
    assert!(e.contains("规则集 ips") && e.contains("只有网段"), "{e}");
    let e = try_dns(
            "dns:\n  servers: [{ tag: up, address: 'udp://1.1.1.1' }]\n  rules: [{ match: { rule-set: nope }, server: up }]\n  final: up",
        )
        .err()
        .expect("不存在的集合要报错");
    assert!(format!("{e:#}").contains("规则集 `nope` 不存在"));
}

const FAKE: &str = r#"
dns:
  servers:
    - { tag: up, address: "udp://127.0.0.1:9" }
    - { tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }
  rules:
    - match: { domain: "+.lan" }
      server: up
    - match: { purpose: client, qtype: [A, AAAA, HTTPS, SVCB] }
      server: fake
  final: up
"#;

/// 指向 fake-ip 的规则、final、按 tag 引用都要检查。
#[test]
fn fake_config() {
    let base = |rule: &str, final_server: &str| {
        try_dns(&format!(
            "dns:\n  servers:\n    - {{ tag: up, address: 'udp://1.1.1.1' }}\n    - {{ tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }}\n  rules: [{rule}]\n  final: {final_server}"
        ))
    };
    let err = |r: anyhow::Result<Dns>| format!("{:#}", r.err().expect("应当报错"));
    assert!(
        base(
            "{ match: { purpose: client, qtype: [A, AAAA] }, server: fake }",
            "up"
        )
        .is_ok()
    );
    assert!(err(base("{ match: { qtype: A }, server: fake }", "up")).contains("purpose: client"));
    assert!(
        err(base(
            "{ match: { purpose: [client, route], qtype: A }, server: fake }",
            "up"
        ))
        .contains("purpose: client")
    );
    assert!(err(base("{ match: { purpose: client }, server: fake }", "up")).contains("qtype"));
    assert!(
        err(base(
            "{ match: { purpose: client, qtype: MX }, server: fake }",
            "up"
        ))
        .contains("qtype")
    );
    assert!(err(base("{ match: { qtype: MX }, server: up }", "up")).contains("purpose: client"));
    assert!(err(base("{ match: { domain: a.com }, server: up }", "fake")).contains("dns.final"));
    let dns = base("{ match: { domain: a.com }, server: up }", "up").unwrap();
    assert!(dns.server("fake").is_err());
    assert!(dns.server("up").is_ok());
    assert!(try_dns("dns: { servers: [{ tag: f, type: fake-ip }], final: f }").is_err());
    assert!(try_dns("dns: { servers: [{ tag: f, address: 'udp://1.1.1.1', inet4-range: 10.0.0.0/8 }], final: f }").is_err());
    assert!(try_dns("dns: { servers: [{ tag: u }], final: u }").is_err());
    let two = "dns: { servers: [{ tag: u, address: 'udp://1.1.1.1' }, { tag: a, type: fake-ip, inet4-range: 10.0.0.0/8 }, { tag: b, type: fake-ip, inet4-range: 11.0.0.0/8 }], final: u }";
    assert!(err(try_dns(two)).contains("最多一个"));
}

/// 客户端查询经过 fake-ip：A 拿假 IP，AAAA（没配 IPv6 池）和 HTTPS 拿空结果，连接时能反查回来。
#[tokio::test]
async fn fake_exchange() {
    let dns = try_dns(FAKE).unwrap();
    let ask = |domain: &str, rtype: u16| {
        let mut q = message::encode_query(0x4242, domain, RecordType::A).unwrap();
        let n = q.len();
        q[n - 4..n - 2].copy_from_slice(&rtype.to_be_bytes());
        q
    };
    let a = dns
        .exchange(&ask("Www.Example.com", 1), "tun-in", Via::Udp)
        .await
        .unwrap();
    assert_eq!(message::id(&a), Some(0x4242));
    let ips = message::decode_response(&a, "www.example.com", RecordType::A)
        .unwrap()
        .ips;
    assert_eq!(ips.len(), 1);
    assert!(
        matches!(dns.reverse(ips[0]), Reversed::Fake(Some((d, _))) if &*d == "www.example.com")
    );
    // 池里、但没分出去的地址：拒绝
    assert!(matches!(
        dns.reverse("198.19.0.9".parse().unwrap()),
        Reversed::Fake(None)
    ));
    assert!(matches!(
        dns.reverse("1.1.1.1".parse().unwrap()),
        Reversed::None
    ));

    let aaaa = dns
        .exchange(&ask("www.example.com", 28), "tun-in", Via::Udp)
        .await
        .unwrap();
    let got = message::decode_response(&aaaa, "www.example.com", RecordType::Aaaa).unwrap();
    assert!(got.ips.is_empty(), "没有 IPv6 池：空结果，不去问上游");
    let https = dns
        .exchange(&ask("www.example.com", 65), "tun-in", Via::Udp)
        .await
        .unwrap();
    assert_eq!(
        (https[3] & 0x0f, https[7]),
        (0, 0),
        "HTTPS：NOERROR、没有记录"
    );
}

/// 头部读得出、问题部分不是正好一个能读的问题的查询：本地回 FORMERR（只有头部），不让客户端干等到超时。
/// 读不出头部的、应答报文不回答。
#[tokio::test]
async fn malformed_question_formerr() {
    let dns = try_dns(FAKE).unwrap();
    let query = message::encode_query(0x1234, "a.lan", RecordType::A).unwrap();
    let mut none = query[..12].to_vec();
    none[5] = 0;
    let mut two = query.clone();
    two[5] = 2;
    let cut = query[..query.len() - 2].to_vec();
    // 只带 COOKIE 的探测（RFC 7873 5.4）：没有问题，有 OPT
    let mut cookie = none.clone();
    cookie[11] = 1;
    cookie.extend_from_slice(&[
        0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 12, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8,
    ]);
    for request in [none, two, cut, cookie] {
        let answer = dns.exchange(&request, "tun-in", Via::Udp).await.unwrap();
        assert_eq!(
            answer,
            [0x12, 0x34, 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0],
            "QR RD RA，FORMERR，没有别的部分"
        );
    }
    let mut response = query.clone();
    response[2] |= 0x80;
    assert!(dns.exchange(&response, "tun-in", Via::Udp).await.is_err());
    assert!(
        dns.exchange(&query[..11], "tun-in", Via::Udp)
            .await
            .is_err()
    );
}

/// 上游给客户端的应答里有落在 fake-ip 地址池里的地址：回答 SERVFAIL，不交出去。名字里有要写成 `\DDD` 的字节
/// （这里是空格）时也一样：按查询里线格式的名字比对应答，不经过文本。
#[tokio::test]
async fn upstream_answer_in_fake_pool() {
    // UDP 上游：什么都回答一条 A 198.18.0.5
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let mut answer = buf[..n].to_vec();
            answer[2] |= 0x80;
            answer[7] = 1;
            answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 18, 0, 5]);
            socket.send_to(&answer, from).await.unwrap();
        }
    });
    let dns = try_dns(&FAKE.replace("udp://127.0.0.1:9", &format!("udp://{upstream}"))).unwrap();
    for name in ["a.lan", "a b.lan", "\\.lan"] {
        let query = message::encode_query(0x4242, name, RecordType::A).unwrap();
        let answer = dns.exchange(&query, "tun-in", Via::Udp).await.unwrap();
        assert_eq!(answer[3] & 0x0f, Rcode::ServFail as u8, "{name}");
        assert_eq!(answer[7], 0, "{name}：没有回答记录");
    }
}

/// 一种先查到 IP 时，另一种最多再等 LATE_FAMILY_WAIT；先回来的是空结果时照常等。
#[tokio::test(start_paused = true)]
async fn late_family() {
    fn after(ms: u64, ips: &[&str]) -> Pending {
        let ips: Arc<[IpAddr]> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Ok(ips)
        })
    }
    let ips = |(v4, v6, late): (IpResult, IpResult, Option<Pending>)| {
        (v4.unwrap().len(), v6.unwrap().len(), late.is_some())
    };

    // AAAA 在 A 之后 30ms 回来：等到了
    let got = both(
        after(10, &["1.0.0.1"]),
        after(40, &["::1"]),
        LATE_FAMILY_WAIT,
    )
    .await;
    assert_eq!(ips(got), (1, 1, false));

    // AAAA 一直不回来：50ms 后不等了，没查完的 AAAA 交回来
    let start = tokio::time::Instant::now();
    let got = both(
        after(10, &["1.0.0.1"]),
        after(4000, &["::1"]),
        LATE_FAMILY_WAIT,
    )
    .await;
    assert_eq!(ips(got), (1, 0, true));
    assert_eq!(start.elapsed(), Duration::from_millis(60));

    // A 是空结果：照常等 AAAA
    let got = both(after(10, &[]), after(4000, &["::1"]), LATE_FAMILY_WAIT).await;
    assert_eq!(ips(got), (0, 1, false));
}

/// 换网之前发出的查询最后才回来：它的结果照样交给等它的人，但不写进缓存，盖不掉换网后查到的。
#[tokio::test]
async fn stale_answer_does_not_overwrite_cache() {
    // 第一个查询晚 300ms 回答 1.1.1.1，之后的马上回答 2.2.2.2
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let upstream = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let mut first = true;
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let mut answer = buf[..n].to_vec();
            answer[2] |= 0x80;
            answer[7] = 1;
            let ip = if first { [1, 1, 1, 1] } else { [2, 2, 2, 2] };
            answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            answer.extend_from_slice(&ip);
            let (socket, delay) = (socket.clone(), if first { 300 } else { 0 });
            first = false;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay)).await;
                socket.send_to(&answer, from).await.unwrap();
            });
        }
    });
    let dns = Arc::new(dns(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{upstream}' }}], final: d }}"
    )));
    let resolve = |dns: Arc<Dns>| async move {
        let query = Query {
            domain: "c.test",
            inbound: None,
            purpose: Purpose::Route,
            qtype: None,
        };
        dns.resolve(&query, &[RecordType::A], &no_sets()).await.ips
    };
    let old = tokio::spawn(resolve(dns.clone()));
    tokio::time::sleep(Duration::from_millis(50)).await;
    dns.network_changed();
    let ip = |s: &str| vec![s.parse::<IpAddr>().unwrap()];
    assert_eq!(
        resolve(dns.clone()).await,
        ip("2.2.2.2"),
        "换网后不合并进旧的查询"
    );
    assert_eq!(old.await.unwrap(), ip("1.1.1.1"), "旧的照样回答等它的人");
    assert_eq!(
        resolve(dns.clone()).await,
        ip("2.2.2.2"),
        "缓存里还是换网后的"
    );
}
