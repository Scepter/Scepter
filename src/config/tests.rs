use std::net::IpAddr;
use std::time::Duration;

use ipnet::IpNet;

use super::*;
use crate::route::RejectMethod;

/// 密码写成了不加引号的数字：加载失败，但错误里没有密码（错误会进日志）。
/// 整份配置的调试输出不带机密和地址里可能的令牌（加载失败、调试日志都会格式化它）。
#[test]
fn secrets_not_in_debug() {
    let text = "dns:
  servers:
    - { tag: d, address: 'https://1.1.1.1/dns-query?key=S-DNS' }
  final: d
inbounds: []
outbounds:
  - { tag: s, type: socks, server: '1.2.3.4:1080', username: u, password: S-SOCKS }
  - tag: t
    type: trojan
    server: '1.2.3.4:443'
    password: S-TROJAN
    tls: { enabled: false }
    transport: { type: ws, path: '/ws?token=S-PATH', headers: { X-Key: S-HEADER } }
  - { tag: v, type: vless, server: '1.2.3.4:443', uuid: S-VLESS, tls: { enabled: false } }
  - { tag: h, type: hysteria2, server: '1.2.3.4:443', password: S-HY2,
      obfs: { type: salamander, password: S-OBFS } }
groups:
  - { tag: g, type: url-test, members: [s], url: 'https://u:S-USER@check.example/?k=S-PROBE' }
endpoints:
  - tag: w
    type: wireguard
    address: 10.0.0.2/32
    private-key: S-WG
    peers: [{ server: '1.2.3.4:51820', public-key: k, pre-shared-key: S-PSK, allowed-ips: 0.0.0.0/0 }]
rule-sets:
  - { tag: r, url: 'https://lists.example/r.yaml?sig=S-LIST' }
route: { final: s }";
    let debug = format!("{:?}", Config::parse(text).unwrap());
    assert!(!debug.contains("S-"), "{debug}");
}

#[test]
fn secret_not_in_error() {
    let text = "dns: { servers: [], final: x }
inbounds: []
outbounds: [{ tag: t, type: trojan, server: '1.2.3.4:443', password: 98765432, tls: { enabled: false } }]
route: { final: t }";
    let e = format!("{:#}", Config::parse(text).expect_err("数字密码要报错"));
    assert!(!e.contains("98765432"), "{e}");
    assert!(e.contains("引号"), "{e}");
    // ws 请求头的值也一样
    let text = "dns: { servers: [], final: x }
inbounds: []
outbounds: [{ tag: t, type: trojan, server: '1.2.3.4:443', password: p, tls: { enabled: false },
  transport: { type: ws, headers: { X-Key: 55667788 } } }]
route: { final: t }";
    let e = format!("{:#}", Config::parse(text).expect_err("数字值要报错"));
    assert!(!e.contains("55667788"), "{e}");
}

fn parse(extra: &str) -> anyhow::Result<Config> {
    Config::parse(&format!(
        "dns: {{ servers: [], final: x }}
route: {{ final: x }}
{extra}"
    ))
}

#[test]
fn one_or_many() {
    let m: DnsMatchConfig = serde_yaml_ng::from_str("{ purpose: dial, outbound: [a, b] }").unwrap();
    assert_eq!(m.purpose, vec![PurposeConfig::Dial]);
    assert_eq!(m.outbound, vec!["a", "b"]);
    assert!(serde_yaml_ng::from_str::<DnsMatchConfig>("{ purpose: dail }").is_err());
}

/// 动作按 `type` 解码，每种只收自己的字段。
#[test]
fn actions() {
    let action = |text: &str| serde_yaml_ng::from_str::<ActionConfig>(text);
    assert!(matches!(
        action("{ type: route, outbound: x, override: 'a.example:443' }").unwrap(),
        ActionConfig::Route {
            override_dst: Some(_),
            ..
        }
    ));
    assert!(matches!(
        action("{ type: hijack-dns }").unwrap(),
        ActionConfig::HijackDns {}
    ));
    assert!(matches!(
        action("{ type: reject }").unwrap(),
        ActionConfig::Reject {
            method: RejectMethod::Default
        }
    ));
    assert!(matches!(
        action("{ type: sniff, protocol: tls }").unwrap(),
        ActionConfig::Sniff(_)
    ));
    for bad in [
        "{ type: hijack-dns, override: 'a.example:443' }",
        "{ type: reject, method: drop, outbound: x }",
        "{ type: override, target: 'a.example:443', outbound: x }",
        "{ type: sniff, protocol: tls, outbound: x }",
        "{ type: route }",
        "hijack-dns",
    ] {
        assert!(action(bad).is_err(), "{bad}");
    }
}

/// 整份配置里不能有 null，列表里不能直接套列表；错误带位置。
#[test]
fn strict() {
    let base = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
";
    let e = |tail: &str| format!("{:#}", parse_err(&format!("{base}{tail}")));
    for (tail, want) in [
        ("route: { final: null }", "route.final: 不能写成 null"),
        (
            "route:\n  rules:\n    - match:\n      action: { type: reject }\n  final: direct",
            "match: 不能写成 null",
        ),
        (
            "route:\n  rules:\n  final: direct",
            "route.rules: 不能写成 null",
        ),
        (
            "limits: { probes: ~ }\nroute: { final: direct }",
            "limits.probes",
        ),
        ("route: [[], direct]", "列表里不能直接套列表"),
    ] {
        let e = e(tail);
        assert!(e.contains(want) && e.contains("line"), "{tail}: {e}");
    }
    // 带 type 标签的项里，结构体也不能写成序列
    let text = base.replace("type: direct }", "type: direct, resolve: [] }");
    assert!(
        format!(
            "{:#}",
            parse_err(&format!("{text}route: {{ final: direct }}"))
        )
        .contains("映射")
    );
    let wg = "endpoints:
  - { tag: w, type: wireguard, address: 10.0.0.2/32, private-key: k, listen-port: 51820,
      peers: [{ public-key: k, allowed-ips: 10.0.0.1/32 }], accept: [[]] }
route: { final: direct }";
    assert!(e(wg).contains("列表里不能直接套列表"));
}

/// 预检的错误里也不能带出值（可能是口令）：超长的数字、带 YAML 标签的值、写成映射或列表的机密。
#[test]
fn strict_errors_hide_values() {
    let long = "123456789012345678901234567890";
    let longer = "1234567890123456789012345678901234567890123";
    for (password, value) in [
        (long, long),
        (longer, longer),
        ("!!int 98765432", "98765432"),
        ("!custom S-TAG", "S-TAG"),
        ("!!int S-INT", "S-INT"),
        ("!!bool S-BOOL", "S-BOOL"),
        ("!!float S-FLOAT", "S-FLOAT"),
        ("!!null S-NULL", "S-NULL"),
        ("{ S-KEY: 1 }", "S-KEY"),
        ("[S-ITEM]", "S-ITEM"),
    ] {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: s, type: socks, server: '1.2.3.4:1080', username: u, password: {password} }}]
route: {{ final: s }}"
        );
        let e = format!("{:#}", parse_err(&text));
        assert!(!e.contains(value), "{password}: {e}");
    }
    // WebSocket 头的值同样
    let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: s, type: socks, server: '1.2.3.4:1080',
  transport: { type: ws, headers: { X-Key: { S-HEADER: 1 } } } }]
route: { final: s }";
    let e = format!("{:#}", parse_err(text));
    assert!(!e.contains("S-HEADER") && e.contains("X-Key"), "{e}");
}

fn parse_err(text: &str) -> anyhow::Error {
    Config::parse(text).expect_err(text)
}

/// 写空列表报错，不写是不限制。
#[test]
fn accept_rejects_empty_list() {
    assert!(serde_yaml_ng::from_str::<AcceptConfig>("{ network: udp, source: [] }").is_err());
    let a: AcceptConfig = serde_yaml_ng::from_str("{ network: udp, port: 53 }").unwrap();
    assert!(a.source.is_empty());
}

#[test]
fn limits() {
    let limits = |text: &str| {
        parse(&format!(
            "inbounds: []\noutbounds: []\nlimits: {{ {text} }}"
        ))
        .map(|c| c.limits)
    };
    let l = limits("udp-timeout: 2m, udp-buffer: 1MiB").unwrap();
    assert_eq!(l.udp_timeout, Duration::from_secs(120));
    assert_eq!(l.udp_buffer, 1 << 20);
    assert_eq!(l.dns_cache, 4096, "没写的用默认值");
    for bad in [
        "udp-mappings: null",
        "udp-timeout: null",
        "udp-timeout: 300",
        "udp-timeout: 5ms",
        "udp-buffer: 8MB",
        "udp-buffer: -1KiB",
        "udp-buffer: 99999999999GiB",
        "udp-mapping: 1",
    ] {
        assert!(limits(bad).is_err(), "{bad}");
    }
}

/// 宿主给的默认值只补没写的项：limits 按项补，tun 没写 mtu 时补，写了的（哪怕等于桌面默认值）照旧。
#[test]
fn parse_with_defaults() {
    let defaults = Defaults::default()
        .with_constrained_limits()
        .with_tun_mtu(4064);
    let text = "dns: { servers: [], final: x }
route: { final: x }
inbounds:
  - { tag: a, type: tun }
  - { tag: b, type: tun, mtu: 9000 }
outbounds: []
limits: { udp-mappings: 1024, udp-timeout: 3m }";
    let config = Config::parse_with(text, &defaults).unwrap();
    let mtus: Vec<u16> = config
        .inbounds
        .iter()
        .map(|i| match i {
            InboundConfig::Tun(tun) => tun.mtu(),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(mtus, vec![4064, 9000]);
    let l = &config.limits;
    assert_eq!(l.udp_mappings, 1024, "写了的照旧");
    assert_eq!(l.udp_timeout, Duration::from_secs(180));
    assert_eq!(l.tcp_connections, 192, "没写的用受限环境的");
    assert_eq!(l.udp_flows, 2048);

    // 没写 limits 时整份都是默认的；parse 等于桌面默认值
    let base = "dns: { servers: [], final: x }\nroute: { final: x }\noutbounds: []\n";
    let config = Config::parse_with(&format!("{base}inbounds: []"), &defaults).unwrap();
    assert_eq!(config.limits.dns_inflight, 32);
    let config = Config::parse(&format!("{base}inbounds: [{{ tag: a, type: tun }}]")).unwrap();
    assert_eq!(config.limits.dns_inflight, 128);
    assert!(matches!(&config.inbounds[0], InboundConfig::Tun(t) if t.mtu() == 9000));
}

/// 受限环境的默认值本身要能通过加载检查。
#[test]
fn constrained_limits_are_valid() {
    LimitsConfig::constrained().check().unwrap();
}

#[test]
fn unknown_fields() {
    let socks_with_users =
        "inbounds: [{ tag: s, type: socks, listen: '127.0.0.1:1080', users: [] }]
outbounds: []";
    assert!(parse(socks_with_users).is_err());
    let direct_with_detour = "inbounds: []
outbounds: [{ tag: d, type: direct, detour: x }]";
    assert!(parse(direct_with_detour).is_err());
    assert!(
        parse(
            "inbounds: []
outbounds: [{ tag: d, type: direct }]"
        )
        .is_ok()
    );
}

/// 按托管模式准备，返回网卡设置。
fn hosted(config: Config) -> anyhow::Result<HostedTun> {
    let never = Default::default();
    let prepared = tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(crate::HostedPrepared::new(config, &never))?;
    Ok(prepared.settings().clone())
}

#[test]
fn hosted_tun() {
    let config = |inbounds: &str| {
        Config::parse(&format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: {inbounds}
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
        ))
        .unwrap()
    };
    let tun = hosted(config(
            "[{ tag: t, type: tun, system-dns: true, mtu: 1500, address: [10.0.0.1/30, 'fd00::1/126'] }]",
        ))
        .unwrap();
    assert_eq!(tun.mtu, 1500);
    assert_eq!(
        tun.dns,
        vec![
            "10.0.0.2".parse::<IpAddr>().unwrap(),
            "fd00::2".parse().unwrap()
        ]
    );
    assert!(tun.routes.is_empty(), "没开 auto-route 时不装路由");
    let tun = hosted(config("[{ tag: t, type: tun }]")).unwrap();
    assert_eq!(tun.address, inbound::default_tun_address());
    assert!(tun.dns.is_empty(), "没开 system-dns");

    // auto-route：只给 address 有的那种 IP 装默认路由，route-exclude 也只留这种 IP 的
    let tun = hosted(config(
        "[{ tag: t, type: tun, auto-route: true, route-exclude: [192.168.0.0/16, 'fd00::/8'] }]",
    ))
    .unwrap();
    let nets = |v: &[&str]| {
        v.iter()
            .map(|n| n.parse::<IpNet>().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(tun.routes, nets(&["0.0.0.0/0"]));
    assert_eq!(tun.route_exclude, nets(&["192.168.0.0/16"]));
    let tun = hosted(config(
        "[{ tag: t, type: tun, auto-route: true, address: [10.0.0.1/30, 'fd00::1/126'] }]",
    ))
    .unwrap();
    assert_eq!(tun.routes, nets(&["0.0.0.0/0", "::/0"]));

    for bad in [
        "[]",
        "[{ tag: t, type: tun }, { tag: u, type: tun, address: 10.1.0.1/30 }]",
        "[{ tag: t, type: tun, auto-route: true, strict-route: true }]",
        "[{ tag: t, type: tun, route-exclude: 192.168.0.0/16 }]",
    ] {
        assert!(hosted(config(bad)).is_err(), "{bad}");
    }
    // 托管模式下 TUN 之外的入站照常可以有
    let mixed = "[{ tag: t, type: tun }, { tag: s, type: socks, listen: '127.0.0.1:1080' }]";
    assert!(hosted(config(mixed)).is_ok());
}

/// fake-ip 和 TUN：没开 auto-route 的托管网卡只接管地址池（网卡有的那种 IP）；地址池不能和网卡网段、
/// route-exclude 重叠。
#[test]
fn hosted_fake_ip() {
    let config = |inbounds: &str| {
        Config::parse(&format!(
            "dns:
  servers:
    - {{ tag: d, address: 'udp://1.1.1.1' }}
    - {{ tag: f, type: fake-ip, inet4-range: 198.18.0.0/15, inet6-range: 'fc00::/18' }}
  final: d
inbounds: {inbounds}
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
        ))
        .unwrap()
    };
    let tun = hosted(config("[{ tag: t, type: tun }]")).unwrap();
    assert_eq!(tun.routes, vec!["198.18.0.0/15".parse::<IpNet>().unwrap()]);
    let tun = hosted(config("[{ tag: t, type: tun, auto-route: true }]")).unwrap();
    assert_eq!(tun.routes, vec!["0.0.0.0/0".parse::<IpNet>().unwrap()]);
    for bad in [
        "[{ tag: t, type: tun, address: 198.19.0.1/30 }]",
        "[{ tag: t, type: tun, auto-route: true, route-exclude: 198.0.0.0/8 }]",
    ] {
        assert!(hosted(config(bad)).is_err(), "{bad}");
    }
}
