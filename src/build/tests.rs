use std::net::IpAddr;

use ipnet::IpNet;

use super::tun::check_tun_address;
use super::*;
use crate::build::graph::MAX_DNS_DIAL_DEPTH;
use crate::build::plan::MAX_GROUP_DEPTH;
use crate::config::tun_peer;
use crate::session::{Address, Network};

/// tproxy 入站的检查（docs/design/tproxy.md 第 1 节）。
#[test]
fn tproxy_checks() {
    let check = |listen: &str, hosted: bool, linux: bool| {
        check_tproxy(listen.parse().unwrap(), hosted, linux).map_err(|e| e.to_string())
    };
    check("[::]:7893", false, true).unwrap();
    check("127.0.0.1:7893", false, true).unwrap();
    for (listen, hosted, linux, want) in [
        ("[::]:0", false, true, "端口"),
        ("[::]:7893", true, true, "托管"),
        ("[::]:7893", false, false, "只支持 Linux"),
    ] {
        let e = check(listen, hosted, linux).unwrap_err();
        assert!(e.contains(want), "{listen}: {e}");
    }

    // 不管防火墙：写了旧的自动规则的字段要报错，不能悄悄忽略
    let e = Config::parse(
        "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: [{ tag: tp, type: tproxy, listen: '[::]:7893', auto-rules: true }]
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }",
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("auto-rules"), "{e:#}");
}

fn build_yaml(route: &str) -> anyhow::Result<Tunnel> {
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:1080' }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {route}"
    );
    build(&Config::parse(&text)?, &Dialer::default())
}

/// 出站模式的目标：默认值、检查，启动（build）和预览（preview）结果一致。
#[test]
fn mode_targets() {
    let parse = |outbounds: &str, route: &str| {
        Config::parse(&format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
outbounds: {outbounds}
route: {route}"
        ))
    };
    let preview = |outbounds: &str, route: &str| {
        let config = parse(outbounds, route)?;
        let info = config.preview(&SavedPolicy::default())?.1;
        let built = build(&config, &Dialer::default())?.router().mode();
        assert_eq!(info, built, "预览和启动的结果一致");
        anyhow::Ok((info.mode.to_string(), info.global, info.direct))
    };
    let found = |m: &str, g: &str, d: &str| (m.to_string(), g.to_string(), d.to_string());
    let nodes = "[{ tag: s, type: socks, server: '127.0.0.1:1080' }, { tag: d1, type: direct }, { tag: d2, type: direct }]";
    // global 默认是 final，direct 默认是第一个 direct 节点
    assert_eq!(
        preview(nodes, "{ final: s }").unwrap(),
        found("rule", "s", "d1")
    );
    assert_eq!(
        preview(
            nodes,
            "{ final: s, default-mode: global, global: d1, direct: d2 }"
        )
        .unwrap(),
        found("global", "d1", "d2")
    );
    // 没有 direct 节点：内核自己建一个
    let socks = "[{ tag: s, type: socks, server: '127.0.0.1:1080' }]";
    assert_eq!(
        preview(socks, "{ final: s }").unwrap(),
        found("rule", "s", "/direct")
    );
    // 叫 direct 的不是 direct 节点：照样能启动，自己建的节点不和它重名
    let named = "[{ tag: direct, type: socks, server: '127.0.0.1:1080' }]";
    assert_eq!(
        preview(named, "{ final: direct }").unwrap(),
        found("rule", "direct", "/direct")
    );
    let errors = [
        (nodes, "{ final: s, global: x }", "route.global"),
        (nodes, "{ final: s, direct: s }", "不是 direct 节点"),
        (nodes, "{ final: s, direct: x }", "route.direct"),
        (
            nodes,
            "{ final: s, default-mode: Global }",
            "unknown variant",
        ),
        (
            "[{ tag: '/direct', type: socks, server: '127.0.0.1:1080' }]",
            "{ final: '/direct' }",
            "不能包含 `/`",
        ),
    ];
    // 预览自己就要报出来（App 只调预览），启动当然也通不过
    for (outbounds, route, want) in errors {
        let e = parse(outbounds, route).and_then(|c| c.preview(&SavedPolicy::default()).map(drop));
        let e = format!("{:#}", e.unwrap_err());
        assert!(e.contains(want), "{route}: {e}");
        assert!(preview(outbounds, route).is_err(), "{route}");
    }
}

/// 根目录的 config.yaml 是范本，配置结构改了它也要跟着改。
#[test]
fn sample() {
    let config = Config::parse(include_str!("../../config.yaml")).unwrap();
    build(&config, &Dialer::default()).unwrap();
}

#[test]
fn references() {
    assert!(build_yaml("{ final: direct }").is_ok());
    assert!(build_yaml("{ final: proxy }").is_err());
    assert!(
        build_yaml(
            "{ rules: [{ match: { port: 53 }, action: { type: hijack-dns } }], final: direct }"
        )
        .is_ok()
    );
    // 没有动作的规则
    assert!(build_yaml("{ rules: [{ match: { port: 53 } }], final: direct }").is_err());
    // override 可以单独一种动作（改写后继续匹配），也可以写在 route 里（改写后交出）
    let rule = |r: &str| build_yaml(&format!("{{ rules: [{r}], final: direct }}"));
    assert!(
        rule("{ match: { port: 80 }, action: { type: override, target: '10.0.0.5:80' } }").is_ok()
    );
    assert!(
            rule("{ match: { port: 80 }, action: { type: route, outbound: direct, override: '10.0.0.5:80' } }")
                .is_ok()
        );
    // 每种动作只能写自己的字段
    assert!(
        rule("{ match: { port: 53 }, action: { type: hijack-dns, override: '10.0.0.5:53' } }")
            .is_err()
    );
    assert!(
            rule("{ match: { port: 80 }, action: { type: override, target: '10.0.0.5:80', outbound: direct } }")
                .is_err()
        );
    assert!(rule("{ match: { port: 80 }, action: { type: route } }").is_err());
    assert!(rule("{ match: { port: 80 }, action: { type: route, outbound: x } }").is_err());
    // 改写的目标要是 host:port
    assert!(
        rule("{ match: { port: 80 }, action: { type: route, outbound: direct, override: x } }")
            .is_err()
    );
    assert!(rule("{ match: { port: 80 }, action: { type: override, target: x } }").is_err());
    // 引用不存在的入站
    assert!(rule("{ match: { inbound: x }, action: { type: route, outbound: direct } }").is_err());
}

/// 规则的动作：override 只改写目标、继续匹配；route 带 override 时改写和交出是一步，条件只按原目标判断一次，
/// 后面的规则看不到改写后的目标。
#[tokio::test]
async fn rule_actions() {
    let tunnel = build_yaml(
            "{ rules: [
                { match: { port: 80 }, action: { type: override, target: 'b.test:81' } },
                { match: { port: 81 }, action: { type: route, outbound: direct, override: 'c.test:82' } },
                { match: { port: 82 }, action: { type: reject } }],
              final: direct }",
        )
        .unwrap();
    let route = async |dst: &str| {
        let addr = "127.0.0.1:1".parse().unwrap();
        let mut meta = crate::session::Metadata::new(
            "in".into(),
            Network::Tcp,
            addr,
            Address::parse(dst).unwrap(),
        );
        let (action, rule) = tunnel.router().route(&mut meta, tunnel.dns()).await;
        (action.to_string(), rule.to_string(), meta.dst.to_string())
    };
    let found = |a: &str, r: &str, d: &str| (a.to_string(), r.to_string(), d.to_string());
    assert_eq!(
        route("a.test:80").await,
        found("direct", "#2 port=81", "c.test:82"),
        "改写后继续匹配到第 2 条，第 2 条改写后直接交出"
    );
    assert_eq!(
        route("c.test:82").await,
        found("reject", "#3 port=82", "c.test:82")
    );
}

/// reject：方法只能写在 reject 动作里，没写是 default。
#[test]
fn reject_rules() {
    let rule = |r: &str| build_yaml(&format!("{{ rules: [{r}], final: direct }}"));
    assert!(rule("{ match: { port: 80 }, action: { type: reject } }").is_ok());
    assert!(rule("{ match: { port: 80 }, action: { type: reject, method: default } }").is_ok());
    assert!(rule("{ match: { port: 80 }, action: { type: reject, method: drop } }").is_ok());
    assert!(rule("{ match: { port: 80 }, action: { type: reject, method: reply } }").is_err());
    assert!(
        rule("{ match: { port: 80 }, action: { type: reject, method: drop, outbound: direct } }")
            .is_err()
    );
    assert!(
        rule("{ match: { port: 80 }, action: { type: reject, override: '10.0.0.5:80' } }").is_err()
    );
    assert!(
        rule("{ match: { port: 80 }, action: { type: route, outbound: direct, method: drop } }")
            .is_err()
    );
    assert!(rule("{ match: { port: 53 }, action: { type: hijack-dns, method: drop } }").is_err());
    // final 只能是出站
    assert!(build_yaml("{ final: reject }").is_err());
}

/// network 条件：只写 icmp 时不能配端口、改写、劫持（永远不会命中）；和 tcp、udp 一起写时可以。
#[test]
fn network_rules() {
    let rule = |r: &str| build_yaml(&format!("{{ rules: [{r}], final: direct }}"));
    let error = |r: &str| format!("{:#}", rule(r).err().expect("应该报错"));
    assert!(rule("{ match: { network: icmp }, action: { type: reject } }").is_ok());
    assert!(
        rule("{ match: { network: [tcp, udp, icmp] }, action: { type: route, outbound: direct } }")
            .is_ok()
    );
    assert!(
        rule("{ match: { network: quic }, action: { type: route, outbound: direct } }").is_err()
    );
    assert!(
        error("{ match: { network: icmp, port: 80 }, action: { type: route, outbound: direct } }")
            .contains("port")
    );
    assert!(
        error("{ match: { network: icmp }, action: { type: hijack-dns } }").contains("hijack-dns")
    );
    assert!(
            error("{ match: { network: icmp }, action: { type: route, outbound: direct, override: '10.0.0.5:80' } }")
                .contains("override")
        );
    assert!(
        error("{ match: { network: icmp }, action: { type: override, target: '10.0.0.5:80' } }")
            .contains("override")
    );
    assert!(
        rule("{ match: { network: [udp, icmp], port: 53 }, action: { type: hijack-dns } }").is_ok()
    );
}

/// 域名字段写错时，报出是第几条路由规则、哪个字段的第几项。
#[test]
fn domain_rules() {
    let rule = |m: &str| {
        build_yaml(&format!(
            "{{ rules: [{{ match: {{ port: 1 }}, action: {{ type: route, outbound: direct }} }}, \
                 {{ match: {m}, action: {{ type: route, outbound: direct }} }}], final: direct }}"
        ))
    };
    assert!(rule("{ domain-keyword: a, domain-wildcard: '*.b', domain-regex: '^c$' }").is_ok());
    let error = |m: &str| format!("{:#}", rule(m).err().expect("应该报错"));
    let e = error("{ domain-regex: ['^a$', '('] }");
    assert!(
        e.contains("第 2 条路由规则") && e.contains("match.domain-regex 第 2 项"),
        "{e}"
    );
    let e = error("{ domain: '*.a.com' }");
    assert!(e.contains("domain-wildcard"), "{e}");
    assert!(rule("{ domain-keyword: '' }").is_err());
    assert!(rule("{ domain-glob: a }").is_err(), "不认识的字段");
    // IPv4 映射的 IPv6 网段永远不会命中（目标、解析结果里的这种地址都换成了 IPv4）
    let e = error("{ ip-cidr: ['fd00::/8', '::ffff:192.168.0.0/112'] }");
    assert!(
        e.contains("第 2 条路由规则")
            && e.contains("match.ip-cidr 第 2 项 ::ffff:192.168.0.0/112")
            && e.contains("192.168.0.0/16"),
        "{e}"
    );
    assert!(rule("{ ip-cidr: ['::/0', '10.0.0.0/8'] }").is_ok());
}

/// 嗅探规则（docs/design/sniff.md 第 2 节）：动作里只能写嗅探的字段；协议要和 network 对得上；时限有上下限。
#[test]
fn sniff_rules() {
    let rule = |m: &str, sniff: &str| {
        build_yaml(&format!(
            "{{ rules: [{{ match: {m}, action: {{ type: sniff{sniff} }} }}], final: direct }}"
        ))
    };
    let error = |m: &str, sniff: &str| format!("{:#}", rule(m, sniff).err().expect("应该报错"));
    assert!(rule("{}", ", protocol: [tls, http, quic]").is_ok());
    assert!(
        rule(
            "{ network: tcp }",
            ", protocol: tls, timeout: 1s, skip-domain: +.a.test"
        )
        .is_ok()
    );
    assert!(error("{}", ", protocol: tls, outbound: direct").contains("unknown field"));
    assert!(error("{}", ", protocol: tls, method: drop").contains("unknown field"));
    assert!(error("{}", ", protocol: tls, target: 'a.test:1'").contains("unknown field"));
    assert!(error("{ network: udp }", ", protocol: [tls, http]").contains("对不上"));
    assert!(error("{}", ", protocol: tls, timeout: 3s").contains("timeout"));
    assert!(error("{}", ", protocol: tls, skip-domain: '*.a'").contains("skip-domain"));
    assert!(rule("{}", ", protocol: []").is_err(), "协议不能是空的");
    assert!(rule("{}", ", protocol: ssh").is_err(), "不认识的协议");
    assert!(rule("{}", "").is_err(), "协议必填");
}

/// `outbounds`、`groups` 是 YAML 列表。
fn build_groups(
    outbounds: &str,
    groups: &str,
    selections: &[(&str, &str)],
) -> anyhow::Result<Tunnel> {
    let text = format!(
        "dns:
  servers: [{{ tag: d, address: 'udp://1.1.1.1' }}]
  rules: [{{ match: {{ outbound: direct }}, server: d }}]
  final: d
inbounds: [{{ tag: t, type: tun }}]
outbounds: {outbounds}
groups: {groups}
route: {{ final: direct }}"
    );
    let selections = selections
        .iter()
        .map(|(g, m)| (g.to_string(), m.to_string()))
        .collect();
    let config = Config::parse(&text)?;
    // 和 NE 启动时一样走托管模式（App 的预览对照的就是它）
    let saved = SavedPolicy {
        selections,
        mode: None,
    };
    let built = build_from(
        &config,
        None,
        &saved,
        &Dialer::default(),
        true,
        &Overrides::new(),
        None,
    );
    // 离线预览和启动共用分组规则（docs/design/groups.md 第 8 节）：这些配置只有分组可能写错，
    // 两条路径要么都失败，要么得到相同的分组
    let preview = config.preview(&saved).map(|p| p.0);
    match (&built, &preview) {
        (Ok(tunnel), Ok(preview)) => assert_eq!(&snapshot(tunnel), preview),
        (Err(_), Err(_)) => {}
        _ => panic!(
            "预览和启动结果不同：{:?} / {:?}",
            built.as_ref().err(),
            preview.as_ref().err()
        ),
    }
    built
}

/// 运行中的分组（`Control::groups` 列出的那份）投影成预览的样子。
fn snapshot(tunnel: &Tunnel) -> Vec<GroupPreview> {
    tunnel
        .listing()
        .iter()
        .map(|g| {
            let info = g.info();
            GroupPreview {
                tag: info.tag,
                kind: info.kind,
                members: info
                    .members
                    .into_iter()
                    .map(|m| MemberPreview {
                        tag: m.tag,
                        kind: m.kind,
                    })
                    .collect(),
                selected: (info.kind == "selector").then_some(info.selected),
                ui: info.ui,
            }
        })
        .collect()
}

/// 预览：selector 启动时的选择，嵌套时 selected 是直接成员；自动分组没有选择（启动时暂用第一个成员）；
/// 读两次不推进 load-balance；规范等价、字节不同的两个 tag 是两个分组。和启动的一致由 `build_groups` 检查。
#[test]
fn preview_groups() {
    let outbounds =
        "[{ tag: a, type: direct }, { tag: b, type: direct }, { tag: direct, type: direct }]";
    let groups = "[{ tag: proxy, type: selector, members: [auto, lb, a], default: a },
                       { tag: auto, type: url-test, members: [b, a] },
                       { tag: fb, type: fallback, members: [b, a] },
                       { tag: lb, type: load-balance, members: [b, a] },
                       { tag: \"\\u00e9\", type: selector, members: [a, b] },
                       { tag: \"e\\u0301\", type: selector, members: [a, b] }]";
    let saved = [("proxy", "auto"), ("\u{e9}", "b")];
    let tunnel = build_groups(outbounds, groups, &saved).unwrap();
    let preview = snapshot(&tunnel);
    let selected: Vec<_> = preview
        .iter()
        .map(|g| (g.tag.as_str(), g.kind, g.selected.as_deref()))
        .collect();
    assert_eq!(
        selected,
        // 按书写顺序，不是依赖顺序：proxy 点名了写在后面的 auto、lb，仍排在最前
        [
            ("proxy", "selector", Some("auto")),
            ("auto", "url-test", None),
            ("fb", "fallback", None),
            ("lb", "load-balance", None),
            ("\u{e9}", "selector", Some("b")),
            ("e\u{301}", "selector", Some("a")),
        ]
    );
    // 启动时自动分组暂用第一个成员
    let first: Vec<_> = tunnel.groups().iter().map(|g| g.info().selected).collect();
    assert_eq!(first, ["b", "b", "auto", "b", "b", "a"]);
    let config = Config::parse(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
outbounds: {outbounds}
groups: {groups}
route: {{ final: direct }}"
    ))
    .unwrap();
    let saved = SavedPolicy {
        selections: saved
            .iter()
            .map(|(g, m)| (g.to_string(), m.to_string()))
            .collect(),
        mode: None,
    };
    let first = config.preview(&saved).unwrap().0;
    assert_eq!(first, config.preview(&saved).unwrap().0);
    // 成员带着配置里的 type：分组是种类，节点是协议
    let proxy = first.iter().find(|g| g.tag == "proxy").unwrap();
    let kinds: Vec<_> = proxy.members.iter().map(|m| m.kind).collect();
    assert_eq!(kinds, ["url-test", "load-balance", "direct"]);
    assert_eq!(first, preview);
    // 只检查分组：路由引用不存在的出站时预览照样成功，启动才报错
    let config = Config::parse(
        "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct, rules: [{ match: {}, action: { type: route, outbound: nowhere } }] }",
    )
    .unwrap();
    assert_eq!(config.preview(&SavedPolicy::default()).unwrap().0, []);
    assert!(build(&config, &Dialer::default()).is_err());
}

/// 分组的 `ui` 原样进快照和预览（`build_groups` 对照两边）：写了才有，没写的字段是默认值。
/// 隐藏的分组照样能当成员、被选中。节点不能写 `ui`，`ui` 只能是字段名写对的映射。
#[test]
fn group_ui() {
    let tunnel = build_groups(
        "[{ tag: a, type: direct }, { tag: b, type: direct }, { tag: direct, type: direct }]",
        "[{ tag: proxy, type: selector, members: [lb, a], default: lb, ui: {} },
              { tag: lb, type: load-balance, members: [a, b], ui: { hidden: true } },
              { tag: fb, type: fallback, members: [a] }]",
        &[],
    )
    .unwrap();
    let json: Vec<_> = tunnel
        .listing()
        .iter()
        .map(|g| {
            let info = serde_json::to_value(g.info()).unwrap();
            (info["tag"].clone(), info.get("ui").cloned())
        })
        .collect();
    assert_eq!(
        json,
        [
            ("proxy".into(), Some(serde_json::json!({ "hidden": false }))),
            ("lb".into(), Some(serde_json::json!({ "hidden": true }))),
            ("fb".into(), None),
        ]
    );
    assert_eq!(tunnel.listing()[0].info().selected, "lb");

    // 节点不能写 ui
    let e = error(build_groups(
        "[{ tag: direct, type: direct, ui: { hidden: true } }]",
        "[]",
        &[],
    ));
    assert!(e.contains("unknown field `ui`"), "{e}");
    let direct = "[{ tag: direct, type: direct }]";
    for (group, want) in [
        (
            "{ tag: p, type: selector, members: [direct], ui: { hiden: true } }",
            "unknown field `hiden`",
        ),
        (
            "{ tag: p, type: url-test, members: [direct], ui: { icon: x } }",
            "unknown field `icon`",
        ),
        // 按字段顺序写的序列、数字键都不能当成 hidden: true
        (
            "{ tag: p, type: selector, members: [direct], ui: [true] }",
            "要写成映射",
        ),
        (
            "{ tag: p, type: selector, members: [direct], ui: null }",
            "不能写成 null",
        ),
        (
            "{ tag: p, type: selector, members: [direct], ui: { 0: true } }",
            "invalid type",
        ),
        (
            "{ tag: p, type: selector, members: [direct], ui: { hidden: false, hidden: true } }",
            "duplicate",
        ),
    ] {
        let e = error(build_groups(direct, &format!("[{group}]"), &[]));
        assert!(e.contains(want), "{group}: {e}");
    }
}

fn selected(tunnel: &Tunnel) -> Vec<(String, String)> {
    tunnel
        .groups()
        .iter()
        .map(|g| {
            let info = g.info();
            (info.tag, info.selected)
        })
        .collect()
}

fn error(result: anyhow::Result<Tunnel>) -> String {
    format!("{:#}", result.err().expect("应当报错"))
}

/// `servers`、`outbounds` 是 YAML 列表的内容。
fn build_detour(servers: &str, outbounds: &str) -> anyhow::Result<Tunnel> {
    build_detour_groups(servers, outbounds, "")
}

/// 同 [`build_detour`]，`groups` 也是 YAML 列表的内容。
fn build_detour_groups(servers: &str, outbounds: &str, groups: &str) -> anyhow::Result<Tunnel> {
    let text = format!(
        "dns: {{ servers: [{servers}], final: l }}
inbounds: []
outbounds: [{outbounds}]
groups: [{groups}]
route: {{ final: direct }}"
    );
    build(&Config::parse(&text)?, &Dialer::default())
}

const LOCAL: &str = "{ tag: l, address: 'udp://1.1.1.1' }";

/// 没写 server-resolver 的节点按分流表选服务器（purpose=node），选出的依赖照样检查环，报错指出是哪条规则。
#[test]
fn resolver_from_rules() {
    let with_rules = |rules: &str| {
        let text = format!(
            "dns:
  servers:
    - {{ tag: local, address: 'udp://1.1.1.1' }}
    - {{ tag: remote, address: 'https://8.8.8.8/dns-query', detour: proxy }}
  rules: [{rules}]
  final: remote
inbounds: []
outbounds:
  - {{ tag: direct, type: direct }}
  - {{ tag: ip, type: socks, server: '1.2.3.4:1080' }}
  - {{ tag: hk, type: socks, server: 'hk.example:1080' }}
groups: [{{ tag: proxy, type: selector, members: [ip, hk] }}]
route: {{ final: direct }}"
        );
        build(&Config::parse(&text)?, &Dialer::default())
    };
    // 常见写法：final 走代理，节点没写 server-resolver。没选中的 hk 也会绕回 remote
    let e = error(with_rules(""));
    assert!(
            e.contains(
                "DNS `remote` -detour-> `proxy` -成员-> `hk` -解析 hk.example（dns.final）-> DNS `remote`"
            ),
            "{e}"
        );
    // 节点统一问 local
    with_rules("{ match: { purpose: node }, server: local }").unwrap();
    // 按出站点名也行；purpose: dial 的规则接不住节点解析
    with_rules("{ match: { outbound: hk }, server: local }").unwrap();
    let e = error(with_rules("{ match: { purpose: dial }, server: local }"));
    assert!(e.contains("（dns.final）"), "{e}");
    let e = error(with_rules(
        "{ match: { purpose: dial }, server: local }, { match: { domain: hk.example }, server: remote }",
    ));
    assert!(
        e.contains("-解析 hk.example（dns.rules 第 2 条）-> DNS `remote`"),
        "{e}"
    );
    assert!(e.contains("加一条 purpose: node 的规则"), "{e}");
    // 节点地址是 IP，只有按分流表选出的 ECH 服务器绕回来
    let text = "dns:
  servers: [{ tag: r, address: 'udp://8.8.8.8', detour: t }]
  final: r
inbounds: []
outbounds:
  - { tag: direct, type: direct }
  - { tag: t, type: trojan, server: '1.2.3.4:443', password: p, tls: { enabled: true, server-name: t.test, ech: { enabled: true } } }
route: { final: direct }";
    let e = error(build(&Config::parse(text).unwrap(), &Dialer::default()));
    assert!(
        e.contains("DNS `r` -detour-> `t` -查 t.test 的 ECH（dns.final）-> DNS `r`"),
        "{e}"
    );
    assert!(e.contains("给节点写上 tls.ech.resolver"), "{e}");
    // 显式 server-resolver 成环：不给加规则的提示，节点名里有什么字也一样
    let e = error(build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: '（dns.final）' }}"),
        "{ tag: direct, type: direct }, \
             { tag: '（dns.final）', type: socks, server: 'x.test:1080', server-resolver: r }",
    ));
    assert!(e.contains("-server-resolver-> DNS `r`"), "{e}");
    assert!(!e.contains("purpose: node"), "{e}");
    // 节点的域名不能编码成查询：加载时就报
    for resolve in ["", ", server-resolver: l"] {
        let text = format!(
                "dns: {{ servers: [{{ tag: l, address: 'udp://1.1.1.1' }}], final: l }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}, {{ tag: a, type: socks, server: 'bad..example:1080'{resolve} }}]
route: {{ final: direct }}"
            );
        let e = error(build(&Config::parse(&text).unwrap(), &Dialer::default()));
        assert!(e.contains("bad..example"), "{resolve}: {e}");
    }
    // 规则的 outbound 写成分组：先报这个，不报由它引出的环
    let e = error(with_rules("{ match: { outbound: proxy }, server: local }"));
    assert!(e.contains("`proxy` 是分组"), "{e}");
}

/// DNS 拨号依赖成环时报出整条路径（docs/design/dns-detour.md 第 3 节）。
#[test]
fn detour_cycles() {
    let direct = "{ tag: direct, type: direct }";
    // DNS -detour-> 节点 -server-resolver-> 同一台 DNS
    let e = error(build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: a }}"),
        &format!("{direct}, {{ tag: a, type: socks, server: 'x.test:1080', server-resolver: r }}"),
    ));
    assert!(
        e.contains("DNS 拨号依赖成环：DNS `r` -detour-> `a` -server-resolver-> DNS `r`"),
        "{e}"
    );
    // 经过分组里没选中的成员
    let e = error(build_detour_groups(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: g }}"),
        &format!("{direct}, {{ tag: a, type: socks, server: 'x.test:1080', server-resolver: r }}"),
        "{ tag: g, type: selector, members: [direct, a] }",
    ));
    assert!(
        e.contains("DNS `r` -detour-> `g` -成员-> `a` -server-resolver-> DNS `r`"),
        "{e}"
    );
    // 两台 DNS 互相
    let e = error(build_detour(
        &format!(
            "{LOCAL}, {{ tag: r1, address: 'udp://8.8.8.8', detour: a }}, \
                 {{ tag: r2, address: 'udp://8.8.4.4', detour: b }}"
        ),
        &format!(
            "{direct}, {{ tag: a, type: socks, server: 'x.test:1080', server-resolver: r2 }}, \
                 {{ tag: b, type: socks, server: 'y.test:1080', server-resolver: r1 }}"
        ),
    ));
    assert!(
        e.contains("-server-resolver-> DNS `r2` -detour-> `b`"),
        "{e}"
    );
    // 节点地址是 IP，但 ECH 要问这台 DNS（继承写出来的 server-resolver）
    let e = error(build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: t }}"),
        &format!(
            "{direct}, {{ tag: t, type: trojan, server: '1.2.3.4:443', server-resolver: r, password: p, \
                 tls: {{ enabled: true, server-name: t.test, ech: {{ enabled: true }} }} }}"
        ),
    ));
    assert!(
        e.contains("`t` -server-resolver（查 ECH）-> DNS `r`"),
        "{e}"
    );
}

/// 节点的 detour（docs/design/layers.md 第 5 节）：引用要存在，不能成环（包括经过分组、经过 DNS），不能太深。
#[test]
fn outbound_detour_checks() {
    let socks = |tag: &str, detour: &str| {
        format!("{{ tag: {tag}, type: socks, server: '1.2.3.4:1080', detour: {detour} }}")
    };
    let direct = "{ tag: direct, type: direct }";
    // 引用不存在
    let e = error(build_detour(
        LOCAL,
        &format!("{direct}, {}", socks("a", "nope")),
    ));
    assert!(
        e.contains("a 的 detour") && e.contains("`nope` 不存在"),
        "{e}"
    );
    // 写成 null、空着：不能悄悄变成直连
    for detour in ["null", "''", "~"] {
        let e = error(build_detour(
            LOCAL,
            &format!("{direct}, {}", socks("a", detour)),
        ));
        assert!(e.contains("detour") || e.contains("null"), "{detour}: {e}");
    }
    // 自己经过自己、互相经过、经过包含自己的分组
    let e = error(build_detour(
        LOCAL,
        &format!("{direct}, {}", socks("a", "a")),
    ));
    assert!(e.contains("拨号依赖成环：`a` -detour-> `a`"), "{e}");
    let e = error(build_detour(
        LOCAL,
        &format!("{direct}, {}, {}", socks("a", "b"), socks("b", "a")),
    ));
    assert!(e.contains("`a` -detour-> `b` -detour-> `a`"), "{e}");
    let e = error(build_detour_groups(
        LOCAL,
        &format!("{direct}, {}", socks("a", "g")),
        "{ tag: g, type: selector, members: [direct, a] }",
    ));
    assert!(e.contains("`a` -detour-> `g` -成员-> `a`"), "{e}");
    // hysteria2 的外层经 detour：同样参与判环（经过包含自己的分组）
    let e = error(build_detour_groups(
        LOCAL,
        &format!(
            "{direct}, {{ tag: h, type: hysteria2, server: '1.2.3.4:443', password: x, detour: g }}"
        ),
        "{ tag: g, type: selector, members: [direct, h] }",
    ));
    assert!(e.contains("`h` -detour-> `g` -成员-> `h`"), "{e}");
    // hysteria2 经 socks 合法
    build_detour(
            LOCAL,
            &format!(
                "{direct}, {}, {{ tag: h, type: hysteria2, server: '1.2.3.4:443', password: x, detour: a }}",
                socks("a", "direct")
            ),
        )
        .unwrap();
    // 没被路由引用、没选中的成员成环也要报
    let e = error(build_detour_groups(
        LOCAL,
        &format!("{direct}, {}", socks("a", "g")),
        "{ tag: g, type: selector, members: [direct, a] }",
    ));
    assert!(e.contains("成环"), "{e}");
    // 经过 DNS：DNS r 经过 s，s 的 ECH 要问 r（s 的地址是 IP，只有 ECH 这条边）
    let e = error(build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: s }}"),
        &format!(
            "{direct}, {{ tag: s, type: socks, server: '1.2.3.4:1080', \
                 tls: {{ enabled: true, server-name: s.test, ech: {{ enabled: true, resolver: r }} }} }}"
        ),
    ));
    assert!(
        e.contains("DNS `r` -detour-> `s` -tls.ech.resolver-> DNS `r`"),
        "{e}"
    );
    // DNS 经过 a，a 经过 b，b 的地址要问 r
    let e = error(build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: a }}"),
        &format!(
            "{direct}, {}, {{ tag: b, type: socks, server: 'b.example:1080', server-resolver: r }}",
            socks("a", "b")
        ),
    ));
    assert!(
        e.contains("DNS `r` -detour-> `a` -detour-> `b` -server-resolver-> DNS `r`"),
        "{e}"
    );
    // 深度：一条链最多 8 个 detour
    let chain = |n: usize| {
        let mut outbounds = vec![direct.to_string()];
        for i in 0..n {
            outbounds.push(socks(&format!("n{i}"), &format!("n{}", i + 1)));
        }
        outbounds.push(format!(
            "{{ tag: n{n}, type: socks, server: '1.2.3.4:1080' }}"
        ));
        build_detour(LOCAL, &outbounds.join(", "))
    };
    chain(8).unwrap();
    assert!(error(chain(9)).contains("detour 太深"));
    // 不成环的都行：指向分组、指向 direct、后面才写的
    build_detour_groups(
        LOCAL,
        &format!(
            "{direct}, {}, {}, {}",
            socks("a", "g"),
            socks("b", "direct"),
            socks("c", "a")
        ),
        "{ tag: g, type: selector, members: [b, direct] }",
    )
    .unwrap();
}

/// 节点只弱引用 detour：只被 detour 引用的节点由实例持有，能选到；实例停了都能释放。
#[test]
fn outbound_detour_held() {
    let tunnel = build_detour_groups(
        LOCAL,
        "{ tag: direct, type: socks, server: '1.2.3.4:1080', detour: only }, \
             { tag: only, type: socks, server: '1.2.3.5:1080', detour: g }, \
             { tag: last, type: direct }",
        "{ tag: g, type: selector, members: [last] }, \
             { tag: top, type: selector, members: [direct] }",
    )
    .unwrap();
    let top = tunnel
        .groups()
        .iter()
        .find(|g| g.tag() == "top")
        .cloned()
        .unwrap();
    let picked = Outbound::Group(top).pick().unwrap();
    assert_eq!(picked.path(), ["direct", "only", "last"]);
    assert_eq!(picked.via_hops(), ["only", "g/last"]);
    assert_eq!(picked.to_string(), "top/direct 经 only 经 g/last");
    let node = Arc::downgrade(&picked.via.as_ref().unwrap().node);
    drop(picked);
    drop(tunnel);
    assert!(
        node.upgrade().is_none(),
        "detour 的节点成环了，停止后释放不掉"
    );
}

#[test]
fn detour_allowed() {
    // direct 的 resolve.server 指回这台 DNS：经过 direct 发查询时目标是 IP，不用解析，不算环
    build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: direct }}"),
        "{ tag: direct, type: direct, resolve: { server: r } }",
    )
    .unwrap();
    // 节点地址是 IP：写了 server-resolver 也用不到
    build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: a }}"),
        "{ tag: direct, type: direct }, \
             { tag: a, type: socks, server: '1.2.3.4:1080', server-resolver: r }",
    )
    .unwrap();
    // 两跳：r 经过 a，a 的域名问 l（直连）
    build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: a }}"),
        "{ tag: direct, type: direct }, \
             { tag: a, type: socks, server: 'x.test:1080', server-resolver: l }",
    )
    .unwrap();
    // 不存在的出站、fake-ip 写 detour
    let e = error(build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: nope }}"),
        "{ tag: direct, type: direct }",
    ));
    assert!(
        e.contains("DNS 服务器 `r` 的 detour 引用了不存在的出站 `nope`"),
        "{e}"
    );
    let e = error(build_detour(
        &format!(
            "{LOCAL}, {{ tag: f, type: fake-ip, inet4-range: 198.18.0.0/15, detour: direct }}"
        ),
        "{ tag: direct, type: direct }",
    ));
    assert!(e.contains("detour"), "{e}");
}

/// 依赖链太深：每台 DNS 经过一个节点，节点的域名问下一台 DNS。
#[test]
fn detour_depth() {
    let chain = |n: usize| {
        let mut servers = vec![LOCAL.to_owned()];
        let mut outbounds = vec!["{ tag: direct, type: direct }".to_owned()];
        for i in 0..n {
            let next = if i + 1 == n {
                "l".to_owned()
            } else {
                format!("d{}", i + 1)
            };
            servers.push(format!(
                "{{ tag: d{i}, address: 'udp://8.8.8.8', detour: n{i} }}"
            ));
            outbounds.push(format!(
                "{{ tag: n{i}, type: socks, server: 'x{i}.test:1080', server-resolver: {next} }}"
            ));
        }
        build_detour(&servers.join(", "), &outbounds.join(", "))
    };
    // n 台带 detour 的，再加最后的 l
    chain(MAX_DNS_DIAL_DEPTH - 1).unwrap();
    let e = error(chain(MAX_DNS_DIAL_DEPTH));
    assert!(e.contains("DNS 拨号依赖太深"), "{e}");
}

/// DNS 服务器只弱引用 detour：direct 强引用着 DNS 服务器（resolve.server）时也不成环，停止后都能释放。
/// 只被 detour 引用的节点由实例持有，能用。
#[test]
fn detour_released() {
    let tunnel = build_detour(
        &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: only }}"),
        "{ tag: direct, type: direct, resolve: { server: r } }, \
             { tag: only, type: direct, resolve: { server: r } }",
    )
    .unwrap();
    let server = Arc::downgrade(&tunnel.dns().server("r").unwrap());
    let dns = Arc::downgrade(tunnel.dns_arc());
    assert!(server.upgrade().is_some());
    drop(tunnel);
    assert!(dns.upgrade().is_none());
    assert!(
        server.upgrade().is_none(),
        "DNS 服务器和 detour 的节点成环了"
    );
}

#[test]
fn groups() {
    // 点名写在后面的分组；按依赖顺序排列，内层在前；没被路由引用的分组也在
    let nodes = "[{ tag: b, type: direct }, { tag: direct, type: direct }]";
    let tunnel = build_groups(
        nodes,
        "[{ tag: proxy, type: selector, members: [auto, direct] },
              { tag: auto, type: selector, members: [b, direct], default: direct }]",
        &[],
    )
    .unwrap();
    assert_eq!(
        selected(&tunnel),
        [
            ("auto".into(), "direct".into()),
            ("proxy".into(), "auto".into())
        ]
    );

    // 成环，包括没选中的分支、指向自己
    let direct = "[{ tag: direct, type: direct }]";
    let e = error(build_groups(
        direct,
        "[{ tag: a, type: selector, members: [direct, b] },
              { tag: b, type: selector, members: [c] },
              { tag: c, type: selector, members: [a] }]",
        &[],
    ));
    assert!(e.contains("a → b → c → a"), "{e}");
    let e = error(build_groups(
        direct,
        "[{ tag: a, type: selector, members: [a] }]",
        &[],
    ));
    assert!(e.contains("a → a"), "{e}");

    // 节点前面都有 `{ tag: direct, type: direct }`
    for (outbounds, groups, want) in [
        ("", "{ tag: a, type: selector, members: [x] }", "不存在"),
        ("", "{ tag: a, type: selector, members: [] }", "不能为空"),
        (
            ", { tag: b, type: direct }",
            "{ tag: a, type: selector, members: [direct], default: b }",
            "default",
        ),
        (
            ", { tag: b, type: direct }",
            "{ tag: a, type: selector, members: [b, direct, b] }",
            "成员 `b` 重复",
        ),
        (", { tag: a/b, type: direct }", "", "/"),
        (", { tag: \"a\\0b\", type: direct }", "", "NUL"),
        (
            ", { tag: a, type: direct }",
            "{ tag: a, type: selector, members: [direct] }",
            "共用一个名字空间",
        ),
    ] {
        let outbounds = format!("[{{ tag: direct, type: direct }}{outbounds}]");
        let e = error(build_groups(&outbounds, &format!("[{groups}]"), &[]));
        assert!(e.contains(want), "{outbounds} {groups}: {e}");
    }
}

/// 嵌套层数有上限，和书写顺序无关；很深的链也不会让构建耗尽栈。
#[test]
fn group_depth() {
    // g1 → g2 → … → gN → direct
    let chain = |n: usize, reversed: bool| {
        let mut items: Vec<String> = (1..=n)
            .map(|i| {
                let next = if i == n {
                    "direct".to_string()
                } else {
                    format!("g{}", i + 1)
                };
                format!("{{ tag: g{i}, type: selector, members: [{next}] }}")
            })
            .collect();
        if reversed {
            items.reverse();
        }
        format!("[{}]", items.join(", "))
    };
    let direct = "[{ tag: direct, type: direct }]";
    for reversed in [false, true] {
        assert!(build_groups(direct, &chain(MAX_GROUP_DEPTH, reversed), &[]).is_ok());
        let e = error(build_groups(
            direct,
            &chain(MAX_GROUP_DEPTH + 1, reversed),
            &[],
        ));
        assert!(e.contains("嵌套"), "{e}");
        // 平铺写的一长串前向引用：报错而不是栈溢出
        let e = error(build_groups(direct, &chain(10_000, reversed), &[]));
        assert!(e.contains("嵌套"), "{e}");
    }
}

#[test]
fn auto_groups() {
    let direct = "[{ tag: direct, type: direct }]";
    let auto = |kind: &str, extra: &str| {
        build_groups(
            direct,
            &format!("[{{ tag: g, type: {kind}, members: [direct]{extra} }}]"),
            &[],
        )
    };
    for kind in ["url-test", "fallback", "load-balance"] {
        let tunnel = auto(kind, "").unwrap();
        assert_eq!(tunnel.groups()[0].info().kind, kind);
        auto(
            kind,
            ", url: 'http://[::1]:8080/x', expect: 200, interval: 30s, timeout: 500ms, idle: 1h",
        )
        .unwrap();
        auto(kind, ", url: 'https://cp.cloudflare.com/'").unwrap();
        for (extra, want) in [
            (", interval: 0s", "interval"),
            (", timeout: 0ms", "timeout"),
            (", interval: 1s, timeout: 2s", "timeout 不能超过 interval"),
            (", idle: 30d", "时长"),
            (", interval: 200h", "7 天"),
            (", url: 'ftp://cp.cloudflare.com/'", "https://"),
            (", expect: 101", "expect"),
            (", expect: 600", "expect"),
            (", default: direct", "default"),
        ] {
            let e = error(auto(kind, extra));
            assert!(e.contains(want), "{kind}{extra}: {e}");
        }
    }
    auto("url-test", ", tolerance: 0ms").unwrap();
    for kind in ["fallback", "load-balance"] {
        let e = error(auto(kind, ", tolerance: 50ms"));
        assert!(e.contains("tolerance"), "{e}");
    }

    // 自动分组不能经过 load-balance（直接或者隔着 selector），selector 可以
    let lb = "{ tag: lb, type: load-balance, members: [direct] }";
    build_groups(
        direct,
        &format!("[{{ tag: s, type: selector, members: [lb] }}, {lb}]"),
        &[],
    )
    .unwrap();
    for outer in ["url-test", "fallback", "load-balance"] {
        for via in ["lb", "s"] {
            let groups = format!(
                "[{{ tag: g, type: {outer}, members: [direct, {via}] }}, {{ tag: s, type: selector, members: [lb] }}, {lb}]"
            );
            let e = error(build_groups(direct, &groups, &[]));
            assert!(e.contains("load-balance"), "{outer} → {via}: {e}");
        }
    }
    // 自动分组不能手动切换
    let tunnel = auto("url-test", "").unwrap();
    assert!(tunnel.groups()[0].select("direct").is_err());
}

#[test]
fn group_references() {
    let targets = "outbounds: [{ tag: direct, type: direct }]
groups: [{ tag: proxy, type: selector, members: [direct] }]";
    // 路由可以写分组
    let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
{targets}
route: {{ rules: [{{ match: {{ port: 80 }}, action: {{ type: route, outbound: proxy }} }}], final: proxy }}"
        );
    build(&Config::parse(&text).unwrap(), &Dialer::default()).unwrap();
    // DNS 规则的 outbound 比较的是实际拨号的节点，写分组永远不会命中
    let text = format!(
        "dns:
  servers: [{{ tag: d, address: 'udp://1.1.1.1' }}]
  rules: [{{ match: {{ outbound: proxy }}, server: d }}]
  final: d
inbounds: []
{targets}
route: {{ final: direct }}"
    );
    let e = error(build(&Config::parse(&text).unwrap(), &Dialer::default()));
    assert!(e.contains("实际拨号的节点"), "{e}");
}

#[test]
fn restore_selections() {
    let outbounds =
        "[{ tag: a, type: direct }, { tag: b, type: direct }, { tag: direct, type: direct }]";
    let pick = |selections: &[(&str, &str)]| {
        let groups = "[{ tag: proxy, type: selector, members: [a, b], default: b }]";
        selected(&build_groups(outbounds, groups, selections).unwrap())[0]
            .1
            .clone()
    };
    assert_eq!(pick(&[]), "b", "没保存过时用 default");
    assert_eq!(pick(&[("proxy", "a")]), "a");
    assert_eq!(pick(&[("proxy", "gone")]), "b", "成员不在了回到 default");
    assert_eq!(pick(&[("gone", "a")]), "b", "分组不在了忽略");
    // default 写错是配置错误，保存的选择有效也一样（预览也报错，见 build_groups）
    let bad = "[{ tag: proxy, type: selector, members: [a], default: x }]";
    assert!(build_groups(outbounds, bad, &[("proxy", "a")]).is_err());
}

#[test]
fn limits() {
    let build_limits = |limits: &str| {
        build_yaml(&format!(
            "{{ final: direct }}
limits: {limits}"
        ))
    };
    assert!(build_limits("{ udp-timeout: 2m, udp-buffer: 64KiB }").is_ok());
    assert!(build_limits("{ udp-timeout: 119s }").is_err());
    assert!(build_limits("{ udp-timeout: 25h }").is_err());
    assert!(build_limits("{ udp-buffer: 32KiB }").is_err());
    assert!(build_limits("{ tcp-connections: 0 }").is_err());
}

/// 桌面以外的系统上，内核不能自己打开网卡（托管模式的检查见 config 的 `hosted_tun` 测试）。
#[cfg(not(desktop))]
#[test]
fn tun_needs_host() {
    let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: [{ tag: t, type: tun }]
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
    let config = Config::parse(text).unwrap();
    assert!(build(&config, &Dialer::default()).is_err());
    let hosted = build_from(
        &config,
        None,
        &SavedPolicy::default(),
        &Dialer::default(),
        true,
        &Overrides::new(),
        None,
    );
    assert!(hosted.is_ok());
}

/// 桌面模式（内核自己打开网卡）。其他系统上桌面模式的 TUN 都会被拒绝。
#[cfg(desktop)]
#[test]
fn tun_options() {
    let build_tuns = |tuns: &str| {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: {tuns}
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
        );
        build(&Config::parse(&text)?, &Dialer::default())
    };
    assert!(build_tuns("[{ tag: t, type: tun }]").is_ok());
    assert!(
            build_tuns(
                "[{ tag: t, type: tun, auto-route: true, strict-route: true, route-exclude: 10.0.0.0/8 }]"
            )
            .is_ok()
        );
    for bad in [
        "[{ tag: t, type: tun, strict-route: true }]",
        "[{ tag: t, type: tun, route-exclude: 10.0.0.0/8 }]",
        "[{ tag: t, type: tun, auto-route: true, route-exclude: 172.16.0.0/12 }]",
        "[{ tag: t, type: tun, address: 127.0.0.1/30 }]",
        "[{ tag: t, type: tun, mtu: 1000 }]",
        "[{ tag: a, type: tun, auto-route: true }, { tag: b, type: tun, auto-route: true, address: 172.19.0.5/30 }]",
        "[{ tag: a, type: tun, system-dns: true }, { tag: b, type: tun, system-dns: true, address: 172.19.0.5/30 }]",
    ] {
        assert!(build_tuns(bad).is_err(), "{bad}");
    }
}

#[test]
fn tun_address() {
    let net = |s: &str| s.parse::<IpNet>().unwrap();
    assert!(check_tun_address(&[net("172.19.0.1/30"), net("fdfe::1/126")]).is_ok());
    assert!(check_tun_address(&[net("172.19.0.1/30"), net("10.0.0.1/24")]).is_err());
    assert!(check_tun_address(&[net("172.19.0.1/32")]).is_err());
    assert!(check_tun_address(&[]).is_err());
    assert!(check_tun_address(&[net("169.254.0.1/30")]).is_err());
    assert!(check_tun_address(&[net("fe80::1/126")]).is_err());
    assert!(check_tun_address(&[net("::ffff:10.0.0.1/126")]).is_err());
    let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
    assert_eq!(tun_peer(&net("172.19.0.1/30")), ip("172.19.0.2"));
    assert_eq!(tun_peer(&net("fdfe::1/126")), ip("fdfe::2"));
    assert_eq!(tun_peer(&net("172.19.0.0/31")), ip("172.19.0.1"));
    // 下一个是广播地址，或者已经出了网段
    assert_eq!(tun_peer(&net("172.19.0.2/30")), None);
    assert_eq!(tun_peer(&net("172.19.0.1/32")), None);
}
