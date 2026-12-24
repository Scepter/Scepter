use super::*;
use crate::config::TrojanOutboundConfig;
use crate::dial::Dialer;
use crate::outbound::Trojan;

/// trojan 节点 `t` 的 YAML（server 是 a.example.com:443）。trojan 必须写 `tls`，`fields` 里没写时补上明文的
/// `tls: { enabled: false }`。
fn trojan_yaml(fields: &str) -> String {
    let tls = if fields.contains("tls:") {
        ""
    } else {
        "tls: { enabled: false }"
    };
    let sep = if fields.is_empty() || tls.is_empty() {
        ""
    } else {
        ", "
    };
    format!(
        "{{ tag: t, server: 'a.example.com:443', server-resolver: d, password: p, {fields}{sep}{tls} }}"
    )
}

fn ws(path: &str, host: Option<&str>, headers: &[(&str, &str)]) -> anyhow::Result<ws::Request> {
    let config = WsConfig {
        path: path.into(),
        host: host.map(Into::into),
        headers: headers
            .iter()
            .map(|(n, v)| (n.to_string(), (*v).into()))
            .collect(),
        max_early_data: 0,
        early_data_header_name: None,
    };
    ws_request(&config, "sni.example.com")
}

/// 8 KiB 的估算和线上一致：放得下的最长配置，真发出去的 GET 正好 8192 字节，再长一个字节就拒绝。
#[tokio::test]
async fn early_get_limit_is_exact() {
    use tokio::io::AsyncReadExt;
    let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
    let config = crate::config::Config::parse(text).unwrap();
    let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
    for header in ["", ", early-data-header-name: Sec-WebSocket-Protocol"] {
        let build = |pad: usize| {
            let yaml = trojan_yaml(&format!(
                "transport: {{ type: ws, path: /ws, max-early-data: 4096{header}, headers: {{ X-Pad: '{}' }} }}",
                "a".repeat(pad)
            ));
            let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&yaml).unwrap();
            Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
        };
        let pad = (1..4096).rev().find(|&pad| build(pad).is_ok()).unwrap();
        let trojan = build(pad).unwrap();
        let request = trojan.stack().ws().cloned().unwrap();
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = ws::connect_early(client, &request, &[7u8; 4096]).await;
        });
        let mut got = Vec::new();
        while !got.ends_with(b"\r\n\r\n") {
            let mut byte = [0u8; 1];
            server.read_exact(&mut byte).await.unwrap();
            got.push(byte[0]);
        }
        assert_eq!(got.len(), 8192, "header = {header:?}");
    }
}

/// 配置的检查：在 YAML 里写一个 trojan 出站，看 build 报不报错、报什么。
#[test]
fn config_checks() {
    let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
    let config = crate::config::Config::parse(text).unwrap();
    let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
    let build = |yaml: &str| -> anyhow::Result<Trojan> {
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&trojan_yaml(yaml))?;
        Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
    };
    let error = |yaml: &str| format!("{:#}", build(yaml).err().expect(yaml));

    let ok = build("transport: { type: ws, host: 'cdn.example.com:8443' }").unwrap();
    assert!(ok.udp(), "udp 默认开");
    assert!(!build("udp: false").unwrap().udp());
    build("tls: { enabled: true, alpn: [h2, http/1.1] }").unwrap();
    build("tls: { enabled: true, server-name: 1.2.3.4, insecure: true }").unwrap();

    assert!(
        error("tls: { enabled: true, alpn: [h2], insecure: false }, transport: { type: ws }")
            .contains("h2")
    );
    assert!(
        error("tls: { enabled: true, insecure: true, trusted-certificate: x }")
            .contains("insecure")
    );
    assert!(
        error("tls: { enabled: true, trusted-certificate: 'not pem' }").contains("certificate")
    );
    assert!(error("tls: { enabled: true, server-name: '' }").contains("server-name"));
    assert!(
        error("tls: { enabled: true, ech: true }").contains("映射"),
        "ech 只能写成映射"
    );
    assert!(error("transport: { type: grpc }").contains("service-name"));
    assert!(error("transport: { type: quic }").contains("quic"));
    build("tls: { enabled: true, client-fingerprint: chrome }").unwrap();
    build("tls: { enabled: true, client-fingerprint: default }").unwrap();
    assert!(error("tls: { enabled: true, client-fingerprint: firefox }").contains("firefox"));
    // early data 的设置
    build("transport: { type: ws, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol }").unwrap();
    build("transport: { type: ws, max-early-data: 2048 }").unwrap();
    assert!(error("transport: { type: ws, max-early-data: 5000 }").contains("4096"));
    assert!(
        error("transport: { type: ws, early-data-header-name: X-Ed }").contains("max-early-data")
    );
    assert!(
        error("transport: { type: ws, max-early-data: 10, early-data-header-name: Host }")
            .contains("Host")
    );
    assert!(
        error(
            "transport: { type: ws, max-early-data: 10, early-data-header-name: Sec-WebSocket-Key }"
        )
        .contains("Sec-WebSocket-Key")
    );
    assert!(
        error("transport: { type: ws, max-early-data: 10, early-data-header-name: 'a b' }")
            .contains("不合法")
    );
    assert!(error("transport: { type: ws, max-early-data: 10, early-data-header-name: X-Ed, headers: { x-ed: 'v' } }").contains("重复"));
    let long = "a".repeat(3000);
    assert!(
        error(&format!(
            "transport: {{ type: ws, max-early-data: 4096, headers: {{ X-Long: '{long}' }} }}"
        ))
        .contains("8 KiB")
    );
    // 路径的错误里不带查询串（可能是令牌）
    let e = error("transport: { type: ws, path: '/p?token=t0ken#x' }");
    assert!(!e.contains("t0ken"), "{e}");
    // ECH 的设置
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let list = b64(&tls::test_ech_config_list("public.example"));
    build(&format!(
        "tls: {{ enabled: true, ech: {{ enabled: true, config: '{list}' }} }}"
    ))
    .unwrap();
    // 外形对（总长度、一个 ECHConfig）但内容是坏的：加载时就报错，不等到连接
    let fake = b64(&[0, 5, 0xfe, 0x0d, 0, 1, 0]);
    assert!(
        error(&format!(
            "tls: {{ enabled: true, ech: {{ enabled: true, config: '{fake}' }} }}"
        ))
        .contains("ECH 配置不合法")
    );
    build("tls: { enabled: true, ech: { enabled: true } }").unwrap(); // 用节点的 server-resolver 查
    build("tls: { enabled: true, ech: { enabled: true, resolver: d, query-name: x.example } }")
        .unwrap();
    assert!(
        error("tls: { enabled: true, insecure: true, ech: { enabled: true } }")
            .contains("insecure")
    );
    assert!(error("tls: { enabled: true, ech: { config: x } }").contains("enabled"));
    assert!(
        error("tls: { enabled: true, ech: { enabled: true, config: '!!' } }").contains("base64")
    );
    assert!(
        error("tls: { enabled: true, ech: { enabled: true, config: 'AAA=' } }").contains("config")
    );
    assert!(
        error(&format!(
            "tls: {{ enabled: true, ech: {{ enabled: true, config: '{list}', resolver: d }} }}"
        ))
        .contains("resolver")
    );
    assert!(
        error("tls: { enabled: true, ech: { enabled: true, resolver: nope } }").contains("nope")
    );
    assert!(
        error("tls: { enabled: true, ech: { enabled: true, query-name: 1.2.3.4 } }")
            .contains("域名")
    );
    for bad in ["a..b", "a b.example", "-", ".", "a.example.."] {
        assert!(
            error(&format!(
                "tls: {{ enabled: true, ech: {{ enabled: true, query-name: '{bad}' }} }}"
            ))
            .contains("query-name"),
            "{bad}"
        );
    }
    build("tls: { enabled: true, ech: { enabled: true, query-name: _8443._https.a.example. } }")
        .unwrap();
    assert!(
        error("tls: { enabled: true, server-name: 1.2.3.4, ech: { enabled: true } }")
            .contains("域名")
    );
    // server 是 IP、没有 server-resolver 也没写 resolver：按分流表选（这里落到 dns.final）
    let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
            "{ tag: t, server: '1.2.3.4:443', password: p, tls: { enabled: true, server-name: a.example, ech: { enabled: true } } }",
        )
        .unwrap();
    let deps = Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
        .unwrap()
        .stack()
        .dns_deps();
    assert_eq!(labels(&deps), ["查 a.example 的 ECH（dns.final） -> d"]);

    let long = vec!["x".repeat(200); 8].join(", ");
    assert!(error(&format!("tls: {{ enabled: true, alpn: [{long}] }}")).contains("alpn"));
    let e = format!(
        "{:#}",
        serde_yaml_ng::from_str::<TrojanOutboundConfig>(
            "{ tag: t, server: 'a:1', password: '', tls: { enabled: false } }"
        )
        .map_err(anyhow::Error::from)
        .and_then(|c| Trojan::new(&c, &dns, &Dialer::default(), &LimitsConfig::default()))
        .err()
        .unwrap()
    );
    assert!(e.contains("password"), "{e}");
    // server 是域名可以不写 server-resolver（按分流表选）；端口不能是 0
    let bare = |server: &str| {
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&format!(
            "{{ tag: t, server: '{server}', password: p, tls: {{ enabled: false }} }}"
        ))
        .unwrap();
        Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default()).is_ok()
    };
    assert!(bare("a.example.com:443"));
    assert!(bare("1.2.3.4:443"));
    assert!(!bare("1.2.3.4:0"));
    // 密码不出现在 Debug 里
    let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
        "{ tag: t, server: '1.2.3.4:443', password: hunter2, tls: { enabled: false } }",
    )
    .unwrap();
    assert!(!format!("{config:?}").contains("hunter2"));
}

/// socks 的 `tls` 不写就是明文，trojan 必须写（下面 trojan 的 `""` 由 [`trojan_yaml`] 补成明文）；写了就要写
/// `enabled`；`enabled: false` 不能再写别的字段（哪怕是默认值）；`tls: null` 报错（docs/design/layers.md 第 1 节）。
#[test]
fn tls_switch() {
    let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
    let config = crate::config::Config::parse(text).unwrap();
    let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
    let trojan = |fields: &str| -> anyhow::Result<Trojan> {
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&trojan_yaml(fields))?;
        Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
    };
    let socks = |fields: &str| -> anyhow::Result<crate::outbound::Socks> {
        let yaml =
            format!("{{ tag: s, server: 'a.example.com:1080', server-resolver: d, {fields} }}");
        let config: crate::config::SocksOutboundConfig = serde_yaml_ng::from_str(&yaml)?;
        crate::outbound::Socks::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
    };
    let check = |build: &dyn Fn(&str) -> anyhow::Result<()>| {
        build("").unwrap();
        build("tls: { enabled: false }").unwrap();
        build("tls: { enabled: true }").unwrap();
        build("transport: { type: ws }").unwrap();
        for (fields, want) in [
            ("tls: {}", "enabled"),
            ("tls: { server-name: a.example }", "enabled"),
            // 按位置的序列不算：不然 tls: [false] 会被当成 enabled: false
            ("tls: [false]", "映射"),
            ("tls: { enabled: true, ech: [true] }", "映射"),
            (
                "tls: { enabled: false, insecure: false }",
                "enabled 是 false",
            ),
            ("tls: { enabled: false, alpn: [h2] }", "enabled 是 false"),
            ("tls: { enabled: true, alpn: [] }", "空列表"),
            (
                "tls: { enabled: false, server-name: a.example }",
                "enabled 是 false",
            ),
            (
                "tls: { enabled: false, ech: { enabled: true } }",
                "enabled 是 false",
            ),
        ] {
            let e = format!("{:#}", build(fields).expect_err(fields));
            assert!(e.contains(want), "{fields}: {e}");
        }
    };
    check(&|f| trojan(f).map(drop));
    check(&|f| socks(f).map(drop));
    // tls 只能写成映射（null 在整份配置解析时就拒绝了，见 config 的 strict 测试）
    for e in [
        socks("tls: [true]").map(drop).unwrap_err(),
        trojan("tls: [true]").map(drop).unwrap_err(),
    ] {
        assert!(format!("{e:#}").contains("映射"), "{e:#}");
    }
    // trojan 不写 tls 报错，不当成明文
    let e = serde_yaml_ng::from_str::<TrojanOutboundConfig>(
        "{ tag: t, server: 'a.example.com:443', server-resolver: d, password: p }",
    )
    .unwrap_err()
    .to_string();
    assert!(e.contains("tls"), "{e}");
    // 不开 TLS 时 ws 的默认 Host 是 server 的主机名，也要合法
    let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
            "{ tag: t, server: '1.2.3.4:80', password: p, tls: { enabled: false }, transport: { type: ws } }",
        )
        .unwrap();
    let ip = Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default()).unwrap();
    assert_eq!(ip.stack().ws().unwrap().host, "1.2.3.4");
    let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
            "{ tag: t, server: '[::1]:80', password: p, tls: { enabled: false }, transport: { type: ws } }",
        )
        .unwrap();
    let ip = Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default()).unwrap();
    assert_eq!(ip.stack().ws().unwrap().host, "[::1]");
    // 明文 ws 的 Host 默认是 server 的主机名；开了 TLS 默认是 server-name
    let plain = trojan("transport: { type: ws }").unwrap();
    assert_eq!(plain.stack().ws().unwrap().host, "a.example.com");
    let tls = trojan("tls: { enabled: true, server-name: sni.example }, transport: { type: ws }")
        .unwrap();
    assert_eq!(tls.stack().ws().unwrap().host, "sni.example");
    let ignored = trojan("tls: { enabled: false }, transport: { type: ws }").unwrap();
    assert_eq!(ignored.stack().ws().unwrap().host, "a.example.com");
    // socks 的动态 ECH 也要算进 DNS 依赖（检查环用）
    let s = socks("tls: { enabled: true, ech: { enabled: true, resolver: d } }").unwrap();
    assert_eq!(
        labels(&s.stack().dns_deps()),
        ["server-resolver -> d", "tls.ech.resolver -> d"]
    );
}

/// 依赖边写成 `边名 -> DNS 服务器`。
fn labels(deps: &[DnsDep]) -> Vec<String> {
    deps.iter()
        .map(|d| format!("{d} -> {}", d.server))
        .collect()
}

/// 没写 server-resolver、tls.ech.resolver 时按分流表选（purpose=node）：节点地址和 ECH 的查询名各选各的，
/// ECH 只继承写出来的 server-resolver，不继承按节点地址选出的那台。
#[test]
fn resolver_from_rules() {
    let text = "dns:
  servers:
    - { tag: f, address: 'udp://1.1.1.1' }
    - { tag: n, address: 'udp://1.1.1.2' }
    - { tag: e, address: 'udp://1.1.1.3' }
    - { tag: x, address: 'udp://1.1.1.4' }
    - { tag: l, address: 'udp://1.1.1.5' }
  rules:
    - match: { purpose: dial }
      server: x
    - match: { purpose: node, outbound: only }
      server: l
    - match: { domain: node.example }
      server: n
    - match: { domain: ech.example }
      server: e
  final: f
inbounds: []
outbounds: []
route: { final: x }";
    let config = crate::config::Config::parse(text).unwrap();
    let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
    let deps = |tag: &str, extra: &str| {
        let yaml = format!(
            "{{ tag: {tag}, server: 'node.example:443', password: p, {extra} \
                 tls: {{ enabled: true, ech: {{ enabled: true, query-name: ech.example }} }} }}"
        );
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&yaml).unwrap();
        Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
            .unwrap()
            .stack()
            .dns_deps()
            .iter()
            .map(|d| format!("{d} -> {}", d.server))
            .collect::<Vec<_>>()
    };
    // purpose: dial 的规则接不住节点解析；节点地址、ECH 查询名分别命中自己的规则
    assert_eq!(
        deps("t", ""),
        [
            "解析 node.example（dns.rules 第 3 条） -> n",
            "查 ech.example 的 ECH（dns.rules 第 4 条） -> e",
        ]
    );
    // 写了 server-resolver：节点地址和 ECH 都问它
    assert_eq!(
        deps("t", "server-resolver: x,"),
        ["server-resolver -> x", "server-resolver（查 ECH） -> x"]
    );
    // tls.ech.resolver 优先于 server-resolver
    let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
        "{ tag: t, server: 'node.example:443', server-resolver: n, password: p, \
             tls: { enabled: true, ech: { enabled: true, resolver: e } } }",
    )
    .unwrap();
    let picked = labels(
        &Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
            .unwrap()
            .stack()
            .dns_deps(),
    );
    assert_eq!(picked, ["server-resolver -> n", "tls.ech.resolver -> e"]);
    // outbound 条件点名节点
    assert_eq!(
        deps("only", ""),
        [
            "解析 node.example（dns.rules 第 2 条） -> l",
            "查 ech.example 的 ECH（dns.rules 第 2 条） -> l",
        ]
    );
}

#[test]
fn ws_settings() {
    // 路径不合法时错误里不带可能是令牌的部分（错误会进日志）
    for path in [
        "/ws#S-TOKEN",
        "wss://user:S-TOKEN@a.example/ws",
        "ws?k=S-TOKEN",
    ] {
        let e = format!("{:#}", ws(path, None, &[]).unwrap_err());
        assert!(!e.contains("S-TOKEN"), "{e}");
    }
    let r = ws("/a?ed=2048", None, &[("User-Agent", "x")]).unwrap();
    assert_eq!(r.host, "sni.example.com");
    assert_eq!(r.path, "/a?ed=2048");
    assert_eq!(
        ws("/", Some("cdn.example.com"), &[]).unwrap().host,
        "cdn.example.com"
    );
    assert_eq!(
        ws_request(
            &WsConfig {
                path: "/".into(),
                host: None,
                headers: vec![],
                max_early_data: 0,
                early_data_header_name: None,
            },
            "::1"
        )
        .unwrap()
        .host,
        "[::1]"
    );

    assert!(ws("a", None, &[]).is_err());
    assert!(ws("/a b", None, &[]).is_err());
    assert!(ws("/a#b", None, &[]).is_err());
    assert!(ws("/", Some("a\r\nb"), &[]).is_err());
    for good in ["cdn.example.com:8443", "[::1]", "[::1]:8443", "1.2.3.4"] {
        assert_eq!(ws("/", Some(good), &[]).unwrap().host, good);
    }
    for bad in [
        "", "a\tb", "a:x", "a:0", "a:70000", "[::1", "[x]", "[::1]x", "a/b", "a:",
    ] {
        assert!(ws("/", Some(bad), &[]).is_err(), "{bad}");
    }
    assert!(ws("/", None, &[("Host", "x")]).is_err());
    assert!(ws("/", None, &[("Sec-WebSocket-Key", "x")]).is_err());
    assert!(ws("/", None, &[("Bad Name", "x")]).is_err());
    assert!(ws("/", None, &[("X", "a\nb")]).is_err());
}

/// grpc 的路径、host、请求头，和各种写错的情况。
#[test]
fn grpc_settings() {
    let config = crate::config::Config::parse(
        "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }",
    )
    .unwrap();
    let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
    let build = |fields: &str| {
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&trojan_yaml(fields)).unwrap();
        Trojan::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
    };
    let uri = |fields: &str| {
        let node = build(fields).unwrap();
        assert!(node.stack().runtime().is_some());
        node.stack().grpc().unwrap().uri().to_string()
    };
    assert_eq!(
        uri("transport: { type: grpc, service-name: GunService }"),
        "http://a.example.com/GunService/Tun"
    );
    assert_eq!(
        uri(
            "tls: { enabled: true, server-name: sni.example }, transport: { type: grpc, service-name: a.b }"
        ),
        "https://sni.example/a.b/Tun"
    );
    assert_eq!(
        uri(
            "tls: { enabled: true }, transport: { type: grpc, service-name: /x/y%20z, host: 'cdn.example:8443' }"
        ),
        "https://cdn.example:8443/x/y%20z"
    );
    let error = |fields: &str| format!("{:#}", build(fields).err().expect(fields));
    let grpc = |rest: &str| error(&format!("transport: {{ type: grpc, {rest} }}"));
    assert!(grpc("service-name: ''").contains("不能为空"));
    for name in ["a b", "a?b", "a#b", "名字", "a%", "a%2", "%GG"] {
        assert!(grpc(&format!("service-name: '{name}'")).contains("service-name"));
    }
    assert!(grpc("service-name: a, host: 'a/b'").contains("host"));
    assert!(grpc("service-name: a, headers: { Host: b }").contains("host 字段"));
    assert!(grpc("service-name: a, headers: { TE: b }").contains("gRPC 自己设置"));
    assert!(grpc("service-name: a, headers: { grpc-timeout: 1S }").contains("gRPC 自己设置"));
    assert!(grpc("service-name: a, headers: { x-a: b, X-A: c }").contains("两次"));
    let e = grpc("service-name: a, headers: { x-a: \"s3cret\\n\" }");
    assert!(e.contains("x-a") && !e.contains("s3cret"), "{e}");
    assert!(
        error(
            "tls: { enabled: true, alpn: [http/1.1] }, transport: { type: grpc, service-name: a }"
        )
        .contains("要有 h2")
    );
    // Debug 不带请求头的值
    let node = build("transport: { type: grpc, service-name: a, headers: { x-a: s3cret } }");
    let debug = format!("{:?}", node.unwrap().stack().grpc().unwrap());
    assert!(
        debug.contains("x-a") && !debug.contains("s3cret"),
        "{debug}"
    );
}
