use super::*;
use crate::domain::{DomainFields, DomainMatcher};

fn parse(text: &str) -> anyhow::Result<RuleSet> {
    RuleSet::parse("t", text, &mut Budget::default())
}

/// 每项写成 `字段 值`，按字段归在一起写成文件（值都加单引号）。
fn doc(items: &[&str]) -> String {
    let mut text = String::from("rule-set-version: 1\nentries:\n");
    for field in Field::ALL {
        let values: Vec<&str> = items
            .iter()
            .filter_map(|i| i.split_once(' ').filter(|(f, _)| *f == field.name()))
            .map(|(_, v)| v)
            .collect();
        if values.is_empty() {
            continue;
        }
        text.push_str(&format!("  {}:\n", field.name()));
        for v in values {
            text.push_str(&format!("    - '{}'\n", v.replace('\'', "''")));
        }
    }
    text
}

fn set(items: &[&str]) -> RuleSet {
    parse(&doc(items)).unwrap()
}

fn error(text: &str) -> String {
    format!("{:#}", parse(text).err().expect("应该报错"))
}

fn entries(yaml: &str) -> RuleSetEntries {
    serde_yaml_ng::from_str(yaml).unwrap()
}

const HEAD: &str = "rule-set-version: 1\nentries:\n";

#[test]
fn format() {
    // BOM、CRLF、注释、空行、三种写法（块列表、单个值、单行列表）、三种引号、值后面的注释
    let text = "\u{feff}# 办公网络\r\n\r\nrule-set-version: 1   # 版本\r\nentries:\r\n  domain:\r\n    # 精确\r\n    - vpn.test\r\n    - +.Office.TEST.   # 后缀\r\n    - '.'\r\n  domain-keyword: \"corp\"\r\n  domain-wildcard: ['*.w.test', \"img?.test\", ]\r\n  domain-regex: '^edge\\d{1,3}\\.svc$'\r\n  ip-cidr:\r\n      - 192.0.2.0/24\r\n      - 2001:db8::/32\r\n      - '10.1.2.3/8'";
    let s = parse(text).unwrap();
    assert!(s.matches_domain("vpn.test") && !s.matches_domain("a.vpn.test"));
    assert!(s.matches_domain("office.test") && s.matches_domain("a.office.test"));
    assert!(s.matches_domain(""), "单独的 . 是 DNS 的根");
    assert!(s.matches_domain("mycorp.x"));
    assert!(s.matches_domain("a.w.test") && s.matches_domain("img7.test"));
    assert!(s.matches_domain("edge12.svc"));
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert!(s.contains_ip(ip("192.0.2.9")) && s.contains_ip(ip("2001:db8::1")));
    assert!(s.contains_ip(ip("10.200.0.1")), "主机位按掩码规整");
    assert_eq!(s.families(), (true, true));
    // 值里的 # 是字面字符（前面没有空白）；单引号里 '' 是一个单引号
    let s = parse(&format!("{HEAD}  domain-keyword: [a#b, 'it''s']")).unwrap();
    assert!(s.matches_domain("xa#by") && s.matches_domain("it's"));
    // 字段写成 [] 是零项
    assert!(parse(&format!("{HEAD}  domain: []\n  ip-cidr: 10.0.0.0/8")).is_ok());
}

#[test]
fn inline_entries() {
    let e = entries("{ domain: [+.a.test, b.test], ip-cidr: 10.0.0.0/8, domain-regex: '^r\\d$' }");
    let s = RuleSet::from_entries("t", &e, &mut Budget::default()).unwrap();
    assert!(s.matches_domain("x.a.test") && s.matches_domain("b.test") && s.matches_domain("r7"));
    assert!(s.contains_ip("10.1.1.1".parse().unwrap()));
    let err = |yaml: &str| {
        format!(
            "{:#}",
            RuleSet::from_entries("t", &entries(yaml), &mut Budget::default())
                .err()
                .unwrap()
        )
    };
    let e = err("{ domain-wildcard: [ok.test, '[ab].com'] }");
    assert!(
        e.starts_with("domain-wildcard 第 2 项 \"[ab].com\": 不能有 '['"),
        "{e}"
    );
    assert!(err("{ ip-cidr: 010.0.0.0/8 }").contains("ip-cidr 第 1 项"));
    assert!(err("{}").contains("一个条目都没有"));
    let long = format!("{{ domain-keyword: {} }}", "k".repeat(LINE_LIMIT + 1));
    assert!(err(&long).contains("domain-keyword 第 1 项"));
    // 不认识的字段、不是映射：配置解析时报错
    assert!(serde_yaml_ng::from_str::<RuleSetEntries>("{ port: 443 }").is_err());
    let c = serde_yaml_ng::from_str::<RuleSetConfig>("{ tag: a, inline: 'DOMAIN,a.com' }");
    let e = c.err().unwrap().to_string();
    assert!(e.contains("要写成映射"), "{e}");
}

/// 写法和 `match` 一样：精确、后缀、根、末尾的点、大小写。
#[test]
fn values_like_match() {
    let s = set(&["domain A.test.", "domain +.B.test", "domain-keyword CDN."]);
    assert!(s.matches_domain("a.test") && !s.matches_domain("x.a.test"));
    assert!(s.matches_domain("b.test") && s.matches_domain("x.b.test"));
    assert!(s.matches_domain("cdn.x") && !s.matches_domain("cdn2.x"));
}

/// 网段写法严格：IPv4 不能有前导 0，IPv6 的 :: 至少省略一段，前缀长度不带前导 0。
#[test]
fn strict_cidr() {
    for bad in [
        "10.0.0.1",
        "010.0.0.0/8",
        "2001:db8:1:2:3:4:5::6/64",
        "10.0.0.0/",
        "10.0.0.0/+8",
        "10.0.0.0/024",
        "10.0.0.0/33",
        "::/129",
        "a.b.c.d/8",
    ] {
        let e = error(&doc(&[&format!("ip-cidr {bad}")]));
        assert!(e.contains("第 4 行") && e.contains("ip-cidr"), "{bad}: {e}");
    }
    // IPv4 映射的 IPv6 网段永远不会命中：inline 里报错，提示 IPv4 的写法；文件里跳过（unmatchable_entries）。
    // 只是一部分落在里面的照常用
    for (mapped, v4) in [
        ("::ffff:1.2.3.0/120", "1.2.3.0/24"),
        ("::ffff:0:0/96", "0.0.0.0/0"),
        ("::ffff:10.0.0.1/128", "10.0.0.1/32"),
    ] {
        let inline = entries(&format!("{{ ip-cidr: '{mapped}' }}"));
        let e = RuleSet::from_entries("t", &inline, &mut Budget::default())
            .err()
            .expect("应该报错");
        let e = format!("{e:#}");
        assert!(
            e.contains("ip-cidr 第 1 项") && e.contains("IPv4 映射") && e.contains(v4),
            "{e}"
        );
        let s = set(&[&format!("ip-cidr {mapped}"), "ip-cidr 10.0.0.0/8"]);
        assert_eq!((s.skipped, s.families()), (1, (true, false)), "{mapped}");
    }
    assert_eq!(set(&["ip-cidr ::/0"]).families(), (false, true));
    assert_eq!(set(&["ip-cidr ::ffff:0:0/95"]).families(), (false, true));
    assert!(set(&["ip-cidr 0.0.0.0/0"]).contains_ip("1.1.1.1".parse().unwrap()));
}

/// 写法没错、但永远不会命中的条目：文件里的跳过、计数，命中的结果和没写它们一样，映射的网段也不让名单多查 AAAA；
/// `inline` 是配置的一部分，照样报错。本来就算写错的（`*`、空标签……）在文件里也照样整份报错。
#[test]
fn unmatchable_entries() {
    let junk = [
        "domain example.com:443",
        "domain https://a.test/x",
        "domain +.a.test/",
        "domain user@a.test",
        "domain [::1]",
        "domain 1.1.1.1",
        "domain +.10.0.0.1.",
        "ip-cidr ::ffff:1.2.3.0/120",
        "ip-cidr ::ffff:0:0/96",
    ];
    let good = ["domain b.test", "domain +.c.test", "ip-cidr 192.0.2.0/24"];
    let all: Vec<&str> = good.iter().chain(&junk).copied().collect();
    let s = set(&all);
    let clean = set(&good);
    assert_eq!(s.skipped, junk.len());
    assert_eq!(
        s.families(),
        (true, false),
        "映射的网段跳过了：只有 IPv4，不为它查 AAAA"
    );
    for name in [
        "b.test",
        "x.c.test",
        "a.test",
        "example.com",
        "1.1.1.1",
        "10.0.0.1",
        "d.test",
    ] {
        assert_eq!(s.matches_domain(name), clean.matches_domain(name), "{name}");
    }
    for ip in ["192.0.2.7", "1.2.3.4", "::ffff:1.2.3.4", "8.8.8.8"] {
        let ip: IpAddr = ip.parse().unwrap();
        assert_eq!(s.contains_ip(ip), clean.contains_ip(ip), "{ip}");
    }
    // 下载下来只检查时，跳过的一样多
    assert_eq!(RuleSet::check(&doc(&all)).unwrap(), junk.len());

    // inline 里的报错：哪个字段的第几项、为什么
    let err = |yaml: &str| {
        let e = RuleSet::from_entries("t", &entries(yaml), &mut Budget::default());
        format!("{:#}", e.err().expect("应该报错"))
    };
    let e = err("{ domain: [b.test, 'example.com:443'] }");
    assert!(
        e.starts_with("domain 第 2 项 \"example.com:443\": 不能有 ':'"),
        "{e}"
    );
    assert!(err("{ domain: '+.10.0.0.1' }").contains("IP 地址"));
    let e = err("{ ip-cidr: ['10.0.0.0/8', '::ffff:1.2.3.0/120'] }");
    assert!(
        e.contains("ip-cidr 第 2 项") && e.contains("1.2.3.0/24"),
        "{e}"
    );

    // 本来就算写错的照样整份报错，带着行号；同时有两种毛病的也是
    for bad in [
        "domain *.a.test",
        "domain ?.a.test:443",
        "domain a..b.test",
        "domain a..b:443",
        "domain +.",
    ] {
        let e = error(&doc(&["domain ok.test", bad]));
        assert!(e.contains("第 5 行"), "{bad}: {e}");
    }
    // 只有 domain 写成 URL 才跳过：别的字段里的照样是写错
    assert!(error(&doc(&["domain-wildcard a.test:443"])).contains("第 4 行"));

    // 全都跳过了：一个能用的都没有，和空名单一样整份报错
    let e = error(&doc(&junk));
    assert!(
        e.contains("一个能用的条目都没有") && e.contains(&format!("{} 个", junk.len())),
        "{e}"
    );
}

/// 加载结果里带着跳过的条目数：有跳过的打一条告警。
#[test]
fn skipped_entries_are_reported() {
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::SubscriberExt;

    use crate::logs::LogLevel;

    let dir = std::env::temp_dir().join(format!("scepter-skipped-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let text = doc(&[
        "domain a.test",
        "domain a.test:443",
        "ip-cidr ::ffff:0:0/96",
    ]);
    std::fs::write(dir.join("a.yaml"), text).unwrap();
    let config = RuleSetConfig {
        tag: "a".into(),
        inline: None,
        path: Some("a.yaml".into()),
        url: None,
        interval: None,
        detour: None,
    };
    let sources = Sources {
        resource_dir: Some(&dir),
        ..Default::default()
    };
    let seen = Arc::new(Mutex::new(Vec::new()));
    let hook = {
        let seen = seen.clone();
        move |level, line: &str| seen.lock().unwrap().push((level, line.to_string()))
    };
    let subscriber = tracing_subscriber::registry().with(crate::logs::layer(None, hook));
    let set = tracing::subscriber::with_default(subscriber, || {
        load_one(&config, sources, &mut Budget::default())
    })
    .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(set.skipped, 2);
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter().any(|(level, line)| *level == LogLevel::Warn
            && line.starts_with("规则集 a：跳过 2 个永远不会命中的条目")),
        "{seen:?}"
    );
}

/// YAML 里有别的意思的写法要加引号；不支持的写法报错。行号对。
#[test]
fn yaml_subset() {
    let bad = |body: &str, want: &str| {
        let e = error(&format!("{HEAD}{body}"));
        assert!(e.contains(want), "{body:?}: {e}");
    };
    bad(
        "  domain-wildcard: *.a.test",
        "第 3 行: `*` 开头的值要加引号（YAML 里 * 开头是别名",
    );
    bad("  domain-wildcard:\n    - *.a.test", "第 4 行: `*` 开头");
    bad("  domain-keyword: 123", "不是字符串");
    bad("  domain-keyword: [ok, 1e5]", "不是字符串");
    bad("  domain-keyword: true", "不是字符串");
    bad("  domain-keyword: ~", "不是字符串");
    bad("  domain-keyword: -.inf", "`-` 开头");
    bad("  domain-keyword: .inf", "不是字符串");
    bad("  domain-keyword: a: b", "`: `");
    bad("  domain-keyword: a:", "`: `");
    bad("  domain-keyword: &x a", "`&` 开头");
    bad("  domain-keyword: !!str a", "`!` 开头");
    bad("  domain-keyword: |", "`|` 开头");
    bad("  domain-keyword: { a: b }", "`{` 开头");
    bad("  domain-keyword: [a, [b]]", "要加引号");
    bad("  domain-keyword: [a, b", "`[` 没有结束");
    bad("  domain-keyword: [a, b] x", "值后面多了");
    bad("  domain-keyword: 'abc", "单引号没有结束");
    bad("  domain-keyword: \"a\\d\"", "双引号里不认 `\\d`");
    bad("  domain-keyword: 'a' b", "值后面多了");
    bad("  domain:\n    -a.test", "`-` 后面要有空格");
    bad("  domain:\n    -", "`-` 后面缺少值");
    bad("  domain:\n    - #abc", "`-` 后面缺少值");
    bad("  domain-keyword: 'a'#x", "值后面多了");
    bad("  domain-keyword: [a]#x", "值后面多了");
    bad("  domain-keyword: [a:, b]", "`: `");
    bad("  domain-keyword: 0b10", "不是字符串");
    bad("  domain-keyword: +.INF", "不是字符串");
    bad("  domain-keyword: .5", "不是字符串");
    bad("  domain-keyword: 012", "不是字符串");
    bad("# x\rdomain: a\n  domain: b.test", "控制字符");
    bad("  domain: a\u{0}b", "控制字符");
    let e = error(&format!("{HEAD}  domain:\n  ip-cidr: 10.0.0.0/8"));
    assert!(e.starts_with("第 3 行: `domain:` 下面没有值"), "{e}");
    bad("  domain:", "第 3 行: `domain:` 下面没有值");
    bad("  domain-keyword: [?]", "`?` 开头");
    bad("  ip-cidr: [::/0]", "`:` 开头");
    bad("  domain-keyword: -0x1f", "`-` 开头");
    bad("  domain-keyword: a\u{81}b", "不允许");
    bad("# a\u{2028}domain: x\n  domain: b.test", "当成换行");
    bad("  domain-keyword: a\u{ffff}", "不允许");
    bad("  domain:\n    - a.test\n      - b.test", "要对齐");
    bad("  domain: a.test\n   ip-cidr: 10.0.0.0/8", "字段要对齐");
    bad("  domain:\n\t- a.test", "制表符");
    bad("  port: 443", "不认识的字段 `port`");
    bad("  domain: a.test\n  domain: b.test", "写了两次");
    bad("  'domain': a.test", "键 \"'domain'\" 写法不对");
    bad("  domain:a.test", "后面要有空格");
    bad("  domain: a.test\nother: 1", "不认识的键 `other`");
    bad("  domain: a.test\n---", "多文档");
    bad("  domain: a.test\nrule-set-version: 1", "只能写一次");
    bad("  domain: a.test\nentries:", "`entries` 只能写一次");
    // 这些在 YAML 里就是字符串，不用加引号
    let s = parse(&format!(
            "{HEAD}  domain: [+.a.test, a-b.test, _sip.test]\n  domain-keyword: [a:b, 1.2.3, x#y, null-x, true1, '1']\n  ip-cidr: ['::/0', 2001:db8::/32]\n\t\n  domain-wildcard: '*.w.test'"
        ))
        .unwrap();
    assert!(s.matches_domain("x.a.test") && s.matches_domain("a:b") && s.matches_domain("1.2.3"));
}

#[test]
fn errors() {
    assert!(error("").contains("没有内容"));
    assert!(error("# 只有注释\n").contains("没有内容"));
    assert!(error("rule-set-version: 1\n").contains("缺少 `entries:`"));
    assert!(error(HEAD).contains("一个条目都没有"));
    assert!(error("rule-set-version: 2\nentries:\n  domain: a").contains("不支持的版本 `2`"));
    assert!(error("rule-set-version: '1'\n").contains("不支持的版本"));
    assert!(error("entries:\n  domain: a.test").contains("第一个键要是 `rule-set-version: 1`"));
    assert!(error("rule-set-version: 1\nentries: x").contains("后面不写值"));
    assert!(error("rule-set-version: 1\n  entries:").contains("顶格"));
    // 其他格式、以前的格式：说清楚怎么办
    assert!(error("spectra-rule-set 1\ndomain a.test").contains("以前的格式"));
    let e = error("# x\nDOMAIN-SUFFIX,a.test\nIP-CIDR,10.0.0.0/8,no-resolve");
    assert!(
        e.contains("第 2 行") && e.contains("逐行规则名单") && e.contains("Worker"),
        "{e}"
    );
    assert!(error("payload:\n  - DOMAIN,a.test").contains("`payload:` 格式"));
    // 值写错：整份报错，带着字段和原文
    let e = error(&doc(&["domain ok.test", "domain *.a.test"]));
    assert!(
        e.contains("第 5 行: domain \"*.a.test\"") && e.contains("domain-wildcard"),
        "{e}"
    );
    assert!(error(&doc(&["domain-regex ("])).contains("正则写法不对"));
    let long = format!("{HEAD}  domain: {}", "a".repeat(LINE_LIMIT));
    assert!(error(&long).contains("太长"));
    // 注释也算行长
    let comment = format!("{HEAD}  domain: a.test\n#{}", "a".repeat(LINE_LIMIT));
    assert!(error(&comment).contains("第 4 行"));
}

/// 只检查（下载下来的原文，不建索引）和整份解析的结果一样：写对的都通过，写错的报一样的错，
/// 永远不会命中的跳过一样多。
#[test]
fn check_reports_like_parse() {
    let numbered = |field: &str, n: usize| -> String {
        let items: Vec<String> = (0..n).map(|i| format!("{field} x{i}y")).collect();
        doc(&items.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let mut texts = vec![
        String::new(),
        "# 只有注释\n".into(),
        HEAD.into(),
        "rule-set-version: 1\n".into(),
        "rule-set-version: 2\nentries:\n  domain: a".into(),
        "spectra-rule-set 1\ndomain a.test".into(),
        "payload:\n  - DOMAIN,a.test".into(),
        doc(&[
            "domain a.test",
            "domain +.b.test",
            "domain .",
            "domain-keyword cdn",
            "domain-wildcard *.w.test",
            "domain-regex ^r\\d$",
            "domain-regex ^r\\d$",
            "ip-cidr 10.0.0.0/8",
            "ip-cidr 2001:db8::/32",
        ]),
        doc(&["domain ok.test", "domain *.a.test"]),
        doc(&["domain a..test"]),
        doc(&["domain-wildcard [ab].com"]),
        doc(&["domain-regex ("]),
        doc(&[&format!(
            "domain-regex {}",
            "a".repeat(domain::REGEX_SOURCE_LIMIT + 1)
        )]),
        doc(&["ip-cidr 1.2.3.4/33"]),
        doc(&["ip-cidr 010.0.0.0/8"]),
        doc(&[
            "domain a.test",
            "domain example.com:443",
            "domain +.1.2.3.4",
            "ip-cidr ::ffff:10.0.0.0/104",
            "ip-cidr 10.0.0.0/8",
        ]),
        doc(&["domain 1.1.1.1", "ip-cidr ::ffff:0:0/96"]),
        doc(&["domain a..b:443"]),
        format!("{HEAD}  domain:\n  ip-cidr: 10.0.0.0/8"),
        format!("{HEAD}  domain: {}", "a".repeat(LINE_LIMIT)),
        format!("{HEAD}  domain: [a.test, b.test"),
        format!("{HEAD}  domain-keyword: 123"),
        format!("{HEAD}  port: 443"),
        numbered("domain-regex", REGEX_LIMIT + 1),
        numbered("domain-wildcard", WILDCARD_LIMIT + 1),
        numbered("domain-keyword", KEYWORD_LIMIT + 1),
        "#".repeat(SOURCE_LIMIT + 1),
    ];
    texts.push(numbered("domain", 3000));
    for text in &texts {
        let parsed = parse_text("t", text, &mut Budget::default()).map(|s| s.skipped);
        let checked = RuleSet::check(text);
        assert_eq!(
            checked.map_err(|e| format!("{e:#}")),
            parsed.map_err(|e| format!("{e:#}")),
            "{}",
            domain::preview(text)
        );
    }
}

#[test]
fn budgets() {
    let mut budget = Budget::default();
    let wild: Vec<String> = (0..WILDCARD_LIMIT)
        .map(|i| format!("domain-wildcard w{i}*"))
        .collect();
    let wild: Vec<&str> = wild.iter().map(String::as_str).collect();
    RuleSet::parse("a", &doc(&wild), &mut budget).unwrap();
    // 上限是所有名单合计，inline 也算
    let e = RuleSet::from_entries("b", &entries("{ domain-wildcard: 'x*' }"), &mut budget)
        .err()
        .unwrap();
    assert!(format!("{e:#}").contains("通配个数合计超出上限"));
    let regex: Vec<String> = (0..=REGEX_LIMIT)
        .map(|i| format!("domain-regex ^r{i}$"))
        .collect();
    let regex: Vec<&str> = regex.iter().map(String::as_str).collect();
    let e = RuleSet::parse("a", &doc(&regex), &mut Budget::default())
        .err()
        .unwrap();
    assert!(format!("{e:#}").contains("正则个数合计超出上限"));
    // 条目上限的边界
    let mut budget = Budget {
        entries: ENTRY_LIMIT - 1,
        ..Default::default()
    };
    RuleSet::parse("a", &doc(&["domain a.test"]), &mut budget).unwrap();
    let e = RuleSet::parse("b", &doc(&["domain b.test"]), &mut budget)
        .err()
        .unwrap();
    assert!(
        format!("{e:#}").contains("第 4 行: domain \"b.test\": 所有规则集的条目数合计超出上限"),
        "{e:#}"
    );
}

/// 行长上限不算行尾：LF、CRLF、最后一行没有换行时同样的内容上限一样。
#[test]
fn line_limit_boundaries() {
    for end in ["\n", "\r\n", ""] {
        for (len, ok) in [
            (LINE_LIMIT - 1, true),
            (LINE_LIMIT, true),
            (LINE_LIMIT + 1, false),
        ] {
            let line = format!("    - {}", "a".repeat(len - "    - ".len()));
            let text = format!("{HEAD}  domain-keyword:\n{line}{end}");
            assert_eq!(parse(&text).is_ok(), ok, "{len} {end:?}");
        }
    }
}

#[test]
fn dedup() {
    // 规范化后相同的通配去掉
    let s = set(&[
        "domain-wildcard *.A.test",
        "domain-wildcard **.a.test",
        "domain-wildcard b*",
    ]);
    assert_eq!(s.domains.counts().2, 2);
    assert!(s.matches_domain("x.a.test") && s.matches_domain("bz"));
}

#[test]
fn keyword_budget() {
    let many: Vec<String> = (0..=KEYWORD_LIMIT)
        .map(|i| format!("domain-keyword k{i}"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let e = RuleSet::parse("a", &doc(&many), &mut Budget::default())
        .err()
        .unwrap();
    assert!(format!("{e:#}").contains("关键字个数合计超出上限"));
    let long = format!("domain-keyword {}", "k".repeat(4000));
    let bytes: Vec<&str> =
        std::iter::repeat_n(long.as_str(), KEYWORD_BYTES_LIMIT / 4000 + 1).collect();
    let e = RuleSet::parse("a", &doc(&bytes), &mut Budget::default())
        .err()
        .unwrap();
    assert!(format!("{e:#}").contains("关键字字节数合计超出上限"));
}

/// 原文合计按剩下的额度读；出错时带着来源。
#[test]
fn source_budget_and_origin() {
    let dir = std::env::temp_dir().join(format!("scepter-ruleset-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let big = doc(&[&format!("domain-keyword {}", "k".repeat(100))]);
    std::fs::write(dir.join("a.yaml"), &big).unwrap();
    std::fs::write(dir.join("bad.yaml"), doc(&["ip-cidr 1.2.3.4/33"])).unwrap();
    let config = |tag: &str, path: &str| RuleSetConfig {
        tag: tag.into(),
        inline: None,
        path: Some(path.into()),
        url: None,
        interval: None,
        detour: None,
    };
    let root = Sources {
        resource_dir: Some(&dir),
        ..Default::default()
    };
    let mut budget = Budget {
        source: TOTAL_SOURCE_LIMIT - big.len() - 10,
        ..Default::default()
    };
    load_one(&config("a", "a.yaml"), root, &mut budget).unwrap();
    let e = load_one(&config("b", "a.yaml"), root, &mut budget)
        .err()
        .unwrap();
    let e = format!("{e:#}");
    assert!(
        e.contains("原文合计最多") && e.contains("最多还能有 10 字节"),
        "{e}"
    );
    let e = load_one(&config("c", "bad.yaml"), root, &mut Budget::default())
        .err()
        .unwrap();
    let e = format!("{e:#}");
    assert!(
        e.starts_with("\"bad.yaml\": 第 4 行: ip-cidr \"1.2.3.4/33\""),
        "{e}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 去掉含有别的关键字的关键字后，结果和逐个 contains 一样。
#[test]
fn keyword_pruning() {
    let words = [
        "cdn", "edge.cdn", "cdn.x", "cdnx", "a.cdn.b", "ads", "trackads", "ad", "zz", "z", "img",
        "img2", "mg2",
    ];
    let mut list: Vec<String> = words.iter().map(|s| s.to_string()).collect();
    domain::prune_keywords(&mut list);
    list.sort();
    assert_eq!(
        list,
        vec!["a.cdn.b", "ad", "cdn", "img", "mg2", "trackads", "z"]
    );
    // 够多时走自动机，结果和朴素的一样
    let mut lines: Vec<String> = words
        .iter()
        .map(|w| format!("domain-keyword {w}"))
        .collect();
    lines.extend((0..40).map(|i| format!("domain-keyword q{i}w")));
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let s = set(&lines);
    assert!(s.domains.keyword_automaton());
    for name in [
        "xcdn",
        "edge.cdn.net",
        "ad.test",
        "img2.test",
        "mg2",
        "q7w",
        "q7",
        "zebra",
        "none.test",
        "trackads.example",
        "a.cdn.b",
    ] {
        let naive = words.iter().any(|w| name.contains(w))
            || (0..40).any(|i| name.contains(&format!("q{i}w")));
        assert_eq!(s.matches_domain(name), naive, "{name}");
    }
}

/// 和手写规则的 [`DomainMatcher`] 结果一致。
#[test]
fn same_as_domain_matcher() {
    let domain = ["a.test", "+.b.test", "+.c.d.test", ".", "x.e.test."];
    let keyword = ["cdn.", "MiD"];
    let wildcard = ["img?.*.f.test", "*.g.test"];
    let regex = [r"^r\d+\.h\.test$", "edge"];
    let strings = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (d, k, w, r) = (
        strings(&domain),
        strings(&keyword),
        strings(&wildcard),
        strings(&regex),
    );
    let matcher = DomainMatcher::new(DomainFields {
        domain: &d,
        keyword: &k,
        wildcard: &w,
        regex: &r,
    })
    .unwrap();
    let mut lines: Vec<String> = Vec::new();
    lines.extend(domain.iter().map(|s| format!("domain {s}")));
    lines.extend(keyword.iter().map(|s| format!("domain-keyword {s}")));
    lines.extend(wildcard.iter().map(|s| format!("domain-wildcard {s}")));
    lines.extend(regex.iter().map(|s| format!("domain-regex {s}")));
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let set = set(&lines);
    for name in [
        "a.test",
        "x.a.test",
        "b.test",
        "x.y.b.test",
        "badb.test",
        "c.d.test",
        "d.test",
        "",
        "x.e.test",
        "e.test",
        "cdn.x",
        "cdn2.x",
        "amidb",
        "img1.x.f.test",
        "img12.x.f.test",
        "g.test",
        "a.g.test",
        "r12.h.test",
        "r12.h.test.cn",
        "myedge.x",
        "nothing.test",
        "é.test",
    ] {
        assert_eq!(set.matches_domain(name), matcher.matches(name), "{name:?}");
    }
}

#[test]
fn suffix_boundaries() {
    let s = set(&[
        "domain +.example.com",
        "domain +.com.cn",
        "domain exact.test",
    ]);
    assert!(s.matches_domain("example.com"));
    assert!(s.matches_domain("a.b.example.com"));
    assert!(!s.matches_domain("badexample.com"));
    assert!(!s.matches_domain("example.com.evil"));
    assert!(s.matches_domain("x.com.cn"));
    assert!(!s.matches_domain("xcom.cn"));
    assert!(!s.matches_domain("a.exact.test"));
}

#[test]
fn many_names_and_keywords() {
    let lines: Vec<String> = (0..2000)
        .flat_map(|i| [format!("domain +.s{i}.test"), format!("domain e{i}.test")])
        .chain((0..40).map(|i| format!("domain-keyword kw{i}x")))
        // 重复的去掉
        .chain((0..10).map(|_| "domain e7.test".to_string()))
        .collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let s = set(&lines);
    assert_eq!(s.domains.exact_len(), 2000);
    assert!(s.domains.keyword_automaton());
    assert_eq!(s.domains.counts().1, 40);
    for i in (0..2000).step_by(97) {
        assert!(s.matches_domain(&format!("a.s{i}.test")));
        assert!(s.matches_domain(&format!("e{i}.test")));
        assert!(!s.matches_domain(&format!("a.e{i}.test")));
    }
    assert!(s.matches_domain("pre-kw39x-post"));
    assert!(!s.matches_domain("kw40x"));
}

#[test]
fn ip_ranges() {
    let s = set(&[
        "ip-cidr 10.0.0.0/24",
        "ip-cidr 10.0.1.0/24",   // 相邻，合并
        "ip-cidr 10.0.0.128/25", // 被覆盖
        "ip-cidr 192.168.1.7/32",
        "ip-cidr 255.255.255.255/32", // 最大地址
        "ip-cidr 255.255.255.0/24",
        "ip-cidr 2001:db8::/32",
        "ip-cidr ::/0",
    ]);
    assert_eq!(
        s.v4,
        vec![
            (0x0a00_0000, 0x0a00_01ff),
            (0xc0a8_0107, 0xc0a8_0107),
            (0xffff_ff00, u32::MAX)
        ]
    );
    assert_eq!(s.v6, vec![(0, u128::MAX)]);
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    assert!(s.contains_ip(ip("10.0.1.255")));
    assert!(!s.contains_ip(ip("10.0.2.0")));
    assert!(s.contains_ip(ip("192.168.1.7")));
    assert!(!s.contains_ip(ip("192.168.1.8")));
    assert!(!s.contains_ip(ip("9.255.255.255")));
    assert!(s.contains_ip(ip("255.255.255.255")));
    assert!(s.contains_ip(ip("::1")));
    assert_eq!(s.families(), (true, true));
    assert!(!s.has_domain());
    let only = set(&["ip-cidr 0.0.0.0/0"]);
    assert!(only.contains_ip(ip("1.2.3.4")) && !only.contains_ip(ip("::1")));
    assert_eq!(only.families(), (true, false));
}

/// 和朴素的逐个 `contains` 对照（伪随机网段）。
#[test]
fn ip_ranges_match_naive() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let nets: Vec<IpNet> = (0..300)
        .map(|_| {
            let v = next();
            let addr = std::net::Ipv4Addr::from((v as u32) & 0x0fff_ffff);
            IpNet::new(addr.into(), 8 + (v >> 40) as u8 % 25)
                .unwrap()
                .trunc()
        })
        .collect();
    let lines: Vec<String> = nets.iter().map(|n| format!("ip-cidr {n}")).collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    let s = set(&lines);
    for _ in 0..20000 {
        let ip = IpAddr::from(std::net::Ipv4Addr::from((next() as u32) & 0x1fff_ffff));
        assert_eq!(
            s.contains_ip(ip),
            nets.iter().any(|n| n.contains(&ip)),
            "{ip}"
        );
    }
}

#[test]
fn catalog() {
    let config = |tag: &str, inline: Option<&str>, path: Option<&str>| RuleSetConfig {
        tag: tag.into(),
        inline: inline.map(entries),
        path: path.map(Into::into),
        url: None,
        interval: None,
        detour: None,
    };
    let ok = "{ domain: a.test }";
    let sets = RuleSets::load(&[config("a", Some(ok), None)], Sources::default()).unwrap();
    assert_eq!(sets.get(&["a".into()]).unwrap()[0].tag(), "a");
    let e = sets.get(&["b".into()]).err().unwrap();
    assert!(e.to_string().contains("规则集 `b` 不存在"));
    let err = |configs: &[RuleSetConfig]| {
        format!(
            "{:#}",
            RuleSets::load(configs, Sources::default()).err().unwrap()
        )
    };
    assert!(err(&[config("a", Some(ok), None), config("a", Some(ok), None)]).contains("重复"));
    assert!(err(&[config("a/b", Some(ok), None)]).contains("/"));
    assert!(err(&[config("a", None, None)]).contains("inline、path 或 url"));
    assert!(err(&[config("a", Some(ok), Some("x.yaml"))]).contains("只能写一个"));
    let remote = |url: &str| RuleSetConfig {
        url: Some(url.into()),
        ..config("r", None, None)
    };
    assert!(err(&[remote("http://a.test/x.yaml")]).contains("https"));
    assert!(err(&[remote("https://a.test/x.yaml")]).contains("缓存目录"));
    assert!(
        err(&[RuleSetConfig {
            interval: Some(std::time::Duration::from_secs(3600)),
            ..config("a", Some(ok), None)
        }])
        .contains("只能和 url 一起写")
    );
    // 准备阶段：待下载的名单永远不匹配；候选版本从缓存读，和当前版本一样核对
    let mut overrides = Overrides::new();
    overrides.insert("r".into(), Override::Pending);
    let sources = Sources {
        overrides: Some(&overrides),
        ..Default::default()
    };
    let sets = RuleSets::load(&[remote("https://a.test/x.yaml")], sources).unwrap();
    let r = &sets.get(&["r".into()]).unwrap()[0];
    assert!(r.has_domain() && !r.matches_domain("a.test") && r.families() == (false, false));
    let dir = std::env::temp_dir().join(format!("scepter-catalog-{}", std::process::id()));
    let cache = resource::Cache::open(&dir).unwrap();
    let body = "rule-set-version: 1\nentries:\n  domain: a.test\n";
    let candidate = cache
        .write_body("r", "https://a.test/x.yaml", body.as_bytes())
        .unwrap();
    overrides.insert("r".into(), Override::Candidate(candidate.clone()));
    let sources = Sources {
        cache_dir: Some(&dir),
        overrides: Some(&overrides),
        ..Default::default()
    };
    let sets = RuleSets::load(&[remote("https://a.test/x.yaml")], sources).unwrap();
    assert!(sets.get(&["r".into()]).unwrap()[0].matches_domain("a.test"));
    // 候选的正文被改过：报错，不悄悄用
    std::fs::write(dir.join("rule-sets").join(&candidate.file), b"tampered").unwrap();
    let e = RuleSets::load(&[remote("https://a.test/x.yaml")], sources)
        .err()
        .unwrap();
    assert!(
        format!("{e:#}").contains("的候选版本：缓存的正文没了或坏了"),
        "{e:#}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(err(&[config("a", None, Some("x.yaml"))]).contains("只能用 inline"));
    let e = err(&[config("b", Some("{ domain-regex: '(' }"), None)]);
    assert!(
        e.starts_with("规则集 b: inline: domain-regex 第 1 项"),
        "{e}"
    );
}

/// 大名单的解析、建索引和匹配耗时（docs/design/rule-set.md 第 5 节）：
/// `cargo test --release --lib ruleset::tests::large -- --ignored --nocapture`
#[test]
#[ignore]
fn large() {
    use std::time::Instant;
    let mut text = String::from("rule-set-version: 1\nentries:\n  domain:\n");
    for i in 0..100_000u32 {
        let kind = if i % 2 == 0 { "+." } else { "" };
        text.push_str(&format!("    - {kind}host{i}.example{}.com\n", i % 977));
    }
    text.push_str("  ip-cidr:\n");
    for i in 0..10_000u32 {
        text.push_str(&format!(
            "    - {}/24\n",
            std::net::Ipv4Addr::from(i.wrapping_mul(2_654_435_761) & 0xffff_ff00)
        ));
    }
    let start = Instant::now();
    RuleSet::check(&text).unwrap();
    let check = start.elapsed();
    let start = Instant::now();
    let set = RuleSet::parse("large", &text, &mut Budget::default()).unwrap();
    let parse = start.elapsed();
    let bytes = set.domains.name_bytes();
    let names: Vec<String> = (0..1000u32)
        .map(|i| match i % 3 {
            0 => format!("a.b.host{}.example{}.com", i * 2, (i * 2) % 977),
            1 => format!("host{}.example{}.com", i * 2 + 1, (i * 2 + 1) % 977),
            _ => format!("cdn{i}.miss.example.org"),
        })
        .collect();
    let rounds = 200;
    let start = Instant::now();
    let mut hits = 0;
    for _ in 0..rounds {
        for name in &names {
            hits += usize::from(set.matches_domain(std::hint::black_box(name)));
        }
    }
    let per_domain = start.elapsed() / (rounds * names.len()) as u32;
    let start = Instant::now();
    for i in 0..1_000_000u32 {
        hits += usize::from(set.contains_ip(IpAddr::from(std::net::Ipv4Addr::from(
            i.wrapping_mul(40503),
        ))));
    }
    let per_ip = start.elapsed() / 1_000_000;
    println!(
        "原文 {} KiB，只检查 {check:?}，解析+建索引 {parse:?}，名字索引 {} KiB，IPv4 区间 {}；域名一次 {per_domain:?}，IP 一次 {per_ip:?}（{hits}）",
        text.len() / 1024,
        bytes / 1024,
        set.v4.len(),
    );
}
