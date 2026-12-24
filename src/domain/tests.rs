use super::*;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn matcher(domain: &[&str], keyword: &[&str], wildcard: &[&str], regex: &[&str]) -> DomainMatcher {
    let (d, k, w, r) = (
        strings(domain),
        strings(keyword),
        strings(wildcard),
        strings(regex),
    );
    DomainMatcher::new(DomainFields {
        domain: &d,
        keyword: &k,
        wildcard: &w,
        regex: &r,
    })
    .unwrap()
}

fn error(domain: &[&str], keyword: &[&str], wildcard: &[&str], regex: &[&str]) -> String {
    let (d, k, w, r) = (
        strings(domain),
        strings(keyword),
        strings(wildcard),
        strings(regex),
    );
    let e = DomainMatcher::new(DomainFields {
        domain: &d,
        keyword: &k,
        wildcard: &w,
        regex: &r,
    })
    .err()
    .expect("应该报错");
    format!("{e:#}")
}

#[test]
fn domain_pattern() {
    let exact = matcher(&["Example.com."], &[], &[], &[]);
    assert!(exact.matches("example.com"));
    assert!(!exact.matches("a.example.com"));

    // 单独一个点是 DNS 的根（空名字）
    let root = matcher(&["."], &[], &[], &[]);
    assert!(root.matches(""));
    assert!(!root.matches("com"));

    let suffix = matcher(&["+.A.Example.COM."], &[], &[], &[]);
    assert!(suffix.matches("a.example.com"));
    assert!(suffix.matches("x.y.a.example.com"));
    assert!(!suffix.matches("bada.example.com"));
    assert!(!suffix.matches("example.com"));
}

#[test]
fn keyword() {
    let m = matcher(&[], &["CDN"], &[], &[]);
    assert!(m.matches("mycdn.example"));
    assert!(m.matches("a.cdn"));
    assert!(!m.matches("cd.n"));
    // 点照样算，可以跨标签
    let dotted = matcher(&[], &["cdn.", "e.co"], &[], &[]);
    assert!(dotted.matches("cdn.example"));
    assert!(!dotted.matches("cdn2.example"));
    assert!(!dotted.matches("cdn"));
    assert!(dotted.matches("example.com"));
    // * ? 在关键字里是字面字符
    let literal = matcher(&[], &["a*b"], &[], &[]);
    assert!(!literal.matches("axxb.com"));
}

#[test]
fn wildcard() {
    let sub = matcher(&[], &[], &["*.A.com."], &[]);
    assert!(sub.matches("x.a.com"));
    assert!(sub.matches("x.y.a.com"));
    assert!(!sub.matches("a.com"));
    assert!(!sub.matches("xa.com"));
    assert!(!sub.matches("x.a.com.cn"));

    // 要匹配整个域名；* 可以是零个字符，? 正好一个，都可以是点
    let m = |p: &str, d: &str| matcher(&[], &[], &[p], &[]).matches(d);
    assert!(m("a*b", "ab"));
    assert!(m("a*b", "a.x.b"));
    assert!(!m("a*b", "abc"));
    assert!(m("a?b", "a.b"));
    assert!(!m("a?b", "ab"));
    assert!(!m("a?b", "axxb"));
    assert!(m("*", "anything.example"));
    assert!(m("**.a.com", "x.a.com"));
    assert!(m("img?.*.example.com", "img7.cdn.example.com"));
    assert!(!m("img?.*.example.com", "img10.cdn.example.com"));
    // 回退：前面的 * 吞多了要再试
    assert!(m("*.cdn-*-*.video*.com", "r4.cdn-aa-wow-1.video-x.com"));
    assert!(!m("*.cdn-*-*.video*.com", "r4.cdn-aa.video-x.com"));
    // 没有通配符时等于精确匹配
    assert!(m("_sip._tcp.example", "_sip._tcp.example"));
    assert!(!m("_sip._tcp.example", "a._sip._tcp.example"));
}

#[test]
fn regex() {
    // 不自动锚定；不分大小写；\D 保留"非数字"的意思（不能把模式整个转成小写）
    let m = |p: &str, d: &str| matcher(&[], &[], &[], &[p]).matches(d);
    assert!(m("API[0-9]", "xapi3.example"));
    assert!(!m("^API[0-9]", "xapi3.example"));
    assert!(m(r"^img\d+\.b\.net$", "img7.b.net"));
    assert!(!m(r"^img\d+\.b\.net$", "img7.b.net.cn"));
    assert!(m(r"^a\D", "a-b"));
    assert!(!m(r"^a\D", "a1"));
    // 显式关掉不分大小写时，大写永远碰不上已经是小写的域名
    assert!(!m("(?-i:API)", "api.example"));
    // 关了 Unicode：非 ASCII 的字面字符按 UTF-8 字节照样匹配（socks 的目标可以是 UTF-8 主机名）
    assert!(m("^中文", "中文.example"));
    assert!(!m(r"^\w+$", "中文"), "\\w 只认 ASCII");
}

/// 四个字段之间是"或"：都没写才不参与判断，任何一个命中就算。
#[test]
fn fields_are_alternatives() {
    assert!(matcher(&[], &[], &[], &[]).is_empty());
    let m = matcher(&["a.com"], &["cdn"], &["*.b.org"], &["^c[0-9]$"]);
    assert!(!m.is_empty());
    assert!(m.matches("a.com"));
    assert!(m.matches("mycdn.net"));
    assert!(m.matches("x.b.org"));
    assert!(m.matches("c7"));
    assert!(!m.matches("d.net"));
    // 同一个字段的第二项
    let second = matcher(&[], &[], &[], &["^x$", "^y$"]);
    assert!(second.matches("y"));
}

/// 手写的 `domain` 也走排序索引：和朴素的逐项比较结果一样（含根、重复项、标签边界、多层子域）。
#[test]
fn many_domains_match_naive() {
    let mut items: Vec<String> = (0..40)
        .flat_map(|i| [format!("e{i}.test"), format!("+.s{i}.test")])
        .collect();
    items.extend([".", "e3.test", "+.S7.TEST.", "+.example.com"].map(String::from));
    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    let m = matcher(&refs, &[], &[], &[]);
    let naive = |d: &str| {
        items.iter().any(|p| match p.strip_prefix("+.") {
            Some(s) => {
                let s = normalize(s);
                d == s || d.ends_with(&format!(".{s}"))
            }
            None if p == "." => d.is_empty(),
            None => d == normalize(p),
        })
    };
    for d in [
        "",
        "e3.test",
        "x.e3.test",
        "s7.test",
        "a.b.s7.test",
        "bads7.test",
        "example.com",
        "a.example.com",
        "badexample.com",
        "e40.test",
        "test",
        "com",
    ] {
        assert_eq!(m.matches(d), naive(d), "{d:?}");
    }
    // 后缀个数在逐项比较和二分查找的分界两边，结果一样
    for n in [
        SUFFIX_SEARCH_MIN - 1,
        SUFFIX_SEARCH_MIN,
        SUFFIX_SEARCH_MIN + 1,
    ] {
        let items: Vec<String> = (0..n).map(|i| format!("+.t{i}.test")).collect();
        let refs: Vec<&str> = items.iter().map(String::as_str).collect();
        let m = matcher(&refs, &[], &[], &[]);
        for i in [0, n - 1] {
            assert!(m.matches(&format!("t{i}.test")), "{n}");
            assert!(m.matches(&format!("a.b.t{i}.test")), "{n}");
            assert!(!m.matches(&format!("xt{i}.test")), "{n}");
            assert!(!m.matches(&format!("t{i}.test.cn")), "{n}");
        }
        assert!(
            !m.matches(&format!("t{n}.test")) && !m.matches("test"),
            "{n}"
        );
    }
    // 重复项后面跟着写错的：报的还是原来的序号
    let e = error(&["a.com", "a.com", "b..com"], &[], &[], &[]);
    assert!(e.contains("match.domain 第 3 项"), "{e}");
}

/// 手写 `domain` 列表的匹配耗时：1 项、32 项、5000 项（后缀），和朴素的逐项比较对照。
/// `cargo test --release --lib domain::tests::domain_list_speed -- --ignored --nocapture`
#[test]
#[ignore]
fn domain_list_speed() {
    use std::time::Instant;
    let names = [
        "www.google.com",
        "a.b.c.example.org",
        "api.s17.test",
        "img.cdn.example.net",
        "s4999.test",
        "miss.example",
    ];
    for n in [1usize, 32, 5000] {
        let items: Vec<String> = (0..n).map(|i| format!("+.s{i}.test")).collect();
        let refs: Vec<&str> = items.iter().map(String::as_str).collect();
        let m = matcher(&refs, &[], &[], &[]);
        let naive: Vec<String> = (0..n).map(|i| format!("s{i}.test")).collect();
        let rounds = 200_000 / n.max(1) + 1000;
        let start = Instant::now();
        let mut hits = 0;
        for _ in 0..rounds {
            for d in names {
                hits += usize::from(m.matches(std::hint::black_box(d)));
            }
        }
        let indexed = start.elapsed() / (rounds * names.len()) as u32;
        let start = Instant::now();
        for _ in 0..rounds {
            for d in names {
                let d = std::hint::black_box(d);
                hits += usize::from(naive.iter().any(|s| {
                    d == s
                        || (d.len() > s.len()
                            && d.ends_with(s.as_str())
                            && d.as_bytes()[d.len() - s.len() - 1] == b'.')
                }));
            }
        }
        let linear = start.elapsed() / (rounds * names.len()) as u32;
        println!("{n} 项：索引 {indexed:?}，逐项 {linear:?}（{hits}）");
    }
}

#[test]
fn invalid() {
    let e = error(&["a.com", "*.b.com"], &[], &[], &[]);
    assert!(
        e.contains("match.domain 第 2 项") && e.contains("domain-wildcard"),
        "{e}"
    );
    assert!(e.contains(r"'^\*\.a\.com$'"), "提示保留字面意思的写法：{e}");
    assert!(error(&["+."], &[], &[], &[]).contains("+. 后面"));
    assert!(error(&[".."], &[], &[], &[]).contains("没有域名"));
    assert!(error(&["+..a.com"], &[], &[], &[]).contains("空的标签"));
    assert!(error(&["a..com"], &[], &[], &[]).contains("空的标签"));
    // 抄进来的 URL、host:port、IP：主机名不会是这样，永远不会命中
    for (bad, why) in [
        ("example.com:443", "':'"),
        ("https://a.com", "':'"),
        ("+.a.com/", "'/'"),
        ("user@a.com", "'@'"),
        ("[::1]", "'['"),
        ("a+b.com", "'+'"),
        ("1.2.3.4", "IP 地址"),
        ("+.10.0.0.1.", "IP 地址"),
    ] {
        let e = error(&["ok.com", bad], &[], &[], &[]);
        assert!(
            e.contains("match.domain 第 2 项") && e.contains(why),
            "{bad}: {e}"
        );
    }
    // 这些是主机名：下划线、Punycode、socks 发来的 UTF-8 主机名、数字标签
    let m = matcher(
        &[
            "_sip._tcp.example",
            "xn--fiqs8s.cn",
            "中文.example",
            "+.1.2.3",
        ],
        &[],
        &[],
        &[],
    );
    assert!(m.matches("_sip._tcp.example") && m.matches("中文.example"));
    assert!(m.matches("a.1.2.3") && !m.matches("1.2.3.4"));
    // 太长的原文只显示开头
    let e = error(&[], &[], &[], &[&format!("({}", "a".repeat(1000))]);
    assert!(e.contains("…（共 1001 字节）") && e.len() < 400, "{e}");

    let e = error(&[], &["ok", ""], &[], &[]);
    assert!(
        e.contains("match.domain-keyword 第 2 项") && e.contains("空"),
        "{e}"
    );
    assert!(error(&[], &["a b"], &[], &[]).contains("空白"));
    assert!(error(&[], &["a\u{7}"], &[], &[]).contains("控制字符"));

    assert!(error(&[], &[], &["[ab].com"], &[]).contains("'['"));
    assert!(error(&[], &[], &["a/b"], &[]).contains("'/'"));
    assert!(error(&[], &[], &["+.a.com"], &[]).contains("domain 的写法"));
    assert!(error(&[], &[], &["a..b"], &[]).contains("空的标签"));
    assert!(error(&[], &[], &[".a.com"], &[]).contains("空的标签"));
    assert!(error(&[], &[], &["..."], &[]).contains("没有域名"));

    let e = error(&[], &[], &[], &["("]);
    assert!(
        e.contains("match.domain-regex 第 1 项") && e.contains("正则写法不对"),
        "{e}"
    );
    // 不支持的：Unicode 类（关了 Unicode）、环视
    error(&[], &[], &[], &[r"\p{Han}"]);
    error(&[], &[], &[], &["a(?=b)"]);
    // 原文很短、展开很大
    assert!(error(&[], &[], &[], &["(a{100}){100}"]).contains("正则写法不对: 编译后超出上限"));
    assert!(error(&[], &[], &[], &[&"a".repeat(REGEX_SOURCE_LIMIT + 1)]).contains("太长"));
    let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
    assert!(error(&[], &[], &[], &[&deep]).contains("正则写法不对: 嵌套超过 64 层"));
}
