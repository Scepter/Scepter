//! 模块之间的依赖方向（docs/architecture.md 第 3 节），写成测试守着：下层不能用上层。
//!
//! 只列真正要守的几条，不要求整张图无环：DNS 和出站本来就互相要（解析节点要 DNS，DNS 的 detour 要出站），
//! 靠加载配置时的依赖图检查保证运行时不成环。

/// （模块，不能用到的模块）。
const FORBIDDEN: &[(&str, &[&str])] = &[
    ("stats", ABOVE_VALUES),
    ("session", RUNNING),
    ("mode", ABOVE_VALUES),
    (
        "health",
        &[
            "inbound", "instance", "reload", "control", "api", "prepare", "build",
        ],
    ),
    ("ruleset", RUNNING),
    ("platform", ABOVE_DIAL),
    // 纯数据、编解码、算法：不知道内核的其他部分
    ("domain", ABOVE_VALUES),
    ("rule", ABOVE_VALUES),
    ("ssid", ABOVE_VALUES),
    ("packet", ABOVE_VALUES),
    ("budget", ABOVE_VALUES),
    ("protocol", ABOVE_VALUES),
    ("sniff", ABOVE_VALUES),
    // 配置只描述，不组装
    ("config", ABOVE_CONFIG),
    // 文件和下载：不知道内核怎么建、怎么运行
    ("storage", RUNNING),
    ("resource", RUNNING),
    // 拨号、传输层不知道谁在用它们
    ("dial", ABOVE_DIAL),
    ("transport", ABOVE_DIAL),
    // 出站、DNS、路由不知道谁在用它们
    ("outbound", RUNNING),
    ("dns", RUNNING),
    ("route", RUNNING),
    (
        "tunnel",
        &[
            "inbound", "instance", "reload", "control", "api", "prepare", "build",
        ],
    ),
    (
        "inbound",
        &["instance", "reload", "control", "api", "prepare", "build"],
    ),
    (
        "build",
        &["inbound", "instance", "reload", "control", "api", "prepare"],
    ),
];

/// 不限制的：最上层的，和不依赖内核其他部分的小工具。新模块要么进上面的表，要么写在这里，不能漏。
const FREE: &[&str] = &[
    "lib",
    "main",
    "layers",
    "instance",
    "reload",
    "control",
    "api",
    "prepare",
    "blocking",
    "logs",
    "clock",
    "udp_stats",
];

/// 一次运行才有的：数据面入口、入站、生命周期、组装。
const RUNNING: &[&str] = &[
    "tunnel", "inbound", "instance", "reload", "control", "api", "prepare", "build",
];
const ABOVE_DIAL: &[&str] = &[
    "dns", "outbound", "route", "health", "resource", "storage", "tunnel", "inbound", "instance",
    "reload", "control", "api", "prepare", "build",
];
const ABOVE_CONFIG: &[&str] = &[
    "dns", "outbound", "health", "resource", "storage", "tunnel", "inbound", "instance", "reload",
    "control", "api", "prepare", "build",
];
const ABOVE_VALUES: &[&str] = &[
    "config",
    "dial",
    "transport",
    "dns",
    "outbound",
    "route",
    "health",
    "resource",
    "storage",
    "tunnel",
    "inbound",
    "instance",
    "reload",
    "control",
    "api",
    "prepare",
    "build",
];

/// 去掉注释，和只在测试里编译的内联模块。只按行看：够用来守住写法正常的代码，不是完整的解析。
fn production(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let inline = |l: &&str| l.starts_with("mod ") && l.ends_with('{');
        // 只认确定只在测试里编译的写法，别的照样查
        let only_tests = line == "#[cfg(test)]" || line.starts_with("#[cfg(all(test,");
        if only_tests && lines.peek().is_some_and(inline) {
            // 顶格的 `}` 结束这个模块
            lines.by_ref().find(|l| *l == "}");
            continue;
        }
        out.push_str(line.split("//").next().unwrap_or_default());
        out.push('\n');
    }
    out
}

/// `text` 里 `crate::<模块>` 用到的模块，包括 `use crate::{a, b::c}`。
fn uses(text: &str) -> Vec<String> {
    let name = |s: &str| -> String {
        s.trim_start()
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_')
            .collect()
    };
    let mut found = Vec::new();
    for (at, _) in text.match_indices("crate::") {
        let rest = &text[at + "crate::".len()..];
        let Some(list) = rest.strip_prefix('{') else {
            found.push(name(rest));
            continue;
        };
        let mut depth = 0;
        let mut start = 0;
        for (i, c) in list.char_indices() {
            match c {
                '{' => depth += 1,
                '}' if depth > 0 => depth -= 1,
                ',' | '}' if depth == 0 => {
                    found.push(name(&list[start..i]));
                    start = i + 1;
                    if c == '}' {
                        break;
                    }
                }
                _ => {}
            }
        }
    }
    found
}

fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn lower_layers_do_not_use_upper_ones() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    let mut seen = std::collections::HashSet::new();
    let mut bad = Vec::new();
    for path in files {
        let relative = path.strip_prefix(&root).unwrap();
        // 单独成文件的测试，和测试用的假对端
        let stem = path.file_stem().unwrap().to_str().unwrap();
        if stem.ends_with("tests") || stem == "fake" {
            continue;
        }
        let top = relative.components().next().unwrap().as_os_str();
        let module = std::path::Path::new(top)
            .file_stem()
            .unwrap()
            .to_str()
            .unwrap();
        let Some((module, forbidden)) = FORBIDDEN.iter().find(|(m, _)| *m == module) else {
            if !FREE.contains(&module) {
                bad.push(format!("新模块 {module} 没有写进 layers.rs 的表"));
            }
            continue;
        };
        seen.insert(module);
        for used in uses(&production(&std::fs::read_to_string(&path).unwrap())) {
            if forbidden.contains(&used.as_str()) {
                bad.push(format!("{} 用到了上层的 {used}", relative.display()));
            }
            // `crate::Stats` 这样经根模块转手的，看不出实际是谁的：下层都写清楚模块
            if used.starts_with(char::is_uppercase) {
                bad.push(format!("{} 用了根模块重导出的 {used}", relative.display()));
            }
        }
    }
    assert_eq!(seen.len(), FORBIDDEN.len(), "表里有不存在的模块：{seen:?}");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn finds_uses() {
    let text = "use crate::a::B;\nuse crate::{b::{C, D}, c};\nlet x = crate::d::e();\n// crate::f\n\
                #[cfg(test)]\nmod tests {\n    use crate::g::H;\n}\nuse crate::Stats;\n";
    assert_eq!(uses(&production(text)), ["a", "b", "c", "d", "Stats"]);
}
