//! 域名匹配。路由规则和 DNS 分流表共用，写法和语义见 docs/design/domain-match.md。
//!
//! 一条规则的四个域名字段（`domain`、`domain-keyword`、`domain-wildcard`、`domain-regex`）合起来是**一个**条件：
//! 任何一项命中就算命中，再和规则的其他条件"且"。都在加载配置时检查、编译好；匹配时只有正则会分配：
//! 搜索用的缓存（惰性 DFA 的转移表有上限，见 [`REGEX_DFA_PER_ITEM`]；还有搜索的工作区）在第一次用到时建，
//! 放在池里给并发的搜索借用。其余不分配内存。

use anyhow::{Context, bail};
use regex::bytes::{RegexSet, RegexSetBuilder};

/// 一个正则的原文最长多少字节。域名最长 253 字节，正常的正则不会比它长多少。
const REGEX_SOURCE_LIMIT: usize = 2048;
/// 一个正则编译出的 NFA 的大小上限，挡住 `(a{100}){100}` 这类原文很短、展开很大的写法。
/// 合成 [`RegexSet`] 时按个数放大。
const REGEX_SIZE_LIMIT: usize = 64 * 1024;
/// 正则的嵌套深度上限。
const REGEX_NEST_LIMIT: u32 = 64;
/// 惰性 DFA 转移缓存（大约的容量，每个并发的搜索借一份）的上限，按一组的个数放大，夹在最小、最大值之间。不能太小：放不下时惰性 DFA
/// 直接不用，退回慢几百倍的 NFA 模拟（200 个一组时 64 KiB 就会退回，256 KiB 正常；docs/design/domain-match.md 第 4 节）。
const REGEX_DFA_PER_ITEM: usize = 8 * 1024;
const REGEX_DFA_MIN: usize = 64 * 1024;
/// 等于 regex 的默认值。
const REGEX_DFA_MAX: usize = 2 * 1024 * 1024;
/// 报错时最多显示原文的多少个字符。
const ERROR_PREVIEW: usize = 64;

/// 规则里四个域名字段的配置原文。
#[derive(Clone, Copy, Default)]
pub struct DomainFields<'a> {
    pub domain: &'a [String],
    pub keyword: &'a [String],
    pub wildcard: &'a [String],
    pub regex: &'a [String],
}

/// 编译好的域名条件。
#[derive(Default)]
pub struct DomainMatcher {
    patterns: Vec<DomainPattern>,
    /// 已经转成小写。
    keywords: Vec<String>,
    wildcards: Vec<Wildcard>,
    /// 这条规则所有的 `domain-regex` 合成一组，一次判完（没写时为 None）。
    regexes: Option<RegexSet>,
}

impl DomainMatcher {
    /// 检查并编译。出错时说明是哪个字段的第几项（从 1 开始）。
    pub fn new(fields: DomainFields) -> anyhow::Result<Self> {
        Ok(DomainMatcher {
            patterns: parse_all("domain", fields.domain, DomainPattern::parse)?,
            keywords: parse_all("domain-keyword", fields.keyword, parse_keyword)?,
            wildcards: parse_all("domain-wildcard", fields.wildcard, Wildcard::parse)?,
            regexes: build_regexes(fields.regex)?,
        })
    }

    /// 四个字段都没写：不参与判断。
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
            && self.keywords.is_empty()
            && self.wildcards.is_empty()
            && self.regexes.is_none()
    }

    /// `domain` 要先经过 [`normalize`]。便宜的先判，正则最后。
    pub fn matches(&self, domain: &str) -> bool {
        self.patterns.iter().any(|p| p.matches(domain))
            || self.keywords.iter().any(|k| domain.contains(k.as_str()))
            || self.wildcards.iter().any(|w| w.matches(domain))
            || self
                .regexes
                .as_ref()
                .is_some_and(|set| set.is_match(domain.as_bytes()))
    }
}

fn parse_all<T>(
    field: &str,
    items: &[String],
    parse: impl Fn(&str) -> anyhow::Result<T>,
) -> anyhow::Result<Vec<T>> {
    items
        .iter()
        .enumerate()
        .map(|(i, s)| {
            check_text(s)
                .and_then(|()| parse(s))
                .with_context(|| format!("match.{field} 第 {} 项 {}", i + 1, preview(s)))
        })
        .collect()
}

/// 报错时显示的原文：太长的只显示开头和总长度。
pub(crate) fn preview(s: &str) -> String {
    match s.char_indices().nth(ERROR_PREVIEW) {
        Some((end, _)) => format!("{:?}…（共 {} 字节）", &s[..end], s.len()),
        None => format!("{s:?}"),
    }
}

/// 四个字段共同的要求：不能是空的，不能有空白、控制字符（多半是复制时带进来的）。
pub(crate) fn check_text(s: &str) -> anyhow::Result<()> {
    if s.is_empty() {
        bail!("不能是空的");
    }
    if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
        bail!("不能有空白或控制字符");
    }
    Ok(())
}

pub(crate) enum DomainPattern {
    /// `example.com`。单独一个 `.` 是 DNS 的根（空名字），分流表里能用。
    Exact(String),
    /// `+.example.com`：本身和所有子域名
    Suffix(String),
}

impl DomainPattern {
    pub(crate) fn parse(s: &str) -> anyhow::Result<Self> {
        // 正常的域名里没有这两个字符，多半是想写通配符；真要匹配字面的 `*`（DNS 查询名可以有）用正则
        if s.contains(['*', '?']) {
            bail!(
                "domain 里不能有 * 和 ?：通配符写在 domain-wildcard 里；\
                 要匹配字面的 *，用 domain-regex（比如 '^\\*\\.a\\.com$'）"
            );
        }
        if s == "." {
            return Ok(DomainPattern::Exact(String::new()));
        }
        // 先认 `+.` 再去掉末尾的点：否则 `+.` 会变成 `+`
        let (suffix, name) = match s.strip_prefix("+.") {
            Some(rest) => (true, normalize(rest)),
            None => (false, normalize(s)),
        };
        if name.is_empty() {
            bail!(if suffix {
                "+. 后面要有域名"
            } else {
                "只有点，没有域名"
            });
        }
        if name.starts_with('.') || name.contains("..") {
            bail!("有空的标签（开头的点或连续的点）");
        }
        Ok(if suffix {
            DomainPattern::Suffix(name)
        } else {
            DomainPattern::Exact(name)
        })
    }

    fn matches(&self, domain: &str) -> bool {
        match self {
            DomainPattern::Exact(d) => domain == d,
            DomainPattern::Suffix(s) => {
                // a.example.com 以 ".example.com" 结尾；不能只判断 ends_with("example.com")，
                // 否则 badexample.com 也会命中
                domain == s
                    || (domain.len() > s.len()
                        && domain.ends_with(s.as_str())
                        && domain.as_bytes()[domain.len() - s.len() - 1] == b'.')
            }
        }
    }
}

/// 关键字是一段字面文字，点也照样算（`cdn.` 不会命中 `cdn2.example`），不去掉末尾的点。
pub(crate) fn parse_keyword(s: &str) -> anyhow::Result<String> {
    Ok(s.to_ascii_lowercase())
}

/// 通配符：`*` 匹配任意多个（包括零个）字符，`?` 匹配一个字符，都可以跨过点；要匹配整个域名（同 mihomo）。
/// 所以 `*.example.com` 命中 `a.example.com`、`a.b.example.com`，不命中 `example.com`（模式里还有一个点）。
pub(crate) struct Wildcard(Vec<u8>);

impl Wildcard {
    pub(crate) fn parse(s: &str) -> anyhow::Result<Self> {
        if s.starts_with("+.") {
            bail!("+. 是 domain 的写法，通配符里用 *");
        }
        if let Some(c) = s
            .chars()
            .find(|&c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '*' | '?')))
        {
            bail!("不能有 {c:?}：只能是字母、数字和 - _ . * ?");
        }
        let s = normalize(s);
        if s.is_empty() {
            bail!("只有点，没有域名");
        }
        if s.starts_with('.') || s.contains("..") {
            bail!("有空的标签（开头的点或连续的点）");
        }
        let mut pattern = Vec::with_capacity(s.len());
        for b in s.bytes() {
            // 连续的 * 和一个 * 一样，合并掉
            if !(b == b'*' && pattern.last() == Some(&b'*')) {
                pattern.push(b);
            }
        }
        Ok(Wildcard(pattern))
    }

    /// 规范化后的模式（去重用）。
    pub(crate) fn pattern(&self) -> &[u8] {
        &self.0
    }

    /// 按字节匹配（模式只有 ASCII；目标里的非 ASCII 字符，`?` 只吞掉它的一个字节）。
    /// 遇到不匹配时退回到最近一个 `*` 多吞一个字节，不递归：时间不超过模式长度 × 域名长度，额外空间是常数。
    pub(crate) fn matches(&self, domain: &str) -> bool {
        let (p, s) = (self.0.as_slice(), domain.as_bytes());
        let (mut pi, mut si) = (0, 0);
        // 最近一个 * 后面的模式位置，和这个 * 目前吞到的域名位置
        let mut star: Option<(usize, usize)> = None;
        while si < s.len() {
            match p.get(pi) {
                Some(&b'*') => {
                    pi += 1;
                    star = Some((pi, si));
                }
                Some(&c) if c == b'?' || c == s[si] => {
                    pi += 1;
                    si += 1;
                }
                _ => match &mut star {
                    Some((after, swallowed)) => {
                        *swallowed += 1;
                        pi = *after;
                        si = *swallowed;
                    }
                    None => return false,
                },
            }
        }
        p[pi..].iter().all(|&c| c == b'*')
    }
}

/// 正则不分大小写（域名已经是小写，这样写大写字母也能命中），不自动加 `^…$`：
/// `api[0-9]` 命中 `xapi3.example`，要匹配整个域名自己写 `^…$`。
/// 关掉 Unicode（域名是 ASCII，省下 Unicode 数据表）：`\w` `\d` `.` 按字节，`\p{…}` 报错，非 ASCII 的字面字符按 UTF-8 字节匹配；
/// 不支持环视、反向引用。
///
/// 先一个个检查，出错时能说出是第几项；都没问题再合成一组。检查和合组用同一套编译设置（[`regex_set`]），
/// 只有一项时检查的结果就是最终的。
fn build_regexes(items: &[String]) -> anyhow::Result<Option<RegexSet>> {
    let check = |i: usize, s: &str| {
        check_text(s)
            .and_then(|()| check_regex(s))
            .with_context(|| format!("match.domain-regex 第 {} 项 {}", i + 1, preview(s)))
    };
    match items {
        [] => Ok(None),
        [s] => check(0, s).map(Some),
        _ => {
            // 检查完就丢掉，不和合成的一组同时占着
            for (i, s) in items.iter().enumerate() {
                check(i, s)?;
            }
            let n = items.len();
            let set = regex_set(items)
                .with_context(|| format!("match.domain-regex 的 {n} 项合成一组时超出编译上限"))?;
            Ok(Some(set))
        }
    }
}

/// 检查一个正则（长度、语法、编译上限），返回只有它一项的一组。规则集也用它逐行检查。
pub(crate) fn check_regex(s: &str) -> anyhow::Result<RegexSet> {
    if s.len() > REGEX_SOURCE_LIMIT {
        bail!("正则太长：最多 {REGEX_SOURCE_LIMIT} 字节");
    }
    regex_set(&[s]).map_err(|e| regex_error(s, e))
}

/// 语法错误的说明里带着整个模式和指向出错位置的 `^`。模式太长时只留最后的原因（`error: …` 那一行），
/// 原文的开头已经在外层的上下文里了（[`preview`]）。
fn regex_error(pattern: &str, e: regex::Error) -> anyhow::Error {
    let detail = match &e {
        regex::Error::Syntax(msg) if pattern.chars().nth(ERROR_PREVIEW).is_some() => msg
            .lines()
            .rev()
            .find_map(|line| line.trim().strip_prefix("error: "))
            .unwrap_or("语法错误")
            .to_string(),
        regex::Error::CompiledTooBig(limit) => format!("编译后超出上限 {limit} 字节"),
        _ => e.to_string(),
    };
    anyhow::anyhow!("正则写法不对: {detail}")
}

/// 编译上限都按个数放大。
pub(crate) fn regex_set<S: AsRef<str>>(items: &[S]) -> Result<RegexSet, regex::Error> {
    let n = items.len();
    RegexSetBuilder::new(items)
        .case_insensitive(true)
        .unicode(false)
        .nest_limit(REGEX_NEST_LIMIT)
        .size_limit(REGEX_SIZE_LIMIT.saturating_mul(n))
        .dfa_size_limit(
            REGEX_DFA_PER_ITEM
                .saturating_mul(n)
                .clamp(REGEX_DFA_MIN, REGEX_DFA_MAX),
        )
        .build()
}

/// 域名不区分大小写，末尾的点（`example.com.`）也去掉。
pub fn normalize(domain: &str) -> String {
    domain.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn matcher(
        domain: &[&str],
        keyword: &[&str],
        wildcard: &[&str],
        regex: &[&str],
    ) -> DomainMatcher {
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
        assert!(error(&[], &[], &[], &["(a{100}){100}"]).contains("正则写法不对"));
        assert!(error(&[], &[], &[], &[&"a".repeat(REGEX_SOURCE_LIMIT + 1)]).contains("太长"));
        let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        error(&[], &[], &[], &[&deep]);
    }
}
