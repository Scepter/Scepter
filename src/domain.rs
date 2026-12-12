//! 域名匹配。路由规则和 DNS 分流表共用，写法和语义见 docs/design/domain-match.md。
//!
//! 一条规则的四个域名字段（`domain`、`domain-keyword`、`domain-wildcard`、`domain-regex`）合起来是**一个**条件：
//! 任何一项命中就算命中，再和规则的其他条件"且"。都在加载配置时检查、编译好；匹配时只有正则会分配：
//! 搜索用的缓存（惰性 DFA 的转移表有上限，见 [`REGEX_DFA_PER_ITEM`]；还有搜索的工作区）在第一次用到时建，
//! 放在池里给并发的搜索借用。其余不分配内存。

use std::borrow::Cow;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use anyhow::{Context, bail};
use regex::bytes::{RegexSet, RegexSetBuilder};

/// 一个正则的原文最长多少字节。域名最长 253 字节，正常的正则不会比它长多少。
pub(crate) const REGEX_SOURCE_LIMIT: usize = 2048;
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
/// 关键字到这么多个时编成一个自动机，少的逐个 `contains` 更快。
const KEYWORD_AUTOMATON_MIN: usize = 32;
/// 后缀到这么多个时按标签二分查找，少的逐项比较更快（[`DomainSet::matches_suffix`]）。
const SUFFIX_SEARCH_MIN: usize = 32;

/// 规则里四个域名字段的配置原文。
#[derive(Clone, Copy, Default)]
pub struct DomainFields<'a> {
    pub domain: &'a [String],
    pub keyword: &'a [String],
    pub wildcard: &'a [String],
    pub regex: &'a [String],
}

/// 编译好的域名条件：一个 [`DomainSet`]。手写规则和规则集用同一套索引，
/// 所以一条规则的 `domain` 写几千项也是二分查找，不逐个比较。
#[derive(Default)]
pub struct DomainMatcher(DomainSet);

impl DomainMatcher {
    /// 检查并编译。出错时说明是哪个字段的第几项（从 1 开始）。按字段、原来的顺序逐项检查，
    /// 都没问题才去重、建索引，所以报的总是写错的那一项。
    pub fn new(fields: DomainFields) -> anyhow::Result<Self> {
        let mut builder = DomainSetBuilder::default();
        // 配置是用户自己写的：永远不会命中的也当写错，报出来（规则集文件里的跳过，见 crate::ruleset）
        let domains = parse_all("domain", fields.domain, |s| {
            let pattern = DomainPattern::parse(s)?;
            match pattern.unmatchable() {
                Some(why) => bail!("{why}"),
                None => Ok(pattern),
            }
        })?;
        for pattern in domains {
            builder.pattern(pattern)?;
        }
        for keyword in parse_all("domain-keyword", fields.keyword, parse_keyword)? {
            builder.keyword(keyword);
        }
        for wildcard in parse_all("domain-wildcard", fields.wildcard, Wildcard::parse)? {
            builder.wildcard(wildcard);
        }
        Ok(DomainMatcher(builder.finish(build_regexes(fields.regex)?)?))
    }

    /// 四个字段都没写：不参与判断。
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `domain` 要先经过 [`normalize`]。
    pub fn matches(&self, domain: &str) -> bool {
        self.0.matches(domain)
    }
}

/// 一组编译好的域名条目：精确、后缀、关键字、通配、正则，任何一项命中就算。
/// 手写规则（[`DomainMatcher`]）和规则集（[`crate::ruleset`]）共用。
#[derive(Default)]
pub(crate) struct DomainSet {
    exact: Names,
    suffix: Names,
    keywords: Keywords,
    wildcards: Vec<Wildcard>,
    regexes: Option<RegexSet>,
}

impl DomainSet {
    pub(crate) fn is_empty(&self) -> bool {
        self.exact.is_empty()
            && self.suffix.is_empty()
            && self.keywords.is_empty()
            && self.wildcards.is_empty()
            && self.regexes.is_none()
    }

    /// `domain` 要先经过 [`normalize`]。便宜的先判，正则最后。
    pub(crate) fn matches(&self, domain: &str) -> bool {
        let name = domain.as_bytes();
        self.exact.contains(name)
            || self.matches_suffix(name)
            || self.keywords.matches(domain)
            || self.wildcards.iter().any(|w| w.matches(domain))
            || self.regexes.as_ref().is_some_and(|set| set.is_match(name))
    }

    /// 后缀按标签边界，所以 `+.example.com` 不命中 `badexample.com`。
    ///
    /// 少的逐项比较；多的查整个名字，再从每个点后面取切片查：`a.b.example` 依次查 `a.b.example`、
    /// `b.example`、`example`。每一级都是一次二分，项少时比逐项慢（1 项约 30 ns 对 3 ns），
    /// 32 项左右两者持平，5000 项时快 30 多倍（`domain_list_speed`）。
    fn matches_suffix(&self, name: &[u8]) -> bool {
        if self.suffix.len() < SUFFIX_SEARCH_MIN {
            return self.suffix.iter().any(|s| {
                name == s
                    || (name.len() > s.len()
                        && name.ends_with(s)
                        && name[name.len() - s.len() - 1] == b'.')
            });
        }
        self.suffix.contains(name)
            || name
                .iter()
                .enumerate()
                .any(|(i, &b)| b == b'.' && self.suffix.contains(&name[i + 1..]))
    }

    /// 各种条目的个数（去重后）：（精确和后缀，关键字，通配，正则）。
    pub(crate) fn counts(&self) -> (usize, usize, usize, usize) {
        (
            self.exact.len() + self.suffix.len(),
            self.keywords.len(),
            self.wildcards.len(),
            self.regexes.as_ref().map_or(0, RegexSet::len),
        )
    }

    /// 名字索引占的字节数（字节池加每项 8 字节的偏移、长度）。
    #[cfg(test)]
    pub(crate) fn name_bytes(&self) -> usize {
        self.exact.pool.len() + self.suffix.pool.len() + (self.exact.len() + self.suffix.len()) * 8
    }

    #[cfg(test)]
    pub(crate) fn keyword_automaton(&self) -> bool {
        matches!(self.keywords, Keywords::Automaton(..))
    }

    #[cfg(test)]
    pub(crate) fn exact_len(&self) -> usize {
        self.exact.len()
    }
}

/// 逐项加进来的条目，[`finish`](Self::finish) 时去重、建索引。条目要已经检查过（各自的 `parse`）。
#[derive(Default)]
pub(crate) struct DomainSetBuilder {
    exact: Names,
    suffix: Names,
    keywords: Vec<String>,
    wildcards: Vec<Wildcard>,
}

impl DomainSetBuilder {
    pub(crate) fn pattern(&mut self, pattern: DomainPattern<'_>) -> anyhow::Result<()> {
        match pattern {
            DomainPattern::Exact(name) => self.exact.push(&name),
            DomainPattern::Suffix(name) => self.suffix.push(&name),
        }
    }

    pub(crate) fn keyword(&mut self, keyword: String) {
        self.keywords.push(keyword);
    }

    pub(crate) fn wildcard(&mut self, wildcard: Wildcard) {
        self.wildcards.push(wildcard);
    }

    /// 正则由调用方合成一组（手写规则和规则集的报错、上限不同）。
    pub(crate) fn finish(mut self, regexes: Option<RegexSet>) -> anyhow::Result<DomainSet> {
        // 写法不同、规范化后相同的（大小写、连续的 *）也去掉
        self.wildcards
            .sort_unstable_by(|a, b| a.pattern().cmp(b.pattern()));
        self.wildcards.dedup_by(|a, b| a.pattern() == b.pattern());
        self.wildcards.shrink_to_fit();
        Ok(DomainSet {
            exact: self.exact.finish(),
            suffix: self.suffix.finish(),
            keywords: Keywords::new(self.keywords)?,
            wildcards: self.wildcards,
            regexes,
        })
    }
}

/// 一组名字：放在一块连续的字节池里，按名字排序的 (偏移, 长度) 表，二分查找。
/// 比每个名字一个 `String` 省掉每项的堆分配和指针（十万项时差几 MiB）。
/// DNS 的根（`.`）是长度为 0 的名字，所以判空看表的项数，不看字节池。
#[derive(Default)]
struct Names {
    pool: Vec<u8>,
    index: Vec<(u32, u32)>,
}

impl Names {
    fn push(&mut self, name: &str) -> anyhow::Result<()> {
        let offset = u32::try_from(self.pool.len()).context("名字太多")?;
        let len = u32::try_from(name.len()).context("名字太长")?;
        offset.checked_add(len).context("名字太多")?;
        self.pool.extend_from_slice(name.as_bytes());
        self.index.push((offset, len));
        Ok(())
    }

    fn get(&self, (offset, len): (u32, u32)) -> &[u8] {
        &self.pool[offset as usize..(offset + len) as usize]
    }

    /// 排序、去重。有重复时按排好的顺序重排字节池（去掉重复项占的字节）；没有就原样用，不多建一份。
    fn finish(mut self) -> Self {
        let mut index = std::mem::take(&mut self.index);
        index.sort_unstable_by(|&a, &b| self.get(a).cmp(self.get(b)));
        let before = index.len();
        index.dedup_by(|a, b| self.get(*a) == self.get(*b));
        if index.len() == before {
            index.shrink_to_fit();
            self.pool.shrink_to_fit();
            self.index = index;
            return self;
        }
        let mut out = Names {
            pool: Vec::with_capacity(index.iter().map(|&(_, len)| len as usize).sum()),
            index: Vec::with_capacity(index.len()),
        };
        for entry in index {
            // 去重后只会更小，不会超过原来的 u32
            let offset = out.pool.len() as u32;
            out.pool.extend_from_slice(self.get(entry));
            out.index.push((offset, entry.1));
        }
        out
    }

    fn len(&self) -> usize {
        self.index.len()
    }

    fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    fn contains(&self, name: &[u8]) -> bool {
        self.index
            .binary_search_by(|&entry| self.get(entry).cmp(name))
            .is_ok()
    }

    fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.index.iter().map(|&entry| self.get(entry))
    }
}

enum Keywords {
    /// 已经转成小写。
    List(Vec<String>),
    Automaton(AhoCorasick, usize),
}

impl Default for Keywords {
    fn default() -> Self {
        Keywords::List(Vec::new())
    }
}

impl Keywords {
    fn new(mut list: Vec<String>) -> anyhow::Result<Self> {
        prune_keywords(&mut list);
        if list.len() < KEYWORD_AUTOMATON_MIN {
            list.shrink_to_fit();
            return Ok(Keywords::List(list));
        }
        let n = list.len();
        // 明确用紧凑的 NFA：不让它按个数自动选 DFA（构建峰值和常驻都大得多）
        let automaton = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .build(&list)
            .context("关键字编译失败")?;
        Ok(Keywords::Automaton(automaton, n))
    }

    fn len(&self) -> usize {
        match self {
            Keywords::List(list) => list.len(),
            Keywords::Automaton(_, n) => *n,
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn matches(&self, domain: &str) -> bool {
        match self {
            Keywords::List(list) => list.iter().any(|k| domain.contains(k.as_str())),
            Keywords::Automaton(automaton, _) => automaton.is_match(domain),
        }
    }
}

/// 去掉多余的关键字：含有另一个关键字的那个永远不会多命中什么（`cdn` 在，`edge.cdn` 就多余）。
/// 这里去掉以另一个为前缀、或以另一个为后缀的（排序后和前一个保留的比，O(n log n)）。
/// 去掉后缀关系很要紧：互为后缀的关键字会让自动机的每个状态都带着一串输出，构建时临时数据成倍膨胀。
/// 剩下的、在中间包含另一个的（`a.cdn.b` 和 `cdn`）不影响结果，留着。
pub(crate) fn prune_keywords(list: &mut Vec<String>) {
    // 按正序排，前缀在前；再按反序（字节倒过来）排，后缀在前。和最近一个保留的比就够了：
    // 以它开头的会连成一段排在它后面
    list.sort_unstable();
    list.dedup();
    let mut kept: Option<String> = None;
    list.retain(|k| match &kept {
        Some(p) if k.starts_with(p.as_str()) => false,
        _ => {
            kept = Some(k.clone());
            true
        }
    });
    list.sort_unstable_by(|a, b| a.bytes().rev().cmp(b.bytes().rev()));
    let mut kept: Option<String> = None;
    list.retain(|k| match &kept {
        Some(s) if k.ends_with(s.as_str()) => false,
        _ => {
            kept = Some(k.clone());
            true
        }
    });
}

fn parse_all<'a, T>(
    field: &str,
    items: &'a [String],
    parse: impl Fn(&'a str) -> anyhow::Result<T>,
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

/// 规范化过的名字。原文已经是规范的（名单里几乎都是）时直接借用：大名单加载时不用每条都复制一份。
pub(crate) enum DomainPattern<'a> {
    /// `example.com`。单独一个 `.` 是 DNS 的根（空名字），分流表里能用。
    Exact(Cow<'a, str>),
    /// `+.example.com`：本身和所有子域名
    Suffix(Cow<'a, str>),
}

impl<'a> DomainPattern<'a> {
    /// 检查写法、规范化。写法没错、但永远不会命中的（[`unmatchable`](Self::unmatchable)）不在这里拦：
    /// 配置里手写的报错，规则集文件里的跳过（docs/design/rule-set.md 3.3），由调用方决定。
    pub(crate) fn parse(s: &'a str) -> anyhow::Result<Self> {
        // 正常的域名里没有这两个字符，多半是想写通配符；真要匹配字面的 `*`（DNS 查询名可以有）用正则
        if s.contains(['*', '?']) {
            bail!(
                "domain 里不能有 * 和 ?：通配符写在 domain-wildcard 里；\
                 要匹配字面的 *，用 domain-regex（比如 '^\\*\\.a\\.com$'）"
            );
        }
        if s == "." {
            return Ok(DomainPattern::Exact(Cow::Borrowed("")));
        }
        // 先认 `+.` 再去掉末尾的点：否则 `+.` 会变成 `+`
        let (suffix, name) = match s.strip_prefix("+.") {
            Some(rest) => (true, normalized(rest)),
            None => (false, normalized(s)),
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

    /// 写法没错、但永远不会命中的名字，说明为什么：路由、DNS 拿来比的都是规范化的主机名，目标是 IP 的按 IP 路由。
    pub(crate) fn unmatchable(&self) -> Option<Unmatchable> {
        let (DomainPattern::Exact(name) | DomainPattern::Suffix(name)) = self;
        // 主机名里只有这几种 ASCII 字符，别的多半是把 URL、`host:port` 抄了进来。
        // 非 ASCII 的不算：socks 客户端可以直接发 UTF-8 主机名
        if let Some(b) = name.bytes().find(|&b| {
            b.is_ascii() && !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        }) {
            return Some(Unmatchable::Char(char::from(b)));
        }
        // 写成域名的 IP 在路由前就换成了 IP，不会拿它当域名来比
        name.parse::<std::net::IpAddr>()
            .is_ok()
            .then_some(Unmatchable::Ip)
    }
}

/// 永远不会命中的 `domain`（[`DomainPattern::unmatchable`]）。显示出来是报错时的说明。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unmatchable {
    /// 有主机名里没有的 ASCII 字符。
    Char(char),
    /// 整个是 IP 地址。
    Ip,
}

impl std::fmt::Display for Unmatchable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unmatchable::Char(c) => write!(
                f,
                "不能有 {c:?}：domain 只写主机名，不带协议、端口、路径（端口写在 port 里，IP 和网段写在 ip-cidr 里）"
            ),
            Unmatchable::Ip => f.write_str("这是 IP 地址：写在 ip-cidr 里（单个地址写 /32）"),
        }
    }
}

/// 关键字是一段字面文字，点也照样算（`cdn.` 不会命中 `cdn2.example`），不去掉末尾的点。
pub(crate) fn parse_keyword(s: &str) -> anyhow::Result<String> {
    Ok(s.to_ascii_lowercase())
}

/// 通配符：`*` 匹配任意多个（包括零个）字符，`?` 匹配一个字符，都可以跨过点；要匹配整个域名。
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
/// 超出资源上限（太长、编译后太大）时错误是 [`RegexLimit`]，规则集据此整份报错，而不是当成写错的跳过。
pub(crate) fn check_regex(s: &str) -> anyhow::Result<RegexSet> {
    if s.len() > REGEX_SOURCE_LIMIT {
        return Err(RegexLimit(format!("正则太长：最多 {REGEX_SOURCE_LIMIT} 字节")).into());
    }
    regex_set(&[s]).map_err(|e| match e {
        regex::Error::CompiledTooBig(limit) => {
            RegexLimit(format!("正则写法不对: 编译后超出上限 {limit} 字节")).into()
        }
        // 嵌套超限只能从语法错误的说明里认出来（regex 没有单独的错误种类）
        regex::Error::Syntax(msg) if msg.contains("maximum number of nested") => {
            RegexLimit(format!("正则写法不对: 嵌套超过 {REGEX_NEST_LIMIT} 层")).into()
        }
        e => regex_error(s, e),
    })
}

/// 一个正则超出资源上限。
#[derive(Debug)]
pub(crate) struct RegexLimit(String);

impl std::fmt::Display for RegexLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RegexLimit {}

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

/// 同 [`normalize`]，已经是规范的就借用原文，不复制。
fn normalized(domain: &str) -> Cow<'_, str> {
    let domain = domain.trim_end_matches('.');
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(domain.to_ascii_lowercase())
    } else {
        Cow::Borrowed(domain)
    }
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
        assert!(error(&[], &[], &[], &["(a{100}){100}"]).contains("正则写法不对"));
        assert!(error(&[], &[], &[], &[&"a".repeat(REGEX_SOURCE_LIMIT + 1)]).contains("太长"));
        let deep = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        error(&[], &[], &[], &[&deep]);
    }
}
