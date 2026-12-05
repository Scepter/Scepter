//! 规则集：具名的目标地址名单（域名、IP 网段），路由规则和 DNS 分流表用 `rule-set` 引用。
//! 格式、语义、索引见 docs/design/rule-set.md。
//!
//! 加载时整份解析、检查、建好索引，之后只读；路由和 DNS 的所有引用共用一份（`Arc`）。
//! 匹配时只有正则会分配（搜索缓存，同 [`crate::domain`]）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use anyhow::{Context, bail};
use ipnet::IpNet;
use regex::bytes::RegexSet;

use crate::config::RuleSetConfig;
use crate::domain::{self, DomainPattern, Wildcard};
use crate::resource::ResourceSource;

/// 第一个有效行：格式和版本。
pub const HEADER: &str = "spectra-rule-set 1";
const HEADER_NAME: &str = "spectra-rule-set";
const HEADER_VERSION: &str = "1";

/// 一份名单原文最多多少字节。
const SOURCE_LIMIT: usize = 8 * 1024 * 1024;
/// 所有名单的原文合计。
const TOTAL_SOURCE_LIMIT: usize = 16 * 1024 * 1024;
/// 所有名单的条目合计（去重前）。
const ENTRY_LIMIT: usize = 250_000;
/// 所有名单的正则合计：每个正则编译后几十 KB（docs/design/domain-match.md 第 4 节）。
const REGEX_LIMIT: usize = 64;
/// 所有名单的通配合计：通配逐个匹配，个数决定最坏耗时。
const WILDCARD_LIMIT: usize = 256;
/// 一行最多多少字节（不含行尾的 `\n`、`\r\n`）。
const LINE_LIMIT: usize = 4096;
/// 关键字到这么多个时编成一个自动机，少的逐个 `contains` 更快。
const KEYWORD_AUTOMATON_MIN: usize = 32;
/// 所有名单的关键字合计：自动机的构建峰值按关键字的总字节数增长，原文、条目的上限管不住它。
const KEYWORD_LIMIT: usize = 4096;
/// 所有名单的关键字合计字节数。
const KEYWORD_BYTES_LIMIT: usize = 256 * 1024;

/// 一次加载里所有名单共用的上限计数。
#[derive(Default)]
struct Budget {
    source: usize,
    entries: usize,
    regexes: usize,
    wildcards: usize,
    keywords: usize,
    keyword_bytes: usize,
}

impl Budget {
    fn charge(used: &mut usize, limit: usize, n: usize, what: &str) -> anyhow::Result<()> {
        *used += n;
        if *used > limit {
            bail!("所有规则集的{what}合计超出上限 {limit}");
        }
        Ok(())
    }
}

/// 加载好的所有规则集，按 tag 找。
#[derive(Default)]
pub struct RuleSets(HashMap<String, Arc<RuleSet>>);

impl RuleSets {
    /// 读取、解析所有声明的规则集（没被引用的也检查）。`root` 是宿主给的资源目录，`path` 相对它。
    pub fn load(configs: &[RuleSetConfig], root: Option<&Path>) -> anyhow::Result<Self> {
        let mut budget = Budget::default();
        let mut sets = HashMap::new();
        for c in configs {
            let set =
                load_one(c, root, &mut budget).with_context(|| format!("规则集 {}", c.tag))?;
            if sets.insert(c.tag.clone(), Arc::new(set)).is_some() {
                bail!("规则集 tag `{}` 重复", c.tag);
            }
        }
        Ok(RuleSets(sets))
    }

    /// 规则里 `rule-set` 引用的集合。出错时说明是第几项（从 1 开始）。
    pub fn get(&self, tags: &[String]) -> anyhow::Result<Vec<Arc<RuleSet>>> {
        tags.iter()
            .enumerate()
            .map(|(i, tag)| {
                self.0
                    .get(tag)
                    .cloned()
                    .with_context(|| format!("第 {} 项：规则集 `{tag}` 不存在", i + 1))
            })
            .collect()
    }
}

fn load_one(
    c: &RuleSetConfig,
    root: Option<&Path>,
    budget: &mut Budget,
) -> anyhow::Result<RuleSet> {
    check_tag(&c.tag)?;
    let source = ResourceSource::pick(c.inline.as_deref(), c.path.as_deref())?;
    // 按剩下的合计额度读：读到超出就停，不先整份读进来再算
    let remaining = TOTAL_SOURCE_LIMIT - budget.source;
    let note = if remaining < SOURCE_LIMIT {
        format!("所有规则集的原文合计最多 {TOTAL_SOURCE_LIMIT} 字节")
    } else {
        format!("一份最多 {SOURCE_LIMIT} 字节")
    };
    let set = source
        .read(root, SOURCE_LIMIT.min(remaining), &note)
        .and_then(|text| {
            budget.source += text.len();
            RuleSet::parse(&c.tag, &text, budget)
        })
        .with_context(|| source.origin())?;
    tracing::debug!(
        "规则集 {}: 域名 {}，关键字 {}，通配 {}，正则 {}，IPv4 区间 {}，IPv6 区间 {}",
        c.tag,
        set.exact.len() + set.suffix.len(),
        set.keywords.len(),
        set.wildcards.len(),
        set.regexes.as_ref().map_or(0, RegexSet::len),
        set.v4.len(),
        set.v6.len(),
    );
    Ok(set)
}

/// tag 不能是空的，不能有空白、控制字符和 `/`（`/` 留给以后的 id，同 providers.md 5.2）。
fn check_tag(tag: &str) -> anyhow::Result<()> {
    if tag.is_empty() {
        bail!("tag 不能是空的");
    }
    if tag
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '/')
    {
        bail!("tag 不能有空白、控制字符和 /");
    }
    Ok(())
}

/// 一份编译好的名单。
pub struct RuleSet {
    tag: String,
    exact: Names,
    suffix: Names,
    keywords: Keywords,
    wildcards: Vec<Wildcard>,
    regexes: Option<RegexSet>,
    /// 合并过、按起点排序的闭区间。
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl RuleSet {
    /// 解析整份原文。出错时说明是第几行。
    fn parse(tag: &str, text: &str, budget: &mut Budget) -> anyhow::Result<Self> {
        let mut builder = Builder::default();
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut header = false;
        // lines() 认 `\n` 和 `\r\n`，行尾不算进行长
        for (i, raw) in text.lines().enumerate() {
            let line = i + 1;
            builder
                .line(raw, &mut header, budget)
                .with_context(|| format!("第 {line} 行"))?;
        }
        if !header {
            bail!("没有内容：第一个有效行要是 `{HEADER}`");
        }
        builder.finish(tag)
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// 有没有域名条目（DNS 规则只看这部分）。
    pub fn has_domain(&self) -> bool {
        !(self.exact.is_empty()
            && self.suffix.is_empty()
            && self.keywords.is_empty()
            && self.wildcards.is_empty()
            && self.regexes.is_none())
    }

    /// 有没有 IPv4、IPv6 网段：惰性解析时只查出现过的地址族。
    pub fn families(&self) -> (bool, bool) {
        (!self.v4.is_empty(), !self.v6.is_empty())
    }

    /// `domain` 要先经过 [`domain::normalize`]。便宜的先判，正则最后。
    pub fn matches_domain(&self, domain: &str) -> bool {
        let name = domain.as_bytes();
        self.exact.contains(name)
            || self.matches_suffix(name)
            || self.keywords.matches(domain)
            || self.wildcards.iter().any(|w| w.matches(domain))
            || self.regexes.as_ref().is_some_and(|set| set.is_match(name))
    }

    /// 整个名字，再从每个点后面取切片：`a.b.example` 依次查 `a.b.example`、`b.example`、`example`。
    /// 按标签边界，所以 `+.example.com` 不命中 `badexample.com`。
    fn matches_suffix(&self, name: &[u8]) -> bool {
        if self.suffix.is_empty() {
            return false;
        }
        self.suffix.contains(name)
            || name
                .iter()
                .enumerate()
                .any(|(i, &b)| b == b'.' && self.suffix.contains(&name[i + 1..]))
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => in_ranges(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => in_ranges(&self.v6, u128::from(ip)),
        }
    }
}

fn in_ranges<T: Copy + Ord>(ranges: &[(T, T)], x: T) -> bool {
    let i = ranges.partition_point(|&(start, _)| start <= x);
    i > 0 && ranges[i - 1].1 >= x
}

/// 排序、原地合并重叠和相邻的区间。`end` 是最大地址时加一会溢出，用 `checked_add` 判断相邻。
fn merge<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, next: impl Fn(T) -> Option<T>) {
    ranges.sort_unstable();
    let mut kept = 0;
    for i in 0..ranges.len() {
        let (start, end) = ranges[i];
        if kept > 0 && next(ranges[kept - 1].1).is_none_or(|after| start <= after) {
            let last = &mut ranges[kept - 1];
            last.1 = last.1.max(end);
        } else {
            ranges[kept] = (start, end);
            kept += 1;
        }
    }
    ranges.truncate(kept);
    ranges.shrink_to_fit();
}

/// 一组名字：放在一块连续的字节池里，按名字排序的 (偏移, 长度) 表，二分查找。
/// 比每个名字一个 `String` 省掉每项的堆分配和指针（十万项时差几 MiB）。
#[derive(Default)]
struct Names {
    pool: Vec<u8>,
    index: Vec<(u32, u32)>,
}

impl Names {
    fn push(&mut self, name: &str) -> anyhow::Result<()> {
        let offset = u32::try_from(self.pool.len()).context("名字太多")?;
        self.pool.extend_from_slice(name.as_bytes());
        // 名字最长是一行，不会超过 u32
        self.index.push((offset, name.len() as u32));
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
}

enum Keywords {
    /// 已经转成小写。
    List(Vec<String>),
    Automaton(AhoCorasick, usize),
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
fn prune_keywords(list: &mut Vec<String>) {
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

#[derive(Default)]
struct Builder {
    exact: Names,
    suffix: Names,
    keywords: Vec<String>,
    wildcards: Vec<Wildcard>,
    regexes: Vec<String>,
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    entries: usize,
}

impl Builder {
    fn line(&mut self, raw: &str, header: &mut bool, budget: &mut Budget) -> anyhow::Result<()> {
        if raw.len() > LINE_LIMIT {
            bail!("太长：一行最多 {LINE_LIMIT} 字节");
        }
        let line = raw.trim_matches([' ', '\t']);
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        if !*header {
            // 名字和版本之间的空白多几个也行
            let mut words = line.split([' ', '\t']).filter(|w| !w.is_empty());
            match (words.next(), words.next(), words.next()) {
                (Some(HEADER_NAME), Some(HEADER_VERSION), None) => {}
                (Some(HEADER_NAME), Some(version), None) => {
                    bail!("不支持的格式版本 {version}：只认 `{HEADER}`")
                }
                _ => bail!("第一个有效行要是 `{HEADER}`"),
            }
            *header = true;
            return Ok(());
        }
        let (field, value) = line
            .split_once([' ', '\t'])
            .with_context(|| format!("{} 缺少值：要写成 `字段 值`", domain::preview(line)))?;
        let value = value.trim_start_matches([' ', '\t']);
        Budget::charge(&mut budget.entries, ENTRY_LIMIT, 1, "条目数")?;
        self.entries += 1;
        self.entry(field, value, budget)
            .with_context(|| format!("{field} {}", domain::preview(value)))
    }

    fn entry(&mut self, field: &str, value: &str, budget: &mut Budget) -> anyhow::Result<()> {
        domain::check_text(value)?;
        match field {
            "domain" => match DomainPattern::parse(value)? {
                DomainPattern::Exact(name) => self.exact.push(&name)?,
                DomainPattern::Suffix(name) => self.suffix.push(&name)?,
            },
            "domain-keyword" => {
                Budget::charge(&mut budget.keywords, KEYWORD_LIMIT, 1, "关键字个数")?;
                let keyword = domain::parse_keyword(value)?;
                Budget::charge(
                    &mut budget.keyword_bytes,
                    KEYWORD_BYTES_LIMIT,
                    keyword.len(),
                    "关键字字节数",
                )?;
                self.keywords.push(keyword);
            }
            "domain-wildcard" => {
                Budget::charge(&mut budget.wildcards, WILDCARD_LIMIT, 1, "通配个数")?;
                self.wildcards.push(Wildcard::parse(value)?);
            }
            "domain-regex" => {
                Budget::charge(&mut budget.regexes, REGEX_LIMIT, 1, "正则个数")?;
                // 逐个检查，出错能指到行；合成一组在 finish
                domain::check_regex(value)?;
                self.regexes.push(value.to_string());
            }
            "ip-cidr" => match value
                .parse::<IpNet>()
                .context("要写成 网段/前缀长度")?
                .trunc()
            {
                IpNet::V4(net) => self
                    .v4
                    .push((u32::from(net.network()), u32::from(net.broadcast()))),
                IpNet::V6(net) => self
                    .v6
                    .push((u128::from(net.network()), u128::from(net.broadcast()))),
            },
            _ => bail!(
                "不认识的字段 `{field}`：只能是 domain、domain-keyword、domain-wildcard、domain-regex、ip-cidr"
            ),
        }
        Ok(())
    }

    fn finish(mut self, tag: &str) -> anyhow::Result<RuleSet> {
        if self.entries == 0 {
            bail!("一个条目都没有");
        }
        merge(&mut self.v4, |x: u32| x.checked_add(1));
        merge(&mut self.v6, |x: u128| x.checked_add(1));
        self.regexes.sort_unstable();
        self.regexes.dedup();
        let regexes = match self.regexes.len() {
            0 => None,
            n => Some(
                domain::regex_set(&self.regexes)
                    .with_context(|| format!("domain-regex 的 {n} 项合成一组时超出编译上限"))?,
            ),
        };
        // 写法不同、规范化后相同的（大小写、连续的 *）也去掉
        self.wildcards
            .sort_unstable_by(|a, b| a.pattern().cmp(b.pattern()));
        self.wildcards.dedup_by(|a, b| a.pattern() == b.pattern());
        self.wildcards.shrink_to_fit();
        Ok(RuleSet {
            tag: tag.to_string(),
            exact: self.exact.finish(),
            suffix: self.suffix.finish(),
            keywords: Keywords::new(self.keywords)?,
            wildcards: self.wildcards,
            regexes,
            v4: self.v4,
            v6: self.v6,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{DomainFields, DomainMatcher};

    fn parse(text: &str) -> anyhow::Result<RuleSet> {
        RuleSet::parse("t", text, &mut Budget::default())
    }

    fn set(lines: &[&str]) -> RuleSet {
        parse(&format!("{HEADER}\n{}", lines.join("\n"))).unwrap()
    }

    fn error(text: &str) -> String {
        format!("{:#}", parse(text).err().expect("应该报错"))
    }

    #[test]
    fn format() {
        // BOM、CRLF、注释、空行、行首尾空白、制表符分隔、最后一行没有换行
        let s = parse(
            "\u{feff}# 注释\r\n\r\n  spectra-rule-set 1  \r\n\tdomain\t+.a.test\r\n# x\ndomain   B.test.\nip-cidr 10.1.2.3/8",
        )
        .unwrap();
        assert!(s.matches_domain("x.a.test") && s.matches_domain("a.test"));
        assert!(s.matches_domain("b.test") && !s.matches_domain("x.b.test"));
        assert!(s.contains_ip("10.200.0.1".parse().unwrap()));
        // 值里的 # 是字面字符
        assert!(set(&["domain-keyword a#b"]).matches_domain("xa#by"));
        assert!(set(&[r"domain-regex ^r\d$"]).matches_domain("r7"));
    }

    #[test]
    fn errors() {
        assert!(error("").contains("没有内容"));
        assert!(error("# 只有注释\n").contains("没有内容"));
        assert!(error("domain a.test").contains("第 1 行: 第一个有效行要是"));
        assert!(error("spectra-rule-set 2\n").contains("不支持的格式版本 2"));
        assert!(error(&format!("{HEADER}\n")).contains("一个条目都没有"));
        let e = error(&format!("{HEADER}\n\ndomain a.test\nport 443"));
        assert!(
            e.contains("第 4 行") && e.contains("不认识的字段 `port`"),
            "{e}"
        );
        assert!(error(&format!("{HEADER}\ndomain")).contains("缺少值"));
        assert!(error(&format!("{HEADER}\ndomain a b")).contains("空白"));
        assert!(error(&format!("{HEADER}\ndomain *.a")).contains("domain-wildcard"));
        assert!(error(&format!("{HEADER}\nip-cidr 10.0.0.1")).contains("网段/前缀长度"));
        assert!(error(&format!("{HEADER}\nip-cidr 10.0.0.0/33")).contains("第 2 行"));
        assert!(error(&format!("{HEADER}\ndomain-regex (")).contains("正则写法不对"));
        let long = format!("{HEADER}\ndomain {}", "a".repeat(LINE_LIMIT));
        assert!(error(&long).contains("太长"));
    }

    #[test]
    fn budgets() {
        let mut budget = Budget::default();
        let wild: String = (0..WILDCARD_LIMIT)
            .map(|i| format!("domain-wildcard w{i}*\n"))
            .collect();
        RuleSet::parse("a", &format!("{HEADER}\n{wild}"), &mut budget).unwrap();
        // 上限是所有名单合计
        let e = RuleSet::parse("b", &format!("{HEADER}\ndomain-wildcard x*"), &mut budget)
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("通配个数合计超出上限"));
        let mut budget = Budget::default();
        let regex: String = (0..=REGEX_LIMIT)
            .map(|i| format!("domain-regex ^r{i}$\n"))
            .collect();
        let e = RuleSet::parse("a", &format!("{HEADER}\n{regex}"), &mut budget)
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("正则个数合计超出上限"));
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
                let line = format!(
                    "domain-keyword {}",
                    "a".repeat(len - "domain-keyword ".len())
                );
                let text = format!("{HEADER}{end}{line}{end}");
                let text = if end.is_empty() {
                    format!("{HEADER}\n{line}")
                } else {
                    text
                };
                assert_eq!(parse(&text).is_ok(), ok, "{len} {end:?}");
            }
        }
    }

    #[test]
    fn header_and_dedup() {
        assert!(parse("spectra-rule-set\t 1\ndomain a.test").is_ok());
        assert!(error("spectra-rule-set 1 x\n").contains("第一个有效行要是"));
        assert!(error("spectra-rule-setx 1\n").contains("第一个有效行要是"));
        // 规范化后相同的通配去掉
        let s = set(&[
            "domain-wildcard *.A.test",
            "domain-wildcard **.a.test.",
            "domain-wildcard b*",
        ]);
        assert_eq!(s.wildcards.len(), 2);
        assert!(s.matches_domain("x.a.test") && s.matches_domain("bz"));
    }

    #[test]
    fn keyword_budget() {
        let many: String = (0..=KEYWORD_LIMIT)
            .map(|i| format!("domain-keyword k{i}\n"))
            .collect();
        let e = RuleSet::parse("a", &format!("{HEADER}\n{many}"), &mut Budget::default())
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("关键字个数合计超出上限"));
        let long = format!("domain-keyword {}\n", "k".repeat(4000));
        let bytes: String =
            std::iter::repeat_n(long.as_str(), KEYWORD_BYTES_LIMIT / 4000 + 1).collect();
        let e = RuleSet::parse("a", &format!("{HEADER}\n{bytes}"), &mut Budget::default())
            .err()
            .unwrap();
        assert!(format!("{e:#}").contains("关键字字节数合计超出上限"));
    }

    /// 原文合计按剩下的额度读；出错时带着来源。
    #[test]
    fn source_budget_and_origin() {
        let big = format!("{HEADER}\ndomain-keyword {}\n", "k".repeat(100));
        let config = |tag: &str| RuleSetConfig {
            tag: tag.into(),
            inline: Some(big.clone()),
            path: None,
        };
        let mut budget = Budget {
            source: TOTAL_SOURCE_LIMIT - big.len() - 10,
            ..Default::default()
        };
        load_one(&config("a"), None, &mut budget).unwrap();
        let e = load_one(&config("b"), None, &mut budget).err().unwrap();
        let e = format!("{e:#}");
        assert!(
            e.contains("原文合计最多") && e.contains("最多还能有 10 字节"),
            "{e}"
        );
        let bad = RuleSetConfig {
            tag: "c".into(),
            inline: Some("spectra-rule-set 1\nip-cidr 1.2.3.4/33".into()),
            path: None,
        };
        let e = format!(
            "{:#}",
            load_one(&bad, None, &mut Budget::default()).err().unwrap()
        );
        assert!(e.starts_with("inline: 第 2 行"), "{e}");
    }

    /// 去掉含有别的关键字的关键字后，结果和逐个 contains 一样。
    #[test]
    fn keyword_pruning() {
        let words = [
            "cdn", "edge.cdn", "cdn.x", "cdnx", "a.cdn.b", "ads", "trackads", "ad", "zz", "z",
            "img", "img2", "mg2",
        ];
        let mut list: Vec<String> = words.iter().map(|s| s.to_string()).collect();
        prune_keywords(&mut list);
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
        assert!(matches!(s.keywords, Keywords::Automaton(..)));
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
        // 只有精确条目时不查后缀
        assert!(!set(&["domain a.test"]).matches_suffix(b"x.a.test"));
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
        assert_eq!(s.exact.len(), 2000);
        assert!(matches!(s.keywords, Keywords::Automaton(_, 40)));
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
            inline: inline.map(Into::into),
            path: path.map(Into::into),
        };
        let ok = format!("{HEADER}\ndomain a.test");
        let sets = RuleSets::load(&[config("a", Some(&ok), None)], None).unwrap();
        assert_eq!(sets.get(&["a".into()]).unwrap()[0].tag(), "a");
        let e = sets.get(&["b".into()]).err().unwrap();
        assert!(e.to_string().contains("规则集 `b` 不存在"));
        let err = |configs: &[RuleSetConfig]| {
            format!("{:#}", RuleSets::load(configs, None).err().unwrap())
        };
        assert!(
            err(&[config("a", Some(&ok), None), config("a", Some(&ok), None)]).contains("重复")
        );
        assert!(err(&[config("a/b", Some(&ok), None)]).contains("/"));
        assert!(err(&[config("a", None, None)]).contains("inline 或 path"));
        assert!(err(&[config("a", None, Some("x.rules"))]).contains("只能用 inline"));
        let e = err(&[config("a", Some("spectra-rule-set 1\nfoo bar"), None)]);
        assert!(e.starts_with("规则集 a: inline: 第 2 行"), "{e}");
    }

    /// 大名单的解析、建索引和匹配耗时（docs/design/rule-set.md 第 5 节）：
    /// `cargo test --release --lib ruleset::tests::large -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn large() {
        use std::time::Instant;
        let mut text = format!("{HEADER}\n");
        for i in 0..100_000u32 {
            let kind = if i % 2 == 0 { "+." } else { "" };
            text.push_str(&format!("domain {kind}host{i}.example{}.com\n", i % 977));
        }
        for i in 0..10_000u32 {
            text.push_str(&format!(
                "ip-cidr {}/24\n",
                std::net::Ipv4Addr::from(i.wrapping_mul(2_654_435_761) & 0xffff_ff00)
            ));
        }
        let start = Instant::now();
        let set = RuleSet::parse("large", &text, &mut Budget::default()).unwrap();
        let parse = start.elapsed();
        let bytes =
            set.exact.pool.len() + set.suffix.pool.len() + (set.exact.len() + set.suffix.len()) * 8;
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
            "原文 {} KiB，解析+建索引 {parse:?}，名字索引 {} KiB，IPv4 区间 {}；域名一次 {per_domain:?}，IP 一次 {per_ip:?}（{hits}）",
            text.len() / 1024,
            bytes / 1024,
            set.v4.len(),
        );
    }
}
