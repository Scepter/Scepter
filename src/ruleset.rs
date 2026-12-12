//! 规则集：具名的目标地址名单（域名、IP 网段），路由规则和 DNS 分流表用 `rule-set` 引用。
//! 格式（写法同配置的 YAML，文件按子集逐行读）、语义、索引见 docs/design/rule-set.md。
//!
//! 加载时整份解析、检查、建好索引，之后只读；路由和 DNS 的所有引用共用一份（`Arc`）。
//! 写错就整份报错（文件说第几行，`inline` 说哪个字段的第几项）。写法没错、但永远不会命中的条目
//! （`domain` 写成了 URL、`host:port`、IP，`ip-cidr` 整个是 IPv4 映射地址）只有文件里的跳过、计数，
//! `inline` 里的照样报错：见 [`Builder::unmatchable`]。
//! 匹配时只有正则会分配（搜索缓存，同 [`crate::domain`]）。

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, bail};
use ipnet::{IpNet, Ipv4Net};
use regex::bytes::RegexSet;

use crate::config::{RuleSetConfig, RuleSetEntries};
use crate::domain::{self, DomainPattern, DomainSet, DomainSetBuilder, Wildcard};
use crate::resource::{self, ResourceSource};

/// 文件的第一个键：格式的版本。
const VERSION_KEY: &str = "rule-set-version";
/// 认得的版本。
const VERSION: &str = "1";

/// 一份名单原文最多多少字节。远程名单下载时也按它限正文。
pub(crate) const SOURCE_LIMIT: usize = 8 * 1024 * 1024;
/// 所有名单的原文合计。
pub(crate) const TOTAL_SOURCE_LIMIT: usize = 16 * 1024 * 1024;
/// 所有名单的条目合计（去重前）。
const ENTRY_LIMIT: usize = 250_000;
/// 所有名单的正则合计：每个正则编译后几十 KB（docs/design/domain-match.md 第 4 节）。
const REGEX_LIMIT: usize = 64;
/// 所有名单的通配合计：通配逐个匹配，个数决定最坏耗时。
const WILDCARD_LIMIT: usize = 256;
/// 文件的一行最多多少字节（不含行尾的 `\n`、`\r\n`）。
const LINE_LIMIT: usize = 4096;
/// 所有名单的关键字合计：自动机的构建峰值按关键字的总字节数增长，原文、条目的上限管不住它。
const KEYWORD_LIMIT: usize = 4096;
/// 所有名单的关键字合计字节数。
const KEYWORD_BYTES_LIMIT: usize = 256 * 1024;
/// 文件里跳过的条目是哪几种（[`Builder::unmatchable`]），日志、报错里说明用。
const UNMATCHABLE: &str = "domain 写成了 URL、host:port 或 IP，ip-cidr 整个落在 ::ffff:0:0/96 里";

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

/// 准备阶段（docs/design/rule-set.md 7.4）对远程名单的替换：用候选版本，或者当作"待下载"。
pub enum Override {
    /// 用缓存里的这个候选版本，不用当前版本。正文和当前版本一样，加载到这份名单时才读、按 SHA-256 核对，
    /// 解析完就放掉：准备时几份候选、几次检查都不在内存里留着原文（合计可以到 16 MiB）。
    Candidate(resource::Version),
    Pending,
}

/// tag → 替换。
pub type Overrides = HashMap<String, Override>;

/// 名单从哪读。
#[derive(Clone, Copy, Default)]
pub struct Sources<'a> {
    /// 宿主给的资源目录，`path` 相对它。
    pub resource_dir: Option<&'a Path>,
    /// 宿主给的缓存目录，`url` 的名单从这里读当前版本。
    pub cache_dir: Option<&'a Path>,
    /// 准备阶段的替换，平时是 None。
    pub overrides: Option<&'a Overrides>,
}

/// 加载好的所有规则集，按 tag 找。
#[derive(Default)]
pub struct RuleSets(HashMap<String, Arc<RuleSet>>);

impl RuleSets {
    /// 读取、解析所有声明的规则集（没被引用的也检查）。
    pub fn load(configs: &[RuleSetConfig], sources: Sources<'_>) -> anyhow::Result<Self> {
        let mut budget = Budget::default();
        let mut sets = HashMap::new();
        for c in configs {
            let set =
                load_one(c, sources, &mut budget).with_context(|| format!("规则集 {}", c.tag))?;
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

/// 这次最多还能读多少字节，和超出时怎么说明。
fn source_limit(budget: &Budget) -> (usize, String) {
    let remaining = TOTAL_SOURCE_LIMIT - budget.source;
    let note = if remaining < SOURCE_LIMIT {
        format!("所有规则集的原文合计最多 {TOTAL_SOURCE_LIMIT} 字节")
    } else {
        format!("一份最多 {SOURCE_LIMIT} 字节")
    };
    (SOURCE_LIMIT.min(remaining), note)
}

/// 计入原文额度后解析。
fn parse_text(tag: &str, text: &str, budget: &mut Budget) -> anyhow::Result<RuleSet> {
    charge_source(text, budget)?;
    RuleSet::parse(tag, text, budget)
}

/// 原文计入额度，超出时报错。
fn charge_source(text: &str, budget: &mut Budget) -> anyhow::Result<()> {
    let (limit, note) = source_limit(budget);
    if text.len() > limit {
        bail!("太大：{note}（这次最多还能有 {limit} 字节）");
    }
    budget.source += text.len();
    Ok(())
}

fn load_one(
    c: &RuleSetConfig,
    sources: Sources<'_>,
    budget: &mut Budget,
) -> anyhow::Result<RuleSet> {
    check_tag(&c.tag)?;
    if c.url.is_none() && (c.interval.is_some() || c.detour.is_some()) {
        bail!("interval、detour 只能和 url 一起写");
    }
    let set = match (&c.inline, &c.path, &c.url) {
        (Some(entries), None, None) => {
            RuleSet::from_entries(&c.tag, entries, budget).context("inline")?
        }
        (None, Some(path), None) => {
            let source = ResourceSource::Path(path);
            // 按剩下的合计额度读：读到超出就停，不先整份读进来再算
            let (limit, note) = source_limit(budget);
            source
                .read(sources.resource_dir, limit, &note)
                .and_then(|text| {
                    budget.source += text.len();
                    RuleSet::parse(&c.tag, &text, budget)
                })
                .with_context(|| source.origin())?
        }
        (None, None, Some(url)) => load_remote(c, url, sources, budget)?,
        (None, None, None) => bail!("要写 inline、path 或 url"),
        _ => bail!("inline、path、url 只能写一个"),
    };
    let (names, keywords, wildcards, regexes) = set.domains.counts();
    tracing::debug!(
        "规则集 {}: 域名 {names}，关键字 {keywords}，通配 {wildcards}，正则 {regexes}，IPv4 区间 {}，IPv6 区间 {}，跳过 {}",
        c.tag,
        set.v4.len(),
        set.v6.len(),
        set.skipped,
    );
    if set.skipped > 0 {
        tracing::warn!(
            "规则集 {}：跳过 {} 个永远不会命中的条目（{UNMATCHABLE}）",
            c.tag,
            set.skipped,
        );
    }
    Ok(set)
}

/// `url` 的名单：准备阶段的替换（候选版本、待下载），或者缓存里的当前版本。
fn load_remote(
    c: &RuleSetConfig,
    url: &str,
    sources: Sources<'_>,
    budget: &mut Budget,
) -> anyhow::Result<RuleSet> {
    let remote = resource::RemoteUrl::parse(url).context("url")?;
    resource::check_interval(c.interval).context("interval")?;
    let candidate = match sources.overrides.and_then(|o| o.get(&c.tag)) {
        Some(Override::Pending) => return Ok(RuleSet::pending(&c.tag)),
        Some(Override::Candidate(version)) => Some(version),
        None => None,
    };
    let Some(dir) = sources.cache_dir else {
        bail!("没有缓存目录（宿主没给），不能用 url");
    };
    let cache = resource::Cache::open(dir)?;
    let manifest;
    let (version, origin) = match candidate {
        Some(version) => (version, format!("{} 的候选版本", remote.display())),
        None => {
            manifest = cache.manifest(&c.tag, url)?;
            let Some(version) = manifest.current.as_ref() else {
                bail!(
                    "{} 还没下载（先更新：App 在「规则集」里，CLI 重新启动时会补下，见 rule-set.md 7.5）",
                    remote.display()
                );
            };
            (version, remote.display())
        }
    };
    let (limit, note) = source_limit(budget);
    let text = match cache.read(version, limit)? {
        Some(text) => text,
        // 读不到：是比剩下的额度大，还是没了、坏了
        None if limit < SOURCE_LIMIT && cache.intact(version, SOURCE_LIMIT) => {
            bail!("{origin}：太大：{note}（这次最多还能有 {limit} 字节）")
        }
        None => bail!(
            "{origin}：缓存的正文没了或坏了（重新更新：App 在「规则集」里，CLI 重新启动时会补下，见 rule-set.md 7.5）"
        ),
    };
    let text = String::from_utf8(text).context("缓存的原文不是 UTF-8")?;
    parse_text(&c.tag, &text, budget).with_context(|| origin)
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
    /// 域名条目，和手写规则共用一套索引（[`DomainSet`]）。
    domains: DomainSet,
    /// 合并过、按起点排序的闭区间。
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    /// 准备阶段临时构建里还没下载的远程名单：永远不匹配（docs/design/rule-set.md 7.4）。
    pending: bool,
    /// 加载时跳过的永远不会命中的条目数（[`Builder::unmatchable`]），记日志用。
    skipped: usize,
}

impl RuleSet {
    /// "待下载"：没有条目、永远不匹配，但不按"零条""DNS 规则引用的名单要有域名"检查。
    fn pending(tag: &str) -> Self {
        RuleSet {
            tag: tag.to_string(),
            domains: DomainSet::default(),
            v4: Vec::new(),
            v6: Vec::new(),
            pending: true,
            skipped: 0,
        }
    }

    /// 只检查格式（下载下来的原文），单独计上限：报的错、跳过的条目和加载时一样，但不建索引。返回跳过了几个条目。
    /// 检查完就丢掉的索引不值得建：大名单的有几 MiB，运行中刷新时会叠在正在用的那份和正文上。
    pub(crate) fn check(text: &str) -> anyhow::Result<usize> {
        let mut budget = Budget::default();
        charge_source(text, &mut budget)?;
        let mut builder = Builder {
            check_only: true,
            ..Builder::file()
        };
        read(text, &mut builder, &mut budget)?;
        builder.check()
    }

    /// 解析一个文件的原文。出错时说明是第几行。
    fn parse(tag: &str, text: &str, budget: &mut Budget) -> anyhow::Result<Self> {
        let mut builder = Builder::file();
        read(text, &mut builder, budget)?;
        builder.finish(tag)
    }

    /// 配置里写的 `inline`（已经由配置解析成映射）。出错时说明是哪个字段的第几项。
    fn from_entries(
        tag: &str,
        entries: &RuleSetEntries,
        budget: &mut Budget,
    ) -> anyhow::Result<Self> {
        let mut builder = Builder::default();
        let fields = [
            (Field::Domain, &entries.domain),
            (Field::Keyword, &entries.domain_keyword),
            (Field::Wildcard, &entries.domain_wildcard),
            (Field::Regex, &entries.domain_regex),
            (Field::Cidr, &entries.ip_cidr),
        ];
        for (field, values) in fields {
            for (i, value) in values.iter().enumerate() {
                let checked = if value.len() > LINE_LIMIT {
                    Err(anyhow::anyhow!("太长：一项最多 {LINE_LIMIT} 字节"))
                } else {
                    builder.value(field, value, budget)
                };
                checked.with_context(|| {
                    format!(
                        "{} 第 {} 项 {}",
                        field.name(),
                        i + 1,
                        domain::preview(value)
                    )
                })?;
            }
        }
        builder.finish(tag)
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// 有没有域名条目（DNS 规则只看这部分）。"待下载"的名单算有（不让检查拦住临时构建）。
    pub fn has_domain(&self) -> bool {
        self.pending || !self.domains.is_empty()
    }

    /// 有没有 IPv4、IPv6 网段：惰性解析时只查出现过的地址族。
    pub fn families(&self) -> (bool, bool) {
        (!self.v4.is_empty(), !self.v6.is_empty())
    }

    /// `domain` 要先经过 [`domain::normalize`]。
    pub fn matches_domain(&self, domain: &str) -> bool {
        self.domains.matches(domain)
    }

    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => in_ranges(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => in_ranges(&self.v6, u128::from(ip)),
        }
    }
}

/// 逐行读文件的原文，每个值交给 `builder`。出错时说明是第几行。
fn read(text: &str, builder: &mut Builder, budget: &mut Budget) -> anyhow::Result<()> {
    let mut reader = Reader::default();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // lines() 认 `\n` 和 `\r\n`，行尾不算进行长
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        reader.line(line, raw, builder, budget).map_err(|e| {
            if e.is::<EmptyField>() {
                e
            } else {
                e.context(format!("第 {line} 行"))
            }
        })?;
    }
    reader.finish()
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

/// `entries` 里的字段，写法同 `match` 里的同名字段。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Domain,
    Keyword,
    Wildcard,
    Regex,
    Cidr,
}

impl Field {
    const ALL: [Field; 5] = [
        Field::Domain,
        Field::Keyword,
        Field::Wildcard,
        Field::Regex,
        Field::Cidr,
    ];

    fn name(self) -> &'static str {
        match self {
            Field::Domain => "domain",
            Field::Keyword => "domain-keyword",
            Field::Wildcard => "domain-wildcard",
            Field::Regex => "domain-regex",
            Field::Cidr => "ip-cidr",
        }
    }

    fn of(name: &str) -> Option<Self> {
        Field::ALL.into_iter().find(|f| f.name() == name)
    }
}

/// 检查、收集条目，最后建索引。文件和 `inline` 共用。
#[derive(Default)]
struct Builder {
    /// 只检查（[`RuleSet::check`]）：每个值照样检查、计上限，但名字、网段、关键字、通配都不留，
    /// 只留合成一组时还要检查的正则（个数有上限）。
    check_only: bool,
    /// 永远不会命中的条目跳过而不报错（[`unmatchable`](Self::unmatchable)）：读文件时是（[`file`](Self::file)），`inline` 不是。
    skip_unmatchable: bool,
    domains: DomainSetBuilder,
    regexes: Vec<String>,
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    /// 收下的条目数（跳过的不算）。
    entries: usize,
    skipped: usize,
}

impl Builder {
    /// 读文件（`path`、`url` 的原文）用的：永远不会命中的条目跳过。
    fn file() -> Self {
        Builder {
            skip_unmatchable: true,
            ..Default::default()
        }
    }

    /// 一个值：先计上限，再按字段检查（同手写规则的 `match`）。
    fn value(&mut self, field: Field, value: &str, budget: &mut Budget) -> anyhow::Result<()> {
        Budget::charge(&mut budget.entries, ENTRY_LIMIT, 1, "条目数")?;
        domain::check_text(value)?;
        let keep = !self.check_only;
        match field {
            Field::Domain => {
                let pattern = DomainPattern::parse(value)?;
                if let Some(why) = pattern.unmatchable() {
                    return self.unmatchable(why);
                }
                if keep {
                    self.domains.pattern(pattern)?;
                }
            }
            Field::Keyword => {
                Budget::charge(&mut budget.keywords, KEYWORD_LIMIT, 1, "关键字个数")?;
                let keyword = domain::parse_keyword(value)?;
                Budget::charge(
                    &mut budget.keyword_bytes,
                    KEYWORD_BYTES_LIMIT,
                    keyword.len(),
                    "关键字字节数",
                )?;
                if keep {
                    self.domains.keyword(keyword);
                }
            }
            Field::Wildcard => {
                Budget::charge(&mut budget.wildcards, WILDCARD_LIMIT, 1, "通配个数")?;
                let wildcard = Wildcard::parse(value)?;
                if keep {
                    self.domains.wildcard(wildcard);
                }
            }
            Field::Regex => {
                Budget::charge(&mut budget.regexes, REGEX_LIMIT, 1, "正则个数")?;
                // 逐个检查，出错能指到行；合成一组在 finish
                domain::check_regex(value)?;
                self.regexes.push(value.to_string());
            }
            Field::Cidr => {
                let net = cidr(value)?;
                if let Some(why) = Mapped::of(&net) {
                    return self.unmatchable(why);
                }
                match net {
                    IpNet::V4(net) if keep => self
                        .v4
                        .push((u32::from(net.network()), u32::from(net.broadcast()))),
                    IpNet::V6(net) if keep => self
                        .v6
                        .push((u128::from(net.network()), u128::from(net.broadcast()))),
                    _ => {}
                }
            }
        }
        self.entries += 1;
        Ok(())
    }

    /// 写法没错、但永远不会命中的条目（`why` 说明为什么）。文件里的跳过、计数：名单多半是第三方的数据
    /// （转换出来的、下载的），内核管不了它干不干净，这些条目本来就比不上，跳过后命中的结果不变，名单照样能用
    /// （包括升级前就缓存下来的），网段还省掉为它多查的 AAAA。`inline` 是配置的一部分，用户自己写的：报错，
    /// 和 `match` 里的一样（写错了要明确报出来）。
    fn unmatchable(&mut self, why: impl fmt::Display) -> anyhow::Result<()> {
        if !self.skip_unmatchable {
            bail!("{why}");
        }
        self.skipped += 1;
        Ok(())
    }

    fn finish(mut self, tag: &str) -> anyhow::Result<RuleSet> {
        let regexes = self.regex_set()?;
        merge(&mut self.v4, |x: u32| x.checked_add(1));
        merge(&mut self.v6, |x: u128| x.checked_add(1));
        Ok(RuleSet {
            tag: tag.to_string(),
            domains: self.domains.finish(regexes)?,
            v4: self.v4,
            v6: self.v6,
            pending: false,
            skipped: self.skipped,
        })
    }

    /// 只检查时的收尾：报的错和 [`finish`](Self::finish) 一样，返回跳过的条目数。不建的那几样在上限之内建不出错
    /// （名字索引只是排序、去重；关键字自动机在 [`KEYWORD_BYTES_LIMIT`] 之内远到不了它的状态数上限）。
    fn check(mut self) -> anyhow::Result<usize> {
        self.regex_set()?;
        Ok(self.skipped)
    }

    /// 收尾的公共部分：空名单报错（条目全都跳过了也算空：一条能用的都没有）；正则去重后合成一组（超出编译上限报错）。
    fn regex_set(&mut self) -> anyhow::Result<Option<RegexSet>> {
        if self.entries == 0 && self.skipped > 0 {
            bail!(
                "一个能用的条目都没有：{} 个都永远不会命中，跳过了（{UNMATCHABLE}）",
                self.skipped
            );
        }
        if self.entries == 0 {
            bail!("一个条目都没有");
        }
        self.regexes.sort_unstable();
        self.regexes.dedup();
        match self.regexes.len() {
            0 => Ok(None),
            n => domain::regex_set(&self.regexes)
                .map(Some)
                .with_context(|| format!("domain-regex 的 {n} 项合成一组时超出编译上限")),
        }
    }
}

/// `地址/前缀长度`，写法要严格：地址用标准库解析（IPv4 不能有前导 0，IPv6 的 `::` 至少省略一段），
/// 前缀长度是不带前导 0 的十进制。主机位按掩码规整。整个是 IPv4 映射地址的（[`Mapped`]）由调用方处理。
fn cidr(value: &str) -> anyhow::Result<IpNet> {
    let Some((addr, prefix)) = value.split_once('/') else {
        bail!("要写成 网段/前缀长度（单个地址写 /32、/128）");
    };
    let addr: IpAddr = addr.parse().map_err(|_| anyhow::anyhow!("地址写法不对"))?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let valid = !prefix.is_empty()
        && prefix.bytes().all(|b| b.is_ascii_digit())
        && (prefix == "0" || !prefix.starts_with('0'));
    let len = prefix.parse::<u8>().ok().filter(|&n| valid && n <= max);
    let Some(len) = len else {
        bail!("前缀长度要是 0–{max}（不能有前导 0）");
    };
    Ok(IpNet::new(addr, len).expect("前缀长度检查过").trunc())
}

/// 整个落在 IPv4 映射的 IPv6 地址（`::ffff:0:0/96`）里的网段，永远不会命中：连接目标的 IP 一构造就换成了 IPv4
/// （`Address::from_ip`），DNS 也不要 AAAA 里的映射地址；还让规则为了它给每个新域名多查一次 AAAA。
/// 只是一部分落在里面的（比如 `::/0`）照常用。里面是对应的 IPv4 网段，显示出来是报错时的说明。
struct Mapped(Ipv4Net);

impl Mapped {
    fn of(net: &IpNet) -> Option<Self> {
        match net {
            IpNet::V6(v6) if v6.prefix_len() >= 96 => {
                let v4 = v6.network().to_ipv4_mapped()?;
                let len = v6.prefix_len() - 96;
                Some(Mapped(Ipv4Net::new(v4, len).expect("不超过 32")))
            }
            _ => None,
        }
    }
}

impl fmt::Display for Mapped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "这是 IPv4 映射的 IPv6 网段，永远不会命中（连接和解析结果里的这种地址都已经换成 IPv4）：要匹配 IPv4 就写成 {}",
            self.0
        )
    }
}

/// 配置里手写的网段（路由规则的 `match.ip-cidr`）：整个是 IPv4 映射地址的报错，提示对应的 IPv4 网段。
/// 不悄悄当成 IPv4：`::ffff:0:0/96` 换过去就是所有 IPv4 地址。
pub(crate) fn check_net(net: &IpNet) -> anyhow::Result<()> {
    match Mapped::of(net) {
        Some(mapped) => bail!("{mapped}"),
        None => Ok(()),
    }
}

/// 文件读到哪了。
#[derive(Default, PartialEq, Eq, Clone, Copy)]
enum Stage {
    /// 还没读到 `rule-set-version`。
    #[default]
    Start,
    /// 读过版本，等 `entries:`。
    Version,
    /// 在 `entries` 里。
    Entries,
}

/// 正在读的块列表（`字段:` 下面的 `- 值`）。
struct Block {
    field: Field,
    /// 字段在第几行（报"没有值"时用）。
    line: usize,
    /// `-` 的缩进，第一项定下来。
    indent: Option<usize>,
    items: usize,
}

/// 文件的逐行读取：YAML 的一个子集（docs/design/rule-set.md 3.2）。读到一个值就交给 [`Builder`]。
#[derive(Default)]
struct Reader {
    stage: Stage,
    /// `entries` 下字段的缩进（第一个字段定下来）。
    field_indent: Option<usize>,
    block: Option<Block>,
    /// 写过的字段（每个只能写一次）。
    seen: [bool; 5],
}

impl Reader {
    fn line(
        &mut self,
        number: usize,
        raw: &str,
        builder: &mut Builder,
        budget: &mut Budget,
    ) -> anyhow::Result<()> {
        if raw.len() > LINE_LIMIT {
            bail!("太长：一行最多 {LINE_LIMIT} 字节");
        }
        // 注释也查：行中间的 CR 在 YAML 里是换行，会把后面的内容藏进注释里
        if raw.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            bail!("有控制字符（只能用空格、制表符）");
        }
        // YAML 不允许的字符（C1 控制字符、U+FFFE/U+FFFF），和 libyaml 当成换行的 U+2028/U+2029
        if !raw.is_ascii()
            && let Some(c) = raw.chars().find(|&c| {
                matches!(
                    c,
                    '\u{80}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
                )
            })
        {
            bail!("有 YAML 不允许或当成换行的字符 {c:?}");
        }
        if raw.trim_matches([' ', '\t']).is_empty() {
            return Ok(());
        }
        let indent = raw.bytes().take_while(|&b| b == b' ').count();
        let rest = &raw[indent..];
        if rest.starts_with('\t') {
            bail!("缩进只能用空格，不能用制表符");
        }
        let rest = rest.trim_end_matches([' ', '\t']);
        if rest.starts_with('#') {
            return Ok(());
        }
        // 块列表里的 `- 值`（大名单几乎都是这种行，放在最前面）
        if let Some(block) = &mut self.block {
            let field_indent = self.field_indent.unwrap_or(0);
            if block.indent.is_none() && indent > field_indent && rest.starts_with('-') {
                block.indent = Some(indent);
            }
            if block.indent == Some(indent) {
                let item = match rest.strip_prefix('-') {
                    Some("") => bail!("`-` 后面缺少值"),
                    Some(item) if item.starts_with(' ') => item.trim_start_matches(' '),
                    _ => bail!("这里要是 `- 值`（`-` 后面要有空格）"),
                };
                if item.starts_with('#') {
                    bail!("`-` 后面缺少值（`#` 开始的是注释）");
                }
                let (value, after) = scalar(item, false)?;
                end(after)?;
                block.items += 1;
                let field = block.field;
                return builder
                    .value(field, &value, budget)
                    .with_context(|| format!("{} {}", field.name(), domain::preview(&value)));
            }
            if indent > field_indent {
                bail!("缩进不对：同一个字段下的 `- 值` 要对齐");
            }
            self.close_block()?;
        }
        if indent == 0 {
            return self.top_level(rest);
        }
        if self.stage != Stage::Entries {
            bail!("缩进不对：顶层的键要顶格写");
        }
        let field_indent = *self.field_indent.get_or_insert(indent);
        if indent != field_indent {
            bail!("缩进不对：entries 下的字段要对齐");
        }
        let (key, value) = key_value(rest)?;
        let field = Field::of(key).with_context(|| {
            format!(
                "不认识的字段 `{key}`：只能是 domain、domain-keyword、domain-wildcard、domain-regex、ip-cidr"
            )
        })?;
        let seen = &mut self.seen[field as usize];
        if std::mem::replace(seen, true) {
            bail!("字段 `{key}` 写了两次：同一个字段的值写在一起");
        }
        if value.is_empty() {
            self.block = Some(Block {
                field,
                line: number,
                indent: None,
                items: 0,
            });
            return Ok(());
        }
        let mut add = |v: &str| {
            builder
                .value(field, v, budget)
                .with_context(|| format!("{key} {}", domain::preview(v)))
        };
        if let Some(flow) = value.strip_prefix('[') {
            return flow_list(flow, add);
        }
        let (v, after) = scalar(value, false)?;
        end(after)?;
        add(&v)
    }

    /// 顶格的行：`rule-set-version: 1`、`entries:`。
    fn top_level(&mut self, rest: &str) -> anyhow::Result<()> {
        if self.stage == Stage::Start {
            // 不是自家格式时说清楚是什么、怎么办
            if rest.split_whitespace().next() == Some("spectra-rule-set") {
                bail!(
                    "这是以前的格式：现在写成 `rule-set-version: 1` 和 `entries:`（docs/design/rule-set.md 第 3 节）"
                );
            }
            if rest.starts_with("payload:") {
                bail!(
                    "这是 `payload:` 格式的名单：内核只读自家格式，用 Worker 转换（docs/design/rule-set.md 第 10 节）"
                );
            }
            if looks_like_classical(rest) {
                bail!(
                    "这是逐行规则名单（`DOMAIN-SUFFIX,a.com` 这种）：内核只读自家格式，用 Worker 转换（docs/design/rule-set.md 第 10 节）"
                );
            }
        }
        if rest == "---" || rest == "..." {
            bail!("不支持多文档（`{rest}`）");
        }
        let (key, value) = key_value(rest)?;
        // 顶层的值（版本）后面也可以跟注释
        let value = value
            .find([' ', '\t'])
            .filter(|&i| value[i..].trim_start_matches([' ', '\t']).starts_with('#'))
            .map_or(value, |i| &value[..i]);
        match (self.stage, key) {
            (Stage::Start, VERSION_KEY) => {
                if value != VERSION {
                    bail!("不支持的版本 `{value}`：只认 `{VERSION_KEY}: {VERSION}`");
                }
                self.stage = Stage::Version;
            }
            (Stage::Start, _) => bail!("第一个键要是 `{VERSION_KEY}: {VERSION}`"),
            (Stage::Version, "entries") if value.is_empty() => self.stage = Stage::Entries,
            (Stage::Version, "entries") => bail!("`entries:` 后面不写值，字段写在下面（缩进）"),
            (_, VERSION_KEY) => bail!("`{VERSION_KEY}` 只能写一次，写在最前面"),
            (Stage::Entries, "entries") => bail!("`entries` 只能写一次"),
            (_, key) => bail!("不认识的键 `{key}`：顶层只能有 {VERSION_KEY}、entries"),
        }
        Ok(())
    }

    /// 字段下面一项都没有时，错误报在字段那一行（[`EmptyField`]，不再加上当前行）。
    fn close_block(&mut self) -> anyhow::Result<()> {
        if let Some(block) = self.block.take()
            && block.items == 0
        {
            return Err(EmptyField(block.line, block.field.name()).into());
        }
        Ok(())
    }

    fn finish(mut self) -> anyhow::Result<()> {
        self.close_block()?;
        match self.stage {
            Stage::Start => bail!("没有内容：第一个键要是 `{VERSION_KEY}: {VERSION}`"),
            Stage::Version => bail!("缺少 `entries:`"),
            Stage::Entries => Ok(()),
        }
    }
}

/// `字段:` 下面一项都没有（报在字段那一行）。
#[derive(Debug)]
struct EmptyField(usize, &'static str);

impl std::fmt::Display for EmptyField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let EmptyField(line, name) = self;
        write!(
            f,
            "第 {line} 行: `{name}:` 下面没有值：写 `- 值`，没有就写 `{name}: []`"
        )
    }
}

impl std::error::Error for EmptyField {}

/// `DOMAIN-SUFFIX,a.com` 这样的行：类型是大写字母和 `-`，后面紧跟逗号。
fn looks_like_classical(line: &str) -> bool {
    line.split_once(',').is_some_and(|(kind, _)| {
        !kind.is_empty()
            && kind
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'-' || b.is_ascii_digit())
    })
}

/// `键: 值` 或 `键:`。键是小写字母和 `-`，不加引号。值后面的注释去掉。
fn key_value(s: &str) -> anyhow::Result<(&str, &str)> {
    let Some((key, rest)) = s.split_once(':') else {
        bail!("要写成 `键: 值`");
    };
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
        bail!(
            "键 {} 写法不对：只能是小写字母和 -，不加引号",
            domain::preview(key)
        );
    }
    if !(rest.is_empty() || rest.starts_with([' ', '\t'])) {
        bail!("`{key}:` 后面要有空格");
    }
    let rest = rest.trim_start_matches([' ', '\t']);
    if rest.starts_with('#') {
        return Ok((key, ""));
    }
    Ok((key, rest))
}

/// 值后面只能是空白和注释（注释前面要有空白：`'a'#x` 不行）。
fn end(after: &str) -> anyhow::Result<()> {
    let rest = after.trim_start_matches([' ', '\t']);
    if rest.is_empty() || (rest.starts_with('#') && rest.len() < after.len()) {
        Ok(())
    } else {
        bail!("值后面多了 {}", domain::preview(after))
    }
}

/// 读一个值（不加引号、单引号、双引号），返回值和后面剩下的。`flow` 是在 `[ … ]` 里。
fn scalar(s: &str, flow: bool) -> anyhow::Result<(Cow<'_, str>, &str)> {
    match s.as_bytes().first() {
        Some(b'\'') => single_quoted(&s[1..]),
        Some(b'"') => double_quoted(&s[1..]),
        Some(_) => plain(s, flow).map(|(v, after)| (Cow::Borrowed(v), after)),
        None => bail!("缺少值"),
    }
}

/// 不加引号的值：到注释（空白后面的 `#`）为止；在 `[ … ]` 里还到 `,` `]` 为止。
/// YAML 里有别的意思的写法报错，提示加引号。
fn plain(s: &str, flow: bool) -> anyhow::Result<(&str, &str)> {
    let bytes = s.as_bytes();
    let first = bytes[0];
    let next_blank = |i: usize| bytes.get(i + 1).is_none_or(|&b| b == b' ' || b == b'\t');
    if matches!(
        first,
        b'*' | b'&' | b'!' | b'|' | b'>' | b'%' | b'@' | b'`' | b'[' | b']' | b'{' | b'}' | b','
    ) || matches!(first, b'-' | b'?' | b':')
    {
        // `-` `?` `:` 后面不是空白时 YAML 1.2 也能当普通值，但各家解析器（libyaml）不一样，
        // `-0x1f` 还会被当成数字：一律加引号，文件和 inline 的结果才一样（IPv6 写成 '::/0'）
        let why = match first {
            b'*' => "（YAML 里 * 开头是别名，通配符要写成 '*.a.com'）",
            b'-' | b'?' | b':' => "（各家 YAML 解析器对它的理解不一样，比如 '::/0'）",
            _ => "（YAML 里它有别的意思）",
        };
        bail!("`{}` 开头的值要加引号{why}", first as char);
    }
    let mut stop = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'#' && i > 0 && matches!(bytes[i - 1], b' ' | b'\t') {
            stop = i;
            break;
        }
        if b == b':' && (next_blank(i) || (flow && matches!(bytes.get(i + 1), Some(b',' | b']')))) {
            bail!("值里有 `: ` 或以 `:` 结尾，要加引号");
        }
        if flow && matches!(b, b',' | b'[' | b']' | b'{' | b'}') {
            if matches!(b, b'[' | b'{' | b'}') {
                bail!("列表里的值有 `{}`，要加引号", b as char);
            }
            stop = i;
            break;
        }
    }
    let value = s[..stop].trim_end_matches([' ', '\t']);
    if not_a_string(value) {
        bail!(
            "{} 在 YAML 里不是字符串（数字、true、null……），要加引号",
            domain::preview(value)
        );
    }
    // 剩下的从值的末尾算起（带着注释前面的空白）
    Ok((value, &s[value.len()..]))
}

/// YAML 1.2 core schema 里会被解析成非字符串的不加引号的值。
fn not_a_string(v: &str) -> bool {
    matches!(
        v,
        "~" | "null" | "Null" | "NULL" | "true" | "True" | "TRUE" | "false" | "False" | "FALSE"
    ) || matches!(
        v.strip_prefix(['+', '-']).unwrap_or(v),
        ".inf" | ".Inf" | ".INF"
    ) || matches!(v, ".nan" | ".NaN" | ".NAN")
        || is_number(v)
}

/// `[-+]?[0-9]+`、`0o[0-7]+`、`0x[0-9a-fA-F]+`、`[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?`。
fn is_number(v: &str) -> bool {
    if let Some(hex) = v.strip_prefix("0x") {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    // 0b 不是 YAML 1.2 core 的整数，但配置用的解析器（serde_yaml_ng）把它当成数字：
    // 文件和 inline 写法要一样，所以也要加引号
    if let Some(bin) = v.strip_prefix("0b") {
        return !bin.is_empty() && bin.bytes().all(|b| b == b'0' || b == b'1');
    }
    if let Some(oct) = v.strip_prefix("0o") {
        return !oct.is_empty() && oct.bytes().all(|b| (b'0'..=b'7').contains(&b));
    }
    let b = v.strip_prefix(['+', '-']).unwrap_or(v).as_bytes();
    let digits = |mut i: usize| {
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        (i, i - start)
    };
    let (mut i, int) = digits(0);
    let mut frac = 0;
    if i < b.len() && b[i] == b'.' {
        (i, frac) = digits(i + 1);
    }
    if int == 0 && frac == 0 {
        return false;
    }
    if i < b.len() && matches!(b[i], b'e' | b'E') {
        i += 1;
        if i < b.len() && matches!(b[i], b'+' | b'-') {
            i += 1;
        }
        let (j, exp) = digits(i);
        if exp == 0 {
            return false;
        }
        i = j;
    }
    i == b.len()
}

/// `'…'`：`''` 是一个单引号，别的原样（`\d` 就是 `\d`）。要在一行里结束。
fn single_quoted(s: &str) -> anyhow::Result<(Cow<'_, str>, &str)> {
    let mut owned: Option<String> = None;
    let mut start = 0;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                owned
                    .get_or_insert_with(String::new)
                    .push_str(&s[start..=i]);
                i += 2;
                start = i;
                continue;
            }
            let value = match owned {
                Some(mut o) => {
                    o.push_str(&s[start..i]);
                    Cow::Owned(o)
                }
                None => Cow::Borrowed(&s[..i]),
            };
            return Ok((value, &s[i + 1..]));
        }
        i += 1;
    }
    bail!("单引号没有结束：一个值要写在一行里")
}

/// `"…"`：只认 `\\` `\"` `\/` `\t` `\n`（正则请用单引号）。要在一行里结束。
fn double_quoted(s: &str) -> anyhow::Result<(Cow<'_, str>, &str)> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((Cow::Owned(out), &s[i + 1..])),
            '\\' => match chars.next().map(|(_, c)| c) {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('/') => out.push('/'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some(c) => bail!("双引号里不认 `\\{c}`：正则请用单引号写"),
                None => break,
            },
            c => out.push(c),
        }
    }
    bail!("双引号没有结束：一个值要写在一行里")
}

/// 单行的 `[a, 'b', "c"]`（`[` 已经去掉）。允许最后多一个逗号。
fn flow_list(mut s: &str, mut add: impl FnMut(&str) -> anyhow::Result<()>) -> anyhow::Result<()> {
    loop {
        s = s.trim_start_matches([' ', '\t']);
        if let Some(after) = s.strip_prefix(']') {
            return end(after);
        }
        if s.is_empty() || s.starts_with('#') {
            bail!("`[` 没有结束：流式列表要写在一行里（长的请写成 `- 值`）");
        }
        let (value, after) = scalar(s, true)?;
        add(&value)?;
        s = after.trim_start_matches([' ', '\t']);
        if s.is_empty() || s.starts_with('#') {
            bail!("`[` 没有结束：流式列表要写在一行里（长的请写成 `- 值`）");
        }
        if let Some(rest) = s.strip_prefix(',') {
            s = rest;
        } else if !s.starts_with(']') {
            bail!("列表里的值之间要用逗号分开");
        }
    }
}

#[cfg(test)]
mod tests {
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
        let e =
            entries("{ domain: [+.a.test, b.test], ip-cidr: 10.0.0.0/8, domain-regex: '^r\\d$' }");
        let s = RuleSet::from_entries("t", &e, &mut Budget::default()).unwrap();
        assert!(
            s.matches_domain("x.a.test") && s.matches_domain("b.test") && s.matches_domain("r7")
        );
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
        assert!(
            s.matches_domain("x.a.test") && s.matches_domain("a:b") && s.matches_domain("1.2.3")
        );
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
            "cdn", "edge.cdn", "cdn.x", "cdnx", "a.cdn.b", "ads", "trackads", "ad", "zz", "z",
            "img", "img2", "mg2",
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
}
