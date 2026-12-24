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
mod tests;
