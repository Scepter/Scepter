//! 路由：决定一条连接怎么处理（交给哪个出站、劫持成 DNS，或者拒绝）。
//!
//! 从上往下匹配。规则分两类：
//! - 有 [`Action`] 的（配置里写了 `outbound` 或 `action`）是终点，命中就停止；
//! - 没有的只修改连接（比如 `override` 改写目标），然后继续往下匹配，后面的规则看到的是修改后的连接。
//!
//! 遇到第一条需要 IP 的规则时才解析域名，结果记在 Metadata 上，后面的规则直接用。
//! 路由可以修改 Metadata，但不碰网络：执行动作是 Tunnel 的事。

use std::fmt::{self, Write as _};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context as _;
use ipnet::IpNet;
use serde::Deserialize;

use crate::config::MatchConfig;
use crate::dns::{Dns, Purpose, Query, RecordType};
use crate::mode::{Mode, ModeCell, ModeInfo};
use crate::outbound::Outbound;
use crate::rule::{Common, any_of};
use crate::ruleset::{RuleSets, SetRefs, Table};
use crate::session::{Address, Metadata, Network};
use crate::sniff::{self, Protocols};
use crate::ssid::{Current, Ssid, Ssids};

/// 一条规则命中后做什么。
pub enum Action {
    /// 交给出站（可能是分组，执行时再选到节点）。配置里的 `{ type: route, outbound: x }` 就是它。
    Forward(Outbound),
    /// 这条连接是 DNS 查询，交给 DNS 模块回答（配置里的 `{ type: hijack-dns }`）。
    HijackDns,
    /// 拒绝（配置里的 `{ type: reject }`，docs/design/reject.md）。全局、直连模式下和 `Forward` 一样换成模式的出站。
    Reject(RejectMethod),
}

/// 怎么拒绝（配置里 `reject` 动作的 `method`）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RejectMethod {
    /// 尽快告诉客户端：socks5 回复 `0x02`，TCP 回 RST，TUN 的 UDP 回 ICMP 端口不可达。
    #[default]
    Default,
    /// 不回应，让客户端自己超时（TCP 最多挂 `tunnel::tcp::DROP_WAIT`）。
    Drop,
}

impl Action {
    /// 出站模式是全局、直连时换成模式出站的终点：交给出站和拒绝（docs/design/reject.md 第 3 节）。
    fn yields_to_mode(&self) -> bool {
        matches!(self, Action::Forward(_) | Action::Reject(_))
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::Forward(outbound) => f.write_str(outbound.tag()),
            Action::HijackDns => f.write_str("hijack-dns"),
            Action::Reject(RejectMethod::Default) => f.write_str("reject"),
            Action::Reject(RejectMethod::Drop) => f.write_str("reject(drop)"),
        }
    }
}

pub struct Router {
    rules: Vec<Rule>,
    /// 都没命中时：`final`。
    fallback: Decision,
    /// 出站模式（docs/design/mode.md）。
    mode: ModeCell,
    /// 全局、直连模式下普通转发交给谁，规则名是 `mode=global`、`mode=direct`。
    global: Decision,
    direct: Decision,
    /// 强制模式只匹配前这么多条：之后的规则都只是交给出站或拒绝，不管哪条命中，结果都是模式的出站。
    /// TCP、UDP 各算各的：只对 UDP 的劫持、改写不让 TCP 多看前面的规则（多看可能要为 ip-cidr 解析）。
    forced_scan: [usize; 2],
    /// 现在的 Wi-Fi。
    ssid: Current,
    /// 规则里的 `rule-set` 引用的名单，内容会在运行中换。
    rule_sets: Arc<RuleSets>,
}

/// 规则判决的依据，开始路由之前取。记着判决结果、之后直接用的（拒绝），再用时和 [`Router::basis`] 对不上就重新判。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Basis {
    /// 全局、直连下规则里的拒绝不生效。
    pub mode: Mode,
    /// 规则集换过几次。
    sets: u64,
}

/// 一次路由走到哪了。
pub enum Verdict<'a> {
    /// 裁定了：动作，和决定它的规则的名字（都没命中是 `final`）。
    Done(&'a Action, &'a Arc<str>),
    /// 走到了起作用的嗅探规则：调用方读首包、嗅完（结果写进 `meta.domain_hint`），再 [`Router::resume`]。
    Sniff(Resume),
}

/// 停在嗅探规则时的恢复点（docs/design/sniff.md 第 4 节）。前一段对 Metadata 的修改（解析结果、改写）都留在它上面。
pub struct Resume {
    progress: Progress,
    /// 这条规则的设置。
    pub rule: Arc<sniff::Rule>,
    /// 要嗅的协议，已经按连接的网络筛过（不是空的）。
    pub protocols: Protocols,
}

/// 匹配到哪了，和整条连接只取一次的东西：嗅探前后两段用同一个模式、同一个 Wi-Fi、同一份规则集。
struct Progress {
    /// 从这条规则接着匹配。
    next: usize,
    mode: Mode,
    ssid: Ssid,
    sets: Table,
    queried: Queried,
}

/// 路由的结果：动作，和决定它的规则的名字（给连接表和路由日志看）。
struct Decision {
    action: Action,
    label: Arc<str>,
}

impl Decision {
    fn forward(outbound: Outbound, label: &str) -> Self {
        Decision {
            action: Action::Forward(outbound),
            label: label.into(),
        }
    }

    fn verdict(&self) -> Verdict<'_> {
        Verdict::Done(&self.action, &self.label)
    }
}

/// 出站模式用到的东西，由 build 建好。
pub struct Modes {
    /// 启动时的模式。
    pub initial: Mode,
    pub global: Outbound,
    pub direct: Outbound,
}

pub struct Rule {
    common: Common,
    network: Vec<Network>,
    port: Vec<u16>,
    ip_cidr: Vec<IpNet>,
    /// `ip_cidr` 里出现过的地址族，加载时算好（目标是 IP 时不用每次扫一遍）。
    ip_families: (bool, bool),
    /// `rule-set` 引用的集合：一个独立的条件，任何一个集合的任何一个条目命中就算（docs/design/rule-set.md 4.1）。
    sets: SetRefs,
    /// 命中时先把目标改成这个地址（配置里的 `override`）。
    override_dst: Option<Address>,
    /// 嗅探规则（配置里的 `sniff`）：命中时停下来要首包。和 `override`、`action` 不会同时有。
    sniff: Option<Arc<sniff::Rule>>,
    /// 没有就继续匹配。
    action: Option<Action>,
    /// 显示用的名字：`#序号 条件`，内置的规则是它的名字（见 [`Rule::new`]）。
    label: Arc<str>,
}

impl Router {
    /// 规则里的引用已经由 build 解析好，这里不再查 tag。
    /// `ssid` 读现在的 Wi-Fi，和 `rules` 登记在同一份 [`Ssids`] 里。
    pub fn new(
        rules: Vec<Rule>,
        final_outbound: Outbound,
        modes: Modes,
        ssid: Current,
        rule_sets: Arc<RuleSets>,
    ) -> Self {
        let scan = |network: Network| {
            rules
                .iter()
                .rposition(|r| {
                    // 嗅探规则不延长范围：只有范围里有劫持、改写时，嗅出的域名才可能有用
                    any_of(&r.network, |&n| n == network)
                        && (r.override_dst.is_some()
                            || r.action.as_ref().is_some_and(|a| !a.yields_to_mode()))
                })
                .map_or(0, |i| i + 1)
        };
        let forced_scan = [scan(Network::Tcp), scan(Network::Udp)];
        Router {
            rules,
            fallback: Decision::forward(final_outbound, "final"),
            mode: ModeCell::new(modes.initial),
            global: Decision::forward(modes.global, "mode=global"),
            direct: Decision::forward(modes.direct, "mode=direct"),
            forced_scan,
            ssid,
            rule_sets,
        }
    }

    pub fn mode(&self) -> ModeInfo {
        ModeInfo {
            mode: self.mode.get(),
            global: self.global.action.to_string(),
            direct: self.direct.action.to_string(),
        }
    }

    /// 现在路由的话按什么判。
    pub fn basis(&self) -> Basis {
        Basis {
            mode: self.mode.get(),
            sets: self.rule_sets.revision(),
        }
    }

    /// 之后路由的连接用新模式，已经路由过的不受影响。
    pub fn set_mode(&self, mode: Mode) {
        self.mode.set(mode);
    }

    /// 可能会往 `meta.resolved` 里写入解析结果，可能改写 `meta.dst`。
    /// 返回动作和决定它的规则的名字（都没命中是 `final`），名字给连接表和路由日志看。
    ///
    /// 模式只在开始时读一次。强制模式下规则照样从上往下匹配（劫持、改写照常），
    /// 只是终点规则交给出站（或拒绝）时换成模式的出站（docs/design/mode.md 第 2 节）。
    #[cfg(test)]
    pub async fn route(&self, meta: &mut Metadata, dns: &Dns) -> (&Action, &Arc<str>) {
        match self.route_in(meta, dns, self.mode.get()).await {
            Verdict::Done(action, label) => (action, label),
            Verdict::Sniff(resume) => match self.resume(meta, dns, resume).await {
                Verdict::Done(action, label) => (action, label),
                Verdict::Sniff(_) => unreachable!("嗅过一次就不再停"),
            },
        }
    }

    /// 同 [`route`](Self::route)，按调用方取好的模式 `mode`：调用方要用同一个模式标记判决结果时
    /// （ping 记着的拒绝，tunnel/echo.rs），模式只读一次。走到嗅探规则时停下（[`Verdict::Sniff`]）。
    pub async fn route_in(&self, meta: &mut Metadata, dns: &Dns, mode: Mode) -> Verdict<'_> {
        let progress = Progress {
            next: 0,
            mode,
            ssid: self.ssid.get(),
            sets: self.rule_sets.table(),
            queried: Queried::default(),
        };
        self.run(meta, dns, progress, false).await
    }

    /// 嗅完了，从停下的地方接着匹配。后面的嗅探规则都跳过（一条连接只读一次首包）。
    pub async fn resume(&self, meta: &mut Metadata, dns: &Dns, resume: Resume) -> Verdict<'_> {
        self.run(meta, dns, resume.progress, true).await
    }

    async fn run(
        &self,
        meta: &mut Metadata,
        dns: &Dns,
        progress: Progress,
        sniffed: bool,
    ) -> Verdict<'_> {
        let Progress {
            next: start,
            mode,
            ssid,
            sets,
            queried,
        } = progress;
        let forced = match mode {
            Mode::Rule => None,
            Mode::Global => Some(&self.global),
            Mode::Direct => Some(&self.direct),
        };
        let rules = match forced {
            Some(_) => &self.rules[..self.forced_scan[usize::from(meta.network == Network::Udp)]],
            None => &self.rules[..],
        };
        // ICMP 只会命中交给出站和拒绝（改写、劫持、写了端口的规则都跳过），强制模式下这两种都换成模式的出站：
        // 不用看规则，也就不会为了前缀里的 ip-cidr 在本地解析（docs/design/icmp.md 第 3 节）
        if meta.network == Network::Icmp
            && let Some(forced) = forced
        {
            return forced.verdict();
        }
        let mut ctx = Context {
            meta,
            dns,
            ssid,
            queried,
        };
        for (i, rule) in rules.iter().enumerate().skip(start) {
            if let Some(sniff) = &rule.sniff {
                // 先判不用看规则的：嗅过了、目标已经是域名、协议和网络对不上的都跳过
                let protocols = sniff.protocols.on(ctx.meta.network);
                if sniffed
                    || protocols.is_empty()
                    || !matches!(ctx.meta.dst, Address::Ip(_))
                    || !rule.matches(&mut ctx, &sets).await
                {
                    continue;
                }
                return Verdict::Sniff(Resume {
                    progress: Progress {
                        next: i + 1,
                        mode,
                        ssid,
                        queried: ctx.queried,
                        sets,
                    },
                    rule: sniff.clone(),
                    protocols,
                });
            }
            if !rule.matches(&mut ctx, &sets).await {
                continue;
            }
            if let Some(dst) = &rule.override_dst {
                ctx.set_dst(dst.clone());
            }
            match (&rule.action, forced) {
                (None, _) => {}
                (Some(action), Some(forced)) if action.yields_to_mode() => {
                    return forced.verdict();
                }
                (Some(action), _) => return Verdict::Done(action, &rule.label),
            }
        }
        forced.unwrap_or(&self.fallback).verdict()
    }
}

/// 一个需要 IP 的条件。
struct IpCond<'r> {
    /// 条件里出现过的（IPv4, IPv6）：只为这些地址族解析。
    families: (bool, bool),
    hit: &'r (dyn Fn(&IpAddr) -> bool + Sync),
}

/// 一组网段里出现过的地址族（IPv4, IPv6）。
fn families(nets: &[IpNet]) -> (bool, bool) {
    (
        nets.iter().any(|n| n.addr().is_ipv4()),
        nets.iter().any(|n| n.addr().is_ipv6()),
    )
}

/// 一次路由过程中的状态。
struct Context<'a> {
    meta: &'a mut Metadata,
    dns: &'a Dns,
    ssid: Ssid,
    queried: Queried,
}

/// 这次路由已经查过的记录类型（失败也算）：每种只查一次，不会每条 IP 规则都重新解析。
#[derive(Clone, Copy, Default)]
struct Queried {
    a: bool,
    aaaa: bool,
}

impl Queried {
    /// 地址族（IPv4, IPv6）里还没查过的。
    fn unqueried(self, (v4, v6): (bool, bool)) -> (bool, bool) {
        (v4 && !self.a, v6 && !self.aaaa)
    }

    /// 还没查过的那种，A 在前：拨号复用这次的结果时补查它（[`Resolved::missing`](crate::dns::Resolved)）。
    fn missing(self) -> Option<RecordType> {
        match self {
            Queried { a: false, .. } => Some(RecordType::A),
            Queried { aaaa: false, .. } => Some(RecordType::Aaaa),
            _ => None,
        }
    }
}

impl Context<'_> {
    /// 换一个目标。原来的解析结果、域名提示属于旧目标，作废；后面的 IP 规则对新目标重新解析。
    fn set_dst(&mut self, dst: Address) {
        self.meta.dst = dst;
        self.meta.resolved = None;
        self.meta.domain_hint = None;
        self.queried = Queried::default();
    }

    /// 一条规则的 IP 条件（手写的 `ip-cidr`、规则集的网段）是不是**都**满足：目标本来就是 IP 就直接判断；
    /// 是域名就解析，结果记到 `meta.resolved`。只有规则真正需要 IP 时才会调用，这就是"惰性解析"。
    /// 解析失败时不命中。解析出多个 IP 时，有一个命中就算这个条件命中，
    /// 不同的条件可以由不同的 IP 满足。
    ///
    /// 先用已有的地址判断：已经满足的条件不为它多查。还没满足的条件里，有一个出现过的地址族都查过了，
    /// 就确定不命中、不再查。其余的只查它们出现过、还没查过的地址族，合在一次里（A、AAAA 同时查）：
    /// 只有 IPv4 网段的规则只要 A 记录（见 [`Dns::resolve`]），后面的规则要另一种时再补查，和先查到的合在一起。
    async fn ip_all(&mut self, conds: &[IpCond<'_>], table: &Table) -> bool {
        let domain = match &self.meta.dst {
            Address::Ip(addr) => {
                let ip = addr.ip();
                return conds.iter().all(|c| (c.hit)(&ip));
            }
            Address::Domain(domain, _) => domain,
        };
        let ips: &[IpAddr] = self.meta.resolved.as_ref().map_or(&[], |r| &r.ips);
        let pending = |c: &&IpCond| !ips.iter().any(|ip| (c.hit)(ip));
        if !conds.iter().any(|c| pending(&c)) {
            return true;
        }
        if conds
            .iter()
            .filter(pending)
            .any(|c| self.queried.unqueried(c.families) == (false, false))
        {
            return false;
        }
        let union = conds.iter().filter(pending).fold((false, false), |a, c| {
            (a.0 || c.families.0, a.1 || c.families.1)
        });
        let need: &[RecordType] = match self.queried.unqueried(union) {
            (true, true) => &[RecordType::A, RecordType::Aaaa],
            (true, false) => &[RecordType::A],
            (false, true) => &[RecordType::Aaaa],
            (false, false) => &[],
        };
        self.queried.a |= need.contains(&RecordType::A);
        self.queried.aaaa |= need.contains(&RecordType::Aaaa);
        let query = Query {
            domain,
            inbound: Some(&self.meta.inbound),
            purpose: Purpose::Route,
            qtype: None,
        };
        let found = match &self.meta.resolved {
            Some(first) => {
                let server = first.server.clone();
                self.dns.resolve_at(server, &query, need).await
            }
            None => self.dns.resolve(&query, need, table).await,
        };
        match &mut self.meta.resolved {
            // 问的是同一台服务器，合在一起；A 记录的还在前面
            Some(resolved) => resolved.merge(found),
            None => self.meta.resolved = Some(found),
        }
        // 还缺的是一次都没查过的那种。查过、失败了的不算缺：拨号复用时查不到地址就照常重新解析
        let Some(resolved) = &mut self.meta.resolved else {
            unreachable!("刚写进去")
        };
        resolved.missing = self.queried.missing();
        conds
            .iter()
            .all(|c| resolved.ips.iter().any(|ip| (c.hit)(ip)))
    }
}

impl Rule {
    /// `label` 是显示用的名字：用户的规则用 [`label`] 生成，内置的规则是它的名字（比如 `system-dns`）。
    /// `sets` 是 `m.rule_set` 引用的集合，由 build 找好；`ssid` 条件登记到 `ssids`。
    pub fn new(
        m: &MatchConfig,
        sets: SetRefs,
        ssids: &mut Ssids,
        override_dst: Option<Address>,
        action: Option<Action>,
        label: String,
    ) -> anyhow::Result<Self> {
        let common = Common::new(&m.inbound, ssids.add(&m.ssid)?, m.domains())?;
        for (i, net) in m.ip_cidr.iter().enumerate() {
            crate::ruleset::check_net(net)
                .with_context(|| format!("match.ip-cidr 第 {} 项 {net}", i + 1))?;
        }
        Ok(Rule {
            common,
            network: m.network.clone(),
            port: m.port.clone(),
            ip_cidr: m.ip_cidr.clone(),
            ip_families: families(&m.ip_cidr),
            sets,
            override_dst,
            sniff: None,
            action,
            label: label.into(),
        })
    }

    /// 设成嗅探规则（docs/design/sniff.md）。
    pub fn with_sniff(mut self, sniff: Option<Arc<sniff::Rule>>) -> Self {
        self.sniff = sniff;
        self
    }

    /// 这条规则实际只会命中 UDP：写的 `network` 里有 udp，其余只有它会跳过的 icmp（见 [`skips_icmp`](Self::skips_icmp)）。
    pub fn only_udp(&self) -> bool {
        self.network.contains(&Network::Udp)
            && self
                .network
                .iter()
                .all(|&n| n == Network::Udp || (n == Network::Icmp && self.skips_icmp()))
    }

    /// 这条规则对 ICMP 没有意义：写了端口（ICMP 没有端口），或者要改写目标（`override` 是 `host:port`）、
    /// 劫持成 DNS。ICMP 遇到它整条跳过，不改写也不结束（docs/design/icmp.md 第 2 节）。
    fn skips_icmp(&self) -> bool {
        !self.port.is_empty()
            || self.override_dst.is_some()
            || matches!(self.action, Some(Action::HijackDns))
    }

    async fn matches(&self, ctx: &mut Context<'_>, table: &Table) -> bool {
        let meta = &*ctx.meta;
        // 先判不用解析的：网络类型，ICMP 跳过的规则
        if !any_of(&self.network, |&n| n == meta.network)
            || (meta.network == Network::Icmp && self.skips_icmp())
        {
            return false;
        }
        // 先判断不需要解析的条件；任何一个不满足就提前返回，不会触发解析。
        // 目标是 IP 时，域名规则看 real-ip 反查出的提示
        let domain = match &meta.dst {
            Address::Domain(domain, _) => Some(domain.as_str()),
            Address::Ip(_) => meta.domain_hint.as_deref(),
        };
        // 端口几乎不花钱，先于域名组（里面可能有正则、大的名字表）判
        if !any_of(&self.port, |&p| p == meta.dst.port())
            || !self.common.matches(Some(&meta.inbound), ctx.ssid, domain)
        {
            return false;
        }
        // 规则集先看所有集合的域名条目：有一个命中，集合条件就满足了，不为它解析
        let sets_need_ip =
            !self.sets.is_empty() && !domain.is_some_and(|d| self.sets.matches_domain(table, d));
        // 内容会换，出现过的地址族每次现看
        let set_families = match sets_need_ip {
            true => self.sets.families(table),
            false => (false, false),
        };
        if sets_need_ip && set_families == (false, false) {
            return false;
        }
        // 最后才判断 IP：只有前面的条件都满足，才值得为它解析
        let cidr = |ip: &IpAddr| self.ip_cidr.iter().any(|net| net.contains(ip));
        let sets = |ip: &IpAddr| self.sets.contains_ip(table, *ip);
        let cidr = (!self.ip_cidr.is_empty()).then_some(IpCond {
            families: self.ip_families,
            hit: &cidr,
        });
        let sets = sets_need_ip.then_some(IpCond {
            families: set_families,
            hit: &sets,
        });
        // 最多两个条件，不为它分配
        match (cidr, sets) {
            (None, None) => true,
            (Some(c), None) | (None, Some(c)) => ctx.ip_all(&[c], table).await,
            (Some(a), Some(b)) => ctx.ip_all(&[a, b], table).await,
        }
    }
}

/// 用户规则显示用的名字：配置里的序号（从 1 开始）加上条件，比如 `#3 domain=+.example.com,a.test port=443`。
/// 每种条件最多列 3 项，多的写成 `…`；整个最长 [`LABEL_LIMIT`] 字节（含省略号）。
pub fn label(number: usize, m: &MatchConfig) -> String {
    fn add<T: fmt::Display>(label: &mut String, key: &str, items: &[T]) {
        if items.is_empty() {
            return;
        }
        let _ = write!(label, " {key}=");
        for (i, item) in items.iter().take(3).enumerate() {
            let _ = write!(label, "{}{item}", if i == 0 { "" } else { "," });
        }
        if items.len() > 3 {
            label.push_str(",…");
        }
    }
    let mut label = format!("#{number}");
    add(&mut label, "network", &m.network);
    add(&mut label, "inbound", &m.inbound);
    // 只说有这个条件：名字会跟着规则名进日志和连接表，日志可能会发给别人
    if !m.ssid.is_empty() {
        label.push_str(" ssid");
    }
    add(&mut label, "domain", &m.domain);
    add(&mut label, "domain-keyword", &m.domain_keyword);
    add(&mut label, "domain-wildcard", &m.domain_wildcard);
    add(&mut label, "domain-regex", &m.domain_regex);
    add(&mut label, "ip-cidr", &m.ip_cidr);
    add(&mut label, "port", &m.port);
    add(&mut label, "rule-set", &m.rule_set);
    if label.len() > LABEL_LIMIT {
        let mut end = LABEL_LIMIT - '…'.len_utf8();
        while !label.is_char_boundary(end) {
            end -= 1;
        }
        label.truncate(end);
        label.push('…');
    }
    label
}

/// 规则名字最长多少字节：每条连接都带着它，不能太长。
const LABEL_LIMIT: usize = 120;

#[cfg(test)]
mod tests {
    use super::*;

    /// 规则名字：每种条件最多列 3 项，整个不超过上限（含省略号）。
    #[test]
    fn rule_labels() {
        let m = MatchConfig {
            domain: vec![
                "a.test".into(),
                "b.test".into(),
                "c.test".into(),
                "d.test".into(),
            ],
            port: vec![443],
            ..Default::default()
        };
        assert_eq!(label(3, &m), "#3 domain=a.test,b.test,c.test,… port=443");
        let sets = MatchConfig {
            port: vec![443],
            rule_set: vec!["cn".into(), "ads".into()],
            ..Default::default()
        };
        assert_eq!(label(2, &sets), "#2 port=443 rule-set=cn,ads");
        let fields = MatchConfig {
            domain_keyword: vec!["cdn".into()],
            ssid: vec!["Home".into()],
            domain_wildcard: vec!["*.a.test".into()],
            domain_regex: vec![r"^r\d+$".into()],
            ..Default::default()
        };
        assert_eq!(
            label(1, &fields),
            r"#1 ssid domain-keyword=cdn domain-wildcard=*.a.test domain-regex=^r\d+$"
        );
        let long = MatchConfig {
            domain: vec!["字".repeat(100)],
            ..Default::default()
        };
        let label = label(1, &long);
        assert!(
            label.len() <= LABEL_LIMIT && label.ends_with('…'),
            "{label}"
        );
    }
}
