//! 分流表：一次解析请求 [`Query`] 用哪台服务器。

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, bail};

use super::server::{Server, find};
use crate::config::{DnsRuleConfig, PurposeConfig, QtypeConfig};
use crate::rule::{Common, any_of};
use crate::ruleset::{RuleSet, RuleSets};
use crate::ssid::{Ssid, Ssids};

/// 指向 fake-ip 的规则能写的 qtype。HTTPS、SVCB 由 fake-ip 回答空结果：
/// 它们的 `ipv4hint` / `ipv6hint` 带着真实 IP，转发给上游的话应用可能直接连真实 IP，绕过假 IP。
const FAKE_QTYPES: [QtypeConfig; 4] = [
    QtypeConfig::A,
    QtypeConfig::Aaaa,
    QtypeConfig::Https,
    QtypeConfig::Svcb,
];

/// 是谁在问。分流表可以按它区分。
#[derive(Clone, Copy, Debug)]
pub enum Purpose<'a> {
    /// 客户端发来的 DNS 查询（hijack-dns，以后还有 DNS 入站）。
    Client,
    /// 路由规则需要 IP 才能判断。
    Route,
    /// 出站准备连接，需要 IP。带着是哪个出站在问。
    Dial(&'a str),
    /// 代理节点解析自己：节点 `server` 的域名、动态 ECH 的 HTTPS 记录，没写 `server-resolver` / `tls.ech.resolver` 时
    /// 按分流表选（docs/design/README.md 4.6）。带着是哪个节点。
    Node(&'a str),
}

impl Purpose<'_> {
    fn kind(&self) -> PurposeConfig {
        match self {
            Purpose::Client => PurposeConfig::Client,
            Purpose::Route => PurposeConfig::Route,
            Purpose::Dial(_) => PurposeConfig::Dial,
            Purpose::Node(_) => PurposeConfig::Node,
        }
    }
}

/// 一次解析请求：查哪个域名，以及分流表判断时要用的信息。
pub struct Query<'a> {
    /// 已经 normalize（[`Address`](crate::session::Address) 构造时做了）。
    pub domain: &'a str,
    /// 连接或查询从哪个入站进来。内核自己拨号（健康检查）时为 None，写了 `inbound` 条件的规则不命中。
    pub inbound: Option<&'a str>,
    pub purpose: Purpose<'a>,
    /// 记录类型。只有客户端的查询有（内核自己解析时 A、AAAA 一起查）。
    pub qtype: Option<u16>,
}

/// 分流表里的一条规则。
pub(super) struct Rule {
    pub(super) common: Common,
    /// `rule-set`：查询名在这些集合的域名部分里（docs/design/rule-set.md 4.2）。
    sets: Vec<Arc<RuleSet>>,
    purpose: Vec<PurposeConfig>,
    pub(super) outbound: Vec<String>,
    qtype: Vec<u16>,
    pub(super) server: Arc<Server>,
}

impl Rule {
    pub(super) fn new(
        config: &DnsRuleConfig,
        servers: &HashMap<String, Arc<Server>>,
        rule_sets: &RuleSets,
        ssids: &mut Ssids,
    ) -> anyhow::Result<Self> {
        let m = &config.matcher;
        let server = find(servers, &config.server)?;
        let sets = rule_sets.get(&m.rule_set).context("match.rule-set")?;
        // 选上游时还没有回答，只能看集合的域名部分；一个域名条目都没有的集合永远不会命中
        if let Some((i, set)) = sets.iter().enumerate().find(|(_, s)| !s.has_domain()) {
            bail!(
                "match.rule-set 第 {} 项：规则集 `{}` 只有网段，DNS 规则只看域名条目（选上游时还没有 IP）",
                i + 1,
                set.tag()
            );
        }
        if !m.ssid.is_empty()
            && !m.purpose.is_empty()
            && m.purpose.iter().all(|&p| p == PurposeConfig::Node)
        {
            bail!(
                "ssid 不能和 purpose: node 一起写：节点用哪台服务器在加载配置时就定下来了，不随 Wi-Fi 变"
            );
        }
        let client_only = m.purpose == [PurposeConfig::Client];
        if !m.qtype.is_empty() && !client_only {
            bail!("写了 qtype 就要写 purpose: client（只有客户端的查询带着记录类型）");
        }
        if server.fake().is_some() {
            // fake 只回答客户端的查询：路由、拨号拿到假 IP 就全乱了（docs/design/README.md 4.1）
            if !client_only {
                bail!("指向 fake-ip 的规则要写 purpose: client");
            }
            if m.qtype.is_empty() || m.qtype.iter().any(|t| !FAKE_QTYPES.contains(t)) {
                bail!("指向 fake-ip 的规则要写 qtype，只能是 A、AAAA、HTTPS、SVCB");
            }
        }
        Ok(Rule {
            common: Common::new(&m.inbound, ssids.add(&m.ssid)?, m.domains())?,
            sets,
            purpose: m.purpose.clone(),
            outbound: m.outbound.clone(),
            qtype: m.qtype.iter().map(|t| t.code()).collect(),
            server,
        })
    }

    pub(super) fn matches(&self, query: &Query, ssid: Ssid) -> bool {
        // 节点用哪台服务器在加载配置时就定下来，还要按它检查拨号依赖：不能随 Wi-Fi 变
        if self.common.has_ssid() && matches!(query.purpose, Purpose::Node(_)) {
            return false;
        }
        // 只有拨号、节点解析自己时才有"哪个出站在问"
        let outbound = match query.purpose {
            Purpose::Dial(outbound) | Purpose::Node(outbound) => Some(outbound),
            _ => None,
        };
        // 便宜的先判，规则集（可能是大名单）最后
        self.common.matches(query.inbound, ssid, Some(query.domain))
            && any_of(&self.purpose, |&p| p == query.purpose.kind())
            && any_of(&self.qtype, |&t| Some(t) == query.qtype)
            && (self.outbound.is_empty()
                || outbound.is_some_and(|o| self.outbound.iter().any(|t| t == o)))
            && (self.sets.is_empty() || self.sets.iter().any(|s| s.matches_domain(query.domain)))
    }
}

/// 有 fake-ip 时，HTTPS 和 SVCB 查询要和 A / AAAA 一起交给它，否则里面的真实 IP 提示会绕过假 IP。
/// 只看有没有指向 fake-ip 的规则覆盖它们（启发式：不管规则的其他条件）。
pub(super) fn warn_hints(rules: &[Rule]) {
    for (name, code) in [("HTTPS", 65), ("SVCB", 64)] {
        if !rules
            .iter()
            .any(|r| r.server.fake().is_some() && r.qtype.contains(&code))
        {
            tracing::warn!(
                "指向 fake-ip 的规则都没有包含 {name}：这类查询会转发给上游，应答里的真实 IP 提示可能让应用绕过假 IP"
            );
        }
    }
}
