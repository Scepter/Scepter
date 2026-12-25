//! 路由规则：配置里的一条变成 [`Rule`]，引用换成对象。

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Context, bail};
use ipnet::IpNet;

use super::{Outbounds, check_inbound, lookup_outbound};
use crate::config::{ActionConfig, MatchConfig, RuleConfig, SniffConfig, tun_peer};
use crate::route::{Action, Rule};
use crate::ruleset::RuleSets;
use crate::session::{Address, Network};
use crate::ssid::Ssids;

/// TUN 的 `system-dns`：系统按设置把查询发给网卡的下一个地址，这些一定是 DNS 查询，
/// 所以在所有路由规则前面隐含一条 hijack-dns 规则。`address` 已经过 [`check_tun_address`] 检查。
pub(super) fn system_dns_rule(tag: &str, address: &[IpNet]) -> anyhow::Result<Rule> {
    let ip_cidr = address
        .iter()
        .map(|net| IpNet::from(tun_peer(net).expect("检查过")))
        .collect();
    let matcher = MatchConfig {
        inbound: vec![tag.to_string()],
        port: vec![53],
        ip_cidr,
        ..Default::default()
    };
    Rule::new(
        &matcher,
        Default::default(),
        &mut Ssids::default(),
        None,
        Some(Action::HijackDns),
        "system-dns".into(),
    )
}

pub(super) fn build_rule(
    c: &RuleConfig,
    number: usize,
    outbounds: &Outbounds,
    inbounds: &HashSet<&str>,
    rule_sets: &RuleSets,
    ssids: &mut Ssids,
) -> anyhow::Result<Rule> {
    for tag in &c.matcher.inbound {
        check_inbound(inbounds, tag)?;
    }
    let sets = rule_sets
        .refs(&c.matcher.rule_set)
        .context("match.rule-set")?;
    let target = |dst: &str| Address::parse(dst).context("override");
    let (override_dst, action, sniff) = match &c.action {
        ActionConfig::Route {
            outbound: tag,
            override_dst,
        } => (
            override_dst.as_deref().map(target).transpose()?,
            Some(Action::Forward(lookup_outbound(outbounds, tag)?)),
            None,
        ),
        ActionConfig::Override { target: dst } => (Some(target(dst)?), None, None),
        ActionConfig::Sniff(s) => (None, None, Some(sniff_rule(s, &c.matcher.network)?)),
        ActionConfig::HijackDns {} => (None, Some(Action::HijackDns), None),
        ActionConfig::Reject { method } => (None, Some(Action::Reject(*method)), None),
    };
    // 只写了 icmp 的规则配上这些就永远不会命中（ICMP 跳过它们，docs/design/icmp.md 第 2 节），多半是写错了
    let network = &c.matcher.network;
    if !network.is_empty() && network.iter().all(|&n| n == Network::Icmp) {
        if !c.matcher.port.is_empty() {
            bail!("network: icmp 不能和 port 一起写：ICMP 没有端口");
        }
        if override_dst.is_some() {
            bail!("network: icmp 不能和 override 一起写：改写的是 host:port，ICMP 没有端口");
        }
        if matches!(action, Some(Action::HijackDns)) {
            bail!("network: icmp 不能和 hijack-dns 一起写");
        }
    }
    let label = crate::route::label(number, &c.matcher);
    Rule::new(&c.matcher, sets, ssids, override_dst, action, label).map(|r| r.with_sniff(sniff))
}

/// 规则的 `sniff`。协议和规则的 `network` 一个都对不上的（比如 `network: udp` 配 `tls`），这条规则永远不起作用，多半是写错了。
fn sniff_rule(c: &SniffConfig, network: &[Network]) -> anyhow::Result<Arc<crate::sniff::Rule>> {
    let protocols: crate::sniff::Protocols = c.protocol.iter().copied().collect();
    let networks = if network.is_empty() {
        &[Network::Tcp, Network::Udp][..]
    } else {
        network
    };
    if networks.iter().all(|&n| protocols.on(n).is_empty()) {
        bail!("sniff 的 protocol 和规则的 network 对不上：tls、http 只对 tcp，quic 只对 udp");
    }
    let timeout = c.timeout.unwrap_or(crate::sniff::DEFAULT_TIMEOUT);
    if timeout.is_zero() || timeout > crate::sniff::MAX_TIMEOUT {
        bail!("sniff.timeout 要大于 0、不超过 2s");
    }
    let skip = crate::domain::DomainMatcher::new(crate::domain::DomainFields {
        domain: &c.skip_domain,
        keyword: &[],
        wildcard: &[],
        regex: &[],
    })
    .context("sniff.skip-domain")?;
    Ok(Arc::new(crate::sniff::Rule {
        protocols,
        timeout,
        skip,
    }))
}
