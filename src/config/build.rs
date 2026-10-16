//! 把配置组装成运行时对象：解析 tag 引用、检查交叉引用，得到一个 [`Tunnel`]。
//!
//! 引用全部在这里变成对象（比如路由规则直接拿着出站的 `Arc`），运行时不再按字符串查找。
//! 启动和以后的热更新都走这一条路径：先在旁边把新的对象图建好，成功了才替换。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, bail};
use ipnet::IpNet;

use super::{ActionConfig, Config, InboundConfig, MatchConfig, RuleConfig};
use crate::dns::Dns;
use crate::inbound::tun;
use crate::outbound::Outbound;
use crate::route::{Action, Router, Rule};
use crate::session::Address;
use crate::tunnel::Tunnel;

pub fn build(config: &Config) -> anyhow::Result<Tunnel> {
    let mut inbounds = HashSet::new();
    for c in &config.inbounds {
        let tag = c.tag();
        if !inbounds.insert(tag) {
            bail!("入站 tag `{tag}` 重复");
        }
    }
    let check_inbound = |tag: &str| {
        if !inbounds.contains(tag) {
            bail!("规则引用了不存在的入站 `{tag}`");
        }
        Ok(())
    };

    let dns = Dns::new(&config.dns)?;

    let mut outbounds = HashMap::new();
    for c in &config.outbounds {
        let outbound = Arc::new(Outbound::new(c, &dns)?);
        if let Some(old) = outbounds.insert(outbound.tag.clone(), outbound) {
            bail!("出站 tag `{}` 重复", old.tag);
        }
    }
    let outbound = |tag: &str| {
        outbounds
            .get(tag)
            .cloned()
            .with_context(|| format!("出站 `{tag}` 不存在"))
    };

    // DNS 分流表里的出站、入站只是用来比较的名字，但写错了同样要报出来
    for tag in dns.outbound_tags() {
        outbound(tag).context("DNS 规则引用了不存在的出站")?;
    }
    for tag in dns.inbound_tags() {
        check_inbound(tag)?;
    }

    let mut rules = Vec::new();
    for c in &config.inbounds {
        if let InboundConfig::Tun {
            tag,
            address,
            system_dns,
        } = c
        {
            tun::check_address(address).with_context(|| format!("入站 {tag}"))?;
            if *system_dns {
                rules.push(system_dns_rule(tag, address)?);
            }
        }
    }
    for (i, c) in config.route.rules.iter().enumerate() {
        let rule = build_rule(c, &outbound, &check_inbound)
            .with_context(|| format!("第 {} 条路由规则", i + 1))?;
        rules.push(rule);
    }
    let final_outbound = outbound(&config.route.final_outbound).context("route.final")?;
    let router = Router::new(rules, final_outbound);

    Ok(Tunnel::new(router, dns))
}

/// TUN 的 `system-dns`：系统按设置把查询发给网卡的下一个地址，这些一定是 DNS 查询，
/// 所以在所有路由规则前面隐含一条 hijack-dns 规则。
fn system_dns_rule(tag: &str, address: &[IpNet]) -> anyhow::Result<Rule> {
    let mut ip_cidr = Vec::new();
    for net in address {
        let ip = tun::dns_address(net).with_context(|| {
            format!("入站 {tag}：网段 {net} 里没有网卡地址的下一个地址，放不下 system-dns")
        })?;
        ip_cidr.push(IpNet::from(ip));
    }
    let matcher = MatchConfig {
        inbound: vec![tag.to_string()],
        port: vec![53],
        ip_cidr,
        ..Default::default()
    };
    Ok(Rule::new(&matcher, None, Some(Action::HijackDns)))
}

fn build_rule(
    c: &RuleConfig,
    outbound: &impl Fn(&str) -> anyhow::Result<Arc<Outbound>>,
    check_inbound: &impl Fn(&str) -> anyhow::Result<()>,
) -> anyhow::Result<Rule> {
    for tag in &c.matcher.inbound {
        check_inbound(tag)?;
    }
    let override_dst = match &c.override_dst {
        Some(dst) => Some(Address::parse(dst).context("override")?),
        None => None,
    };
    let action = match (&c.outbound, c.action) {
        (Some(tag), None) => Some(Action::Forward(outbound(tag)?)),
        // 改写对劫持没有意义；想先改写再劫持，拆成两条
        (None, Some(_)) if override_dst.is_some() => bail!("override 不能和 action 一起写"),
        (None, Some(ActionConfig::HijackDns)) => Some(Action::HijackDns),
        (Some(_), Some(_)) => bail!("outbound 和 action 只能写一个"),
        (None, None) if override_dst.is_none() => {
            bail!("规则什么都没做：要写 outbound、action 或 override")
        }
        // 只修改连接，继续往下匹配
        (None, None) => None,
    };
    Ok(Rule::new(&c.matcher, override_dst, action))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_yaml(route: &str) -> anyhow::Result<Tunnel> {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:1080' }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {route}"
        );
        build(&Config::parse(&text)?)
    }

    #[test]
    fn references() {
        assert!(build_yaml("{ final: direct }").is_ok());
        assert!(build_yaml("{ final: proxy }").is_err());
        assert!(
            build_yaml("{ rules: [{ match: { port: 53 }, action: hijack-dns }], final: direct }")
                .is_ok()
        );
        // outbound 和 action 必须正好写一个
        assert!(build_yaml("{ rules: [{ match: { port: 53 } }], final: direct }").is_err());
        assert!(
            build_yaml(
                "{ rules: [{ match: { port: 53 }, outbound: direct, action: hijack-dns }], final: direct }"
            )
            .is_err()
        );
        // override 可以单独写（改写后继续匹配），也可以跟 outbound 写在一起，但不能跟 action
        assert!(
            build_yaml(
                "{ rules: [{ match: { port: 80 }, override: '10.0.0.5:80' }], final: direct }"
            )
            .is_ok()
        );
        assert!(
            build_yaml(
                "{ rules: [{ match: { port: 80 }, outbound: direct, override: '10.0.0.5:80' }], final: direct }"
            )
            .is_ok()
        );
        assert!(
            build_yaml(
                "{ rules: [{ match: { port: 53 }, action: hijack-dns, override: '10.0.0.5:53' }], final: direct }"
            )
            .is_err()
        );
        assert!(
            build_yaml(
                "{ rules: [{ match: { port: 80 }, outbound: direct, override: x }], final: direct }"
            )
            .is_err()
        );
        // 引用不存在的入站
        assert!(
            build_yaml("{ rules: [{ match: { inbound: x }, outbound: direct }], final: direct }")
                .is_err()
        );
    }
}
