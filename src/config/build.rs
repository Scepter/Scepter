//! 把配置组装成运行时对象：解析 tag 引用、检查交叉引用，得到一个 [`Tunnel`]。
//!
//! 引用全部在这里变成对象（比如路由规则直接拿着出站的 `Arc`），运行时不再按字符串查找。
//! 启动和以后的热更新都走这一条路径：先在旁边把新的对象图建好，成功了才替换。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, bail};

use super::{ActionConfig, Config, InboundConfig, RuleConfig};
use crate::dns::Dns;
use crate::outbound::Outbound;
use crate::route::{Action, Router, Rule};
use crate::tunnel::Tunnel;

pub fn build(config: &Config) -> anyhow::Result<Tunnel> {
    let mut inbounds = HashSet::new();
    for c in &config.inbounds {
        let InboundConfig::Socks { tag, .. } = c;
        if !inbounds.insert(tag.as_str()) {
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
    for (i, c) in config.route.rules.iter().enumerate() {
        let rule = build_rule(c, &outbound, &check_inbound)
            .with_context(|| format!("第 {} 条路由规则", i + 1))?;
        rules.push(rule);
    }
    let final_outbound = outbound(&config.route.final_outbound).context("route.final")?;
    let router = Router::new(rules, final_outbound);

    Ok(Tunnel::new(router, dns))
}

fn build_rule(
    c: &RuleConfig,
    outbound: &impl Fn(&str) -> anyhow::Result<Arc<Outbound>>,
    check_inbound: &impl Fn(&str) -> anyhow::Result<()>,
) -> anyhow::Result<Rule> {
    for tag in &c.matcher.inbound {
        check_inbound(tag)?;
    }
    let action = match (&c.outbound, c.action) {
        (Some(tag), None) => Action::Forward(outbound(tag)?),
        (None, Some(ActionConfig::HijackDns)) => Action::HijackDns,
        (Some(_), Some(_)) => bail!("outbound 和 action 只能写一个"),
        (None, None) => bail!("要写 outbound 或 action"),
    };
    Ok(Rule::new(&c.matcher, action))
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
        // 引用不存在的入站
        assert!(
            build_yaml("{ rules: [{ match: { inbound: x }, outbound: direct }], final: direct }")
                .is_err()
        );
    }
}
