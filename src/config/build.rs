//! 把配置组装成运行时对象：解析 tag 引用、检查交叉引用，得到一个 [`Tunnel`]。
//!
//! 引用全部在这里变成对象（比如路由规则直接拿着出站的 `Arc`），运行时不再按字符串查找。
//! 启动和以后的热更新都走这一条路径：先在旁边把新的对象图建好，成功了才替换。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use ipnet::IpNet;
use tokio::sync::Semaphore;

use super::{
    ActionConfig, Config, InboundConfig, LimitsConfig, MatchConfig, RuleConfig, TunConfig, tun_peer,
};
use crate::dial::{self, Dialer};
use crate::dns::Dns;
use crate::outbound::Outbound;
use crate::route::{Action, Router, Rule};
use crate::session::Address;
use crate::tunnel::Tunnel;

/// `dialer` 是内核建向外 socket 的地方，交给 DNS 和出站。
#[cfg_attr(not(desktop), allow(dead_code))]
pub fn build(config: &Config, dialer: &Dialer) -> anyhow::Result<Tunnel> {
    build_with(config, dialer, false)
}

/// 托管模式（见 `Instance::start_hosted`）：网卡、路由、DNS 都由 App 设置。
/// 要正好一个 TUN 入站，而且不能开 `auto-route`（`strict-route`、`route-exclude` 要和它一起用）。
pub fn build_hosted(config: &Config, dialer: &Dialer) -> anyhow::Result<Tunnel> {
    build_with(config, dialer, true)
}

fn build_with(config: &Config, dialer: &Dialer, hosted: bool) -> anyhow::Result<Tunnel> {
    check_limits(&config.limits)?;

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

    let dns = Dns::new(&config.dns, &config.limits, dialer)?;

    let mut outbounds = HashMap::new();
    for c in &config.outbounds {
        let outbound = Arc::new(Outbound::new(c, &dns, dialer)?);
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
    let tuns: Vec<_> = config
        .inbounds
        .iter()
        .filter_map(|c| match c {
            InboundConfig::Tun(tun) => Some(tun),
            _ => None,
        })
        .collect();
    if hosted && tuns.len() != 1 {
        bail!("托管模式下要正好一个 TUN 入站（网卡由 App 打开）");
    }
    for tun in &tuns {
        check_tun(tun, hosted).with_context(|| format!("入站 {}", tun.tag))?;
        if tun.system_dns {
            rules.push(system_dns_rule(&tun.tag, &tun.address));
        }
    }
    // 默认路由、系统 DNS 都只有一份，两块网卡抢着改只会互相覆盖
    if tuns.iter().filter(|t| t.auto_route).count() > 1 {
        bail!("最多一个 TUN 入站开 auto-route");
    }
    if tuns.iter().filter(|t| t.system_dns).count() > 1 {
        bail!("最多一个 TUN 入站开 system-dns");
    }
    for (i, c) in config.route.rules.iter().enumerate() {
        let rule = build_rule(c, &outbound, &check_inbound)
            .with_context(|| format!("第 {} 条路由规则", i + 1))?;
        rules.push(rule);
    }
    let final_outbound = outbound(&config.route.final_outbound).context("route.final")?;
    let router = Router::new(rules, final_outbound);

    Ok(Tunnel::new(router, dns, &config.limits))
}

fn check_limits(limits: &LimitsConfig) -> anyhow::Result<()> {
    let counts = [
        ("udp-mappings", limits.udp_mappings),
        ("udp-buffer", limits.udp_buffer),
        ("dns-cache", limits.dns_cache),
        ("dns-inflight", limits.dns_inflight),
        ("tcp-connections", limits.tcp_connections),
    ];
    for (name, n) in counts {
        if n == 0 {
            bail!("limits.{name} 不能是 0");
        }
        // 这些值大多用作信号量的名额数，超过它的上限会 panic
        if n > Semaphore::MAX_PERMITS {
            bail!("limits.{name} 太大");
        }
    }
    if limits.udp_timeout < Duration::from_secs(2 * 60) {
        bail!("limits.udp-timeout 不能少于 2m（RFC 4787 REQ-5）");
    }
    // 计时器按"现在 + 超时"算，太大会溢出 panic；再长的空闲也没有意义
    if limits.udp_timeout > Duration::from_secs(24 * 60 * 60) {
        bail!("limits.udp-timeout 不能超过 24h");
    }
    if limits.udp_buffer < dial::MAX_PACKET {
        bail!("limits.udp-buffer 至少要 64KiB，否则大的 UDP 包永远排不进去");
    }
    Ok(())
}

/// TUN 的 `system-dns`：系统按设置把查询发给网卡的下一个地址，这些一定是 DNS 查询，
/// 所以在所有路由规则前面隐含一条 hijack-dns 规则。`address` 已经过 [`check_tun_address`] 检查。
fn system_dns_rule(tag: &str, address: &[IpNet]) -> Rule {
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
    Rule::new(&matcher, None, Some(Action::HijackDns))
}

/// 检查 TUN 入站的设置。`hosted`：托管模式，路由、DNS 由 App 按内核给的设置（`Config::hosted_tun`）装进系统。
fn check_tun(tun: &TunConfig, hosted: bool) -> anyhow::Result<()> {
    check_tun_address(&tun.address)?;
    // 网卡接不住的流量不让走，NE 里要靠 includeAllNetworks 之类的开关，还没做
    if hosted && tun.strict_route {
        bail!("托管模式下还不支持 strict-route");
    }
    if !hosted && !cfg!(desktop) {
        bail!("这个系统上内核不能自己打开 TUN 网卡，要由 App 打开后交给内核");
    }
    // IPv6 要求链路至少 1280；IPv4 也用这个下限，分片重组按它估算分片数
    if tun.mtu < 1280 {
        bail!("mtu 至少要 1280");
    }
    if !tun.auto_route {
        if !tun.route_exclude.is_empty() {
            bail!("route-exclude 要和 auto-route 一起用");
        }
        if tun.strict_route {
            bail!("strict-route 要和 auto-route 一起用");
        }
    }
    // 托管模式下系统 DNS 由 App 设置（NEDNSSettings），内核只负责回答
    if !hosted && cfg!(target_os = "macos") && tun.system_dns {
        bail!("macOS 上还不支持 system-dns");
    }
    for net in &tun.route_exclude {
        if tun.address.iter().any(|a| net.contains(&a.addr())) {
            bail!("route-exclude 的 {net} 包含了网卡自己的地址");
        }
    }
    Ok(())
}

/// 检查 TUN 网卡地址：至少一个，IPv4、IPv6 各最多一个，是普通的单播地址，
/// 网段里要有网卡地址的下一个地址。
fn check_tun_address(address: &[IpNet]) -> anyhow::Result<()> {
    if address.is_empty() {
        bail!("address 不能为空");
    }
    for (i, net) in address.iter().enumerate() {
        if address[..i]
            .iter()
            .any(|n| n.addr().is_ipv4() == net.addr().is_ipv4())
        {
            bail!("address 里 IPv4、IPv6 各最多写一个");
        }
        let ip = net.addr();
        // 链路本地地址也不行：发往网卡下一个地址的包会被当成链路本地的包丢掉
        let link_local = match ip {
            IpAddr::V4(a) => a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local(),
        };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || link_local {
            bail!("网卡地址 {ip} 要是普通的单播地址");
        }
        if tun_peer(net).is_none() {
            bail!(
                "网段 {net} 里要有网卡地址的下一个地址（TCP 转发要用它，system-dns 也在这个地址上）"
            );
        }
    }
    Ok(())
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
        build(&Config::parse(&text)?, &Dialer::default())
    }

    /// 根目录的 config.yaml 是范本，配置结构改了它也要跟着改。
    #[test]
    fn sample() {
        let config = Config::parse(include_str!("../../config.yaml")).unwrap();
        build(&config, &Dialer::default()).unwrap();
    }

    #[test]
    fn references() {
        assert!(build_yaml("{ final: direct }").is_ok());
        assert!(build_yaml("{ final: proxy }").is_err());
        assert!(
            build_yaml("{ rules: [{ match: { port: 53 }, action: hijack-dns }], final: direct }")
                .is_ok()
        );
        // 什么都不做的规则；outbound 和 action 只能写一个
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

    #[test]
    fn limits() {
        let build_limits = |limits: &str| {
            build_yaml(&format!(
                "{{ final: direct }}
limits: {limits}"
            ))
        };
        assert!(build_limits("{ udp-timeout: 2m, udp-buffer: 64KiB }").is_ok());
        assert!(build_limits("{ udp-timeout: 119s }").is_err());
        assert!(build_limits("{ udp-timeout: 25h }").is_err());
        assert!(build_limits("{ udp-buffer: 32KiB }").is_err());
        assert!(build_limits("{ tcp-connections: 0 }").is_err());
    }

    /// 桌面以外的系统上，内核不能自己打开网卡（托管模式的检查见 config 的 `hosted_tun` 测试）。
    #[cfg(not(desktop))]
    #[test]
    fn tun_needs_host() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: [{ tag: t, type: tun }]
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";
        let config = Config::parse(text).unwrap();
        assert!(build(&config, &Dialer::default()).is_err());
        assert!(super::build_hosted(&config, &Dialer::default()).is_ok());
    }

    /// 桌面模式（内核自己打开网卡）。其他系统上桌面模式的 TUN 都会被拒绝。
    #[cfg(desktop)]
    #[test]
    fn tun_options() {
        let build_tuns = |tuns: &str| {
            let text = format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: {tuns}
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
            );
            build(&Config::parse(&text)?, &Dialer::default())
        };
        assert!(build_tuns("[{ tag: t, type: tun }]").is_ok());
        assert!(
            build_tuns(
                "[{ tag: t, type: tun, auto-route: true, strict-route: true, route-exclude: 10.0.0.0/8 }]"
            )
            .is_ok()
        );
        for bad in [
            "[{ tag: t, type: tun, strict-route: true }]",
            "[{ tag: t, type: tun, route-exclude: 10.0.0.0/8 }]",
            "[{ tag: t, type: tun, auto-route: true, route-exclude: 172.16.0.0/12 }]",
            "[{ tag: t, type: tun, address: 127.0.0.1/30 }]",
            "[{ tag: t, type: tun, mtu: 1000 }]",
            "[{ tag: a, type: tun, auto-route: true }, { tag: b, type: tun, auto-route: true, address: 172.19.0.5/30 }]",
            "[{ tag: a, type: tun, system-dns: true }, { tag: b, type: tun, system-dns: true, address: 172.19.0.5/30 }]",
        ] {
            assert!(build_tuns(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn tun_address() {
        let net = |s: &str| s.parse::<IpNet>().unwrap();
        assert!(check_tun_address(&[net("172.19.0.1/30"), net("fdfe::1/126")]).is_ok());
        assert!(check_tun_address(&[net("172.19.0.1/30"), net("10.0.0.1/24")]).is_err());
        assert!(check_tun_address(&[net("172.19.0.1/32")]).is_err());
        assert!(check_tun_address(&[]).is_err());
        assert!(check_tun_address(&[net("169.254.0.1/30")]).is_err());
        assert!(check_tun_address(&[net("fe80::1/126")]).is_err());
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert_eq!(tun_peer(&net("172.19.0.1/30")), ip("172.19.0.2"));
        assert_eq!(tun_peer(&net("fdfe::1/126")), ip("fdfe::2"));
        assert_eq!(tun_peer(&net("172.19.0.0/31")), ip("172.19.0.1"));
        // 下一个是广播地址，或者已经出了网段
        assert_eq!(tun_peer(&net("172.19.0.2/30")), None);
        assert_eq!(tun_peer(&net("172.19.0.1/32")), None);
    }
}
