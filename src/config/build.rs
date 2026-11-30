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

use super::plan;
use super::{
    ActionConfig, Config, InboundConfig, LimitsConfig, MatchConfig, OutboundConfig, RuleConfig,
    TunConfig, tun_peer,
};
use crate::control::Selections;
use crate::dial::{self, Dialer};
use crate::dns::Dns;
use crate::health::{Checker, Condition};
use crate::outbound::{Group, GroupSpec, Node, Outbound};
use crate::route::{Action, Router, Rule};
use crate::session::Address;
use crate::tunnel::Tunnel;

/// `dialer` 是内核建向外 socket 的地方，交给 DNS 和出站。
#[cfg_attr(not(desktop), allow(dead_code))]
pub fn build(config: &Config, dialer: &Dialer) -> anyhow::Result<Tunnel> {
    build_with(config, dialer, &Selections::new(), false)
}

/// 托管模式（见 `Instance::start_hosted`）：网卡、路由、DNS 都由 App 设置。
/// 要正好一个 TUN 入站，而且不能开 `auto-route`（`strict-route`、`route-exclude` 要和它一起用）。
/// `selections` 是启动时恢复的分组选择，见 [`Selections`]。
pub fn build_hosted(
    config: &Config,
    dialer: &Dialer,
    selections: &Selections,
) -> anyhow::Result<Tunnel> {
    build_with(config, dialer, selections, true)
}

fn build_with(
    config: &Config,
    dialer: &Dialer,
    selections: &Selections,
    hosted: bool,
) -> anyhow::Result<Tunnel> {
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

    let checker = Arc::new(Checker::default());
    let (outbounds, groups) =
        build_outbounds(&config.outbounds, &dns, dialer, selections, &checker)?;
    let outbound = |tag: &str| {
        outbounds
            .get(tag)
            .cloned()
            .with_context(|| format!("出站 `{tag}` 不存在"))
    };

    // DNS 分流表里的出站、入站只是用来比较的名字，但写错了同样要报出来。
    // 出站条件比较的是实际拨号的节点，写分组永远不会命中（docs/design/groups.md 第 5 节）
    for tag in dns.outbound_tags() {
        match outbound(tag).context("DNS 规则引用了不存在的出站")? {
            Outbound::Node(_) => {}
            Outbound::Group(_) => {
                bail!("DNS 规则的 outbound 要写实际拨号的节点，`{tag}` 是分组")
            }
        }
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
    check_fake_ip(&dns.fake_nets(), &tuns, hosted)?;
    for (i, c) in config.route.rules.iter().enumerate() {
        let rule = build_rule(c, &outbound, &check_inbound)
            .with_context(|| format!("第 {} 条路由规则", i + 1))?;
        rules.push(rule);
    }
    let final_outbound = outbound(&config.route.final_outbound).context("route.final")?;
    let router = Router::new(rules, final_outbound);

    Ok(Tunnel::new(router, dns, groups, checker, &config.limits))
}

/// 所有出站（按 tag），和其中的分组（依赖顺序）。
type Outbounds = (HashMap<String, Outbound>, Vec<Arc<Group>>);

/// 建出所有出站。分组的成员、顺序、初始选择和参数都来自 [`plan`]（和 App 的离线预览共用），
/// 这里只把成员 tag 换成对象。返回的分组列表是依赖顺序（内层在前）。
fn build_outbounds(
    configs: &[OutboundConfig],
    dns: &Dns,
    dialer: &Dialer,
    selections: &Selections,
    checker: &Arc<Checker>,
) -> anyhow::Result<Outbounds> {
    let planned = plan::plan(configs, selections)?;

    let mut built = HashMap::new();
    for c in configs.iter().filter(|c| c.members().is_none()) {
        let node = Node::new(c, dns, dialer)?;
        built.insert(c.tag().to_string(), Outbound::Node(Arc::new(node)));
    }
    // selector 手动测试用的默认测试条件，所有 selector 共用一份
    let manual = Arc::new(Condition::default_for_manual());
    let mut groups = Vec::with_capacity(planned.len());
    for (id, p) in planned.into_iter().enumerate() {
        let members = p
            .members
            .iter()
            .map(|&m| built.get(m).cloned().expect("内层的分组和节点都已经建好"))
            .collect();
        let group = Arc::new(Group::new(GroupSpec {
            tag: p.tag.to_string(),
            id,
            members,
            selected: p.selected,
            kind: p.kind,
            condition: p.condition.map_or_else(|| manual.clone(), Arc::new),
            interval: p.interval,
            checker: checker.clone(),
        }));
        built.insert(p.tag.to_string(), Outbound::Group(group.clone()));
        groups.push(group);
    }
    Ok((built, groups))
}

pub(super) fn check_limits(limits: &LimitsConfig) -> anyhow::Result<()> {
    let counts = [
        ("udp-mappings", limits.udp_mappings),
        ("udp-flows", limits.udp_flows),
        ("udp-buffer", limits.udp_buffer),
        ("dns-cache", limits.dns_cache),
        ("dns-inflight", limits.dns_inflight),
        ("tcp-connections", limits.tcp_connections),
        ("udp-channels", limits.udp_channels),
        ("probes", limits.probes),
        ("fake-ip", limits.fake_ip),
        ("reverse-mapping", limits.reverse_mapping),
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
    // fake-ip 的代数数组一开始就按槽数分配（每个 8 字节），太大的话启动时（包括 App 的预检）就要占很多内存
    if limits.fake_ip > 1 << 20 {
        bail!("limits.fake-ip 最多 1048576");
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
    if tun.mtu() < 1280 {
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

/// fake-ip 地址池和 TUN 的关系（docs/design/tun.md 第 5 节）：发往假 IP 的流量必须进网卡，
/// 地址池不能和网卡网段重叠（重叠的话系统把假 IP 当成本机地址）。
fn check_fake_ip(fake: &[IpNet], tuns: &[&TunConfig], hosted: bool) -> anyhow::Result<()> {
    let overlap = |a: &IpNet, b: &IpNet| a.contains(&b.network()) || b.contains(&a.network());
    for net in fake {
        for tun in tuns {
            if let Some(a) = tun.address.iter().find(|a| overlap(&a.trunc(), net)) {
                bail!(
                    "fake-ip 地址池 {net} 和入站 {} 的网卡网段 {a} 重叠",
                    tun.tag
                );
            }
            if let Some(e) = tun.route_exclude.iter().find(|e| overlap(e, net)) {
                bail!(
                    "入站 {} 的 route-exclude {e} 和 fake-ip 地址池 {net} 重叠：发往假 IP 的流量必须进网卡",
                    tun.tag
                );
            }
        }
        if net.addr().is_ipv6()
            && !tuns.is_empty()
            && !tuns
                .iter()
                .any(|t| t.address.iter().any(|a| a.addr().is_ipv6()))
        {
            tracing::warn!(
                "fake-ip 有 IPv6 地址池 {net}，但 TUN 网卡没有 IPv6 地址：拿到假 IPv6 的应用连不上，只能退回 IPv4"
            );
        }
    }
    // 托管模式下没开 auto-route 时，地址池会加进网卡的路由（Config::hosted_tun）
    if !fake.is_empty() && !hosted && !tuns.iter().any(|t| t.auto_route) {
        tracing::warn!(
            "配了 fake-ip，但没有 TUN 入站开 auto-route：发往假 IP 的流量要自己设置路由，才能进网卡"
        );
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
    outbound: &impl Fn(&str) -> anyhow::Result<Outbound>,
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
    use crate::config::plan::MAX_GROUP_DEPTH;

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

    fn build_groups(outbounds: &str, selections: &[(&str, &str)]) -> anyhow::Result<Tunnel> {
        let text = format!(
            "dns:
  servers: [{{ tag: d, address: 'udp://1.1.1.1' }}]
  rules: [{{ match: {{ outbound: direct }}, server: d }}]
  final: d
inbounds: [{{ tag: t, type: tun }}]
outbounds: {outbounds}
route: {{ final: direct }}"
        );
        let selections = selections
            .iter()
            .map(|(g, m)| (g.to_string(), m.to_string()))
            .collect();
        let config = Config::parse(&text)?;
        // 和 NE 启动时一样走托管模式（App 的预览对照的就是它）
        let built = build_hosted(&config, &Dialer::default(), &selections);
        // 离线预览和启动共用分组规则（docs/design/groups.md 第 8 节）：这些配置只有分组可能写错，
        // 两条路径要么都失败，要么得到相同的分组
        let preview = config.preview_groups(&selections);
        match (&built, &preview) {
            (Ok(tunnel), Ok(preview)) => assert_eq!(&snapshot(tunnel), preview),
            (Err(_), Err(_)) => {}
            _ => panic!(
                "预览和启动结果不同：{:?} / {:?}",
                built.as_ref().err(),
                preview.as_ref().err()
            ),
        }
        built
    }

    /// 运行中的分组投影成预览的样子。
    fn snapshot(tunnel: &Tunnel) -> Vec<crate::config::GroupPreview> {
        tunnel
            .groups()
            .iter()
            .map(|g| {
                let info = g.info();
                crate::config::GroupPreview {
                    tag: info.tag,
                    kind: info.kind,
                    members: info
                        .members
                        .into_iter()
                        .map(|m| crate::config::MemberPreview {
                            tag: m.tag,
                            kind: m.kind,
                        })
                        .collect(),
                    selected: (info.kind == "selector").then_some(info.selected),
                }
            })
            .collect()
    }

    /// 预览：selector 启动时的选择，嵌套时 selected 是直接成员；自动分组没有选择（启动时暂用第一个成员）；
    /// 读两次不推进 load-balance；规范等价、字节不同的两个 tag 是两个分组。和启动的一致由 `build_groups` 检查。
    #[test]
    fn preview_groups() {
        let outbounds = "[{ tag: proxy, type: selector, members: [auto, lb, a], default: a },
                          { tag: auto, type: url-test, members: [b, a] },
                          { tag: fb, type: fallback, members: [b, a] },
                          { tag: lb, type: load-balance, members: [b, a] },
                          { tag: \"\\u00e9\", type: selector, members: [a, b] },
                          { tag: \"e\\u0301\", type: selector, members: [a, b] },
                          { tag: a, type: direct }, { tag: b, type: direct }, { tag: direct, type: direct }]";
        let saved = [("proxy", "auto"), ("\u{e9}", "b")];
        let tunnel = build_groups(outbounds, &saved).unwrap();
        let preview = snapshot(&tunnel);
        let selected: Vec<_> = preview
            .iter()
            .map(|g| (g.tag.as_str(), g.kind, g.selected.as_deref()))
            .collect();
        assert_eq!(
            selected,
            [
                ("auto", "url-test", None),
                ("lb", "load-balance", None),
                ("proxy", "selector", Some("auto")),
                ("fb", "fallback", None),
                ("\u{e9}", "selector", Some("b")),
                ("e\u{301}", "selector", Some("a")),
            ]
        );
        // 启动时自动分组暂用第一个成员
        let first: Vec<_> = tunnel.groups().iter().map(|g| g.info().selected).collect();
        assert_eq!(first, ["b", "b", "auto", "b", "b", "a"]);
        let config = Config::parse(&format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
outbounds: {outbounds}
route: {{ final: direct }}"
        ))
        .unwrap();
        let saved: Selections = saved
            .iter()
            .map(|(g, m)| (g.to_string(), m.to_string()))
            .collect();
        let first = config.preview_groups(&saved).unwrap();
        assert_eq!(first, config.preview_groups(&saved).unwrap());
        // 成员带着配置里的 type：分组是种类，节点是协议
        let proxy = first.iter().find(|g| g.tag == "proxy").unwrap();
        let kinds: Vec<_> = proxy.members.iter().map(|m| m.kind).collect();
        assert_eq!(kinds, ["url-test", "load-balance", "direct"]);
        assert_eq!(first, preview);
        // 只检查分组：路由引用不存在的出站时预览照样成功，启动才报错
        let config = Config::parse(
            "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: nowhere }",
        )
        .unwrap();
        assert_eq!(config.preview_groups(&Selections::new()).unwrap(), []);
        assert!(build(&config, &Dialer::default()).is_err());
    }

    fn selected(tunnel: &Tunnel) -> Vec<(String, String)> {
        tunnel
            .groups()
            .iter()
            .map(|g| {
                let info = g.info();
                (info.tag, info.selected)
            })
            .collect()
    }

    fn error(result: anyhow::Result<Tunnel>) -> String {
        format!("{:#}", result.err().expect("应当报错"))
    }

    #[test]
    fn groups() {
        // 点名写在后面的分组；按依赖顺序排列，内层在前；没被路由引用的分组也在
        let tunnel = build_groups(
            "[{ tag: proxy, type: selector, members: [auto, direct] },
              { tag: auto, type: selector, members: [b, direct, b], default: direct },
              { tag: b, type: direct },
              { tag: direct, type: direct }]",
            &[],
        )
        .unwrap();
        assert_eq!(
            selected(&tunnel),
            [
                ("auto".into(), "direct".into()),
                ("proxy".into(), "auto".into())
            ]
        );
        // 重复的成员只留第一个
        let members: Vec<_> = tunnel.groups()[0]
            .info()
            .members
            .into_iter()
            .map(|m| m.tag)
            .collect();
        assert_eq!(members, ["b", "direct"]);

        // 成环，包括没选中的分支、指向自己
        let e = error(build_groups(
            "[{ tag: a, type: selector, members: [direct, b] },
              { tag: b, type: selector, members: [c] },
              { tag: c, type: selector, members: [a] },
              { tag: direct, type: direct }]",
            &[],
        ));
        assert!(e.contains("a → b → c → a"), "{e}");
        let e = error(build_groups(
            "[{ tag: a, type: selector, members: [a] }, { tag: direct, type: direct }]",
            &[],
        ));
        assert!(e.contains("a → a"), "{e}");

        for (outbounds, want) in [
            ("[{ tag: a, type: selector, members: [x] }]", "不存在"),
            ("[{ tag: a, type: selector, members: [] }]", "不能为空"),
            (
                "[{ tag: a, type: selector, members: [direct], default: b }, { tag: b, type: direct }]",
                "default",
            ),
            ("[{ tag: a/b, type: direct }]", "/"),
            ("[{ tag: \"a\\0b\", type: direct }]", "NUL"),
            (
                "[{ tag: a, type: direct }, { tag: a, type: selector, members: [a] }]",
                "重复",
            ),
        ] {
            let outbounds = format!("[{{ tag: direct, type: direct }}, {}", &outbounds[1..]);
            let e = error(build_groups(&outbounds, &[]));
            assert!(e.contains(want), "{outbounds}: {e}");
        }
    }

    /// 嵌套层数有上限，和书写顺序无关；很深的链也不会让构建耗尽栈。
    #[test]
    fn group_depth() {
        // g1 → g2 → … → gN → direct
        let chain = |n: usize, reversed: bool| {
            let mut items: Vec<String> = (1..=n)
                .map(|i| {
                    let next = if i == n {
                        "direct".to_string()
                    } else {
                        format!("g{}", i + 1)
                    };
                    format!("{{ tag: g{i}, type: selector, members: [{next}] }}")
                })
                .collect();
            if reversed {
                items.reverse();
            }
            items.push("{ tag: direct, type: direct }".into());
            format!("[{}]", items.join(", "))
        };
        for reversed in [false, true] {
            assert!(build_groups(&chain(MAX_GROUP_DEPTH, reversed), &[]).is_ok());
            let e = error(build_groups(&chain(MAX_GROUP_DEPTH + 1, reversed), &[]));
            assert!(e.contains("嵌套"), "{e}");
            // 平铺写的一长串前向引用：报错而不是栈溢出
            let e = error(build_groups(&chain(10_000, reversed), &[]));
            assert!(e.contains("嵌套"), "{e}");
        }
    }

    #[test]
    fn auto_groups() {
        let auto = |kind: &str, extra: &str| {
            build_groups(
                &format!(
                    "[{{ tag: g, type: {kind}, members: [direct]{extra} }}, {{ tag: direct, type: direct }}]"
                ),
                &[],
            )
        };
        for kind in ["url-test", "fallback", "load-balance"] {
            let tunnel = auto(kind, "").unwrap();
            assert_eq!(tunnel.groups()[0].info().kind, kind);
            auto(kind, ", url: 'http://[::1]:8080/x', expect: 200, interval: 30s, timeout: 500ms, idle: 1h").unwrap();
            auto(kind, ", url: 'https://cp.cloudflare.com/'").unwrap();
            for (extra, want) in [
                (", interval: 0s", "interval"),
                (", timeout: 0ms", "timeout"),
                (", interval: 1s, timeout: 2s", "timeout 不能超过 interval"),
                (", idle: 30d", "时长"),
                (", interval: 200h", "7 天"),
                (", url: 'ftp://cp.cloudflare.com/'", "https://"),
                (", expect: 101", "expect"),
                (", expect: 600", "expect"),
                (", default: direct", "default"),
            ] {
                let e = error(auto(kind, extra));
                assert!(e.contains(want), "{kind}{extra}: {e}");
            }
        }
        auto("url-test", ", tolerance: 0ms").unwrap();
        for kind in ["fallback", "load-balance"] {
            let e = error(auto(kind, ", tolerance: 50ms"));
            assert!(e.contains("tolerance"), "{e}");
        }

        // 自动分组不能经过 load-balance（直接或者隔着 selector），selector 可以
        let lb =
            "{ tag: lb, type: load-balance, members: [direct] }, { tag: direct, type: direct }";
        build_groups(
            &format!("[{{ tag: s, type: selector, members: [lb] }}, {lb}]"),
            &[],
        )
        .unwrap();
        for outer in ["url-test", "fallback", "load-balance"] {
            for via in ["lb", "s"] {
                let text = format!(
                    "[{{ tag: g, type: {outer}, members: [direct, {via}] }}, {{ tag: s, type: selector, members: [lb] }}, {lb}]"
                );
                let e = error(build_groups(&text, &[]));
                assert!(e.contains("load-balance"), "{outer} → {via}: {e}");
            }
        }
        // 自动分组不能手动切换
        let tunnel = auto("url-test", "").unwrap();
        assert!(tunnel.groups()[0].select("direct").is_err());
    }

    #[test]
    fn group_references() {
        let outbounds =
            "[{ tag: proxy, type: selector, members: [direct] }, { tag: direct, type: direct }]";
        // 路由可以写分组
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
outbounds: {outbounds}
route: {{ rules: [{{ match: {{ port: 80 }}, outbound: proxy }}], final: proxy }}"
        );
        build(&Config::parse(&text).unwrap(), &Dialer::default()).unwrap();
        // DNS 规则的 outbound 比较的是实际拨号的节点，写分组永远不会命中
        let text = format!(
            "dns:
  servers: [{{ tag: d, address: 'udp://1.1.1.1' }}]
  rules: [{{ match: {{ outbound: proxy }}, server: d }}]
  final: d
inbounds: []
outbounds: {outbounds}
route: {{ final: direct }}"
        );
        let e = error(build(&Config::parse(&text).unwrap(), &Dialer::default()));
        assert!(e.contains("实际拨号的节点"), "{e}");
    }

    #[test]
    fn restore_selections() {
        let outbounds = "[{ tag: proxy, type: selector, members: [a, b], default: b },
                          { tag: a, type: direct }, { tag: b, type: direct }, { tag: direct, type: direct }]";
        let pick = |selections: &[(&str, &str)]| {
            selected(&build_groups(outbounds, selections).unwrap())[0]
                .1
                .clone()
        };
        assert_eq!(pick(&[]), "b", "没保存过时用 default");
        assert_eq!(pick(&[("proxy", "a")]), "a");
        assert_eq!(pick(&[("proxy", "gone")]), "b", "成员不在了回到 default");
        assert_eq!(pick(&[("gone", "a")]), "b", "分组不在了忽略");
        // default 写错是配置错误，保存的选择有效也一样（预览也报错，见 build_groups）
        let bad = "[{ tag: proxy, type: selector, members: [a], default: x },
                    { tag: a, type: direct }, { tag: direct, type: direct }]";
        assert!(build_groups(bad, &[("proxy", "a")]).is_err());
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
        assert!(super::build_hosted(&config, &Dialer::default(), &Selections::new()).is_ok());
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
