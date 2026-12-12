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
    ActionConfig, Config, DirectConfig, InboundConfig, LimitsConfig, MatchConfig, NodeConfig,
    RuleConfig, SniffConfig, TunConfig, tun_peer,
};
use crate::control::Selections;
use crate::dial::{self, Budget, Dialer};
use crate::dns::Dns;
use crate::health::{Checker, Condition};
use crate::outbound::{Group, GroupSpec, Node, Outbound};
use crate::resource::{RemoteSet, Remotes};
use crate::route::{Action, Modes, Router, Rule};
use crate::ruleset::{Overrides, RuleSets, Sources};
use crate::session::Address;
use crate::session::Network;
use crate::tunnel::{Groups, Tunnel, UdpBuffer};

/// `dialer` 是内核建向外 socket 的地方，交给 DNS 和出站。
#[cfg_attr(not(desktop), allow(dead_code))]
pub fn build(config: &Config, dialer: &Dialer) -> anyhow::Result<Tunnel> {
    build_with(config, dialer, &Selections::new(), false, None)
}

/// 托管模式（见 `Instance::start_hosted`）：网卡、路由、DNS 都由 App 设置。
/// 要正好一个 TUN 入站，而且不能开 `auto-route`（`strict-route`、`route-exclude` 要和它一起用）。
/// `selections` 是启动时恢复的分组选择，见 [`Selections`]。
pub fn build_hosted(
    config: &Config,
    dialer: &Dialer,
    selections: &Selections,
) -> anyhow::Result<Tunnel> {
    build_with(config, dialer, selections, true, None)
}

/// 准备阶段的检查（docs/design/rule-set.md 7.4）：远程名单按 `overrides` 换成候选版本或待下载，其余照常，
/// 整份走一遍 `build`（预算、引用、环都查），不留下运行时对象。
pub(crate) fn check_with(
    config: &Config,
    dialer: &Dialer,
    selections: &Selections,
    hosted: bool,
    overrides: &Overrides,
) -> anyhow::Result<()> {
    build_with(config, dialer, selections, hosted, Some(overrides)).map(drop)
}

/// 准备阶段下载用的临时运行时对象：还没下载的远程名单待下载（永远不匹配），只用它的出站和 DNS 下载，不接流量。
pub(crate) fn build_for_prepare(
    config: &Config,
    dialer: &Dialer,
    selections: &Selections,
    hosted: bool,
    overrides: &Overrides,
) -> anyhow::Result<Tunnel> {
    build_with(config, dialer, selections, hosted, Some(overrides))
}

fn build_with(
    config: &Config,
    dialer: &Dialer,
    selections: &Selections,
    hosted: bool,
    overrides: Option<&Overrides>,
) -> anyhow::Result<Tunnel> {
    check_limits(&config.limits)?;

    let mut inbounds = HashSet::new();
    for c in &config.inbounds {
        let tag = c.tag();
        if !inbounds.insert(tag) {
            bail!("入站 tag `{tag}` 重复");
        }
    }
    // 端点也是入站来源（对端主动新建的 flow 以它的 tag 进来，docs/design/endpoint.md 第 4 节）
    for c in &config.endpoints {
        if !inbounds.insert(c.tag()) {
            bail!("端点 `{}` 和入站重名", c.tag());
        }
    }
    let check_inbound = |tag: &str| {
        if !inbounds.contains(tag) {
            bail!("规则引用了不存在的入站 `{tag}`");
        }
        Ok(())
    };

    // 规则集先加载：DNS 分流表和路由规则都引用它们（docs/design/rule-set.md）
    let rule_sets = RuleSets::load(
        &config.rule_sets,
        Sources {
            resource_dir: config.resource_dir.as_deref(),
            cache_dir: config.cache_dir.as_deref(),
            overrides,
        },
    )?;
    let dns = Arc::new(Dns::with_rule_sets(
        &config.dns,
        &config.limits,
        dialer,
        &rule_sets,
    )?);

    let checker = Arc::new(Checker::default());
    let buffer = UdpBuffer::new(&config.limits);
    let budget = buffer.budget();
    let (outbounds, groups) = build_outbounds(
        config,
        &dns,
        dialer,
        &config.limits,
        &budget,
        selections,
        &checker,
    )?;
    let endpoints: Vec<Arc<crate::outbound::WireGuard>> = outbounds
        .values()
        .filter_map(|o| match o {
            Outbound::Node(node) => node.wireguard().cloned(),
            Outbound::Group(_) => None,
        })
        .collect();
    let runtimes: Vec<Arc<dyn crate::outbound::Runtime>> = outbounds
        .values()
        .filter_map(|o| match o {
            Outbound::Node(node) => node.runtime(),
            Outbound::Group(_) => None,
        })
        .collect();
    let outbound = |tag: &str| {
        outbounds
            .get(tag)
            .cloned()
            .with_context(|| format!("出站 `{tag}` 不存在"))
    };
    // DNS 分流表里的出站、入站只是用来比较的名字，但写错了同样要报出来。
    // 出站条件比较的是实际拨号的节点，写分组永远不会命中（docs/design/groups.md 第 5 节）。
    // 要在检查环之前：没写 server-resolver 的节点按分流表选服务器，规则写错时先报规则，不报由它引出的环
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
    // 节点的 detour 引用的目标要存在（可以写在后面，可以是分组）
    let order: Vec<&str> = config.targets().map(|c| c.tag()).collect();
    for &tag in &order {
        if let Some(Outbound::Node(node)) = outbounds.get(tag)
            && let Some(detour) = node.detour()
        {
            outbound(detour).with_context(|| format!("{tag} 的 detour"))?;
        }
    }
    // DNS 服务器和节点的 detour 指向出站：出站建好以后再绑上，并检查 DNS 和出站之间的拨号依赖有没有环
    check_dial_cycles(&dns, &outbounds, &order)?;
    let mut detours = dns.bind(&outbounds)?;
    // 节点只弱引用 detour，被引用的出站由实例强持有（只被 detour 引用的节点也要活着）
    for o in outbounds.values() {
        if let Outbound::Node(node) = o
            && let Some(tag) = node.detour()
        {
            let target = outbound(tag)?;
            node.bind_detour(&target);
            if !detours.iter().any(|d| d.tag() == target.tag()) {
                detours.push(target);
            }
        }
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
            rules.push(system_dns_rule(&tun.tag, &tun.address)?);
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
        let rule = build_rule(c, i + 1, &outbound, &check_inbound, &rule_sets)
            .with_context(|| format!("第 {} 条路由规则", i + 1))?;
        rules.push(rule);
    }
    let final_outbound = outbound(&config.route.final_outbound).context("route.final")?;
    let targets = plan::mode_targets(config)?;
    let direct = match targets.direct {
        Some(tag) => outbound(tag)?,
        None => {
            let implicit = NodeConfig::Direct(DirectConfig {
                tag: plan::IMPLICIT_DIRECT.to_string(),
                resolve: Default::default(),
            });
            Outbound::Node(Arc::new(Node::new(
                &implicit,
                &dns,
                dialer,
                &config.limits,
                &budget,
            )?))
        }
    };
    // 远程名单的下载出站：detour，没写就是直连模式的目标（包括隐式的直连）
    let mut remote_sets = Vec::new();
    for c in &config.rule_sets {
        let Some(url) = c.url.as_deref() else {
            continue;
        };
        let via = match &c.detour {
            Some(tag) => outbound(tag).with_context(|| format!("规则集 {} 的 detour", c.tag))?,
            None => direct.clone(),
        };
        remote_sets.push(RemoteSet::new(c, url, via).with_context(|| format!("规则集 {}", c.tag))?);
    }
    let modes = Modes {
        initial: config.route.default_mode,
        global: outbound(targets.global)?,
        direct,
    };
    let router = Router::new(rules, final_outbound, modes);

    let mut tunnel = Tunnel::new(
        router,
        dns,
        detours,
        groups,
        checker,
        &config.limits,
        buffer,
    );
    if let (false, Some(dir), Some(lock)) = (
        remote_sets.is_empty(),
        &config.cache_dir,
        crate::resource::lock_path(config),
    ) {
        tunnel.set_remotes(Remotes {
            sets: remote_sets,
            cache_dir: dir.clone(),
            lock,
        });
    }
    // 端点的运行时（socket、会话、任务）随换网 reset、随停止回收，不管有没有被 ping 过
    for endpoint in endpoints {
        tunnel.register_endpoint(endpoint);
    }
    for runtime in runtimes {
        tunnel.register_outbound_runtime(runtime);
    }
    Ok(tunnel)
}

/// DNS 和出站之间的拨号依赖图里的一个顶点（tag 可以同名，所以分两种）。
#[derive(Clone, PartialEq, Eq, Hash)]
enum Vertex {
    Dns(String),
    Outbound(String),
}

impl std::fmt::Display for Vertex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Vertex::Dns(tag) => write!(f, "DNS `{tag}`"),
            Vertex::Outbound(tag) => write!(f, "`{tag}`"),
        }
    }
}

/// 按分流表选出的依赖边的名字开头（[`crate::outbound::server`]、trojan 的 ECH），环路报错据此给出修法。
const PICKED_ADDRESS: &str = "解析 ";
const PICKED_ECH: &str = "查 ";

/// DNS 拨号依赖最多经过几台 DNS 服务器（DNS → 节点 → DNS → ……）。每一层"经节点拨号、节点解析自己"都在同一个任务里
/// 一层层轮询下去，太深会撑爆线程的栈（docs/design/dns-detour.md 第 3 节）。
const MAX_DNS_DIAL_DEPTH: usize = 8;

/// 一条依赖链上最多经过几条节点的 detour（docs/design/layers.md 第 5 节）。理由同 [`MAX_DNS_DIAL_DEPTH`]。
const MAX_DETOUR_DEPTH: usize = 8;

/// 节点 -detour-> 出站 这种边的名字（DNS 服务器的 detour 边同名，按起点区分）。
const DETOUR_EDGE: &str = "detour";

/// 深度优先时栈里的一项。
struct Frame {
    vertex: Vertex,
    /// 从上一个顶点到它的边的名字。
    edge: String,
    /// 它的出边：（边的名字，终点）。
    out: Vec<(String, Vertex)>,
    /// 下一个要看的出边。
    next: usize,
}

/// 检查拨号依赖有没有环（docs/design/dns-detour.md 第 3 节、layers.md 第 5 节）：DNS 服务器 -detour-> 出站，
/// 分组 -成员-> 出站，节点 -detour-> 出站，节点 -server-resolver / tls.ech.resolver-> DNS 服务器。
/// 有环的话拨号时会绕回自己：经过 detour 发查询时节点要解析自己又绕回这台服务器，或者节点经过的 detour 又经过自己。
/// 出站之间的引用都检查过存在；DNS detour 的 tag 不存在由 [`Dns::bind`] 报。
///
/// 从写了 detour 的 DNS 服务器和所有出站（按书写顺序）出发：没被路由引用的节点、没选中的成员也要查。
/// 同时检查深度：一条依赖链上最多经过 [`MAX_DNS_DIAL_DEPTH`] 台 DNS 服务器、[`MAX_DETOUR_DEPTH`] 条节点的 detour。
fn check_dial_cycles(
    dns: &Dns,
    outbounds: &HashMap<String, Outbound>,
    order: &[&str],
) -> anyhow::Result<()> {
    let edges = |v: &Vertex| -> Vec<(String, Vertex)> {
        match v {
            Vertex::Dns(tag) => dns
                .detour_of(tag)
                .map(|d| ("detour".to_owned(), Vertex::Outbound(d.to_owned())))
                .into_iter()
                .collect(),
            Vertex::Outbound(tag) => match outbounds.get(tag) {
                Some(Outbound::Group(group)) => group
                    .members()
                    .iter()
                    .map(|m| ("成员".to_owned(), Vertex::Outbound(m.tag().to_owned())))
                    .collect(),
                Some(Outbound::Node(node)) => node
                    .detour()
                    .map(|d| (DETOUR_EDGE.to_owned(), Vertex::Outbound(d.to_owned())))
                    .into_iter()
                    .chain(
                        node.dns_deps()
                            .into_iter()
                            .map(|(field, tag)| (field, Vertex::Dns(tag))),
                    )
                    .collect(),
                None => Vec::new(),
            },
        }
    };
    // 在栈上（正在看）的是 false，看完的是 true
    let mut seen: HashMap<Vertex, bool> = HashMap::new();
    // 看完的顶点往下最多还要经过几台 DNS 服务器（含自己）、几条节点的 detour
    let mut depth: HashMap<Vertex, (usize, usize)> = HashMap::new();
    let starts = dns
        .detour_sources()
        .map(|tag| Vertex::Dns(tag.to_owned()))
        .chain(order.iter().map(|tag| Vertex::Outbound((*tag).to_owned())))
        .collect::<Vec<_>>();
    for start in starts {
        if seen.contains_key(&start) {
            continue;
        }
        seen.insert(start.clone(), false);
        // 用自己的栈，不递归：配置可能很长
        let mut stack = vec![Frame {
            out: edges(&start),
            vertex: start,
            edge: String::new(),
            next: 0,
        }];
        while let Some(top) = stack.last_mut() {
            let Some((edge, next)) = top.out.get(top.next).cloned() else {
                let done = stack.pop().expect("刚看过不为空");
                // 出边的终点都看完了
                let mut below = (0, 0);
                for (edge, v) in &done.out {
                    let (d, t) = depth[v];
                    let node_detour =
                        edge == DETOUR_EDGE && matches!(done.vertex, Vertex::Outbound(_));
                    below.0 = below.0.max(d);
                    below.1 = below.1.max(t + usize::from(node_detour));
                }
                let d = below.0 + usize::from(matches!(done.vertex, Vertex::Dns(_)));
                if d > MAX_DNS_DIAL_DEPTH {
                    bail!(
                        "DNS 拨号依赖太深：从 {} 开始要经过 {d} 台 DNS 服务器（最多 {MAX_DNS_DIAL_DEPTH}）",
                        done.vertex
                    );
                }
                if below.1 > MAX_DETOUR_DEPTH {
                    bail!(
                        "detour 太深：从 {} 开始要经过 {} 个节点的 detour（最多 {MAX_DETOUR_DEPTH}）",
                        done.vertex,
                        below.1
                    );
                }
                depth.insert(done.vertex.clone(), (d, below.1));
                seen.insert(done.vertex, true);
                continue;
            };
            top.next += 1;
            match seen.get(&next) {
                Some(true) => {}
                Some(false) => {
                    // 从环的起点开始打出路径
                    let at = stack
                        .iter()
                        .position(|f| f.vertex == next)
                        .expect("正在看的顶点在栈上");
                    let mut path = stack[at].vertex.to_string();
                    for f in &stack[at + 1..] {
                        path += &format!(" -{}-> {}", f.edge, f.vertex);
                    }
                    path += &format!(" -{edge}-> {next}");
                    let through_dns = stack[at..]
                        .iter()
                        .any(|f| matches!(f.vertex, Vertex::Dns(_)));
                    if !through_dns {
                        bail!("拨号依赖成环：{path}");
                    }
                    // 环上有按分流表选出的边（节点没写 server-resolver / tls.ech.resolver）时，告诉用户怎么改。
                    // 看边的名字，不看整段路径：tag 里可能有任何字
                    let labels: Vec<&str> = stack[at + 1..]
                        .iter()
                        .map(|f| f.edge.as_str())
                        .chain([edge.as_str()])
                        .collect();
                    let address = labels.iter().any(|l| l.starts_with(PICKED_ADDRESS));
                    let ech = labels.iter().any(|l| l.starts_with(PICKED_ECH));
                    let fields = match (address, ech) {
                        (true, true) => "server-resolver 或 tls.ech.resolver",
                        (true, false) => "server-resolver",
                        (false, true) => "tls.ech.resolver",
                        (false, false) => "",
                    };
                    let hint = if fields.is_empty() {
                        String::new()
                    } else {
                        format!(
                            "。节点没写 {fields} 时按分流表选 DNS 服务器（purpose: node）：可以加一条 purpose: node 的规则\
                             （放在选中它的那条前面），指向不经过这些节点的服务器，或者给节点写上 {fields}"
                        )
                    };
                    bail!("DNS 拨号依赖成环：{path}{hint}");
                }
                None => {
                    seen.insert(next.clone(), false);
                    stack.push(Frame {
                        out: edges(&next),
                        vertex: next,
                        edge,
                        next: 0,
                    });
                }
            }
        }
    }
    Ok(())
}

/// 所有出站（按 tag），和其中的分组。
type Outbounds = (HashMap<String, Outbound>, Groups);

/// 建出所有出站。分组的成员、顺序、初始选择和参数都来自 [`plan`]（和 App 的离线预览共用），
/// 这里只把成员 tag 换成对象。
fn build_outbounds(
    config: &Config,
    dns: &Arc<Dns>,
    dialer: &Dialer,
    limits: &crate::config::LimitsConfig,
    budget: &Budget,
    selections: &Selections,
    checker: &Arc<Checker>,
) -> anyhow::Result<Outbounds> {
    let plan = plan::plan(config, selections)?;

    let mut built = HashMap::new();
    for c in &config.outbounds {
        let node = Node::new(c, dns, dialer, limits, budget)?;
        built.insert(c.tag().to_string(), Outbound::Node(Arc::new(node)));
    }
    for c in &config.endpoints {
        let node = Node::endpoint(c, dns, dialer, budget)?;
        built.insert(c.tag().to_string(), Outbound::Node(Arc::new(node)));
    }
    // selector 手动测试用的默认测试条件，所有 selector 共用一份
    let manual = Arc::new(Condition::default_for_manual());
    let mut groups = Vec::with_capacity(plan.groups.len());
    for (id, p) in plan.groups.into_iter().enumerate() {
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
            ui: p.ui.cloned(),
        }));
        built.insert(p.tag.to_string(), Outbound::Group(group.clone()));
        groups.push(group);
    }
    let listing = plan.listing.iter().map(|&i| groups[i].clone()).collect();
    Ok((
        built,
        Groups {
            ordered: groups,
            listing,
        },
    ))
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
    // 单个流是它的四分之一，再小一个往返只能传几个包
    if limits.quic_window < 256 << 10 {
        bail!("limits.quic-window 至少要 256KiB");
    }
    // 下限是起步的大小；上限防止写错单位（每条连接两个方向各一个）
    if !(8 << 10..=1 << 20).contains(&limits.relay_buffer) {
        bail!("limits.relay-buffer 要在 8KiB 到 1MiB 之间");
    }
    Ok(())
}

/// TUN 的 `system-dns`：系统按设置把查询发给网卡的下一个地址，这些一定是 DNS 查询，
/// 所以在所有路由规则前面隐含一条 hijack-dns 规则。`address` 已经过 [`check_tun_address`] 检查。
fn system_dns_rule(tag: &str, address: &[IpNet]) -> anyhow::Result<Rule> {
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
        Vec::new(),
        None,
        Some(Action::HijackDns),
        "system-dns".into(),
    )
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
    number: usize,
    outbound: &impl Fn(&str) -> anyhow::Result<Outbound>,
    check_inbound: &impl Fn(&str) -> anyhow::Result<()>,
    rule_sets: &RuleSets,
) -> anyhow::Result<Rule> {
    for tag in &c.matcher.inbound {
        check_inbound(tag)?;
    }
    let sets = rule_sets
        .get(&c.matcher.rule_set)
        .context("match.rule-set")?;
    let target = |dst: &str| Address::parse(dst).context("override");
    let (override_dst, action, sniff) = match &c.action {
        ActionConfig::Route {
            outbound: tag,
            override_dst,
        } => (
            override_dst.as_deref().map(target).transpose()?,
            Some(Action::Forward(outbound(tag)?)),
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
    Rule::new(&c.matcher, sets, override_dst, action, label).map(|r| r.with_sniff(sniff))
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

    /// 出站模式的目标：默认值、检查，启动（build）和预览（preview_mode）结果一致。
    #[test]
    fn mode_targets() {
        let parse = |outbounds: &str, route: &str| {
            Config::parse(&format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
outbounds: {outbounds}
route: {route}"
            ))
        };
        let preview = |outbounds: &str, route: &str| {
            let config = parse(outbounds, route)?;
            let info = config.preview_mode(None)?;
            let built = build(&config, &Dialer::default())?.router().mode();
            assert_eq!(info, built, "预览和启动的结果一致");
            anyhow::Ok((info.mode.to_string(), info.global, info.direct))
        };
        let found = |m: &str, g: &str, d: &str| (m.to_string(), g.to_string(), d.to_string());
        let nodes = "[{ tag: s, type: socks, server: '127.0.0.1:1080' }, { tag: d1, type: direct }, { tag: d2, type: direct }]";
        // global 默认是 final，direct 默认是第一个 direct 节点
        assert_eq!(
            preview(nodes, "{ final: s }").unwrap(),
            found("rule", "s", "d1")
        );
        assert_eq!(
            preview(
                nodes,
                "{ final: s, default-mode: global, global: d1, direct: d2 }"
            )
            .unwrap(),
            found("global", "d1", "d2")
        );
        // 没有 direct 节点：内核自己建一个
        let socks = "[{ tag: s, type: socks, server: '127.0.0.1:1080' }]";
        assert_eq!(
            preview(socks, "{ final: s }").unwrap(),
            found("rule", "s", "/direct")
        );
        // 叫 direct 的不是 direct 节点：照样能启动，自己建的节点不和它重名
        let named = "[{ tag: direct, type: socks, server: '127.0.0.1:1080' }]";
        assert_eq!(
            preview(named, "{ final: direct }").unwrap(),
            found("rule", "direct", "/direct")
        );
        let errors = [
            (nodes, "{ final: s, global: x }", "route.global"),
            (nodes, "{ final: s, direct: s }", "不是 direct 节点"),
            (nodes, "{ final: s, direct: x }", "route.direct"),
            (
                nodes,
                "{ final: s, default-mode: Global }",
                "unknown variant",
            ),
            (
                "[{ tag: '/direct', type: socks, server: '127.0.0.1:1080' }]",
                "{ final: '/direct' }",
                "不能包含 `/`",
            ),
        ];
        // 预览自己就要报出来（App 只调预览），启动当然也通不过
        for (outbounds, route, want) in errors {
            let e = parse(outbounds, route).and_then(|c| c.preview_mode(None).map(drop));
            let e = format!("{:#}", e.unwrap_err());
            assert!(e.contains(want), "{route}: {e}");
            assert!(preview(outbounds, route).is_err(), "{route}");
        }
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
            build_yaml(
                "{ rules: [{ match: { port: 53 }, action: { type: hijack-dns } }], final: direct }"
            )
            .is_ok()
        );
        // 没有动作的规则
        assert!(build_yaml("{ rules: [{ match: { port: 53 } }], final: direct }").is_err());
        // override 可以单独一种动作（改写后继续匹配），也可以写在 route 里（改写后交出）
        let rule = |r: &str| build_yaml(&format!("{{ rules: [{r}], final: direct }}"));
        assert!(
            rule("{ match: { port: 80 }, action: { type: override, target: '10.0.0.5:80' } }")
                .is_ok()
        );
        assert!(
            rule("{ match: { port: 80 }, action: { type: route, outbound: direct, override: '10.0.0.5:80' } }")
                .is_ok()
        );
        // 每种动作只能写自己的字段
        assert!(
            rule("{ match: { port: 53 }, action: { type: hijack-dns, override: '10.0.0.5:53' } }")
                .is_err()
        );
        assert!(
            rule("{ match: { port: 80 }, action: { type: override, target: '10.0.0.5:80', outbound: direct } }")
                .is_err()
        );
        assert!(rule("{ match: { port: 80 }, action: { type: route } }").is_err());
        assert!(rule("{ match: { port: 80 }, action: { type: route, outbound: x } }").is_err());
        // 改写的目标要是 host:port
        assert!(
            rule("{ match: { port: 80 }, action: { type: route, outbound: direct, override: x } }")
                .is_err()
        );
        assert!(rule("{ match: { port: 80 }, action: { type: override, target: x } }").is_err());
        // 引用不存在的入站
        assert!(
            rule("{ match: { inbound: x }, action: { type: route, outbound: direct } }").is_err()
        );
    }

    /// 规则的动作：override 只改写目标、继续匹配；route 带 override 时改写和交出是一步，条件只按原目标判断一次，
    /// 后面的规则看不到改写后的目标。
    #[tokio::test]
    async fn rule_actions() {
        let tunnel = build_yaml(
            "{ rules: [
                { match: { port: 80 }, action: { type: override, target: 'b.test:81' } },
                { match: { port: 81 }, action: { type: route, outbound: direct, override: 'c.test:82' } },
                { match: { port: 82 }, action: { type: reject } }],
              final: direct }",
        )
        .unwrap();
        let route = async |dst: &str| {
            let addr = "127.0.0.1:1".parse().unwrap();
            let mut meta = crate::session::Metadata::new(
                "in".into(),
                Network::Tcp,
                addr,
                Address::parse(dst).unwrap(),
            );
            let (action, rule) = tunnel.router().route(&mut meta, tunnel.dns()).await;
            (action.to_string(), rule.to_string(), meta.dst.to_string())
        };
        let found = |a: &str, r: &str, d: &str| (a.to_string(), r.to_string(), d.to_string());
        assert_eq!(
            route("a.test:80").await,
            found("direct", "#2 port=81", "c.test:82"),
            "改写后继续匹配到第 2 条，第 2 条改写后直接交出"
        );
        assert_eq!(
            route("c.test:82").await,
            found("reject", "#3 port=82", "c.test:82")
        );
    }

    /// reject：方法只能写在 reject 动作里，没写是 default。
    #[test]
    fn reject_rules() {
        let rule = |r: &str| build_yaml(&format!("{{ rules: [{r}], final: direct }}"));
        assert!(rule("{ match: { port: 80 }, action: { type: reject } }").is_ok());
        assert!(rule("{ match: { port: 80 }, action: { type: reject, method: default } }").is_ok());
        assert!(rule("{ match: { port: 80 }, action: { type: reject, method: drop } }").is_ok());
        assert!(rule("{ match: { port: 80 }, action: { type: reject, method: reply } }").is_err());
        assert!(
            rule(
                "{ match: { port: 80 }, action: { type: reject, method: drop, outbound: direct } }"
            )
            .is_err()
        );
        assert!(
            rule("{ match: { port: 80 }, action: { type: reject, override: '10.0.0.5:80' } }")
                .is_err()
        );
        assert!(
            rule(
                "{ match: { port: 80 }, action: { type: route, outbound: direct, method: drop } }"
            )
            .is_err()
        );
        assert!(
            rule("{ match: { port: 53 }, action: { type: hijack-dns, method: drop } }").is_err()
        );
        // final 只能是出站
        assert!(build_yaml("{ final: reject }").is_err());
    }

    /// network 条件：只写 icmp 时不能配端口、改写、劫持（永远不会命中）；和 tcp、udp 一起写时可以。
    #[test]
    fn network_rules() {
        let rule = |r: &str| build_yaml(&format!("{{ rules: [{r}], final: direct }}"));
        let error = |r: &str| format!("{:#}", rule(r).err().expect("应该报错"));
        assert!(rule("{ match: { network: icmp }, action: { type: reject } }").is_ok());
        assert!(
            rule("{ match: { network: [tcp, udp, icmp] }, action: { type: route, outbound: direct } }")
                .is_ok()
        );
        assert!(
            rule("{ match: { network: quic }, action: { type: route, outbound: direct } }")
                .is_err()
        );
        assert!(
            error(
                "{ match: { network: icmp, port: 80 }, action: { type: route, outbound: direct } }"
            )
            .contains("port")
        );
        assert!(
            error("{ match: { network: icmp }, action: { type: hijack-dns } }")
                .contains("hijack-dns")
        );
        assert!(
            error("{ match: { network: icmp }, action: { type: route, outbound: direct, override: '10.0.0.5:80' } }")
                .contains("override")
        );
        assert!(
            error(
                "{ match: { network: icmp }, action: { type: override, target: '10.0.0.5:80' } }"
            )
            .contains("override")
        );
        assert!(
            rule("{ match: { network: [udp, icmp], port: 53 }, action: { type: hijack-dns } }")
                .is_ok()
        );
    }

    /// 域名字段写错时，报出是第几条路由规则、哪个字段的第几项。
    #[test]
    fn domain_rules() {
        let rule = |m: &str| {
            build_yaml(&format!(
                "{{ rules: [{{ match: {{ port: 1 }}, action: {{ type: route, outbound: direct }} }}, \
                 {{ match: {m}, action: {{ type: route, outbound: direct }} }}], final: direct }}"
            ))
        };
        assert!(rule("{ domain-keyword: a, domain-wildcard: '*.b', domain-regex: '^c$' }").is_ok());
        let error = |m: &str| format!("{:#}", rule(m).err().expect("应该报错"));
        let e = error("{ domain-regex: ['^a$', '('] }");
        assert!(
            e.contains("第 2 条路由规则") && e.contains("match.domain-regex 第 2 项"),
            "{e}"
        );
        let e = error("{ domain: '*.a.com' }");
        assert!(e.contains("domain-wildcard"), "{e}");
        assert!(rule("{ domain-keyword: '' }").is_err());
        assert!(rule("{ domain-glob: a }").is_err(), "不认识的字段");
    }

    /// 嗅探规则（docs/design/sniff.md 第 2 节）：动作里只能写嗅探的字段；协议要和 network 对得上；时限有上下限。
    #[test]
    fn sniff_rules() {
        let rule = |m: &str, sniff: &str| {
            build_yaml(&format!(
                "{{ rules: [{{ match: {m}, action: {{ type: sniff{sniff} }} }}], final: direct }}"
            ))
        };
        let error = |m: &str, sniff: &str| format!("{:#}", rule(m, sniff).err().expect("应该报错"));
        assert!(rule("{}", ", protocol: [tls, http, quic]").is_ok());
        assert!(
            rule(
                "{ network: tcp }",
                ", protocol: tls, timeout: 1s, skip-domain: +.a.test"
            )
            .is_ok()
        );
        assert!(error("{}", ", protocol: tls, outbound: direct").contains("unknown field"));
        assert!(error("{}", ", protocol: tls, method: drop").contains("unknown field"));
        assert!(error("{}", ", protocol: tls, target: 'a.test:1'").contains("unknown field"));
        assert!(error("{ network: udp }", ", protocol: [tls, http]").contains("对不上"));
        assert!(error("{}", ", protocol: tls, timeout: 3s").contains("timeout"));
        assert!(error("{}", ", protocol: tls, skip-domain: '*.a'").contains("skip-domain"));
        assert!(rule("{}", ", protocol: []").is_err(), "协议不能是空的");
        assert!(rule("{}", ", protocol: ssh").is_err(), "不认识的协议");
        assert!(rule("{}", "").is_err(), "协议必填");
    }

    /// `outbounds`、`groups` 是 YAML 列表。
    fn build_groups(
        outbounds: &str,
        groups: &str,
        selections: &[(&str, &str)],
    ) -> anyhow::Result<Tunnel> {
        let text = format!(
            "dns:
  servers: [{{ tag: d, address: 'udp://1.1.1.1' }}]
  rules: [{{ match: {{ outbound: direct }}, server: d }}]
  final: d
inbounds: [{{ tag: t, type: tun }}]
outbounds: {outbounds}
groups: {groups}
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

    /// 运行中的分组（`Control::groups` 列出的那份）投影成预览的样子。
    fn snapshot(tunnel: &Tunnel) -> Vec<crate::config::GroupPreview> {
        tunnel
            .listing()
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
                    ui: info.ui,
                }
            })
            .collect()
    }

    /// 预览：selector 启动时的选择，嵌套时 selected 是直接成员；自动分组没有选择（启动时暂用第一个成员）；
    /// 读两次不推进 load-balance；规范等价、字节不同的两个 tag 是两个分组。和启动的一致由 `build_groups` 检查。
    #[test]
    fn preview_groups() {
        let outbounds =
            "[{ tag: a, type: direct }, { tag: b, type: direct }, { tag: direct, type: direct }]";
        let groups = "[{ tag: proxy, type: selector, members: [auto, lb, a], default: a },
                       { tag: auto, type: url-test, members: [b, a] },
                       { tag: fb, type: fallback, members: [b, a] },
                       { tag: lb, type: load-balance, members: [b, a] },
                       { tag: \"\\u00e9\", type: selector, members: [a, b] },
                       { tag: \"e\\u0301\", type: selector, members: [a, b] }]";
        let saved = [("proxy", "auto"), ("\u{e9}", "b")];
        let tunnel = build_groups(outbounds, groups, &saved).unwrap();
        let preview = snapshot(&tunnel);
        let selected: Vec<_> = preview
            .iter()
            .map(|g| (g.tag.as_str(), g.kind, g.selected.as_deref()))
            .collect();
        assert_eq!(
            selected,
            // 按书写顺序，不是依赖顺序：proxy 点名了写在后面的 auto、lb，仍排在最前
            [
                ("proxy", "selector", Some("auto")),
                ("auto", "url-test", None),
                ("fb", "fallback", None),
                ("lb", "load-balance", None),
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
groups: {groups}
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

    /// 分组的 `ui` 原样进快照和预览（`build_groups` 对照两边）：写了才有，没写的字段是默认值。
    /// 隐藏的分组照样能当成员、被选中。节点不能写 `ui`，`ui` 只能是字段名写对的映射。
    #[test]
    fn group_ui() {
        let tunnel = build_groups(
            "[{ tag: a, type: direct }, { tag: b, type: direct }, { tag: direct, type: direct }]",
            "[{ tag: proxy, type: selector, members: [lb, a], default: lb, ui: {} },
              { tag: lb, type: load-balance, members: [a, b], ui: { hidden: true } },
              { tag: fb, type: fallback, members: [a] }]",
            &[],
        )
        .unwrap();
        let json: Vec<_> = tunnel
            .listing()
            .iter()
            .map(|g| {
                let info = serde_json::to_value(g.info()).unwrap();
                (info["tag"].clone(), info.get("ui").cloned())
            })
            .collect();
        assert_eq!(
            json,
            [
                ("proxy".into(), Some(serde_json::json!({ "hidden": false }))),
                ("lb".into(), Some(serde_json::json!({ "hidden": true }))),
                ("fb".into(), None),
            ]
        );
        assert_eq!(tunnel.listing()[0].info().selected, "lb");

        // 节点不能写 ui
        let e = error(build_groups(
            "[{ tag: direct, type: direct, ui: { hidden: true } }]",
            "[]",
            &[],
        ));
        assert!(e.contains("unknown field `ui`"), "{e}");
        let direct = "[{ tag: direct, type: direct }]";
        for (group, want) in [
            (
                "{ tag: p, type: selector, members: [direct], ui: { hiden: true } }",
                "unknown field `hiden`",
            ),
            (
                "{ tag: p, type: url-test, members: [direct], ui: { icon: x } }",
                "unknown field `icon`",
            ),
            // 按字段顺序写的序列、数字键都不能当成 hidden: true
            (
                "{ tag: p, type: selector, members: [direct], ui: [true] }",
                "要写成映射",
            ),
            (
                "{ tag: p, type: selector, members: [direct], ui: null }",
                "不能写成 null",
            ),
            (
                "{ tag: p, type: selector, members: [direct], ui: { 0: true } }",
                "invalid type",
            ),
            (
                "{ tag: p, type: selector, members: [direct], ui: { hidden: false, hidden: true } }",
                "duplicate",
            ),
        ] {
            let e = error(build_groups(direct, &format!("[{group}]"), &[]));
            assert!(e.contains(want), "{group}: {e}");
        }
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

    /// `servers`、`outbounds` 是 YAML 列表的内容。
    fn build_detour(servers: &str, outbounds: &str) -> anyhow::Result<Tunnel> {
        build_detour_groups(servers, outbounds, "")
    }

    /// 同 [`build_detour`]，`groups` 也是 YAML 列表的内容。
    fn build_detour_groups(servers: &str, outbounds: &str, groups: &str) -> anyhow::Result<Tunnel> {
        let text = format!(
            "dns: {{ servers: [{servers}], final: l }}
inbounds: []
outbounds: [{outbounds}]
groups: [{groups}]
route: {{ final: direct }}"
        );
        build(&Config::parse(&text)?, &Dialer::default())
    }

    const LOCAL: &str = "{ tag: l, address: 'udp://1.1.1.1' }";

    /// 没写 server-resolver 的节点按分流表选服务器（purpose=node），选出的依赖照样检查环，报错指出是哪条规则。
    #[test]
    fn resolver_from_rules() {
        let with_rules = |rules: &str| {
            let text = format!(
                "dns:
  servers:
    - {{ tag: local, address: 'udp://1.1.1.1' }}
    - {{ tag: remote, address: 'https://8.8.8.8/dns-query', detour: proxy }}
  rules: [{rules}]
  final: remote
inbounds: []
outbounds:
  - {{ tag: direct, type: direct }}
  - {{ tag: ip, type: socks, server: '1.2.3.4:1080' }}
  - {{ tag: hk, type: socks, server: 'hk.example:1080' }}
groups: [{{ tag: proxy, type: selector, members: [ip, hk] }}]
route: {{ final: direct }}"
            );
            build(&Config::parse(&text)?, &Dialer::default())
        };
        // 常见写法：final 走代理，节点没写 server-resolver。没选中的 hk 也会绕回 remote
        let e = error(with_rules(""));
        assert!(
            e.contains(
                "DNS `remote` -detour-> `proxy` -成员-> `hk` -解析 hk.example（dns.final）-> DNS `remote`"
            ),
            "{e}"
        );
        // 节点统一问 local
        with_rules("{ match: { purpose: node }, server: local }").unwrap();
        // 按出站点名也行；purpose: dial 的规则接不住节点解析
        with_rules("{ match: { outbound: hk }, server: local }").unwrap();
        let e = error(with_rules("{ match: { purpose: dial }, server: local }"));
        assert!(e.contains("（dns.final）"), "{e}");
        let e = error(with_rules(
            "{ match: { purpose: dial }, server: local }, { match: { domain: hk.example }, server: remote }",
        ));
        assert!(
            e.contains("-解析 hk.example（dns.rules 第 2 条）-> DNS `remote`"),
            "{e}"
        );
        assert!(e.contains("加一条 purpose: node 的规则"), "{e}");
        // 节点地址是 IP，只有按分流表选出的 ECH 服务器绕回来
        let text = "dns:
  servers: [{ tag: r, address: 'udp://8.8.8.8', detour: t }]
  final: r
inbounds: []
outbounds:
  - { tag: direct, type: direct }
  - { tag: t, type: trojan, server: '1.2.3.4:443', password: p, tls: { enabled: true, server-name: t.test, ech: { enabled: true } } }
route: { final: direct }";
        let e = error(build(&Config::parse(text).unwrap(), &Dialer::default()));
        assert!(
            e.contains("DNS `r` -detour-> `t` -查 t.test 的 ECH（dns.final）-> DNS `r`"),
            "{e}"
        );
        assert!(e.contains("给节点写上 tls.ech.resolver"), "{e}");
        // 显式 server-resolver 成环：不给加规则的提示，节点名里有什么字也一样
        let e = error(build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: '（dns.final）' }}"),
            "{ tag: direct, type: direct }, \
             { tag: '（dns.final）', type: socks, server: 'x.test:1080', server-resolver: r }",
        ));
        assert!(e.contains("-server-resolver-> DNS `r`"), "{e}");
        assert!(!e.contains("purpose: node"), "{e}");
        // 节点的域名不能编码成查询：加载时就报
        for resolve in ["", ", server-resolver: l"] {
            let text = format!(
                "dns: {{ servers: [{{ tag: l, address: 'udp://1.1.1.1' }}], final: l }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}, {{ tag: a, type: socks, server: 'bad..example:1080'{resolve} }}]
route: {{ final: direct }}"
            );
            let e = error(build(&Config::parse(&text).unwrap(), &Dialer::default()));
            assert!(e.contains("bad..example"), "{resolve}: {e}");
        }
        // 规则的 outbound 写成分组：先报这个，不报由它引出的环
        let e = error(with_rules("{ match: { outbound: proxy }, server: local }"));
        assert!(e.contains("`proxy` 是分组"), "{e}");
    }

    /// DNS 拨号依赖成环时报出整条路径（docs/design/dns-detour.md 第 3 节）。
    #[test]
    fn detour_cycles() {
        let direct = "{ tag: direct, type: direct }";
        // DNS -detour-> 节点 -server-resolver-> 同一台 DNS
        let e = error(build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: a }}"),
            &format!(
                "{direct}, {{ tag: a, type: socks, server: 'x.test:1080', server-resolver: r }}"
            ),
        ));
        assert!(
            e.contains("DNS 拨号依赖成环：DNS `r` -detour-> `a` -server-resolver-> DNS `r`"),
            "{e}"
        );
        // 经过分组里没选中的成员
        let e = error(build_detour_groups(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: g }}"),
            &format!(
                "{direct}, {{ tag: a, type: socks, server: 'x.test:1080', server-resolver: r }}"
            ),
            "{ tag: g, type: selector, members: [direct, a] }",
        ));
        assert!(
            e.contains("DNS `r` -detour-> `g` -成员-> `a` -server-resolver-> DNS `r`"),
            "{e}"
        );
        // 两台 DNS 互相
        let e = error(build_detour(
            &format!(
                "{LOCAL}, {{ tag: r1, address: 'udp://8.8.8.8', detour: a }}, \
                 {{ tag: r2, address: 'udp://8.8.4.4', detour: b }}"
            ),
            &format!(
                "{direct}, {{ tag: a, type: socks, server: 'x.test:1080', server-resolver: r2 }}, \
                 {{ tag: b, type: socks, server: 'y.test:1080', server-resolver: r1 }}"
            ),
        ));
        assert!(
            e.contains("-server-resolver-> DNS `r2` -detour-> `b`"),
            "{e}"
        );
        // 节点地址是 IP，但 ECH 要问这台 DNS（继承写出来的 server-resolver）
        let e = error(build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: t }}"),
            &format!(
                "{direct}, {{ tag: t, type: trojan, server: '1.2.3.4:443', server-resolver: r, password: p, \
                 tls: {{ enabled: true, server-name: t.test, ech: {{ enabled: true }} }} }}"
            ),
        ));
        assert!(
            e.contains("`t` -server-resolver（查 ECH）-> DNS `r`"),
            "{e}"
        );
    }

    /// 节点的 detour（docs/design/layers.md 第 5 节）：引用要存在，不能成环（包括经过分组、经过 DNS），不能太深。
    #[test]
    fn outbound_detour_checks() {
        let socks = |tag: &str, detour: &str| {
            format!("{{ tag: {tag}, type: socks, server: '1.2.3.4:1080', detour: {detour} }}")
        };
        let direct = "{ tag: direct, type: direct }";
        // 引用不存在
        let e = error(build_detour(
            LOCAL,
            &format!("{direct}, {}", socks("a", "nope")),
        ));
        assert!(
            e.contains("a 的 detour") && e.contains("`nope` 不存在"),
            "{e}"
        );
        // 写成 null、空着：不能悄悄变成直连
        for detour in ["null", "''", "~"] {
            let e = error(build_detour(
                LOCAL,
                &format!("{direct}, {}", socks("a", detour)),
            ));
            assert!(e.contains("detour") || e.contains("null"), "{detour}: {e}");
        }
        // 自己经过自己、互相经过、经过包含自己的分组
        let e = error(build_detour(
            LOCAL,
            &format!("{direct}, {}", socks("a", "a")),
        ));
        assert!(e.contains("拨号依赖成环：`a` -detour-> `a`"), "{e}");
        let e = error(build_detour(
            LOCAL,
            &format!("{direct}, {}, {}", socks("a", "b"), socks("b", "a")),
        ));
        assert!(e.contains("`a` -detour-> `b` -detour-> `a`"), "{e}");
        let e = error(build_detour_groups(
            LOCAL,
            &format!("{direct}, {}", socks("a", "g")),
            "{ tag: g, type: selector, members: [direct, a] }",
        ));
        assert!(e.contains("`a` -detour-> `g` -成员-> `a`"), "{e}");
        // hysteria2 的外层经 detour：同样参与判环（经过包含自己的分组）
        let e = error(build_detour_groups(
            LOCAL,
            &format!(
                "{direct}, {{ tag: h, type: hysteria2, server: '1.2.3.4:443', password: x, detour: g }}"
            ),
            "{ tag: g, type: selector, members: [direct, h] }",
        ));
        assert!(e.contains("`h` -detour-> `g` -成员-> `h`"), "{e}");
        // hysteria2 经 socks 合法
        build_detour(
            LOCAL,
            &format!(
                "{direct}, {}, {{ tag: h, type: hysteria2, server: '1.2.3.4:443', password: x, detour: a }}",
                socks("a", "direct")
            ),
        )
        .unwrap();
        // 没被路由引用、没选中的成员成环也要报
        let e = error(build_detour_groups(
            LOCAL,
            &format!("{direct}, {}", socks("a", "g")),
            "{ tag: g, type: selector, members: [direct, a] }",
        ));
        assert!(e.contains("成环"), "{e}");
        // 经过 DNS：DNS r 经过 s，s 的 ECH 要问 r（s 的地址是 IP，只有 ECH 这条边）
        let e = error(build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: s }}"),
            &format!(
                "{direct}, {{ tag: s, type: socks, server: '1.2.3.4:1080', \
                 tls: {{ enabled: true, server-name: s.test, ech: {{ enabled: true, resolver: r }} }} }}"
            ),
        ));
        assert!(
            e.contains("DNS `r` -detour-> `s` -tls.ech.resolver-> DNS `r`"),
            "{e}"
        );
        // DNS 经过 a，a 经过 b，b 的地址要问 r
        let e = error(build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: a }}"),
            &format!(
                "{direct}, {}, {{ tag: b, type: socks, server: 'b.example:1080', server-resolver: r }}",
                socks("a", "b")
            ),
        ));
        assert!(
            e.contains("DNS `r` -detour-> `a` -detour-> `b` -server-resolver-> DNS `r`"),
            "{e}"
        );
        // 深度：一条链最多 8 个 detour
        let chain = |n: usize| {
            let mut outbounds = vec![direct.to_string()];
            for i in 0..n {
                outbounds.push(socks(&format!("n{i}"), &format!("n{}", i + 1)));
            }
            outbounds.push(format!(
                "{{ tag: n{n}, type: socks, server: '1.2.3.4:1080' }}"
            ));
            build_detour(LOCAL, &outbounds.join(", "))
        };
        chain(8).unwrap();
        assert!(error(chain(9)).contains("detour 太深"));
        // 不成环的都行：指向分组、指向 direct、后面才写的
        build_detour_groups(
            LOCAL,
            &format!(
                "{direct}, {}, {}, {}",
                socks("a", "g"),
                socks("b", "direct"),
                socks("c", "a")
            ),
            "{ tag: g, type: selector, members: [b, direct] }",
        )
        .unwrap();
    }

    /// 节点只弱引用 detour：只被 detour 引用的节点由实例持有，能选到；实例停了都能释放。
    #[test]
    fn outbound_detour_held() {
        let tunnel = build_detour_groups(
            LOCAL,
            "{ tag: direct, type: socks, server: '1.2.3.4:1080', detour: only }, \
             { tag: only, type: socks, server: '1.2.3.5:1080', detour: g }, \
             { tag: last, type: direct }",
            "{ tag: g, type: selector, members: [last] }, \
             { tag: top, type: selector, members: [direct] }",
        )
        .unwrap();
        let top = tunnel
            .groups()
            .iter()
            .find(|g| g.tag() == "top")
            .cloned()
            .unwrap();
        let picked = Outbound::Group(top).pick().unwrap();
        assert_eq!(picked.path(), ["direct", "only", "last"]);
        assert_eq!(picked.via_hops(), ["only", "g/last"]);
        assert_eq!(picked.to_string(), "top/direct 经 only 经 g/last");
        let node = Arc::downgrade(&picked.via.as_ref().unwrap().node);
        drop(picked);
        drop(tunnel);
        assert!(
            node.upgrade().is_none(),
            "detour 的节点成环了，停止后释放不掉"
        );
    }

    #[test]
    fn detour_allowed() {
        // direct 的 resolve.server 指回这台 DNS：经过 direct 发查询时目标是 IP，不用解析，不算环
        build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: direct }}"),
            "{ tag: direct, type: direct, resolve: { server: r } }",
        )
        .unwrap();
        // 节点地址是 IP：写了 server-resolver 也用不到
        build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: a }}"),
            "{ tag: direct, type: direct }, \
             { tag: a, type: socks, server: '1.2.3.4:1080', server-resolver: r }",
        )
        .unwrap();
        // 两跳：r 经过 a，a 的域名问 l（直连）
        build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: a }}"),
            "{ tag: direct, type: direct }, \
             { tag: a, type: socks, server: 'x.test:1080', server-resolver: l }",
        )
        .unwrap();
        // 不存在的出站、fake-ip 写 detour
        let e = error(build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: nope }}"),
            "{ tag: direct, type: direct }",
        ));
        assert!(
            e.contains("DNS 服务器 `r` 的 detour 引用了不存在的出站 `nope`"),
            "{e}"
        );
        let e = error(build_detour(
            &format!(
                "{LOCAL}, {{ tag: f, type: fake-ip, inet4-range: 198.18.0.0/15, detour: direct }}"
            ),
            "{ tag: direct, type: direct }",
        ));
        assert!(e.contains("detour"), "{e}");
    }

    /// 依赖链太深：每台 DNS 经过一个节点，节点的域名问下一台 DNS。
    #[test]
    fn detour_depth() {
        let chain = |n: usize| {
            let mut servers = vec![LOCAL.to_owned()];
            let mut outbounds = vec!["{ tag: direct, type: direct }".to_owned()];
            for i in 0..n {
                let next = if i + 1 == n {
                    "l".to_owned()
                } else {
                    format!("d{}", i + 1)
                };
                servers.push(format!(
                    "{{ tag: d{i}, address: 'udp://8.8.8.8', detour: n{i} }}"
                ));
                outbounds.push(format!(
                    "{{ tag: n{i}, type: socks, server: 'x{i}.test:1080', server-resolver: {next} }}"
                ));
            }
            build_detour(&servers.join(", "), &outbounds.join(", "))
        };
        // n 台带 detour 的，再加最后的 l
        chain(MAX_DNS_DIAL_DEPTH - 1).unwrap();
        let e = error(chain(MAX_DNS_DIAL_DEPTH));
        assert!(e.contains("DNS 拨号依赖太深"), "{e}");
    }

    /// DNS 服务器只弱引用 detour：direct 强引用着 DNS 服务器（resolve.server）时也不成环，停止后都能释放。
    /// 只被 detour 引用的节点由实例持有，能用。
    #[test]
    fn detour_released() {
        let tunnel = build_detour(
            &format!("{LOCAL}, {{ tag: r, address: 'udp://8.8.8.8', detour: only }}"),
            "{ tag: direct, type: direct, resolve: { server: r } }, \
             { tag: only, type: direct, resolve: { server: r } }",
        )
        .unwrap();
        let server = Arc::downgrade(&tunnel.dns().server("r").unwrap());
        let dns = Arc::downgrade(tunnel.dns_arc());
        assert!(server.upgrade().is_some());
        drop(tunnel);
        assert!(dns.upgrade().is_none());
        assert!(
            server.upgrade().is_none(),
            "DNS 服务器和 detour 的节点成环了"
        );
    }

    #[test]
    fn groups() {
        // 点名写在后面的分组；按依赖顺序排列，内层在前；没被路由引用的分组也在
        let nodes = "[{ tag: b, type: direct }, { tag: direct, type: direct }]";
        let tunnel = build_groups(
            nodes,
            "[{ tag: proxy, type: selector, members: [auto, direct] },
              { tag: auto, type: selector, members: [b, direct], default: direct }]",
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

        // 成环，包括没选中的分支、指向自己
        let direct = "[{ tag: direct, type: direct }]";
        let e = error(build_groups(
            direct,
            "[{ tag: a, type: selector, members: [direct, b] },
              { tag: b, type: selector, members: [c] },
              { tag: c, type: selector, members: [a] }]",
            &[],
        ));
        assert!(e.contains("a → b → c → a"), "{e}");
        let e = error(build_groups(
            direct,
            "[{ tag: a, type: selector, members: [a] }]",
            &[],
        ));
        assert!(e.contains("a → a"), "{e}");

        // 节点前面都有 `{ tag: direct, type: direct }`
        for (outbounds, groups, want) in [
            ("", "{ tag: a, type: selector, members: [x] }", "不存在"),
            ("", "{ tag: a, type: selector, members: [] }", "不能为空"),
            (
                ", { tag: b, type: direct }",
                "{ tag: a, type: selector, members: [direct], default: b }",
                "default",
            ),
            (
                ", { tag: b, type: direct }",
                "{ tag: a, type: selector, members: [b, direct, b] }",
                "成员 `b` 重复",
            ),
            (", { tag: a/b, type: direct }", "", "/"),
            (", { tag: \"a\\0b\", type: direct }", "", "NUL"),
            (
                ", { tag: a, type: direct }",
                "{ tag: a, type: selector, members: [direct] }",
                "共用一个名字空间",
            ),
        ] {
            let outbounds = format!("[{{ tag: direct, type: direct }}{outbounds}]");
            let e = error(build_groups(&outbounds, &format!("[{groups}]"), &[]));
            assert!(e.contains(want), "{outbounds} {groups}: {e}");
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
            format!("[{}]", items.join(", "))
        };
        let direct = "[{ tag: direct, type: direct }]";
        for reversed in [false, true] {
            assert!(build_groups(direct, &chain(MAX_GROUP_DEPTH, reversed), &[]).is_ok());
            let e = error(build_groups(
                direct,
                &chain(MAX_GROUP_DEPTH + 1, reversed),
                &[],
            ));
            assert!(e.contains("嵌套"), "{e}");
            // 平铺写的一长串前向引用：报错而不是栈溢出
            let e = error(build_groups(direct, &chain(10_000, reversed), &[]));
            assert!(e.contains("嵌套"), "{e}");
        }
    }

    #[test]
    fn auto_groups() {
        let direct = "[{ tag: direct, type: direct }]";
        let auto = |kind: &str, extra: &str| {
            build_groups(
                direct,
                &format!("[{{ tag: g, type: {kind}, members: [direct]{extra} }}]"),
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
        let lb = "{ tag: lb, type: load-balance, members: [direct] }";
        build_groups(
            direct,
            &format!("[{{ tag: s, type: selector, members: [lb] }}, {lb}]"),
            &[],
        )
        .unwrap();
        for outer in ["url-test", "fallback", "load-balance"] {
            for via in ["lb", "s"] {
                let groups = format!(
                    "[{{ tag: g, type: {outer}, members: [direct, {via}] }}, {{ tag: s, type: selector, members: [lb] }}, {lb}]"
                );
                let e = error(build_groups(direct, &groups, &[]));
                assert!(e.contains("load-balance"), "{outer} → {via}: {e}");
            }
        }
        // 自动分组不能手动切换
        let tunnel = auto("url-test", "").unwrap();
        assert!(tunnel.groups()[0].select("direct").is_err());
    }

    #[test]
    fn group_references() {
        let targets = "outbounds: [{ tag: direct, type: direct }]
groups: [{ tag: proxy, type: selector, members: [direct] }]";
        // 路由可以写分组
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: []
{targets}
route: {{ rules: [{{ match: {{ port: 80 }}, action: {{ type: route, outbound: proxy }} }}], final: proxy }}"
        );
        build(&Config::parse(&text).unwrap(), &Dialer::default()).unwrap();
        // DNS 规则的 outbound 比较的是实际拨号的节点，写分组永远不会命中
        let text = format!(
            "dns:
  servers: [{{ tag: d, address: 'udp://1.1.1.1' }}]
  rules: [{{ match: {{ outbound: proxy }}, server: d }}]
  final: d
inbounds: []
{targets}
route: {{ final: direct }}"
        );
        let e = error(build(&Config::parse(&text).unwrap(), &Dialer::default()));
        assert!(e.contains("实际拨号的节点"), "{e}");
    }

    #[test]
    fn restore_selections() {
        let outbounds =
            "[{ tag: a, type: direct }, { tag: b, type: direct }, { tag: direct, type: direct }]";
        let pick = |selections: &[(&str, &str)]| {
            let groups = "[{ tag: proxy, type: selector, members: [a, b], default: b }]";
            selected(&build_groups(outbounds, groups, selections).unwrap())[0]
                .1
                .clone()
        };
        assert_eq!(pick(&[]), "b", "没保存过时用 default");
        assert_eq!(pick(&[("proxy", "a")]), "a");
        assert_eq!(pick(&[("proxy", "gone")]), "b", "成员不在了回到 default");
        assert_eq!(pick(&[("gone", "a")]), "b", "分组不在了忽略");
        // default 写错是配置错误，保存的选择有效也一样（预览也报错，见 build_groups）
        let bad = "[{ tag: proxy, type: selector, members: [a], default: x }]";
        assert!(build_groups(outbounds, bad, &[("proxy", "a")]).is_err());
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
