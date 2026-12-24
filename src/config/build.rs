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
    ActionConfig, Config, DirectConfig, InboundConfig, LimitsConfig, MatchConfig, NodeConfig,
    RuleConfig, SniffConfig, TunConfig, tun_peer,
};
use super::{graph, plan};
use crate::dial::{self, Budget, Dialer};
use crate::dns::Dns;
use crate::health::{Checker, Condition};
use crate::outbound::{Group, GroupSpec, Node, Outbound};
use crate::resource::{RemoteSet, Remotes};
use crate::route::{Action, Modes, Router, Rule};
use crate::ruleset::{Overrides, RuleSets, Sources};
use crate::session::Address;
use crate::session::Network;
use crate::storage::{FileSource, Inputs, SavedPolicy};
use crate::tunnel::{Groups, Parts, Shared, Tunnel};

/// 测试用：桌面、没有保存的选择、名单都从磁盘读。
#[cfg(test)]
pub fn build(config: &Config, dialer: &Dialer) -> anyhow::Result<Tunnel> {
    build_from(
        config,
        None,
        &SavedPolicy::default(),
        dialer,
        false,
        &Overrides::new(),
    )
}

/// 把配置建成运行时对象，同时做完所有检查。不监听、不起任务、不联网（[`Tunnel`] 建好后可以放着，启动时再用）。
///
/// - `dialer` 是内核建向外 socket 的地方，交给 DNS 和出站；
/// - 文件从哪读、保存的分组选择和出站模式都在 `inputs` 里；
/// - `hosted`：托管模式（见 `Instance::start_hosted`），网卡、路由、DNS 都由 App 设置：要正好一个 TUN 入站，
///   而且不能开 `strict-route`；
/// - `overrides`：远程名单换成候选版本或待下载（docs/design/rule-set.md 7.4），空的是都从缓存目录读当前版本。
pub(crate) fn build_with(
    inputs: &Inputs,
    dialer: &Dialer,
    hosted: bool,
    overrides: &Overrides,
) -> anyhow::Result<Tunnel> {
    let files = inputs.files.as_ref();
    build_from(
        &inputs.config,
        files,
        &inputs.saved,
        dialer,
        hosted,
        overrides,
    )
}

fn build_from(
    config: &Config,
    files: Option<&FileSource>,
    saved: &SavedPolicy,
    dialer: &Dialer,
    hosted: bool,
    overrides: &Overrides,
) -> anyhow::Result<Tunnel> {
    check_limits(&config.limits)?;
    if let Some(api) = &config.control_api {
        api.check().context("control-api")?;
        if hosted {
            // 同一份配置可以在路由器和手机上用：这里不是错误
            tracing::warn!("托管模式不提供 Control API，配置里的 control-api 被忽略");
        }
    }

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

    // 规则集先加载：DNS 分流表和路由规则都引用它们（docs/design/rule-set.md）
    let rule_sets = RuleSets::load(
        &config.rule_sets,
        Sources {
            resource_dir: files.map(|f| f.resources.as_path()),
            cache_dir: files.map(|f| f.cache.as_path()),
            overrides: Some(overrides),
        },
    )?;
    let dns = Arc::new(Dns::with_rule_sets(
        &config.dns,
        &config.limits,
        dialer,
        &rule_sets,
    )?);

    let checker = Arc::new(Checker::default());
    let shared = Arc::new(Shared::new(&config.limits));
    let budget = shared.budget();
    let index = plan::index(config)?;
    let (outbounds, groups) = build_outbounds(
        config,
        plan::plan(&index, &saved.selections)?,
        &dns,
        dialer,
        budget,
        &checker,
    )?;
    let (detours, carried) = bind_detours(config, &dns, &outbounds, &inbounds)?;

    let mut rules = tun_rules(config, &dns, hosted)?;
    for (i, c) in config.route.rules.iter().enumerate() {
        let rule = build_rule(c, i + 1, &outbounds, &inbounds, &rule_sets)
            .with_context(|| format!("第 {} 条路由规则", i + 1))?;
        if let ActionConfig::Route { outbound, .. } = &c.action
            && rule.only_udp()
        {
            carried.check_udp_target(&format!("第 {} 条路由规则", i + 1), outbound)?;
        }
        rules.push(rule);
    }
    let final_outbound =
        lookup_outbound(&outbounds, &config.route.final_outbound).context("route.final")?;
    // direct 入站的目标就是它自己的监听地址：一条路由规则都没有、final 又是直连节点时，规则模式下
    // 它的流量全都会直连回它自己（运行时 direct 出站会拒绝，见 Dialer::own_listener），这样的配置直接报错
    if config.route.rules.is_empty()
        && config.route.default_mode == crate::mode::Mode::Rule
        && matches!(&final_outbound, Outbound::Node(node) if node.is_direct())
        && let Some(tag) = config.inbounds.iter().find_map(|i| match i {
            InboundConfig::Direct { tag, .. } => Some(tag),
            _ => None,
        })
    {
        bail!(
            "入站 {tag} 是 direct，目标就是它自己的监听地址：没有路由规则、route.final 又是直连时，\
             它的流量都会连回它自己。要用规则劫持（hijack-dns）或者 override 改写目标"
        );
    }
    let targets = plan::mode_targets(&index)?;
    let direct = match targets.direct {
        Some(tag) => lookup_outbound(&outbounds, tag)?,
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
                budget,
            )?))
        }
    };
    let remotes = build_remotes(config, files, &outbounds, &direct)?;
    let modes = Modes {
        // 入站开始接流量之前就是保存的模式
        initial: saved.mode.unwrap_or(config.route.default_mode),
        global: lookup_outbound(&outbounds, targets.global)?,
        direct,
    };
    let router = Router::new(rules, final_outbound, modes);

    let nodes = || {
        outbounds.values().filter_map(|o| match o {
            Outbound::Node(node) => Some(node),
            Outbound::Group(_) => None,
        })
    };
    let parts = Parts {
        router,
        dns,
        detours,
        groups,
        checker,
        runtimes: nodes().filter_map(|node| node.runtime()).collect(),
        endpoints: nodes()
            .filter_map(|node| node.wireguard().cloned())
            .collect(),
        remotes,
    };
    Ok(Tunnel::new(parts, &config.limits, shared))
}

type Outbounds = HashMap<String, Outbound>;

fn lookup_outbound(outbounds: &Outbounds, tag: &str) -> anyhow::Result<Outbound> {
    outbounds
        .get(tag)
        .cloned()
        .with_context(|| format!("出站 `{tag}` 不存在"))
}

fn check_inbound(inbounds: &HashSet<&str>, tag: &str) -> anyhow::Result<()> {
    if !inbounds.contains(tag) {
        bail!("规则引用了不存在的入站 `{tag}`");
    }
    Ok(())
}

/// 先检查 DNS 规则引用，再检查拨号依赖和承载能力，最后把 detour 绑定到对应的出站。
fn bind_detours(
    config: &Config,
    dns: &Arc<Dns>,
    outbounds: &Outbounds,
    inbounds: &HashSet<&str>,
) -> anyhow::Result<(Vec<Outbound>, graph::Carried)> {
    // DNS 分流表里的出站、入站只是用来比较的名字，但写错了同样要报出来。
    // 出站条件比较的是实际拨号的节点，写分组永远不会命中（docs/design/groups.md 第 5 节）。
    // 要在检查环之前：没写 server-resolver 的节点按分流表选服务器，规则写错时先报规则，不报由它引出的环
    for tag in dns.outbound_tags() {
        match lookup_outbound(outbounds, tag).context("DNS 规则引用了不存在的出站")? {
            Outbound::Node(_) => {}
            Outbound::Group(_) => {
                bail!("DNS 规则的 outbound 要写实际拨号的节点，`{tag}` 是分组")
            }
        }
    }
    for tag in dns.inbound_tags() {
        check_inbound(inbounds, tag)?;
    }
    // 节点的 detour 引用的目标要存在（可以写在后面，可以是分组）
    let order: Vec<&str> = config.targets().map(|c| c.tag()).collect();
    for &tag in &order {
        if let Some(Outbound::Node(node)) = outbounds.get(tag)
            && let Some(detour) = node.detour()
        {
            lookup_outbound(outbounds, detour).with_context(|| format!("{tag} 的 detour"))?;
        }
    }
    // DNS 服务器和节点的 detour 指向出站：出站建好以后再绑上，并检查 DNS 和出站之间的拨号依赖有没有环
    graph::check_cycles(dns, outbounds, &order)?;
    let mut detours = dns.bind(outbounds)?;
    let carried = graph::check_carriage(dns, outbounds, &order)?;
    // 节点只弱引用 detour，被引用的出站由实例强持有（只被 detour 引用的节点也要活着）
    for o in outbounds.values() {
        if let Outbound::Node(node) = o
            && let Some(tag) = node.detour()
        {
            let target = lookup_outbound(outbounds, tag)?;
            node.bind_detour(&target);
            if !detours.iter().any(|d| d.tag() == target.tag()) {
                detours.push(target);
            }
        }
    }
    Ok((detours, carried))
}

/// 检查所有 TUN 入站，系统 DNS 的劫持规则排在用户规则前面。
fn tun_rules(config: &Config, dns: &Dns, hosted: bool) -> anyhow::Result<Vec<Rule>> {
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
    for c in &config.inbounds {
        if let InboundConfig::Tproxy { tag, listen } = c {
            check_tproxy(*listen, hosted, cfg!(target_os = "linux"))
                .with_context(|| format!("入站 {tag}"))?;
        }
    }
    check_fake_ip(&dns.fake_nets(), &tuns, hosted)?;
    Ok(rules)
}

/// 检查 tproxy 入站（docs/design/tproxy.md 第 1 节）。`linux`：是不是在 Linux 上（测试里两种都测）。
fn check_tproxy(listen: std::net::SocketAddr, hosted: bool, linux: bool) -> anyhow::Result<()> {
    if hosted {
        bail!("托管模式下不支持 tproxy 入站");
    }
    if !linux {
        bail!("tproxy 入站只支持 Linux");
    }
    if listen.port() == 0 {
        bail!("listen 要写端口（防火墙规则按端口把流量交给它）");
    }
    Ok(())
}

fn build_remotes(
    config: &Config,
    files: Option<&FileSource>,
    outbounds: &Outbounds,
    direct: &Outbound,
) -> anyhow::Result<Option<Remotes>> {
    // 远程名单的下载出站：detour，没写就是直连模式的目标（包括隐式的直连）
    let mut sets = Vec::new();
    for c in &config.rule_sets {
        let Some(url) = c.url.as_deref() else {
            continue;
        };
        let via = match &c.detour {
            Some(tag) => lookup_outbound(outbounds, tag)
                .with_context(|| format!("规则集 {} 的 detour", c.tag))?,
            None => direct.clone(),
        };
        sets.push(RemoteSet::new(c, url, via).with_context(|| format!("规则集 {}", c.tag))?);
    }
    if !sets.is_empty()
        && let Some(files) = files
    {
        return Ok(Some(Remotes {
            sets,
            cache_dir: files.cache.clone(),
            lock: crate::resource::lock_path(files),
        }));
    }
    Ok(None)
}

/// 建出所有出站。分组的成员、顺序、初始选择和参数都来自 [`plan`]（和 App 的离线预览共用），
/// 这里只把成员 tag 换成对象。
fn build_outbounds(
    config: &Config,
    plan: plan::Plan<'_>,
    dns: &Arc<Dns>,
    dialer: &Dialer,
    budget: &Budget,
    checker: &Arc<Checker>,
) -> anyhow::Result<(Outbounds, Groups)> {
    let mut built = HashMap::new();
    for c in &config.outbounds {
        let node = Node::new(c, dns, dialer, &config.limits, budget)?;
        built.insert(c.tag().to_string(), Outbound::Node(Arc::new(node)));
    }
    for c in &config.endpoints {
        let node = Node::endpoint(c, dns, dialer, &config.limits, budget)?;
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
    // 逐项解构（不用 `..`）：以后加了一项，这里编译不过，要决定它怎么检查。
    // 结构、默认值和配置的读取（`LimitsInput`）也都逐项写全，加了一项而漏接哪一处都编译不过
    let LimitsConfig {
        udp_mappings,
        udp_flows,
        udp_timeout,
        udp_buffer,
        dns_cache,
        dns_inflight,
        tcp_connections,
        udp_channels,
        probes,
        fake_ip,
        reverse_mapping,
        // 不能在配置里写，两份默认值都不是 0
        connection_history: _,
        quic_window,
        relay_buffer,
    } = *limits;
    let counts = [
        ("udp-mappings", udp_mappings),
        ("udp-flows", udp_flows),
        ("udp-buffer", udp_buffer),
        ("dns-cache", dns_cache),
        ("dns-inflight", dns_inflight),
        ("tcp-connections", tcp_connections),
        ("udp-channels", udp_channels),
        ("probes", probes),
        ("fake-ip", fake_ip),
        ("reverse-mapping", reverse_mapping),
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
    if fake_ip > 1 << 20 {
        bail!("limits.fake-ip 最多 1048576");
    }
    if udp_timeout < Duration::from_secs(2 * 60) {
        bail!("limits.udp-timeout 不能少于 2m（RFC 4787 REQ-5）");
    }
    // 计时器按"现在 + 超时"算，太大会溢出 panic；再长的空闲也没有意义
    if udp_timeout > Duration::from_secs(24 * 60 * 60) {
        bail!("limits.udp-timeout 不能超过 24h");
    }
    if udp_buffer < dial::MAX_PACKET {
        bail!("limits.udp-buffer 至少要 64KiB，否则大的 UDP 包永远排不进去");
    }
    // 单个流是它的四分之一，再小一个往返只能传几个包
    if quic_window < 256 << 10 {
        bail!("limits.quic-window 至少要 256KiB");
    }
    // 下限是起步的大小；上限防止写错单位（每条连接两个方向各一个）
    if !(8 << 10..=1 << 20).contains(&relay_buffer) {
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

/// 检查 TUN 入站的设置。`hosted`：托管模式，路由、DNS 由 App 按内核给的设置（[`HostedTun`](super::HostedTun)）装进系统。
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
    // 托管模式下没开 auto-route 时，地址池会加进网卡的路由（HostedTun）
    if !fake.is_empty() && !hosted && !tuns.iter().any(|t| t.auto_route) {
        tracing::warn!(
            "配了 fake-ip，但没有 TUN 入站开 auto-route：发往假 IP 的流量要自己设置路由或防火墙，才能进内核"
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
        // 链路本地地址也不行：发往网卡下一个地址的包会被当成链路本地的包丢掉。
        // IPv4 映射的 IPv6 地址只在主机内部用（RFC 4291 2.5.5.2），不能当网卡地址
        let special = match ip {
            IpAddr::V4(a) => a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local() || a.to_ipv4_mapped().is_some(),
        };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || special {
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
    outbounds: &Outbounds,
    inbounds: &HashSet<&str>,
    rule_sets: &RuleSets,
) -> anyhow::Result<Rule> {
    for tag in &c.matcher.inbound {
        check_inbound(inbounds, tag)?;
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
mod tests;
