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
    RuleConfig, SniffConfig, TproxyConfig, TunConfig, tun_peer,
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
use crate::tunnel::{Groups, Tunnel, UdpBuffer};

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
    let buffer = UdpBuffer::new(&config.limits);
    let budget = buffer.budget();
    let index = plan::index(config)?;
    let (outbounds, groups) = build_outbounds(
        config,
        plan::plan(&index, &saved.selections)?,
        &dns,
        dialer,
        &budget,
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
                &budget,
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

    let mut tunnel = Tunnel::new(
        router,
        dns,
        detours,
        groups,
        checker,
        &config.limits,
        buffer,
    );
    if let Some(remotes) = remotes {
        tunnel.set_remotes(remotes);
    }
    // 所有端点和有运行状态的出站都随换网 reset、随停止回收。
    for outbound in outbounds.values() {
        let Outbound::Node(node) = outbound else {
            continue;
        };
        if let Some(endpoint) = node.wireguard() {
            tunnel.register_endpoint(endpoint.clone());
        }
        if let Some(runtime) = node.runtime() {
            tunnel.register_outbound_runtime(runtime);
        }
    }
    Ok(tunnel)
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
    let tproxies: Vec<_> = config
        .inbounds
        .iter()
        .filter_map(|c| match c {
            InboundConfig::Tproxy(t) => Some(t),
            _ => None,
        })
        .collect();
    let fake = dns.fake_nets();
    check_tproxy(&tproxies, &tuns, &fake, hosted, cfg!(target_os = "linux"))?;
    let tproxy = tproxies
        .iter()
        .find(|t| t.auto_rules)
        .map(|t| (t.tag.as_str(), t.local()));
    check_fake_ip(&fake, &tuns, hosted, tproxy)?;
    Ok(rules)
}

/// 检查 tproxy 入站（docs/design/tproxy.md 第 1 节）。`linux`：是不是在 Linux 上（测试里两种都测）。
fn check_tproxy(
    tproxies: &[&TproxyConfig],
    tuns: &[&TunConfig],
    fake: &[IpNet],
    hosted: bool,
    linux: bool,
) -> anyhow::Result<()> {
    if tproxies.is_empty() {
        return Ok(());
    }
    if hosted {
        bail!("托管模式下不支持 tproxy 入站");
    }
    if !linux {
        bail!("tproxy 入站只支持 Linux");
    }
    for t in tproxies {
        check_one_tproxy(t, fake).with_context(|| format!("入站 {}", t.tag))?;
    }
    // 防火墙表、策略路由只有一份
    if tproxies.iter().filter(|t| t.auto_rules).count() > 1 {
        bail!("最多一个 tproxy 入站开 auto-rules");
    }
    if tproxies.iter().any(|t| t.auto_rules) && tuns.iter().any(|t| t.auto_route) {
        bail!(
            "tproxy 的 auto-rules 和 TUN 的 auto-route 不能同时开：两者都要接管本机流量，策略路由会互相干扰"
        );
    }
    Ok(())
}

fn check_one_tproxy(t: &TproxyConfig, fake: &[IpNet]) -> anyhow::Result<()> {
    use crate::platform::nft;
    if t.listen.port() == 0 {
        bail!("listen 要写端口（防火墙规则按端口把流量交给它）");
    }
    if !t.auto_rules {
        if t.local.is_some() || !t.interfaces.is_empty() || !t.route_exclude.is_empty() {
            bail!("local、interfaces、route-exclude 只在开了 auto-rules 时有用");
        }
        return Ok(());
    }
    if !t.listen.ip().is_unspecified() {
        bail!(
            "开了 auto-rules 时 listen 要是 0.0.0.0（只接管 IPv4）或 [::]（IPv4 和 IPv6），             防火墙按回环地址找这个监听"
        );
    }
    if !t.local() && t.interfaces.is_empty() {
        bail!("local 是 false、又没写 interfaces：什么流量都不接管");
    }
    let mut seen = HashSet::new();
    for name in &t.interfaces {
        if !nft::valid_interface(name) {
            bail!(
                "interfaces 里的网卡名 {name:?} 不合法（最多 15 个字符，只能有字母、数字和 -_.:@）"
            );
        }
        if name == "lo" {
            bail!("interfaces 不能写 lo：本机流量用 local 接管");
        }
        if !seen.insert(name) {
            bail!("interfaces 里的网卡 {name} 写了两次");
        }
    }
    if let Some((e, net)) = nft::overlaps(&t.route_exclude, fake) {
        bail!("route-exclude {e} 和 fake-ip 地址池 {net} 重叠：发往假 IP 的流量必须接管");
    }
    if let Some((net, special)) = nft::overlaps(fake, &nft::untouchable()) {
        bail!("fake-ip 地址池 {net} 和 {special} 重叠：这些地址不能被接管");
    }
    if !t.listen.is_ipv6()
        && let Some(net) = fake.iter().find(|n| n.addr().is_ipv6())
    {
        tracing::warn!(
            "fake-ip 有 IPv6 地址池 {net}，但 listen 是 IPv4 的 0.0.0.0，IPv6 不接管：拿到假 IPv6 的应用连不上"
        );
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
fn check_fake_ip(
    fake: &[IpNet],
    tuns: &[&TunConfig],
    hosted: bool,
    tproxy: Option<(&str, bool)>,
) -> anyhow::Result<()> {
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
    // tproxy 的自动规则一定接管发往地址池的流量（排在保留网段前面）；`tproxy` 是开了 auto-rules 的那个：
    // (tag, 接不接管本机流量)
    if !fake.is_empty() && !hosted && !tuns.iter().any(|t| t.auto_route) {
        match tproxy {
            None => tracing::warn!(
                "配了 fake-ip，但没有 TUN 入站开 auto-route、也没有 tproxy 入站开 auto-rules：\
                 发往假 IP 的流量要自己设置路由或防火墙，才能进内核"
            ),
            Some((tag, false)) => tracing::warn!(
                "配了 fake-ip，tproxy 入站 {tag} 不接管本机流量（local: false）：本机程序拿到假 IP 会连不上"
            ),
            Some((_, true)) => {}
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
mod tests {
    use super::*;
    use crate::config::graph::MAX_DNS_DIAL_DEPTH;
    use crate::config::plan::MAX_GROUP_DEPTH;

    /// tproxy 入站的检查（docs/design/tproxy.md 第 1 节）。
    #[test]
    fn tproxy_checks() {
        let tproxy = |yaml: &str| -> TproxyConfig {
            serde_yaml_ng::from_str(&format!("{{ tag: tp, {yaml} }}")).unwrap()
        };
        let fake: Vec<IpNet> = vec![
            "198.18.0.0/15".parse().unwrap(),
            "fc00::/18".parse().unwrap(),
        ];
        let check = |list: &[&TproxyConfig], tuns: &[&TunConfig], hosted: bool, linux: bool| {
            check_tproxy(list, tuns, &fake, hosted, linux).map_err(|e| format!("{e:#}"))
        };
        let ok = |yaml: &str| check(&[&tproxy(yaml)], &[], false, true);
        let err = |yaml: &str, want: &str| {
            let e = ok(yaml).expect_err(yaml);
            assert!(e.contains(want), "{yaml}: {e}");
        };

        ok("listen: '[::]:7893'").unwrap();
        ok("listen: '127.0.0.1:7893'").unwrap();
        ok("listen: '[::]:7893', auto-rules: true").unwrap();
        ok("listen: '0.0.0.0:7893', auto-rules: true, local: false, interfaces: [br-lan, eth1]")
            .unwrap();
        // fake-ip 的 fc00::/18 在默认的保留网段 fc00::/7 里，照样能用（规则里排在前面）
        ok("listen: '[::]:7893', auto-rules: true, route-exclude: [10.0.0.0/8, 'fd00::/8']")
            .unwrap();

        err("listen: '[::]:0', auto-rules: true", "端口");
        err("listen: '[::]:7893', local: true", "auto-rules");
        err("listen: '[::]:7893', interfaces: [eth0]", "auto-rules");
        err(
            "listen: '[::]:7893', route-exclude: [10.0.0.0/8]",
            "auto-rules",
        );
        err("listen: '127.0.0.1:7893', auto-rules: true", "0.0.0.0");
        err(
            "listen: '[::]:7893', auto-rules: true, local: false",
            "什么流量都不接管",
        );
        err(
            "listen: '[::]:7893', auto-rules: true, interfaces: ['a\"b']",
            "不合法",
        );
        err(
            "listen: '[::]:7893', auto-rules: true, interfaces: [lo]",
            "lo",
        );
        err(
            "listen: '[::]:7893', auto-rules: true, interfaces: [eth0, eth0]",
            "两次",
        );
        err(
            "listen: '[::]:7893', auto-rules: true, route-exclude: [198.18.0.0/16]",
            "fake-ip",
        );

        let (a, b) = (
            tproxy("listen: '[::]:1', auto-rules: true"),
            tproxy("listen: '[::]:2', auto-rules: true"),
        );
        assert!(
            check(&[&a, &b], &[], false, true)
                .unwrap_err()
                .contains("最多一个")
        );
        let manual = tproxy("listen: '[::]:2'");
        check(&[&a, &manual], &[], false, true).unwrap();
        let tun: TunConfig = serde_yaml_ng::from_str("{ tag: t, auto-route: true }").unwrap();
        assert!(
            check(&[&a], &[&tun], false, true)
                .unwrap_err()
                .contains("auto-route")
        );
        check(&[&manual], &[&tun], false, true).unwrap();
        assert!(
            check(&[&manual], &[], true, true)
                .unwrap_err()
                .contains("托管")
        );
        assert!(
            check(&[&manual], &[], false, false)
                .unwrap_err()
                .contains("只支持 Linux")
        );
        check(&[], &[], true, false).unwrap();

        // fake-ip 地址池不能碰回环、组播
        let bad: Vec<IpNet> = vec!["127.0.0.0/16".parse().unwrap()];
        let e = check_tproxy(&[&a], &[], &bad, false, true).unwrap_err();
        assert!(format!("{e:#}").contains("不能被接管"), "{e:#}");
    }

    fn build_yaml(route: &str) -> anyhow::Result<Tunnel> {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://1.1.1.1' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:1080' }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {route}"
        );
        build(&Config::parse(&text)?, &Dialer::default())
    }

    /// 出站模式的目标：默认值、检查，启动（build）和预览（preview）结果一致。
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
            let info = config.preview(&SavedPolicy::default())?.1;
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
            let e =
                parse(outbounds, route).and_then(|c| c.preview(&SavedPolicy::default()).map(drop));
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
        // IPv4 映射的 IPv6 网段永远不会命中（目标、解析结果里的这种地址都换成了 IPv4）
        let e = error("{ ip-cidr: ['fd00::/8', '::ffff:192.168.0.0/112'] }");
        assert!(
            e.contains("第 2 条路由规则")
                && e.contains("match.ip-cidr 第 2 项 ::ffff:192.168.0.0/112")
                && e.contains("192.168.0.0/16"),
            "{e}"
        );
        assert!(rule("{ ip-cidr: ['::/0', '10.0.0.0/8'] }").is_ok());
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
        let saved = SavedPolicy {
            selections,
            mode: None,
        };
        let built = build_from(
            &config,
            None,
            &saved,
            &Dialer::default(),
            true,
            &Overrides::new(),
        );
        // 离线预览和启动共用分组规则（docs/design/groups.md 第 8 节）：这些配置只有分组可能写错，
        // 两条路径要么都失败，要么得到相同的分组
        let preview = config.preview(&saved).map(|p| p.0);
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
        let saved = SavedPolicy {
            selections: saved
                .iter()
                .map(|(g, m)| (g.to_string(), m.to_string()))
                .collect(),
            mode: None,
        };
        let first = config.preview(&saved).unwrap().0;
        assert_eq!(first, config.preview(&saved).unwrap().0);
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
route: { final: direct, rules: [{ match: {}, action: { type: route, outbound: nowhere } }] }",
        )
        .unwrap();
        assert_eq!(config.preview(&SavedPolicy::default()).unwrap().0, []);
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
        let hosted = build_from(
            &config,
            None,
            &SavedPolicy::default(),
            &Dialer::default(),
            true,
            &Overrides::new(),
        );
        assert!(hosted.is_ok());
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
        assert!(check_tun_address(&[net("::ffff:10.0.0.1/126")]).is_err());
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        assert_eq!(tun_peer(&net("172.19.0.1/30")), ip("172.19.0.2"));
        assert_eq!(tun_peer(&net("fdfe::1/126")), ip("fdfe::2"));
        assert_eq!(tun_peer(&net("172.19.0.0/31")), ip("172.19.0.1"));
        // 下一个是广播地址，或者已经出了网段
        assert_eq!(tun_peer(&net("172.19.0.2/30")), None);
        assert_eq!(tun_peer(&net("172.19.0.1/32")), None);
    }
}
