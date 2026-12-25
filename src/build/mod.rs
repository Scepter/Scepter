//! 把配置组装成运行时对象：解析 tag 引用、检查交叉引用，得到一个 [`Tunnel`]。
//!
//! 引用全部在这里变成对象（比如路由规则直接拿着出站的 `Arc`），运行时不再按字符串查找。
//! 启动和重载都走这一条路径：先在旁边把新的对象图建好，成功了才替换（docs/design/reload.md）。

mod graph;
mod plan;
mod preview;
mod rules;
mod tun;

pub use plan::{GroupPreview, MemberPreview};
pub use preview::{Preselected, Preview};

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use anyhow::{Context, bail};

use self::rules::{build_rule, system_dns_rule};
use self::tun::{check_fake_ip, check_tproxy, check_tun};
use crate::budget::Budget;
use crate::config::{ActionConfig, Config, DirectConfig, InboundConfig, NodeConfig};
use crate::dial::Dialer;
use crate::dns::Dns;
use crate::health::{Checker, Condition};
use crate::outbound::{Group, GroupSpec, Node, Outbound};
use crate::resource::{Cache, Remote, Updater};
use crate::route::{Modes, Router, Rule};
use crate::ruleset::RuleSets;
use crate::ssid::Ssids;
use crate::storage::{Inputs, SavedPolicy};
use crate::tunnel::{Carry, Groups, Parts, Shared, Tunnel};

/// 测试用：桌面、没有保存的选择。
#[cfg(test)]
pub fn build(config: &Config, dialer: &Dialer) -> anyhow::Result<Tunnel> {
    build_from(config, &SavedPolicy::default(), dialer, false)
}

#[cfg(test)]
fn build_from(
    config: &Config,
    saved: &SavedPolicy,
    dialer: &Dialer,
    hosted: bool,
) -> anyhow::Result<Tunnel> {
    let rule_sets = RuleSets::load(
        &config.rule_sets,
        &config.dns.rule_sets(),
        &Default::default(),
    )?;
    build_tunnel(config, saved, None, rule_sets.into(), dialer, hosted, None)
}

/// 运行期间同时最多更新几份规则集。托管模式下一份一份来：iOS 的扩展内存很紧，每份都要正文、新旧两份索引同时在。
const PARALLEL_HOSTED: usize = 1;
const PARALLEL: usize = 4;

/// 把配置建成运行时对象，同时做完所有检查。不监听、不起任务、不联网（[`Tunnel`] 建好后可以放着，启动时再用）。
///
/// - `dialer` 是内核建向外 socket 的地方，交给 DNS 和出站；
/// - 文件从哪读、保存的分组选择和出站模式都在 `inputs` 里；
/// - `rule_sets` 是加载好的规则集（[`Inputs::rule_sets`]），还没下载的先空着，什么都不匹配；
/// - `hosted`：托管模式（见 `Instance::start_hosted`），网卡、路由、DNS 都由 App 设置：要正好一个 TUN 入站，
///   而且不能开 `strict-route`；
/// - `carry`：重载配置时从正在运行的那一份接过来的状态（docs/design/reload.md 第 4 节），第一次启动是 None。
///   这时不看保存的选择：建的期间用户还可能切换，换上的那一刻再做（`Core::publish`）。
pub(crate) fn build_with(
    inputs: &Inputs,
    rule_sets: Arc<RuleSets>,
    dialer: &Dialer,
    hosted: bool,
    carry: Option<&Carry>,
) -> anyhow::Result<Tunnel> {
    let defaults = SavedPolicy::default();
    let saved = match carry {
        Some(_) => &defaults,
        None => &inputs.saved,
    };
    let (config, cache) = (&inputs.config, inputs.cache());
    build_tunnel(config, saved, cache, rule_sets, dialer, hosted, carry)
}

fn build_tunnel(
    config: &Config,
    saved: &SavedPolicy,
    cache: Option<Cache>,
    rule_sets: Arc<RuleSets>,
    dialer: &Dialer,
    hosted: bool,
    carry: Option<&Carry>,
) -> anyhow::Result<Tunnel> {
    config.limits.check()?;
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

    let mut ssids = Ssids::default();
    let dns = Arc::new(Dns::with_rule_sets(
        &config.dns,
        &config.limits,
        dialer,
        &rule_sets,
        &mut ssids,
        carry.map(|c| &*c.dns),
    )?);

    let checker = Arc::new(Checker::default());
    let shared = match carry {
        Some(carry) => carry.shared.clone(),
        None => Arc::new(Shared::new(&config.limits)),
    };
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
        let rule = build_rule(c, i + 1, &outbounds, &inbounds, &rule_sets, &mut ssids)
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
    let mut runtimes = Vec::new();
    let direct = match targets.direct {
        Some(tag) => lookup_outbound(&outbounds, tag)?,
        None => {
            let implicit = NodeConfig::Direct(DirectConfig {
                tag: plan::IMPLICIT_DIRECT.to_string(),
                resolve: Default::default(),
            });
            let node = Arc::new(Node::new(&implicit, &dns, dialer, &config.limits, budget)?);
            runtimes.extend(node.runtime());
            Outbound::Node(node)
        }
    };
    let remotes = build_remotes(config, &outbounds, &direct)?;
    let updater = cache.filter(|_| !remotes.is_empty()).map(|cache| {
        let parallel = if hosted { PARALLEL_HOSTED } else { PARALLEL };
        let (sets, dns) = (rule_sets.clone(), dns.clone());
        Arc::new(Updater::new(
            sets,
            remotes,
            cache,
            dns,
            parallel,
            shared.notifier(),
        ))
    });
    let modes = Modes {
        // 入站开始接流量之前就是保存的模式
        initial: saved.mode.unwrap_or(config.route.default_mode),
        global: lookup_outbound(&outbounds, targets.global)?,
        direct,
    };
    let router = Router::new(rules, final_outbound, modes, ssids.current(), rule_sets);

    let nodes = || {
        outbounds.values().filter_map(|o| match o {
            Outbound::Node(node) => Some(node),
            Outbound::Group(_) => None,
        })
    };
    runtimes.extend(nodes().filter_map(|node| node.runtime()));
    let parts = Parts {
        router,
        dns,
        ssids,
        detours,
        groups,
        checker,
        runtimes,
        endpoints: nodes()
            .filter_map(|node| node.wireguard().cloned())
            .collect(),
        updater,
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

/// 远程规则集经哪个出站下载：`detour`，没写就是直连模式的目标（包括隐式的直连）。
fn build_remotes(
    config: &Config,
    outbounds: &Outbounds,
    direct: &Outbound,
) -> anyhow::Result<Vec<Remote>> {
    let mut remotes = Vec::new();
    for (index, c) in config.rule_sets.iter().enumerate() {
        let Some(url) = &c.url else { continue };
        let via = match &c.detour {
            Some(tag) => lookup_outbound(outbounds, tag)
                .with_context(|| format!("规则集 {} 的 detour", c.tag))?,
            None => direct.clone(),
        };
        let remote =
            Remote::new(index, c, url, via).with_context(|| format!("规则集 {}", c.tag))?;
        remotes.push(remote);
    }
    Ok(remotes)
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

#[cfg(test)]
mod tests;
