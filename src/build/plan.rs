//! 分组的规划：从配置算出每个分组的直接成员、启动时的选择和检查过的参数，不建任何运行时对象。
//!
//! 启动（[`build`](super::build)）和 App 的离线预览（[`Config::preview`]）
//! 都从这里拿分组，规则只写这一份（docs/design/groups.md 第 8 节）。这里不能用到 `Node`、`Dns`、TLS：
//! App 只链接预览这条路径，用到了就会把它们带进 App。

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use anyhow::{Context, bail};

use crate::config::{AutoGroupConfig, Config, GroupConfig, GroupUi, NodeConfig, Target};
use crate::health::{Condition, TestUrl};
use crate::mode::ModeInfo;
use crate::outbound::GroupKind;
use crate::storage::{SavedPolicy, Selections};

/// 分组最多嵌套几层（只有节点的分组是 1 层）。实际配置很少超过 3 层；限制它是为了建分组的递归不会耗尽栈：
/// 准备（`HostedPrepared`）、预览也走这里，栈溢出没法当成配置错误返回给 App。
pub(super) const MAX_GROUP_DEPTH: usize = 16;

/// 规划好的一个分组。
pub(crate) struct PlannedGroup<'a> {
    pub tag: &'a str,
    /// 直接成员的 tag，按书写顺序，不为空、不重复。
    pub members: Vec<&'a str>,
    /// 启动时选中的成员（`members` 的下标）。
    pub selected: usize,
    pub kind: GroupKind,
    /// 自动分组的测试条件。selector 是 `None`：手动测试用所有 selector 共用的默认条件。
    pub condition: Option<Condition>,
    pub interval: Duration,
    /// 给界面用的设置，原样传给快照和预览。
    pub ui: Option<&'a GroupUi>,
}

/// 规划的结果。
pub(crate) struct Plan<'a> {
    /// 所有分组，依赖顺序（内层在前）：按这个顺序建、重新计算选择。
    pub groups: Vec<PlannedGroup<'a>>,
    /// 配置里的书写顺序，`groups` 的下标：快照、预览按这个顺序列出。
    pub listing: Vec<usize>,
}

/// 所有目标（节点、端点、分组）按 tag 索引，tag 检查过。分组规划和模式目标都从它查，一次启动只建一次。
pub(crate) struct Index<'a> {
    config: &'a Config,
    by_tag: HashMap<&'a str, Target<'a>>,
}

/// 检查所有目标的 tag，建索引。
pub(crate) fn index(config: &Config) -> anyhow::Result<Index<'_>> {
    let mut by_tag = HashMap::new();
    for c in config.targets() {
        let tag = c.tag();
        // id 按第一个 `/` 切分 provider 和 tag（docs/design/providers.md 5.2）
        if tag.contains('/') {
            bail!("tag `{tag}` 不能包含 `/`");
        }
        // id 要放进 Control API 的路径里（docs/design/control-api.md 4.1）：空的定位不到，
        // `.`、`..` 会被客户端和中间的代理当成路径的一部分折叠掉
        if matches!(tag, "" | "." | "..") {
            bail!("tag 不能是空的，也不能是 `.`、`..`");
        }
        // YAML 的转义能写出 NUL。经过 C 字符串（FFI 的 scepter_select）时会被截断，可能切到别的成员
        if tag.contains('\0') {
            bail!("tag `{}` 不能包含 NUL", tag.escape_debug());
        }
        if by_tag.insert(tag, c).is_some() {
            bail!("tag `{tag}` 重复（节点、端点、分组共用一个名字空间）");
        }
    }
    Ok(Index { config, by_tag })
}

/// 按依赖顺序（内层在前）规划所有分组，没被路由引用的也在。
/// 成员图成环时报错，给出整条环。`selections` 是宿主保存的选择（见 [`Selections`]）。
pub(crate) fn plan<'a>(index: &Index<'a>, selections: &Selections) -> anyhow::Result<Plan<'a>> {
    let mut planner = Planner {
        by_tag: &index.by_tag,
        planned: HashMap::new(),
        groups: Vec::new(),
        path: Vec::new(),
        selections,
        reaches_lb: HashMap::new(),
    };
    let listing = index
        .config
        .groups
        .iter()
        .map(|c| {
            planner.visit(c.tag())?;
            Ok(planner.planned[c.tag()].index)
        })
        .collect::<anyhow::Result<_>>()?;
    for group in selections.keys() {
        if !planner.groups.iter().any(|g| g.tag == group) {
            tracing::debug!("保存的选择里的分组 `{group}` 已经不在配置里，忽略");
        }
    }
    Ok(Plan {
        groups: planner.groups,
        listing,
    })
}

/// 规划好的一个分组在规划过程中的记录。
struct Planned {
    /// 有几层（见 [`MAX_GROUP_DEPTH`]）。按层数检查，结果和分组的书写顺序无关。
    depth: usize,
    /// 在 `Planner::groups` 里的下标。
    index: usize,
}

/// 深度优先规划分组：成员是还没规划的分组时先规划它。
struct Planner<'a, 's> {
    by_tag: &'s HashMap<&'a str, Target<'a>>,
    /// 规划好的分组，也用来判断一个分组是否已经规划好。
    planned: HashMap<&'a str, Planned>,
    /// 规划好的分组，内层在前。
    groups: Vec<PlannedGroup<'a>>,
    /// 正在规划的分组，从外到内。再次遇到其中一个就是成环。
    path: Vec<&'a str>,
    selections: &'s Selections,
    /// 规划好的分组里，经过（或者本身就是）load-balance 的，值是那个 load-balance 的 tag。
    reaches_lb: HashMap<&'a str, &'a str>,
}

impl<'a> Planner<'a, '_> {
    /// `tag` 一定在 `by_tag` 里。是节点时什么都不做。
    fn visit(&mut self, tag: &'a str) -> anyhow::Result<()> {
        let Target::Group(config) = self.by_tag[tag] else {
            return Ok(());
        };
        if self.planned.contains_key(tag) {
            return Ok(());
        }
        if let Some(start) = self.path.iter().position(|&t| t == tag) {
            let mut cycle = self.path[start..].to_vec();
            cycle.push(tag);
            bail!("分组成环：{}", cycle.join(" → "));
        }
        self.path.push(tag);
        // 正在规划的这一串已经超过上限，它们里最外层的那个一定超过了；先停下，不再往深处递归
        if self.path.len() > MAX_GROUP_DEPTH {
            bail!(
                "分组嵌套超过 {MAX_GROUP_DEPTH} 层：{}",
                self.path.join(" → ")
            );
        }
        let mut members: Vec<&'a str> = Vec::new();
        let mut seen = HashSet::new();
        let mut depth = 1;
        for name in config.members() {
            let name = name.as_str();
            if !seen.insert(name) {
                bail!("分组 {tag} 的成员 `{name}` 重复");
            }
            if !self.by_tag.contains_key(name) {
                bail!("分组 {tag} 的成员 `{name}` 不存在");
            }
            self.visit(name)?;
            members.push(name);
            if let Some(p) = self.planned.get(name) {
                depth = depth.max(p.depth + 1);
            }
        }
        self.path.pop();
        if depth > MAX_GROUP_DEPTH {
            bail!("分组 {tag} 嵌套超过 {MAX_GROUP_DEPTH} 层");
        }
        if members.is_empty() {
            bail!("分组 {tag} 的 members 不能为空");
        }
        // 自动分组按成员"现在的叶节点"评分，load-balance 没有固定的叶节点（下一次就轮到别的了），
        // 所以自动分组经任何路径点名到 load-balance 都不行；selector → load-balance 可以
        let lb_member = members
            .iter()
            .find_map(|&m| self.reaches_lb.get(m).map(|&lb| (m, lb)));
        let is_lb = matches!(config, GroupConfig::LoadBalance(_));
        if let Some((member, lb)) = lb_member {
            if !matches!(config, GroupConfig::Selector(_)) {
                bail!(
                    "分组 {tag}：自动选择的分组不能经过 load-balance（成员 `{member}` 经过 `{lb}`），它没有固定的节点可以评分"
                );
            }
            self.reaches_lb.insert(tag, lb);
        } else if is_lb {
            self.reaches_lb.insert(tag, tag);
        }
        let group = self
            .group(tag, config, members)
            .with_context(|| format!("分组 {tag}"))?;
        let index = self.groups.len();
        self.groups.push(group);
        self.planned.insert(tag, Planned { depth, index });
        Ok(())
    }

    /// 按种类检查参数。成员已经展开好。
    fn group(
        &self,
        tag: &'a str,
        config: &'a GroupConfig,
        members: Vec<&'a str>,
    ) -> anyhow::Result<PlannedGroup<'a>> {
        let (selected, kind, condition, interval, ui) = match config {
            GroupConfig::Selector(c) => {
                let saved = self.selections.get(tag).map(String::as_str);
                let selected = initial_selection(tag, &members, c.default.as_deref(), saved)?;
                let interval = crate::config::default_interval();
                (selected, GroupKind::Selector, None, interval, c.ui.as_ref())
            }
            GroupConfig::UrlTest(c) => {
                let tolerance = c.tolerance.unwrap_or(Duration::from_millis(50));
                let kind = GroupKind::UrlTest {
                    idle: c.idle,
                    tolerance,
                };
                (0, kind, Some(auto_condition(c)?), c.interval, c.ui.as_ref())
            }
            GroupConfig::Fallback(c) => {
                if c.tolerance.is_some() {
                    bail!("tolerance 只有 url-test 能写");
                }
                let kind = GroupKind::Fallback { idle: c.idle };
                (0, kind, Some(auto_condition(c)?), c.interval, c.ui.as_ref())
            }
            GroupConfig::LoadBalance(c) => {
                if c.tolerance.is_some() {
                    bail!("tolerance 只有 url-test 能写");
                }
                let kind = GroupKind::LoadBalance { idle: c.idle };
                (0, kind, Some(auto_condition(c)?), c.interval, c.ui.as_ref())
            }
        };
        Ok(PlannedGroup {
            tag,
            members,
            selected,
            kind,
            condition,
            interval,
            ui,
        })
    }
}

/// selector 启动时的选择：宿主保存的（docs/design/groups.md 第 7 节）→ `default` → 第一个。
/// `default` 不是成员时报错（保存的选择有效也一样）；保存的成员已经不在分组里（改了配置）时忽略，记一条警告。
fn initial_selection(
    tag: &str,
    members: &[&str],
    default: Option<&str>,
    saved: Option<&str>,
) -> anyhow::Result<usize> {
    let find = |name: &str| members.iter().position(|&m| m == name);
    let default = match default {
        None => 0,
        Some(name) => match find(name) {
            Some(i) => i,
            None => bail!("default `{name}` 不是这个分组的成员"),
        },
    };
    let Some(saved) = saved else {
        return Ok(default);
    };
    Ok(find(saved).unwrap_or_else(|| {
        tracing::warn!(
            "分组 {tag} 保存的选择 `{saved}` 已经不是成员，改用 {}",
            members[default]
        );
        default
    }))
}

/// 检查自动分组的测试参数，得到测试条件。
fn auto_condition(c: &AutoGroupConfig) -> anyhow::Result<Condition> {
    for (name, value) in [
        ("interval", c.interval),
        ("timeout", c.timeout),
        ("idle", c.idle),
    ] {
        if value.is_zero() {
            bail!("{name} 不能是 0");
        }
    }
    if c.timeout > c.interval {
        bail!("timeout 不能超过 interval");
    }
    // 计时用毫秒加减，太大会溢出；再长也没有意义
    let max = Duration::from_secs(7 * 24 * 60 * 60);
    if c.interval > max || c.idle > max {
        bail!("interval、idle 不能超过 7 天");
    }
    if !(200..=599).contains(&c.expect) {
        bail!("expect 要是 200 到 599 之间的状态码");
    }
    Ok(Condition {
        url: TestUrl::parse(&c.url).context("url")?,
        expect: c.expect,
        timeout: c.timeout,
    })
}

/// 一个分组启动时的状态，[`Inputs::preview`](crate::Inputs::preview) 的结果，
/// 序列化成 FFI 的 `scepter_preview` 返回的 JSON。没有健康状态：预览不测速。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct GroupPreview {
    pub tag: String,
    /// 配置里的 `type`，比如 `selector`。
    #[serde(rename = "type")]
    pub kind: &'static str,
    /// 直接成员，按书写顺序。
    pub members: Vec<MemberPreview>,
    /// 启动时选中的直接成员，只有 selector 有：按保存的 → `default` → 第一个。自动分组是 `None`：
    /// 还没有测试结果，启动时暂用的第一个成员不算选择（选择不持久化，见 docs/design/groups.md 7.1）。
    pub selected: Option<String>,
    /// 配置里写了 `ui` 才有。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ui: Option<GroupUi>,
}

/// 预览里的一个直接成员。
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct MemberPreview {
    pub tag: String,
    /// 配置里的 `type`：节点是协议（`direct`、`socks`、`trojan`），分组是分组的种类。
    #[serde(rename = "type")]
    pub kind: &'static str,
}

impl GroupPreview {
    /// `kinds`：所有目标的 tag 到 `type`。
    pub(super) fn new(g: &PlannedGroup<'_>, kinds: &HashMap<&str, &'static str>) -> Self {
        GroupPreview {
            tag: g.tag.to_string(),
            kind: g.kind.name(),
            members: g
                .members
                .iter()
                .map(|&m| MemberPreview {
                    tag: m.to_string(),
                    kind: kinds[m],
                })
                .collect(),
            selected: matches!(g.kind, GroupKind::Selector)
                .then(|| g.members[g.selected].to_string()),
            ui: g.ui.cloned(),
        }
    }
}

/// 内核自己建的直连节点的 tag：配置里一个 `type: direct` 的节点也没有时用（docs/design/mode.md 第 4 节）。
/// 带 `/`，配置里的 tag 不会和它重名；它不在出站表里，分组、规则不能引用它。
pub(crate) const IMPLICIT_DIRECT: &str = "/direct";

/// 全局、直连两个模式交给谁，从 `route.global`、`route.direct` 和它们的默认值算出来，检查过引用。
/// 启动和离线预览（[`Config::preview`]）共用。
pub(crate) struct ModeTargets<'a> {
    /// 节点或分组。
    pub global: &'a str,
    /// direct 节点；`None` 是配置里没有，用内核自己建的 [`IMPLICIT_DIRECT`]。
    pub direct: Option<&'a str>,
}

impl ModeTargets<'_> {
    /// 直连模式实际交给的节点的 tag。
    pub fn direct_tag(&self) -> &str {
        self.direct.unwrap_or(IMPLICIT_DIRECT)
    }
}

/// 从 [`index`] 查：单独预览模式时也检查所有目标的 tag，不会接受启动时通不过的配置。
pub(crate) fn mode_targets<'a>(index: &Index<'a>) -> anyhow::Result<ModeTargets<'a>> {
    let config = index.config;
    let route = &config.route;
    let find = |tag: &str| index.by_tag.get(tag).copied();
    let global = route.global.as_deref().unwrap_or(&route.final_outbound);
    if find(global).is_none() {
        bail!("route.global：`{global}` 不存在");
    }
    let direct = match &route.direct {
        Some(tag) => match find(tag) {
            Some(Target::Node(NodeConfig::Direct(_))) => Some(tag.as_str()),
            Some(_) => bail!("route.direct：`{tag}` 不是 direct 节点"),
            None => bail!("route.direct：`{tag}` 不存在"),
        },
        None => config.outbounds.iter().find_map(|c| match c {
            NodeConfig::Direct(d) => Some(d.tag.as_str()),
            _ => None,
        }),
    };
    Ok(ModeTargets { global, direct })
}

impl Config {
    /// 启动时各分组的状态（按书写顺序）和出站模式，见 [`Inputs::preview`](crate::Inputs::preview)。
    pub(crate) fn preview(
        &self,
        saved: &SavedPolicy,
    ) -> anyhow::Result<(Vec<GroupPreview>, ModeInfo)> {
        let index = index(self)?;
        let plan = plan(&index, &saved.selections)?;
        let kinds = self.targets().map(|c| (c.tag(), c.kind())).collect();
        let groups = plan
            .listing
            .iter()
            .map(|&i| GroupPreview::new(&plan.groups[i], &kinds))
            .collect();
        let targets = mode_targets(&index)?;
        let mode = ModeInfo {
            mode: saved.mode.unwrap_or(self.route.default_mode),
            global: targets.global.to_string(),
            direct: targets.direct_tag().to_string(),
        };
        Ok((groups, mode))
    }
}
