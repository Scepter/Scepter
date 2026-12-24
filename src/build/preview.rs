//! 隧道没在运行时的预览和预选（docs/design/groups.md 7.1）：只用到分组的规划，不建运行时对象。

use anyhow::{Context, bail};

use super::plan::{GroupPreview, index, mode_targets, plan};
use crate::config::Config;
use crate::mode::ModeInfo;
use crate::storage::fs::Access;
use crate::storage::{Choice, Inputs, PolicyProblems, SavedPolicy};

/// 启动时会是什么样：各分组（按书写顺序）和出站模式。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Preview {
    pub groups: Vec<GroupPreview>,
    pub mode: ModeInfo,
    pub problems: PolicyProblems,
}

/// [`Inputs::preselect`] 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preselected {
    Saved,
    /// 配置文件已经不是这一份：没有写。
    ConfigChanged,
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

impl Inputs {
    /// 不需要实例，也不建任何运行时对象、不读名单、不联网：给 App 在隧道没运行时显示、预选
    /// （docs/design/groups.md 7.1）。规则和启动时完全相同（同一份代码），但只检查分组和模式的目标，
    /// 路由、DNS、TUN 的错误要到启动时才报。
    pub fn preview(&self) -> anyhow::Result<Preview> {
        let (groups, mode) = self.config.preview(&self.saved)?;
        Ok(Preview {
            groups,
            mode,
            problems: self.problems.clone(),
        })
    }

    /// 实例没在运行时预先选好，下次启动生效。按这一份配置检查，持锁确认配置文件还是这一份才写。
    /// 会阻塞（等锁、写盘）。
    pub fn preselect(&self, choice: &Choice, access: Access<'_>) -> anyhow::Result<Preselected> {
        let Some(files) = &self.files else {
            bail!("没有文件来源（只给了配置文本），不能保存");
        };
        // 模式的目标也在这里检查
        let (groups, _) = self.config.preview(&self.saved)?;
        if let Choice::Member { group, member } = choice {
            let found = groups
                .iter()
                .find(|g| &g.tag == group)
                .with_context(|| format!("分组 `{group}` 不存在"))?;
            if found.kind != "selector" {
                bail!("分组 {group} 是自动选择的，只有 selector 能手动切换");
            }
            if !found.members.iter().any(|m| &m.tag == member) {
                bail!("`{member}` 不是分组 {group} 的成员");
            }
        }
        Ok(
            match files.save_if_unchanged(choice, self.digest(), access)? {
                true => Preselected::Saved,
                false => Preselected::ConfigChanged,
            },
        )
    }
}
