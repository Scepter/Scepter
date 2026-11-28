//! 运行中的内核的控制接口：查看分组、手动切换。给 App（经 FFI）和嵌入内核的程序用。
//!
//! [`Control`] 可以 clone，和 [`Instance`](crate::Instance) 分开持有：FFI 把 `Instance`
//! 移进等待它结束的任务里，App 仍然要能切换分组。所有调用都只读写内存，很快，不等网络。

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context;

pub use crate::outbound::{GroupInfo, MemberInfo};
use crate::tunnel::Tunnel;

/// 启动时恢复的分组选择：`{分组 tag → 成员 tag}`。由宿主保存：切换成功后宿主自己记下来，
/// 下次启动时交给内核（docs/design/groups.md 第 7 节）。成员已经不在分组里时忽略，回到默认。
pub type Selections = HashMap<String, String>;

#[derive(Clone)]
pub struct Control {
    tunnel: Arc<Tunnel>,
}

impl Control {
    pub(crate) fn new(tunnel: Arc<Tunnel>) -> Self {
        Control { tunnel }
    }

    /// 所有分组的状态，内层的在前。只读，不改变任何状态。
    pub fn groups(&self) -> Vec<GroupInfo> {
        self.tunnel.groups().iter().map(|g| g.info()).collect()
    }

    /// 立即测一个分组：按它的测试条件（selector 用默认的）测它每个直接成员现在的叶节点。
    /// 放进队列就返回；这个分组正在测时不重复测。结果之后从 [`groups`](Self::groups) 读。
    pub fn probe(&self, group: &str) -> anyhow::Result<()> {
        let group = self.find(group)?;
        let checker = self.tunnel.checker();
        if !checker.is_running() {
            anyhow::bail!("健康检查没有在运行（内核已经停止）");
        }
        let id = group.id();
        checker.request(|r| {
            r.groups.insert(id);
        });
        Ok(())
    }

    fn find(&self, group: &str) -> anyhow::Result<&crate::outbound::Group> {
        self.tunnel
            .groups()
            .iter()
            .find(|g| g.tag() == group)
            .map(|g| &**g)
            .with_context(|| format!("分组 `{group}` 不存在"))
    }

    /// 把 selector 分组 `group` 切换到它的直接成员 `member`。之后的连接用新选择，已有的不受影响。
    pub fn select(&self, group: &str, member: &str) -> anyhow::Result<()> {
        self.find(group)?.select(member)
    }
}
