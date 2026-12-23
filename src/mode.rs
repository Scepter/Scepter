//! 出站模式：规则 / 全局 / 直连（docs/design/mode.md）。
//!
//! 这里只有模式本身和给宿主看的状态；模式怎么影响路由在 [`Router`](crate::route::Router)，
//! 目标怎么从配置算出来在 config/plan.rs。

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Mode {
    /// 按路由规则。
    #[default]
    Rule,
    /// 普通转发全部交给 `route.global`。
    Global,
    /// 普通转发全部交给 `route.direct`。
    Direct,
}

impl Mode {
    const ALL: [Mode; 3] = [Mode::Rule, Mode::Global, Mode::Direct];

    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Rule => "rule",
            Mode::Global => "global",
            Mode::Direct => "direct",
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Mode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self> {
        Mode::ALL
            .into_iter()
            .find(|m| m.as_str() == s)
            .ok_or_else(|| anyhow::anyhow!("出站模式 `{s}` 不存在，可选 rule、global、direct"))
    }
}

/// 运行中可以切换的模式。读写都不加锁：一条连接只在路由开始时读一次。
pub(crate) struct ModeCell(AtomicU8);

impl ModeCell {
    pub fn new(mode: Mode) -> Self {
        ModeCell(AtomicU8::new(mode as u8))
    }

    pub fn get(&self) -> Mode {
        Mode::ALL[usize::from(self.0.load(Ordering::Relaxed))]
    }

    pub fn set(&self, mode: Mode) {
        self.0.store(mode as u8, Ordering::Relaxed);
    }
}

/// 现在的模式和两个强制模式的目标（出站的 tag），给宿主显示。
/// 序列化成 FFI 的 `scepter_mode` 返回的 JSON，也是 `scepter_preview` 里的 `mode`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ModeInfo {
    pub mode: Mode,
    /// 全局模式交给的节点或分组。
    pub global: String,
    /// 直连模式交给的 direct 节点（配置里没有时是内核自己建的 `/direct`）。
    pub direct: String,
}
