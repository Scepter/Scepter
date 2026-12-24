//! 分组（`groups`，docs/design/groups.md）。

use std::time::Duration;

use serde::Deserialize;

use super::de::{duration_ms, opt_duration_ms, present_map};
use super::secret::Url;

/// 分组：`groups` 里的一项，在成员里选一个（docs/design/groups.md）。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum GroupConfig {
    /// 手动选择。
    Selector(SelectorConfig),
    /// 选延迟最低的成员。
    UrlTest(AutoGroupConfig),
    /// 按顺序用第一个可用的成员。
    Fallback(AutoGroupConfig),
    /// 每条新连接、每个新 UDP flow 轮流用可用的成员。
    LoadBalance(AutoGroupConfig),
}

impl GroupConfig {
    pub fn tag(&self) -> &str {
        match self {
            GroupConfig::Selector(c) => &c.tag,
            GroupConfig::UrlTest(c) | GroupConfig::Fallback(c) | GroupConfig::LoadBalance(c) => {
                &c.tag
            }
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            GroupConfig::Selector(_) => "selector",
            GroupConfig::UrlTest(_) => "url-test",
            GroupConfig::Fallback(_) => "fallback",
            GroupConfig::LoadBalance(_) => "load-balance",
        }
    }

    /// 点名的成员，按书写顺序。
    pub fn members(&self) -> &[String] {
        match self {
            GroupConfig::Selector(c) => &c.members,
            GroupConfig::UrlTest(c) | GroupConfig::Fallback(c) | GroupConfig::LoadBalance(c) => {
                &c.members
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SelectorConfig {
    pub tag: String,
    /// 点名的目标（节点、端点或分组），可以写在后面，不能重复。
    pub members: Vec<String>,
    /// 没有保存过选择时用哪个，必须是直接成员。不写就是第一个。
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default, deserialize_with = "present_map")]
    pub ui: Option<GroupUi>,
}

/// 分组给界面用的设置（docs/design/groups.md 2.1）。内核只解析、原样交给 App，不影响路由和选择。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct GroupUi {
    /// 策略页不单独列出这个分组。它照样能被路由、被别的分组当成员选。
    #[serde(default)]
    pub hidden: bool,
}

/// url-test、fallback 和 load-balance：按健康检查的结果自动选（docs/design/groups.md 第 4、6 节）。
/// 两者字段相同，只有 url-test 能写 `tolerance`（build 检查）。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct AutoGroupConfig {
    pub tag: String,
    pub members: Vec<String>,
    /// 测试地址，`http://` 或 `https://`。
    #[serde(default = "default_test_url")]
    pub url: Url,
    /// 测试地址正常返回的状态码。
    #[serde(default = "default_expect")]
    pub expect: u16,
    #[serde(default = "default_interval", deserialize_with = "duration_ms")]
    pub interval: Duration,
    /// 一次测试最多等多久，从开始拨号到收到状态行。
    #[serde(default = "default_test_timeout", deserialize_with = "duration_ms")]
    pub timeout: Duration,
    /// 多久没有新连接经过它就停止定时测试。
    #[serde(default = "default_idle", deserialize_with = "duration_ms")]
    pub idle: Duration,
    /// url-test：新的最快成员要比现在用的快这么多才换。默认 50ms。
    #[serde(default, deserialize_with = "opt_duration_ms")]
    pub tolerance: Option<Duration>,
    #[serde(default, deserialize_with = "present_map")]
    pub ui: Option<GroupUi>,
}

pub fn default_test_url() -> Url {
    "http://www.gstatic.com/generate_204".into()
}

pub fn default_expect() -> u16 {
    204
}

pub fn default_interval() -> Duration {
    Duration::from_secs(5 * 60)
}

pub fn default_test_timeout() -> Duration {
    Duration::from_secs(5)
}

fn default_idle() -> Duration {
    Duration::from_secs(30 * 60)
}
