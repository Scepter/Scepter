//! 配置文件结构。这里只是"把 YAML 读成 Rust 结构体"；
//! 引用检查和组装运行时对象在 [`build`](crate::build)。每一节一个文件，共用的读法在 [`de`]。

mod control;
mod de;
mod dns;
mod endpoint;
mod group;
mod inbound;
mod limits;
mod outbound;
mod route;
mod secret;
mod strict;
mod transport;

pub use control::{ControlApiConfig, ControlListen};
pub use de::parse_bandwidth;
pub use dns::*;
pub use endpoint::*;
pub use group::*;
pub use inbound::*;
pub use limits::LimitsConfig;
pub use outbound::*;
pub use route::*;
pub use secret::{Secret, Url, mask_url};
pub use transport::*;

use anyhow::Context;
use serde::Deserialize;

use self::inbound::DESKTOP_TUN_MTU;
use self::limits::LimitsInput;
use self::strict::Strict;

/// 解析好的配置，没写的项已经按 [`Defaults`] 补齐。只能从文本解析（[`Config::parse`]、[`Config::parse_with`]）：
/// 解析前对整份文本的检查不能绕过。
#[derive(Debug)]
pub struct Config {
    pub dns: DnsConfig,
    pub inbounds: Vec<InboundConfig>,
    /// 节点。
    pub outbounds: Vec<NodeConfig>,
    /// 端点（docs/design/endpoint.md）。出站侧和节点一样能被分组、路由、DNS detour 引用（第 4 节）。
    pub endpoints: Vec<EndpointConfig>,
    pub groups: Vec<GroupConfig>,
    pub route: RouteConfig,
    /// 规则集（docs/design/rule-set.md），路由规则和 DNS 分流表用 `rule-set` 引用。
    pub rule_sets: Vec<RuleSetConfig>,
    pub limits: LimitsConfig,
    /// Control API（docs/design/control-api.md）。没写就不开。内核只检查；服务由宿主启动（[`crate::api`]），
    /// 托管模式不起。
    pub control_api: Option<ControlApiConfig>,
}

/// 配置文件里写的样子：没写的 `limits` 项、tun 的 `mtu` 还是 `None`，[`resolve`](Self::resolve) 时补齐。
#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct ConfigInput {
    dns: DnsConfig,
    inbounds: Vec<InboundConfig>,
    #[serde(default)]
    outbounds: Vec<NodeConfig>,
    #[serde(default)]
    endpoints: Vec<EndpointConfig>,
    #[serde(default)]
    groups: Vec<GroupConfig>,
    route: RouteConfig,
    #[serde(default)]
    rule_sets: Vec<RuleSetConfig>,
    #[serde(default)]
    limits: LimitsInput,
    #[serde(default)]
    control_api: Option<ControlApiConfig>,
}

impl ConfigInput {
    fn resolve(mut self, defaults: &Defaults) -> Config {
        for inbound in &mut self.inbounds {
            if let InboundConfig::Tun(tun) = inbound {
                tun.mtu.get_or_insert(defaults.tun_mtu);
            }
        }
        Config {
            dns: self.dns,
            inbounds: self.inbounds,
            outbounds: self.outbounds,
            endpoints: self.endpoints,
            groups: self.groups,
            route: self.route,
            rule_sets: self.rule_sets,
            limits: self.limits.resolve(&defaults.limits),
            control_api: self.control_api,
        }
    }
}

impl Config {
    /// 所有可以引用的目标：节点、端点、分组，各按书写顺序。
    pub fn targets(&self) -> impl Iterator<Item = Target<'_>> {
        let nodes = self.outbounds.iter().map(Target::Node);
        let endpoints = self.endpoints.iter().map(Target::Endpoint);
        nodes
            .chain(endpoints)
            .chain(self.groups.iter().map(Target::Group))
    }

    /// 要有入站。会接受对端访问的端点也是（和 `WireGuard::wants_inbound` 一样）。
    /// 准备之前就要检查：准备会换上下载好的规则集新版本。
    pub(crate) fn check_inbounds(&self) -> anyhow::Result<()> {
        let accepts = |c: &EndpointConfig| match c {
            EndpointConfig::Wireguard(wg) => wg.listen_port.is_some() || !wg.accept.is_empty(),
        };
        if self.inbounds.is_empty() && !self.endpoints.iter().any(accepts) {
            anyhow::bail!("没有配置任何入站");
        }
        Ok(())
    }

    /// 从文本解析，没写的项用桌面的默认值。只收文本、不读文件；从文件读用
    /// [`FileSource::load`](crate::FileSource::load)。
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        Self::parse_with(text, &Defaults::default())
    }

    /// 从文本解析，没写的项用 `defaults`：`limits` 按项补，每个 tun 入站没写 `mtu` 时用 `defaults.tun_mtu`。
    /// 写了的照旧按写的（包括写成和桌面默认值一样的）。
    pub fn parse_with(text: &str, defaults: &Defaults) -> anyhow::Result<Self> {
        Strict::check(text).context("配置格式错误")?;
        let input: ConfigInput = serde_yaml_ng::from_str(text).context("配置格式错误")?;
        Ok(input.resolve(defaults))
    }
}

/// 配置里没写的项用什么值。和平台有关的默认值由宿主层按平台选一份（托管模式下是 `ffi/` 里的一个函数），
/// 内核里不按 `target_os` 分支，见 docs/design/platform.md「宿主接口」。
#[derive(Debug, Clone)]
pub struct Defaults {
    pub limits: LimitsConfig,
    /// tun 入站没写 `mtu` 时用它。
    pub tun_mtu: u16,
}

impl Default for Defaults {
    /// 桌面上的默认值。
    fn default() -> Self {
        Defaults {
            limits: LimitsConfig::default(),
            tun_mtu: DESKTOP_TUN_MTU,
        }
    }
}

impl Defaults {
    /// 换成内存受限环境的 `limits`（[`LimitsConfig::constrained`]）。
    pub fn with_constrained_limits(mut self) -> Self {
        self.limits = LimitsConfig::constrained();
        self
    }

    pub fn with_tun_mtu(mut self, mtu: u16) -> Self {
        self.tun_mtu = mtu;
        self
    }
}

#[cfg(test)]
mod tests;
