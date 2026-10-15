//! 路由：决定一条连接怎么处理（交给哪个出站，或者劫持成 DNS）。
//!
//! 从上往下匹配。规则分两类：
//! - 有 [`Action`] 的（配置里写了 `outbound` 或 `action`）是终点，命中就停止；
//! - 没有的只修改连接（比如 `override` 改写目标），然后继续往下匹配，后面的规则看到的是修改后的连接。
//!
//! 遇到第一条需要 IP 的规则时才解析域名，结果记在 Metadata 上，后面的规则直接用。
//! 路由可以修改 Metadata，但不碰网络：执行动作是 Tunnel 的事。

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;

use crate::config::MatchConfig;
use crate::dns::{Dns, Purpose, Query};
use crate::domain::{DomainPattern, normalize};
use crate::outbound::Outbound;
use crate::session::{Address, Metadata};

/// 一条规则命中后做什么。
pub enum Action {
    /// 交给出站。配置里的 `outbound: x` 就是它。
    Forward(Arc<Outbound>),
    /// 这条连接是 DNS 查询，交给 DNS 模块回答（配置里的 `action: hijack-dns`）。
    HijackDns,
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Action::Forward(outbound) => f.write_str(&outbound.tag),
            Action::HijackDns => f.write_str("hijack-dns"),
        }
    }
}

pub struct Router {
    rules: Vec<Rule>,
    final_action: Action,
}

pub struct Rule {
    inbound: Vec<String>,
    port: Vec<u16>,
    domain: Vec<DomainPattern>,
    ip_cidr: Vec<IpNet>,
    /// 命中时先把目标改成这个地址（配置里的 `override`）。
    override_dst: Option<Address>,
    /// 没有就继续匹配。
    action: Option<Action>,
}

impl Router {
    /// 规则里的引用已经由 config::build 解析好，这里不再查 tag。
    pub fn new(rules: Vec<Rule>, final_outbound: Arc<Outbound>) -> Self {
        Router {
            rules,
            final_action: Action::Forward(final_outbound),
        }
    }

    /// 可能会往 `meta.resolved` 里写入解析结果，可能改写 `meta.dst`。
    pub async fn route(&self, meta: &mut Metadata, dns: &Dns) -> &Action {
        let mut ctx = Context {
            meta,
            dns,
            resolve_attempted: false,
        };
        for rule in &self.rules {
            if !rule.matches(&mut ctx).await {
                continue;
            }
            if let Some(dst) = &rule.override_dst {
                ctx.set_dst(dst.clone());
            }
            if let Some(action) = &rule.action {
                return action;
            }
        }
        &self.final_action
    }
}

/// 一次路由过程中的状态。
struct Context<'a> {
    meta: &'a mut Metadata,
    dns: &'a Dns,
    /// 是否已经尝试过解析（失败也算），避免每条 IP 规则都重新解析一次。
    resolve_attempted: bool,
}

impl Context<'_> {
    /// 换一个目标。原来的解析结果属于旧目标，作废；后面的 IP 规则对新目标重新解析。
    fn set_dst(&mut self, dst: Address) {
        self.meta.dst = dst;
        self.meta.resolved = None;
        self.resolve_attempted = false;
    }

    /// 取目标 IP：目标本来就是 IP 就直接用；是域名就解析一次，结果记到 `meta.resolved`。
    /// 只有规则真正需要 IP 时才会调用，这就是"惰性解析"。解析失败时为空。
    async fn ips(&mut self) -> Vec<IpAddr> {
        let domain = match &self.meta.dst {
            Address::Ip(addr) => return vec![addr.ip()],
            Address::Domain(domain, _) => domain,
        };
        if !self.resolve_attempted {
            self.resolve_attempted = true;
            let query = Query {
                domain,
                inbound: &self.meta.inbound,
                purpose: Purpose::Route,
            };
            match self.dns.resolve(&query).await {
                Ok(resolved) => self.meta.resolved = Some(resolved),
                Err(e) => tracing::warn!("路由解析 {domain} 失败: {e}"),
            }
        }
        self.meta
            .resolved
            .as_ref()
            .map_or_else(Vec::new, |r| r.ips.clone())
    }
}

impl Rule {
    pub fn new(m: &MatchConfig, override_dst: Option<Address>, action: Option<Action>) -> Self {
        Rule {
            inbound: m.inbound.clone(),
            port: m.port.clone(),
            domain: m.domain.iter().map(|d| DomainPattern::parse(d)).collect(),
            ip_cidr: m.ip_cidr.clone(),
            override_dst,
            action,
        }
    }

    async fn matches(&self, ctx: &mut Context<'_>) -> bool {
        let meta = &*ctx.meta;
        // 先判断不需要解析的条件；任何一个不满足就提前返回，不会触发解析
        if !self.inbound.is_empty() && !self.inbound.contains(&meta.inbound) {
            return false;
        }
        if !self.port.is_empty() && !self.port.contains(&meta.dst.port()) {
            return false;
        }
        if !self.domain.is_empty() {
            let Address::Domain(domain, _) = &meta.dst else {
                return false;
            };
            let domain = normalize(domain);
            if !self.domain.iter().any(|p| p.matches(&domain)) {
                return false;
            }
        }
        // 最后才判断 IP：只有前面的条件都满足，才值得为它解析。
        // 解析出多个 IP 时，有一个命中就算命中（和 sing-box 一致）
        if !self.ip_cidr.is_empty() {
            let ips = ctx.ips().await;
            if !ips
                .iter()
                .any(|ip| self.ip_cidr.iter().any(|net| net.contains(ip)))
            {
                return false;
            }
        }
        true
    }
}
