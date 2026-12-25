//! 路由一条连接或一个 flow，选到节点：反查目标、走规则（停在嗅探规则时交回去，读到首包再续判）、
//! 对分组 `pick` 一次，结果记进连接表和日志。TCP、UDP、ping 共用；怎么执行结果（拨号、拒绝）各管各的。

use std::io;
use std::sync::Arc;
use std::time::Duration;

use super::Tunnel;
use super::connections::{DomainSource, Handle, Route};
use crate::dns::Reversed;
use crate::mode::Mode;
use crate::outbound::Picked;
use crate::route::{Action, RejectMethod, Resume, Verdict};
use crate::session::{Address, Metadata};
use crate::sniff::{Found, Protocols};

/// 路由并选到节点的结果。
pub(crate) enum Target {
    /// 交给这个节点（已经从分组里选出来了，`Picked` 里还有经过的分组）。
    Forward(Picked),
    /// 被劫持的 DNS 查询，由 DNS 模块回答。
    Dns,
    /// 被规则拒绝。
    Reject(RejectMethod),
    /// 走到了嗅探规则，还没裁定：读到首包后 [`Tunnel::resume_until`]（docs/design/sniff.md 第 4 节）。
    Sniff(Box<Paused>),
}

/// 停在嗅探规则的路由。
pub struct Paused {
    resume: Resume,
    trail: Trail,
}

impl Paused {
    /// 要嗅的协议（已经按连接的网络筛过）。
    pub fn protocols(&self) -> Protocols {
        self.resume.protocols
    }

    /// 首包最多等多久。
    pub fn timeout(&self) -> Duration {
        self.resume.rule.timeout
    }
}

/// 路由过程中给连接表和日志记下的：客户端原来的目标，反查、嗅出的域名，规则改写之前的目标。
struct Trail {
    original: Address,
    restored: Address,
    domain: Option<(Arc<str>, DomainSource)>,
}

impl Tunnel {
    /// 在 `deadline` 之前路由完（按模式 `mode`），超时算出错。
    pub(crate) async fn route_until(
        &self,
        meta: &mut Metadata,
        conn: &Handle,
        mode: Mode,
        deadline: tokio::time::Instant,
    ) -> io::Result<Target> {
        match tokio::time::timeout_at(deadline, self.route_in(meta, conn, mode)).await {
            Ok(target) => target,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("连接 {} 超时", meta.dst),
            )),
        }
    }

    /// 路由，是分组的话选到节点，结果记进连接表（`conn`）和日志。TCP 连接和 UDP flow 共用。
    /// 只在这里选一次：之后拨号、建 UDP 通道、解析目标都用选出来的节点，期间切换选择也不影响它
    /// （docs/design/groups.md 3.1）。
    ///
    /// 路由前先反查一次目标 IP（[`Dns::reverse`]）：假 IP 换回域名，之后和客户端直接给出域名一样处理
    /// （UDP 的 flow 仍按假 IP 记，回包换回假 IP，见 udp/mapping.rs）；查不到映射的假 IP 不能猜，拒绝。
    /// 真实 IP 的反查结果只记成提示。
    #[cfg(test)]
    pub(super) async fn route(&self, meta: &mut Metadata, conn: &Handle) -> io::Result<Target> {
        self.route_in(meta, conn, self.router.basis().mode).await
    }

    /// 同 [`route`](Self::route)，按调用方取好的模式。
    pub(super) async fn route_in(
        &self,
        meta: &mut Metadata,
        conn: &Handle,
        mode: Mode,
    ) -> io::Result<Target> {
        // 反查、规则（override）都可能改写目标，连接表和日志都要原来的
        let original = meta.dst.clone();
        let mut domain = None;
        if let Address::Ip(addr) = meta.dst {
            match self.dns.reverse(addr.ip()) {
                Reversed::None => {}
                Reversed::Fake(Some((name, lease))) => {
                    meta.dst = Address::Domain(name.to_string(), addr.port());
                    meta.fake = Some(lease);
                    domain = Some((name, DomainSource::FakeIp));
                }
                Reversed::Fake(None) => {
                    tracing::info!(
                        "[{}] {} {} => {addr} 是没有映射的假 IP（已经回收，或者内核重启过），拒绝",
                        meta.inbound,
                        meta.network,
                        meta.source
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("假 IP {} 没有对应的域名", addr.ip()),
                    ));
                }
                Reversed::Hint(name) => {
                    meta.domain_hint = Some(name.clone());
                    domain = Some((name, DomainSource::Hint));
                }
            }
        }
        // 规则 override 时会换掉目标，记下换之前的
        let trail = Trail {
            original,
            restored: meta.dst.clone(),
            domain,
        };
        let verdict = self.router.route_in(meta, &self.dns, mode).await;
        self.conclude(meta, conn, verdict, trail)
    }

    /// 嗅完了（`found` 是嗅出的域名，没嗅出是 None），从停下的地方接着路由，在 `deadline` 之前路由完。
    /// 嗅出的域名记成提示（覆盖反查的），命中规则的 `skip-domain` 的不要（docs/design/sniff.md 第 3 节）。
    pub(crate) async fn resume_until(
        &self,
        meta: &mut Metadata,
        conn: &Handle,
        paused: Box<Paused>,
        found: Option<Found>,
        deadline: tokio::time::Instant,
    ) -> io::Result<Target> {
        let timed_out =
            |dst: &Address| io::Error::new(io::ErrorKind::TimedOut, format!("连接 {dst} 超时"));
        // 等首包时已经到了整个连接的期限：直接结束，不再选节点、记拒绝
        if tokio::time::Instant::now() >= deadline {
            return Err(timed_out(&meta.dst));
        }
        let Paused { resume, mut trail } = *paused;
        if let Some(found) = found.filter(|f| resume.rule.accepts(f)) {
            let name: Arc<str> = found.domain.into();
            meta.domain_hint = Some(name.clone());
            trail.domain = Some((name, DomainSource::sniffed(found.protocol)));
        }
        let resumed = async {
            let verdict = self.router.resume(meta, &self.dns, resume).await;
            // 续判可能等了 DNS：期间被关闭、到期的不再选节点、记日志
            if conn.close_requested() {
                return Err(closed());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(timed_out(&meta.dst));
            }
            self.conclude(meta, conn, verdict, trail)
        };
        tokio::time::timeout_at(deadline, resumed)
            .await
            .unwrap_or_else(|_| Err(timed_out(&meta.dst)))
    }

    /// 路由走完了一段：停在嗅探规则的原样交回去；裁定了的选节点，结果记进连接表和日志。
    fn conclude(
        &self,
        meta: &Metadata,
        conn: &Handle,
        verdict: Verdict<'_>,
        trail: Trail,
    ) -> io::Result<Target> {
        let (action, rule) = match verdict {
            Verdict::Done(action, rule) => (action, rule),
            Verdict::Sniff(resume) => {
                return Ok(Target::Sniff(Box::new(Paused { resume, trail })));
            }
        };
        let target = match action {
            Action::Forward(outbound) => outbound.pick().and_then(|picked| {
                // 从端点进来的又交回同一个端点：对端发给本端的包又发回隧道，绕圈。经过的 detour 路径上也不行。
                // 只看端点：普通入站和出站是两个名字空间，同名（入站 direct、出站 direct）是正常的
                let mut hop = Some(&picked);
                while let Some(p) = hop {
                    if p.node.wireguard().is_some() && *p.node.tag == *meta.inbound {
                        return Err(io::Error::other(format!(
                            "从 {} 进来的连接又交回 {}（回环）",
                            meta.inbound, picked
                        )));
                    }
                    hop = p.via.as_deref();
                }
                Ok(Target::Forward(picked))
            }),
            Action::HijackDns => Ok(Target::Dns),
            // 拒绝真正执行时才计数（`count_reject`）：UDP 的判决回到映射时，flow 可能已经被关掉、重建了
            Action::Reject(method) => Ok(Target::Reject(*method)),
        };
        let route = Route {
            domain: trail.domain,
            override_dst: (meta.dst != trail.restored).then(|| meta.dst.clone()),
            resolved: meta
                .resolved
                .as_ref()
                .map(|r| Route::resolved(&r.ips, &r.server.tag)),
            rule: rule.clone(),
            chain: match &target {
                Ok(Target::Forward(picked)) => picked
                    .groups
                    .iter()
                    .map(|g| g.tag().to_string())
                    .chain([picked.node.tag.clone()])
                    .collect(),
                Ok(_) => vec![action.to_string()],
                Err(_) => Vec::new(),
            },
            via: match &target {
                Ok(Target::Forward(picked)) => picked.via_hops(),
                _ => Vec::new(),
            },
        };
        if tracing::enabled!(tracing::Level::INFO) {
            log_route(meta, &trail.original, &route, action, &target);
        }
        conn.routed(route);
        target
    }
}

/// 连接被宿主关闭时返回的错误。
pub(super) fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "连接被关闭")
}

/// 记一条路由日志：原目标，反查（fake-ip 换回的域名、real-ip 提示）、override 之后的目标，解析结果，选到的出站。
fn log_route(
    m: &Metadata,
    original: &Address,
    route: &Route,
    action: &Action,
    target: &io::Result<Target>,
) {
    let mut dst = original.to_string();
    if let Some((name, source)) = &route.domain {
        dst.push_str(&format!(" ({} {name})", source.name()));
    }
    if let Some(to) = &route.override_dst {
        dst.push_str(&format!(" (override {to})"));
    }
    if let Some((ips, server)) = &route.resolved {
        dst.push_str(&format!(" ({ips:?} @{server})"));
    }
    let action = match (action, target) {
        (_, Ok(Target::Forward(picked))) => picked.to_string(),
        (Action::Forward(outbound), Err(e)) => format!("{} ({e})", outbound.tag()),
        _ => action.to_string(),
    };
    tracing::info!(
        "[{}] {} {} => {dst} -> {action} [{}]",
        m.inbound,
        m.network,
        m.source,
        route.rule
    );
}
