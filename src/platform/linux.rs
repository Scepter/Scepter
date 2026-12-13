//! Linux：策略路由（ip rule）+ 单独的路由表；系统 DNS 交给 systemd-resolved。
//!
//! 防回环不用挑网卡：内核自己的 socket 打上标记 [`MARK`]，第一条规则让带标记的包跳过 TUN 的规则，
//! 照常查 main 表，新连接自然走新的默认网卡。监控（[`Network::watch`]）只为了在默认网卡换了时
//! 关掉已有的连接，和别的系统一样。
//!
//! 每种 IP 的规则（优先级从 [`PRIORITY`] 开始，越小越先看）：
//!
//! | 规则 | 作用 |
//! |---|---|
//! | 带标记的包，跳到最后 | 内核自己的连接不进 TUN |
//! | 查 main 表，但不要其中前缀长度为 0 的（默认路由） | 本机网段、别的 VPN 的具体路由照常用 |
//! | 从 TUN 进来的包，跳到最后 | 不把 TUN 的包又送回 TUN |
//! | 别的情况查 [`TABLE`]（里面是指向 TUN 的路由） | 见下面 |
//!
//! "别的情况"：IPv4 是转发的包、还没选源地址的本机包、源地址在 TUN 网段里的本机包；
//! IPv6 是还没选源地址的、源地址在 TUN 网段里的本机包。本机服务已经用物理网卡地址发出的包
//! （比如回复外面连进来的连接）不进 TUN。
//!
//! 规则和路由都标上 [`PROTOCOL`]，撤销、清理上次没撤掉的（程序被强杀）时按它找，不碰别人的。
//! 路由表里的路由都指向 TUN，网卡关掉时系统自己删掉，不用另外撤。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{self, UnixListener};
use std::process::Command;
use std::sync::Arc;

use ipnet::IpNet;
use netlink_packet_core::{
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REPLACE, NLM_F_REQUEST, NetlinkHeader,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use netlink_sys::{Socket, protocols::NETLINK_ROUTE};
use socket2::SockRef;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::route_ranges;
use crate::config::{TunConfig, tun_peer};
use crate::dial::Protect;

/// 内核自己的 socket 打的标记。tproxy 入站的回包 socket、监听 socket 也打这个（[`SOCKET_MARK`]）。
const MARK: u32 = 0x2022;
/// 内核自己的 socket 的标记，给 tproxy 入站用。
pub const SOCKET_MARK: u32 = MARK;
/// tproxy 的 `auto-rules`：防火墙给要接管的包打的标记，策略路由按它把包当成发往本机。
pub const TPROXY_MARK: u32 = 0x2023;
/// 上面那条策略路由查的表，里面只有一条 `local default dev lo`。
const TPROXY_TABLE: u32 = 2023;
/// 那条策略路由的优先级：排在 TUN 的规则前面（两种接管不会同时开，见 config::build）。
const TPROXY_PRIORITY: u32 = PRIORITY - 10;
/// 指向 TUN 的路由放在这张表里。
const TABLE: u32 = 2022;
/// 第一条规则的优先级。系统自带的规则是 0（local）、32766（main）、32767（default）。
const PRIORITY: u32 = 9000;
/// 系统的 main 表。
const MAIN: u32 = 254;
/// 什么都不做的规则，"跳到最后"跳到这里，之后接着查 main 表。
const NOP: u32 = PRIORITY + 10;
/// 我们加的规则和路由标的"来源"（路由协议号）。系统用了 0～4 和一些常见的路由软件，这个没人用。
const PROTOCOL: RouteProtocol = RouteProtocol::Other(233);

/// 网卡、地址、路由有变化时系统发的通知（netlink 的组播组）。
const GROUPS: u32 = (libc::RTMGRP_LINK
    | libc::RTMGRP_IPV4_IFADDR
    | libc::RTMGRP_IPV4_ROUTE
    | libc::RTMGRP_IPV6_IFADDR
    | libc::RTMGRP_IPV6_ROUTE) as u32;
/// 同时只能有一个实例开自动路由或 tproxy 的自动规则：大家的规则都标着 [`PROTOCOL`]，后来的会把先来的删掉。
/// 用这个名字的抽象 unix socket 占位，进程退出（包括被强杀）时系统自己释放。
const LOCK: &[u8] = b"scepter-auto-route";

/// 占住 [`LOCK`]。
fn lock() -> io::Result<UnixListener> {
    net::SocketAddr::from_abstract_name(LOCK)
        .and_then(|addr| UnixListener::bind_addr(&addr))
        .map_err(|e| match e.kind() {
            io::ErrorKind::AddrInUse => io::Error::new(
                e.kind(),
                "已经有另一个实例开着 TUN 自动路由或 tproxy 自动规则，同时只能有一个",
            ),
            _ => e,
        })
}

/// TUN 的自动路由拿到锁之后、加规则之前：清掉 tproxy 上次被强杀时留下的东西（nftables 表、它的策略路由和
/// local 路由）。tproxy 的策略路由在才说明表可能在（表总是在策略路由加好之后才加、删掉之后才删），这时才用 `nft`：
/// 没用过 tproxy 的系统上，TUN 不依赖 `nft` 命令和它的权限。先删表：表还在时它会一直给包打接管标记，
/// 路由先没了的话这些包会直接发出去。删表失败时报错，不在旧的接管还在时装新的。
fn clean_tproxy(netlink: &Netlink) -> io::Result<()> {
    if netlink.has_rule_at(TPROXY_PRIORITY)? {
        nft(&delete_table_script()).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "上次 tproxy 留下的规则还在，删 nftables 表 {} 失败: {e}（手动删除见 tproxy 的用户文档）",
                    super::nft::TABLE
                ),
            )
        })?;
        netlink.delete_rules_at(TPROXY_PRIORITY)?;
    }
    netlink.delete_local_routes()
}

/// 删掉我们的 nftables 表；表不存在也不报错（先建一个空的再删，一个事务）。
fn delete_table_script() -> String {
    let t = super::nft::TABLE;
    format!("add table inet {t}\ndelete table inet {t}\n")
}

/// 只打标记的 [`Protect`]。实例启动之前下载规则集时用：上次被强杀留下的 tproxy 规则还在时，
/// 不打标记的连接会被接管进已经不存在的监听，启动不了，也就没机会清掉那些规则。
pub struct Marker;

impl Protect for Marker {
    fn protect(&self, socket: SockRef<'_>, _dst: Option<SocketAddr>) -> io::Result<()> {
        socket.set_mark(MARK)
    }
}

/// 给内核自己的 socket 打标记，监控默认网卡。
pub struct Network {
    /// 收变化通知的 netlink socket。
    events: AsyncFd<Socket>,
    /// 读路由表用的。
    netlink: Netlink,
}

impl Network {
    /// 要在 tokio 运行时里调用。
    pub fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind(&netlink_sys::SocketAddr::new(0, GROUPS))?;
        socket.set_non_blocking(true)?;
        // SAFETY: socket 归 AsyncFd 所有，这期间不会被关掉或者换掉
        let events = unsafe { AsyncFd::register_with_interest(socket, Interest::READABLE)? };
        Ok(Network {
            events,
            netlink: Netlink::new()?,
        })
    }

    /// 跟着系统的通知重新读默认路由，一直运行；默认网卡换了时调用 `reset`。
    /// 只在收不到通知时返回错误，读路由表失败不算（等下次通知再读）。
    pub async fn watch(&self, reset: impl Fn()) -> io::Result<()> {
        // 上次读到的默认网卡
        let mut last = None;
        loop {
            match self.netlink.default_routes() {
                Ok(default) if last != Some(default) => {
                    tracing::info!(
                        "默认网卡：IPv4 {}，IPv6 {}",
                        name(default[0]),
                        name(default[1])
                    );
                    if last.is_some() {
                        reset();
                    }
                    last = Some(default);
                }
                Ok(_) => {}
                Err(e) => tracing::debug!("读路由表失败: {e}"),
            }
            self.changed().await?;
        }
    }

    /// 等网络变化：等到通知就把攒着的都读掉（多次变化合成一次）。
    async fn changed(&self) -> io::Result<()> {
        let mut buf = vec![0u8; 8192];
        loop {
            let mut guard = self.events.readable().await?;
            let mut changed = false;
            loop {
                match guard.get_inner().recv(&mut &mut buf[..], 0) {
                    Ok(_) => changed = true,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    // 通知太多，系统丢了一些：反正要重新读
                    Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => changed = true,
                    Err(e) => return Err(e),
                }
            }
            if changed {
                return Ok(());
            }
        }
    }
}

fn name(index: Option<u32>) -> String {
    match index {
        Some(index) => getifaddrs::if_indextoname(index).unwrap_or_else(|_| format!("#{index}")),
        None => "无".into(),
    }
}

impl Protect for Network {
    fn protect(&self, socket: SockRef<'_>, _dst: Option<SocketAddr>) -> io::Result<()> {
        socket.set_mark(MARK)
    }
}

/// 网卡打开后对系统的修改，drop 时撤销（撤销失败只记日志）。
pub struct Takeover {
    // 按撤销的顺序排：先撤规则，流量不再进网卡；再还原 DNS
    _rules: Option<Rules>,
    _dns: Option<Dns>,
    _tproxy: Option<Tproxy>,
}

impl Takeover {
    pub fn new(
        device: &Arc<tun_rs::AsyncDevice>,
        config: &TunConfig,
        _network: Option<&Network>,
    ) -> io::Result<Self> {
        let name = device.name()?;
        let rules = if config.auto_route {
            Some(Rules::add(device.if_index()?, &name, config)?)
        } else {
            None
        };
        let dns = if config.system_dns {
            Some(Dns::set(&name, &config.address)?)
        } else {
            None
        };
        Ok(Takeover {
            _rules: rules,
            _dns: dns,
            _tproxy: None,
        })
    }

    /// tproxy 入站的 `auto-rules`（docs/design/tproxy.md 第 3 节）。
    pub fn tproxy(plan: &super::nft::Plan) -> io::Result<Self> {
        Ok(Takeover {
            _rules: None,
            _dns: None,
            _tproxy: Some(Tproxy::add(plan)?),
        })
    }
}

/// 加过的规则。
struct Rules {
    netlink: Netlink,
    /// 见 [`LOCK`]，规则删完（drop）才释放。
    _lock: UnixListener,
}

impl Rules {
    fn add(index: u32, name: &str, config: &TunConfig) -> io::Result<Self> {
        let lock = lock()?;
        let netlink = Netlink::new()?;
        // 上次被强杀时留下的：tproxy 的（可能是上次用的另一种接管），再是标着 PROTOCOL 的所有规则，
        // 现在不清掉会把流量引到不存在的网卡、不存在的监听
        clean_tproxy(&netlink)?;
        netlink.delete_rules()?;
        let rules = Rules {
            netlink,
            _lock: lock,
        };
        for net in route_ranges(&config.address, &config.route_exclude) {
            rules.netlink.add_route(net, index)?;
        }
        for v6 in [false, true] {
            let tun_net = config.address.iter().find(|n| n.addr().is_ipv6() == v6);
            for rule in rule_list(v6, tun_net.copied(), name, config.strict_route) {
                rules.netlink.add_rule(rule)?;
            }
        }
        Ok(rules)
    }
}

impl Drop for Rules {
    fn drop(&mut self) {
        if let Err(e) = self.netlink.delete_rules() {
            tracing::warn!("删除路由规则失败: {e}");
        }
    }
}

/// tproxy 的自动规则：每种接管的 IP 一条策略路由（带 [`TPROXY_MARK`] 的包查 [`TPROXY_TABLE`]，
/// 表里是 `local default dev lo`），再加 nftables 的表。drop 时先删表（流量不再被接管），再删策略路由。
struct Tproxy {
    netlink: Netlink,
    /// nftables 表加载好了（接管开始了）。之前失败时 drop 不删上次留下的东西，见 [`Tproxy::add`]。
    installed: bool,
    /// 开始安装时已经有上次留下的 tproxy 规则。
    stale: bool,
    /// 见 [`LOCK`]，都删完（drop）才释放。
    _lock: UnixListener,
}

impl Tproxy {
    /// 上次（被强杀）留下的 tproxy 规则就地替换，不先删：表还在时它一直给包打接管标记，
    /// 中间路由没了的话这些包会绕过代理直接发出去。local 路由用 REPLACE，策略路由已经有就留着，
    /// nftables 表在一个事务里整个替换，成功之后才删这次不要的（上次接管了 IPv6、这次不接管）。
    /// TUN 留下的规则（优先级不同）先删掉。
    ///
    /// 中途失败：有上次留下的规则时什么都不撤（旧的接管照旧丢包，不让流量漏出去，下次启动再换）；
    /// 没有时撤掉这次加的策略路由和路由（nftables 是一个事务，失败了就没加上）。
    fn add(plan: &super::nft::Plan) -> io::Result<Self> {
        let lock = lock()?;
        let netlink = Netlink::new()?;
        for priority in TUN_PRIORITIES {
            netlink.delete_rules_at(PRIORITY + priority)?;
        }
        let stale = netlink.has_rule_at(TPROXY_PRIORITY)?;
        let mut tproxy = Tproxy {
            netlink,
            installed: false,
            stale,
            _lock: lock,
        };
        let lo = getifaddrs::if_nametoindex("lo")
            .map_err(|e| io::Error::other(format!("找不到回环网卡 lo: {e}")))?;
        for v6 in [false, true] {
            if v6 && !plan.v6 {
                continue;
            }
            let ipv6_hint = |e: io::Error| {
                if v6 {
                    io::Error::new(
                        e.kind(),
                        format!("{e}（系统可能关了 IPv6：listen 改成 0.0.0.0 只接管 IPv4）"),
                    )
                } else {
                    e
                }
            };
            tproxy
                .netlink
                .replace_local_route(v6, lo)
                .map_err(ipv6_hint)?;
            let mut rule = new_rule(v6, TPROXY_PRIORITY);
            rule.header.action = RuleAction::ToTable;
            rule.attributes.extend([
                RuleAttribute::FwMark(TPROXY_MARK),
                RuleAttribute::FwMask(u32::MAX),
                RuleAttribute::Table(TPROXY_TABLE),
            ]);
            match tproxy.netlink.add_rule(rule) {
                Ok(()) => {}
                // 上次留下的同一条规则
                Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
                Err(e) => return Err(ipv6_hint(e)),
            }
        }
        nft(&plan.script()).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => io::Error::new(
                e.kind(),
                "tproxy 的 auto-rules 要用 nftables（nft 命令），没找到",
            ),
            _ => e,
        })?;
        tproxy.installed = true;
        if !plan.v6 {
            // 新表已经不给 IPv6 打标记了，上次接管 IPv6 留下的策略路由、路由现在可以删
            tproxy.netlink.delete_rule_family(true, TPROXY_PRIORITY)?;
            tproxy.netlink.delete_local_route(true)?;
        }
        if !plan.interfaces.is_empty() {
            warn_forwarding(plan.v6);
        }
        Ok(tproxy)
    }
}

impl Drop for Tproxy {
    /// 先删表（流量不再被接管），再删策略路由和 local 路由。删表失败时策略路由留着：
    /// 表还在打接管标记，路由没了这些包会直接发出去；下次启动时再清。
    fn drop(&mut self) {
        if !self.installed && self.stale {
            return;
        }
        if self.installed
            && let Err(e) = nft(&delete_table_script())
        {
            tracing::warn!(
                "删除 nftables 表 {} 失败，策略路由也留着（手动删除见 tproxy 的用户文档）: {e}",
                super::nft::TABLE
            );
            return;
        }
        if let Err(e) = self.netlink.delete_rules_at(TPROXY_PRIORITY) {
            tracing::warn!("删除 tproxy 的策略路由失败: {e}");
        }
        if let Err(e) = self.netlink.delete_local_routes() {
            tracing::warn!("删除 tproxy 的路由失败: {e}");
        }
    }
}

/// TUN 自动路由的规则用的优先级（相对 [`PRIORITY`]），见 [`rule_list`]。
const TUN_PRIORITIES: [u32; 7] = [0, 1, 2, 3, 4, 5, NOP - PRIORITY];

/// 接管转发流量（当网关）时，不接管的那些（局域网、`route-exclude`）要靠系统转发。没开转发时提醒一次，不替用户改。
fn warn_forwarding(v6: bool) {
    let off = |path: &str| std::fs::read_to_string(path).is_ok_and(|v| v.trim() == "0");
    if off("/proc/sys/net/ipv4/ip_forward") {
        tracing::warn!("系统没开 IPv4 转发（net.ipv4.ip_forward=0）：不接管的转发流量会被丢掉");
    }
    if v6 && off("/proc/sys/net/ipv6/conf/all/forwarding") {
        tracing::warn!(
            "系统没开 IPv6 转发（net.ipv6.conf.all.forwarding=0）：不接管的转发流量会被丢掉"
        );
    }
}

/// 把脚本交给 `nft -f -`（一个事务：要么全部生效，要么都不生效）。
fn nft(script: &str) -> io::Result<()> {
    nft_with(&["-f", "-"], script)
}

fn nft_with(args: &[&str], script: &str) -> io::Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .expect("stdin 是 piped")
        .write_all(script.as_bytes());
    let output = child.wait_with_output()?;
    // nft 自己报的错比"写不进去"有用，先看它
    if output.status.success() {
        written?;
    } else {
        return Err(io::Error::other(format!(
            "nft 加载规则失败: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// 一种 IP 的规则。`tun_net` 是网卡这种 IP 的地址，没有时这种 IP 不进网卡。
fn rule_list(v6: bool, tun_net: Option<IpNet>, tun: &str, strict: bool) -> Vec<RuleMessage> {
    let rule = |priority| new_rule(v6, priority);
    let mut list = Vec::new();
    let Some(tun_net) = tun_net else {
        // 没有 IPv6 地址时，IPv6 进不了网卡，干脆不让走（内核自己的连接照常）
        if strict && v6 {
            let mut unreachable = rule(PRIORITY + 1);
            unreachable.header.action = RuleAction::Unreachable;
            list.extend([marked(rule(PRIORITY)), unreachable, rule(NOP)]);
        }
        return list;
    };
    list.push(marked(rule(PRIORITY)));

    let mut main = rule(PRIORITY + 1);
    main.header.action = RuleAction::ToTable;
    main.attributes.extend([
        RuleAttribute::Table(MAIN),
        RuleAttribute::SuppressPrefixLen(0),
    ]);
    list.push(main);

    let mut from_tun = rule(PRIORITY + 2);
    from_tun.header.action = RuleAction::Goto;
    from_tun
        .attributes
        .extend([RuleAttribute::Iifname(tun.into()), RuleAttribute::Goto(NOP)]);
    list.push(from_tun);

    let lookup = |priority, from: Option<IpNet>, iif_lo: Option<bool>| {
        let mut r = rule(priority);
        r.header.action = RuleAction::ToTable;
        r.attributes.push(RuleAttribute::Table(TABLE));
        if let Some(net) = from {
            set_source(&mut r, net);
        }
        if let Some(lo) = iif_lo {
            r.attributes.push(RuleAttribute::Iifname("lo".into()));
            if !lo {
                r.header.flags |= RuleFlags::Invert;
            }
        }
        r
    };
    if v6 {
        list.push(lookup(PRIORITY + 3, Some(tun_net.trunc()), Some(true)));
        // 源地址已经选好、又不在 TUN 网段里的本机包不进 TUN（还没选源地址时，带源地址条件的规则都不算匹配）
        for half in ["::/1", "8000::/1"] {
            let mut skip = rule(PRIORITY + 4);
            skip.header.action = RuleAction::Goto;
            set_source(&mut skip, half.parse().expect("合法的网段"));
            skip.attributes.extend([
                RuleAttribute::Iifname("lo".into()),
                RuleAttribute::Goto(NOP),
            ]);
            list.push(skip);
        }
        list.push(lookup(PRIORITY + 5, None, None));
    } else {
        let unspecified = IpNet::from(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        list.extend([
            lookup(PRIORITY + 3, None, Some(false)),
            lookup(PRIORITY + 3, Some(unspecified), Some(true)),
            lookup(PRIORITY + 3, Some(tun_net.trunc()), Some(true)),
        ]);
    }
    list.push(rule(NOP));
    list
}

fn new_rule(v6: bool, priority: u32) -> RuleMessage {
    let mut rule = RuleMessage::default();
    rule.header.family = family(v6);
    rule.header.action = RuleAction::Nop;
    rule.attributes.extend([
        RuleAttribute::Priority(priority),
        RuleAttribute::Protocol(PROTOCOL),
    ]);
    rule
}

/// 带标记的包跳到最后。
fn marked(mut rule: RuleMessage) -> RuleMessage {
    rule.header.action = RuleAction::Goto;
    rule.attributes.extend([
        RuleAttribute::FwMark(MARK),
        RuleAttribute::FwMask(u32::MAX),
        RuleAttribute::Goto(NOP),
    ]);
    rule
}

fn set_source(rule: &mut RuleMessage, net: IpNet) {
    rule.header.src_len = net.prefix_len();
    rule.attributes.push(RuleAttribute::Source(net.network()));
}

fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

/// 一个 netlink 连接，一次发一个请求，等系统确认。
struct Netlink {
    socket: Socket,
}

impl Netlink {
    fn new() -> io::Result<Self> {
        let mut socket = Socket::new(NETLINK_ROUTE)?;
        socket.bind_auto()?;
        socket.connect(&netlink_sys::SocketAddr::new(0, 0))?;
        Ok(Netlink { socket })
    }

    fn add_route(&self, net: IpNet, index: u32) -> io::Result<()> {
        let mut route = RouteMessage::default();
        route.header.address_family = family(net.addr().is_ipv6());
        route.header.destination_prefix_length = net.prefix_len();
        route.header.protocol = PROTOCOL;
        route.header.scope = RouteScope::Link;
        route.header.kind = RouteType::Unicast;
        route.attributes.extend([
            RouteAttribute::Destination(RouteAddress::from(net.network())),
            RouteAttribute::Oif(index),
            RouteAttribute::Table(TABLE),
        ]);
        self.request(
            RouteNetlinkMessage::NewRoute(route),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    /// [`TPROXY_TABLE`] 里的 `local default dev lo`，已经有（上次留下的）就替换。
    fn replace_local_route(&self, v6: bool, lo: u32) -> io::Result<()> {
        let mut route = local_route(v6);
        route.attributes.push(RouteAttribute::Oif(lo));
        self.request(
            RouteNetlinkMessage::NewRoute(route),
            NLM_F_CREATE | NLM_F_REPLACE,
        )
    }

    /// 删掉 [`TPROXY_TABLE`] 里的 local 默认路由（lo 一直在，不会自己消失）。没有时不报错。
    fn delete_local_route(&self, v6: bool) -> io::Result<()> {
        match self.request(RouteNetlinkMessage::DelRoute(local_route(v6)), 0) {
            Ok(()) => Ok(()),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) => Ok(()),
            // 系统没有 IPv6：不会有 IPv6 的路由
            Err(e)
                if v6
                    && matches!(
                        e.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
                    ) =>
            {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn delete_local_routes(&self) -> io::Result<()> {
        self.delete_local_route(false)?;
        self.delete_local_route(true)
    }

    /// 删掉标着 [`PROTOCOL`]、优先级是 `priority` 的规则（两种 IP 都删）。
    fn delete_rules_at(&self, priority: u32) -> io::Result<()> {
        self.delete_rule_family(false, priority)?;
        self.delete_rule_family(true, priority)
    }

    fn delete_rule_family(&self, v6: bool, priority: u32) -> io::Result<()> {
        loop {
            let mut rule = RuleMessage::default();
            rule.header.family = family(v6);
            rule.attributes.extend([
                RuleAttribute::Protocol(PROTOCOL),
                RuleAttribute::Priority(priority),
            ]);
            match self.request(RouteNetlinkMessage::DelRule(rule), 0) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
                Err(e)
                    if v6
                        && matches!(
                            e.raw_os_error(),
                            Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
                        ) =>
                {
                    return Ok(());
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn add_rule(&self, rule: RuleMessage) -> io::Result<()> {
        self.request(
            RouteNetlinkMessage::NewRule(rule),
            NLM_F_CREATE | NLM_F_EXCL,
        )
    }

    /// 删掉所有标了 [`PROTOCOL`] 的规则：只给出来源，系统每次删一条匹配的，删到没有为止。
    fn delete_rules(&self) -> io::Result<()> {
        for v6 in [false, true] {
            loop {
                let mut rule = RuleMessage::default();
                rule.header.family = family(v6);
                rule.attributes.push(RuleAttribute::Protocol(PROTOCOL));
                match self.request(RouteNetlinkMessage::DelRule(rule), 0) {
                    Ok(()) => {}
                    Err(e) if e.raw_os_error() == Some(libc::ENOENT) => break,
                    // 系统不支持 IPv6
                    Err(e)
                        if v6
                            && matches!(
                                e.raw_os_error(),
                                Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
                            ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    /// 有没有标着 [`PROTOCOL`]、优先级是 `priority` 的规则（两种 IP 都看）。
    fn has_rule_at(&self, priority: u32) -> io::Result<bool> {
        // 不指定 IP 种类，两种都给
        self.send(
            RouteNetlinkMessage::GetRule(RuleMessage::default()),
            NLM_F_DUMP,
        )?;
        let mut found = false;
        loop {
            let (reply, _) = self.socket.recv_from_full()?;
            let mut rest = &reply[..];
            while !rest.is_empty() {
                let message = parse(rest)?;
                let len = (message.header.length as usize).next_multiple_of(4);
                rest = rest.get(len..).unwrap_or_default();
                let rule = match message.payload {
                    // 读完这次的回复再返回，不留在 socket 里给下一个请求
                    NetlinkPayload::Done(_) => return Ok(found),
                    NetlinkPayload::Error(e) if e.code.is_some() => return Err(e.to_io()),
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRule(rule)) => rule,
                    _ => continue,
                };
                let attr = |want: &RuleAttribute| rule.attributes.contains(want);
                found |= attr(&RuleAttribute::Priority(priority))
                    && attr(&RuleAttribute::Protocol(PROTOCOL));
            }
        }
    }

    /// main 表里每种 IP（IPv4、IPv6）的默认路由所在的网卡，有几条时取优先级数字最小的。
    fn default_routes(&self) -> io::Result<[Option<u32>; 2]> {
        // 不指定 IP 种类，两种都给
        self.send(
            RouteNetlinkMessage::GetRoute(RouteMessage::default()),
            NLM_F_DUMP,
        )?;
        // (优先级, 网卡)
        let mut best: [Option<(u32, u32)>; 2] = [None, None];
        loop {
            let (reply, _) = self.socket.recv_from_full()?;
            // 一次收到的可能有好几条
            let mut rest = &reply[..];
            while !rest.is_empty() {
                let message = parse(rest)?;
                let len = (message.header.length as usize).next_multiple_of(4);
                rest = rest.get(len..).unwrap_or_default();
                let route = match message.payload {
                    NetlinkPayload::Done(_) => return Ok(best.map(|b| b.map(|(_, i)| i))),
                    NetlinkPayload::Error(e) if e.code.is_some() => return Err(e.to_io()),
                    NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(route)) => route,
                    _ => continue,
                };
                let Some((v6, priority, index)) = default_route(&route) else {
                    continue;
                };
                let slot = &mut best[usize::from(v6)];
                if slot.is_none_or(|(p, _)| priority < p) {
                    *slot = Some((priority, index));
                }
            }
        }
    }

    fn request(&self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        self.send(message, NLM_F_ACK | flags)?;
        let (reply, _) = self.socket.recv_from_full()?;
        match parse(&reply)?.payload {
            NetlinkPayload::Error(e) if e.code.is_some() => Err(e.to_io()),
            _ => Ok(()),
        }
    }

    fn send(&self, message: RouteNetlinkMessage, flags: u16) -> io::Result<()> {
        let mut header = NetlinkHeader::default();
        header.flags = NLM_F_REQUEST | flags;
        let mut message = NetlinkMessage::new(header, NetlinkPayload::InnerMessage(message));
        message.finalize();
        let mut buf = vec![0; message.buffer_len()];
        message.serialize(&mut buf);
        self.socket.send(&buf, 0)?;
        Ok(())
    }
}

/// tproxy 表里的 local 默认路由（不带网卡，删除时用；添加时再加上 lo）。
fn local_route(v6: bool) -> RouteMessage {
    let mut route = RouteMessage::default();
    route.header.address_family = family(v6);
    route.header.destination_prefix_length = 0;
    route.header.protocol = PROTOCOL;
    route.header.scope = RouteScope::Host;
    route.header.kind = RouteType::Local;
    route.attributes.push(RouteAttribute::Table(TPROXY_TABLE));
    route
}

fn parse(buf: &[u8]) -> io::Result<NetlinkMessage<RouteNetlinkMessage>> {
    NetlinkMessage::deserialize(buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// main 表里的默认路由：(是不是 IPv6, 优先级, 网卡)。多路径的取第一个下一跳的网卡。
fn default_route(route: &RouteMessage) -> Option<(bool, u32, u32)> {
    let header = &route.header;
    if header.destination_prefix_length != 0 || header.kind != RouteType::Unicast {
        return None;
    }
    let v6 = match header.address_family {
        AddressFamily::Inet => false,
        AddressFamily::Inet6 => true,
        _ => return None,
    };
    // 表号大于 255 时放在属性里
    let mut table = u32::from(header.table);
    let (mut priority, mut index) = (0, None);
    for attribute in &route.attributes {
        match attribute {
            RouteAttribute::Table(t) => table = *t,
            RouteAttribute::Priority(p) => priority = *p,
            RouteAttribute::Oif(i) => index = Some(*i),
            RouteAttribute::MultiPath(hops) => {
                index = index.or(hops.first().map(|h| h.interface_index))
            }
            _ => {}
        }
    }
    (table == MAIN).then_some((v6, priority, index?))
}

/// 让 systemd-resolved 把所有域名的查询发给网卡上的 DNS 地址，drop 时还原。
struct Dns {
    tun: String,
}

impl Dns {
    fn set(tun: &str, address: &[IpNet]) -> io::Result<Self> {
        let servers: Vec<String> = address
            .iter()
            .map(|net| tun_peer(net).expect("config::build 检查过").to_string())
            .collect();
        let mut args = vec!["dns", tun];
        args.extend(servers.iter().map(String::as_str));
        resolvectl(&args)?;
        let dns = Dns { tun: tun.into() };
        // "~." 是所有域名；同样是 ~. 时，default-route 的网卡才会被选上
        resolvectl(&["domain", tun, "~."])?;
        resolvectl(&["default-route", tun, "true"])?;
        Ok(dns)
    }
}

impl Drop for Dns {
    fn drop(&mut self) {
        if let Err(e) = resolvectl(&["revert", &self.tun]) {
            tracing::warn!("还原 TUN 网卡的 DNS 设置失败: {e}");
        }
    }
}

fn resolvectl(args: &[&str]) -> io::Result<()> {
    let output = Command::new("resolvectl")
        .args(args)
        .output()
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("system-dns 要用 systemd-resolved，运行 resolvectl 失败: {e}"),
            )
        })?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "resolvectl {} 失败: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::nft::Plan;

    /// 生成的规则真的能被 nft 接受（只检查，不加载）。要 root 和 nft，没有时跳过。
    #[test]
    fn nft_accepts_scripts() {
        // SAFETY: geteuid 没有前提条件
        if unsafe { libc::geteuid() } != 0 || Command::new("nft").arg("--version").output().is_err()
        {
            eprintln!("没有 root 或 nft，跳过");
            return;
        }
        let full = Plan {
            port: 7893,
            v6: true,
            local: true,
            interfaces: vec!["br-lan".into(), "eth0.100".into()],
            fake: vec![
                "198.18.0.0/15".parse().unwrap(),
                "fc00::/18".parse().unwrap(),
            ],
            exclude: vec![
                "203.0.113.0/24".parse().unwrap(),
                "2001:db8::/32".parse().unwrap(),
            ],
            tproxy_mark: TPROXY_MARK,
            own_mark: MARK,
        };
        let plans = [
            full.clone(),
            Plan {
                v6: false,
                interfaces: vec![],
                fake: vec![],
                ..full.clone()
            },
            Plan {
                v6: false,
                local: false,
                ..full.clone()
            },
            Plan {
                local: false,
                fake: vec![],
                exclude: vec![],
                ..full.clone()
            },
            Plan {
                exclude: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                fake: vec![],
                ..full.clone()
            },
        ];
        for plan in plans {
            let script = plan.script();
            if let Err(e) = nft_with(&["--check", "-f", "-"], &script) {
                panic!("{e}\n{script}");
            }
        }
        nft_with(&["--check", "-f", "-"], &delete_table_script()).unwrap();
    }

    #[test]
    fn rules() {
        let net = Some("172.19.0.1/30".parse().unwrap());
        assert_eq!(rule_list(false, net, "tun0", false).len(), 7);
        assert!(rule_list(true, None, "tun0", false).is_empty());
        assert!(rule_list(false, None, "tun0", true).is_empty());
        // strict：没有 IPv6 地址时 IPv6 不让走，但内核自己的连接照常
        let strict = rule_list(true, None, "tun0", true);
        assert_eq!(strict.len(), 3);
        assert_eq!(strict[1].header.action, RuleAction::Unreachable);
        let net6 = Some("fdfe::1/126".parse().unwrap());
        assert_eq!(rule_list(true, net6, "tun0", true).len(), 8);
    }
}
