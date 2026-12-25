//! Linux：策略路由（ip rule）+ 单独的路由表；系统 DNS 交给 systemd-resolved。
//!
//! 防回环不用挑网卡：内核自己的 socket 打上标记 [`MARK`]，第一条规则让带标记的包跳过 TUN 的规则，
//! 照常查 main 表，新连接自然走新的默认网卡。监控（[`Network::watch`]）只为了在换了网时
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
    NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP, NLM_F_EXCL, NLM_F_REQUEST, NetlinkHeader, NetlinkMessage,
    NetlinkPayload,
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

use super::exits::{Exits, Snapshot};
use super::route_ranges;
use crate::config::{TunConfig, tun_peer};
use crate::dial::Protect;

/// 内核自己的 socket 打的标记。tproxy 入站的监听、回包 socket 也打这个（[`SOCKET_MARK`]）。
/// 用户给 tproxy 写的防火墙规则靠它放过内核自己的流量，写在用户文档里，不能随便改。
const MARK: u32 = 0x2022;
/// 内核自己的 socket 的标记，给 tproxy 入站用。
pub const SOCKET_MARK: u32 = MARK;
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
/// 同时只能有一个实例开自动路由：大家的规则都标着 [`PROTOCOL`]，后来的会把先来的删掉。
/// 用这个名字的抽象 unix socket 占位，进程退出（包括被强杀）时系统自己释放。
const LOCK: &[u8] = b"scepter-auto-route";

/// 只打标记的 [`Protect`]。实例启动之前下载规则集时用：用户给 tproxy 写的防火墙规则一直在，
/// 不打标记的连接会被接管进还没有的监听，下载失败。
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

    /// 跟着系统的通知重新读默认路由，一直运行；换了网（[`Exits::update`]）时调用 `reset`。
    /// 只在收不到通知时返回错误，读路由表失败不算（等下次通知再读）。
    pub async fn watch(&self, reset: impl Fn()) -> io::Result<()> {
        // 上次读到的默认网卡
        let mut last = None;
        let mut exits = Exits::default();
        loop {
            match self.netlink.default_routes() {
                Ok(default) => {
                    if last != Some(default) {
                        tracing::info!(
                            "默认网卡：IPv4 {}，IPv6 {}",
                            name(default[0]),
                            name(default[1])
                        );
                        last = Some(default);
                    }
                    if exits.changed(Snapshot::read(default)) {
                        reset();
                    }
                }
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
        let lock = net::SocketAddr::from_abstract_name(LOCK)
            .and_then(|addr| UnixListener::bind_addr(&addr))
            .map_err(|e| match e.kind() {
                io::ErrorKind::AddrInUse => {
                    io::Error::new(e.kind(), "已经有另一个实例开着自动路由，同时只能有一个")
                }
                _ => e,
            })?;
        let netlink = Netlink::new()?;
        // 上次被强杀时留下的规则，现在不清掉会把流量引到不存在的网卡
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
                    Err(e) if v6 && e.raw_os_error() == Some(libc::EAFNOSUPPORT) => break,
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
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
            .map(|net| tun_peer(net).expect("build 检查过").to_string())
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
