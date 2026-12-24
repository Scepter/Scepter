//! 拨号依赖图的检查：成环、深度（docs/design/dns-detour.md 第 3 节、layers.md 第 5 节），
//! 和 detour 链上下层能不能接上（layers.md 第 4 节）。
//!
//! 顶点是 DNS 服务器和出站（节点、端点、分组）。边：DNS 服务器 -detour-> 出站，分组 -成员-> 出站，
//! 节点 -detour-> 出站，节点 -解析/查 ECH-> DNS 服务器（[`DnsDep`]）。

use std::collections::HashMap;
use std::fmt;

use anyhow::bail;

use crate::dns::Dns;
use crate::outbound::{DnsDep, How, Lookup, Lower, Outbound};

/// DNS 拨号依赖最多经过几台 DNS 服务器（DNS → 节点 → DNS → ……）。每一层"经节点拨号、节点解析自己"都在同一个任务里
/// 一层层轮询下去，太深会撑爆线程的栈（docs/design/dns-detour.md 第 3 节）。
pub(super) const MAX_DNS_DIAL_DEPTH: usize = 8;

/// 一条依赖链上最多经过几条节点的 detour（docs/design/layers.md 第 5 节）。理由同 [`MAX_DNS_DIAL_DEPTH`]。
pub(super) const MAX_DETOUR_DEPTH: usize = 8;

/// 图里的一个顶点（DNS 服务器和出站的 tag 可以同名，所以分两种）。
#[derive(Clone, PartialEq, Eq, Hash)]
enum Vertex {
    Dns(String),
    Outbound(String),
}

impl fmt::Display for Vertex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Vertex::Dns(tag) => write!(f, "DNS `{tag}`"),
            Vertex::Outbound(tag) => write!(f, "`{tag}`"),
        }
    }
}

/// 一条边。
#[derive(Clone)]
enum Edge {
    /// DNS 服务器或节点的 `detour`。
    Detour,
    /// 分组的成员。
    Member,
    /// 节点建连要问的 DNS 服务器。
    Lookup(DnsDep),
}

impl fmt::Display for Edge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Edge::Detour => f.write_str("detour"),
            Edge::Member => f.write_str("成员"),
            Edge::Lookup(dep) => dep.fmt(f),
        }
    }
}

/// 深度优先时栈里的一项。
struct Frame {
    vertex: Vertex,
    /// 从上一个顶点到它的边（起点没有）。
    edge: Option<Edge>,
    /// 它的出边。
    out: Vec<(Edge, Vertex)>,
    /// 下一个要看的出边。
    next: usize,
}

/// 检查拨号依赖有没有环、有没有太深。出站之间的引用都检查过存在；DNS detour 的 tag 不存在由 [`Dns::bind`] 报。
///
/// 从写了 detour 的 DNS 服务器和所有出站（按 `order`，书写顺序）出发：没被路由引用的节点、没选中的成员也要查。
/// 一条依赖链上最多经过 [`MAX_DNS_DIAL_DEPTH`] 台 DNS 服务器、[`MAX_DETOUR_DEPTH`] 条节点的 detour。
pub(super) fn check_cycles(
    dns: &Dns,
    outbounds: &HashMap<String, Outbound>,
    order: &[&str],
) -> anyhow::Result<()> {
    let edges = |v: &Vertex| -> Vec<(Edge, Vertex)> {
        match v {
            Vertex::Dns(tag) => dns
                .detour_of(tag)
                .map(|d| (Edge::Detour, Vertex::Outbound(d.to_owned())))
                .into_iter()
                .collect(),
            Vertex::Outbound(tag) => match outbounds.get(tag) {
                Some(Outbound::Group(group)) => group
                    .members()
                    .iter()
                    .map(|m| (Edge::Member, Vertex::Outbound(m.tag().to_owned())))
                    .collect(),
                Some(Outbound::Node(node)) => node
                    .detour()
                    .map(|d| (Edge::Detour, Vertex::Outbound(d.to_owned())))
                    .into_iter()
                    .chain(node.dns_deps().into_iter().map(|dep| {
                        let server = Vertex::Dns(dep.server.clone());
                        (Edge::Lookup(dep), server)
                    }))
                    .collect(),
                None => Vec::new(),
            },
        }
    };
    // 在栈上（正在看）的是 false，看完的是 true
    let mut seen: HashMap<Vertex, bool> = HashMap::new();
    // 看完的顶点往下最多还要经过几台 DNS 服务器（含自己）、几条节点的 detour
    let mut depth: HashMap<Vertex, (usize, usize)> = HashMap::new();
    let starts = dns
        .detour_sources()
        .map(|tag| Vertex::Dns(tag.to_owned()))
        .chain(order.iter().map(|tag| Vertex::Outbound((*tag).to_owned())))
        .collect::<Vec<_>>();
    for start in starts {
        if seen.contains_key(&start) {
            continue;
        }
        seen.insert(start.clone(), false);
        // 用自己的栈，不递归：配置可能很长
        let mut stack = vec![Frame {
            out: edges(&start),
            vertex: start,
            edge: None,
            next: 0,
        }];
        while let Some(top) = stack.last_mut() {
            let Some((edge, next)) = top.out.get(top.next).cloned() else {
                let done = stack.pop().expect("刚看过不为空");
                finish(&done, &mut depth)?;
                seen.insert(done.vertex, true);
                continue;
            };
            top.next += 1;
            match seen.get(&next) {
                Some(true) => {}
                Some(false) => return Err(cycle(&stack, edge, next)),
                None => {
                    seen.insert(next.clone(), false);
                    stack.push(Frame {
                        out: edges(&next),
                        vertex: next,
                        edge: Some(edge),
                        next: 0,
                    });
                }
            }
        }
    }
    Ok(())
}

/// 一个顶点的出边都看完了：算出它往下的深度，超了报错。
fn finish(done: &Frame, depth: &mut HashMap<Vertex, (usize, usize)>) -> anyhow::Result<()> {
    let mut below = (0, 0);
    for (edge, v) in &done.out {
        let (d, t) = depth[v];
        let node_detour =
            matches!(edge, Edge::Detour) && matches!(done.vertex, Vertex::Outbound(_));
        below.0 = below.0.max(d);
        below.1 = below.1.max(t + usize::from(node_detour));
    }
    let d = below.0 + usize::from(matches!(done.vertex, Vertex::Dns(_)));
    if d > MAX_DNS_DIAL_DEPTH {
        bail!(
            "DNS 拨号依赖太深：从 {} 开始要经过 {d} 台 DNS 服务器（最多 {MAX_DNS_DIAL_DEPTH}）",
            done.vertex
        );
    }
    if below.1 > MAX_DETOUR_DEPTH {
        bail!(
            "detour 太深：从 {} 开始要经过 {} 个节点的 detour（最多 {MAX_DETOUR_DEPTH}）",
            done.vertex,
            below.1
        );
    }
    depth.insert(done.vertex.clone(), (d, below.1));
    Ok(())
}

/// 走到了栈上的 `next`：从环的起点开始打出路径。环上有按分流表选出的边时告诉用户怎么改。
fn cycle(stack: &[Frame], edge: Edge, next: Vertex) -> anyhow::Error {
    let at = stack
        .iter()
        .position(|f| f.vertex == next)
        .expect("正在看的顶点在栈上");
    let mut path = stack[at].vertex.to_string();
    for f in &stack[at + 1..] {
        let edge = f.edge.as_ref().expect("只有起点没有边");
        path += &format!(" -{edge}-> {}", f.vertex);
    }
    path += &format!(" -{edge}-> {next}");
    if !stack[at..]
        .iter()
        .any(|f| matches!(f.vertex, Vertex::Dns(_)))
    {
        return anyhow::anyhow!("拨号依赖成环：{path}");
    }
    let edges = stack[at + 1..]
        .iter()
        .filter_map(|f| f.edge.as_ref())
        .chain([&edge]);
    let (mut address, mut ech) = (false, false);
    for e in edges {
        if let Edge::Lookup(DnsDep {
            how: How::Rule(_),
            lookup,
            ..
        }) = e
        {
            match lookup {
                Lookup::Server => address = true,
                Lookup::Ech => ech = true,
            }
        }
    }
    let fields = match (address, ech) {
        (true, true) => "server-resolver 或 tls.ech.resolver",
        (true, false) => "server-resolver",
        (false, true) => "tls.ech.resolver",
        (false, false) => return anyhow::anyhow!("DNS 拨号依赖成环：{path}"),
    };
    anyhow::anyhow!(
        "DNS 拨号依赖成环：{path}。节点没写 {fields} 时按分流表选 DNS 服务器（purpose: node）：\
         可以加一条 purpose: node 的规则（放在选中它的那条前面），指向不经过这些节点的服务器，或者给节点写上 {fields}"
    )
}

/// 一个出站能向上转发什么。分组的成员不同、detour 是分组时，不同的路径能力不同：每样都分别记
/// `any`（至少一条路径能）和 `all`（每条都能）。
#[derive(Clone, Copy)]
struct Avail {
    /// 转发 TCP（向下一层提供流）。
    tcp: Reach,
    /// 转发 UDP（提供报文）。
    udp: Reach,
    /// 同一条路径两样都能：要两样的（socks 的 UDP）要看它，不能拿两条不同路径各满足一样凑数。
    both: Reach,
}

#[derive(Clone, Copy)]
struct Reach {
    any: bool,
    all: bool,
}

impl Reach {
    const YES: Reach = Reach {
        any: true,
        all: true,
    };
    const NO: Reach = Reach {
        any: false,
        all: false,
    };

    /// 分组：成员的能力合起来。
    fn merge(&mut self, member: Reach) {
        self.any |= member.any;
        self.all &= member.all;
    }
}

/// 本机 socket：流和报文都有。
const LOCAL: Avail = Avail {
    tcp: Reach::YES,
    udp: Reach::YES,
    both: Reach::YES,
};

/// 下一跳 `below` 满足 `needs` 的程度。
fn meets(needs: Lower, below: Avail) -> Reach {
    match (needs.stream, needs.packet) {
        (true, true) => below.both,
        (true, false) => below.tcp,
        (false, true) => below.udp,
        (false, false) => Reach::YES,
    }
}

/// 每个出站能向上转发什么（[`check_carriage`] 算出来的），检查路由规则时再用。
pub(super) struct Carried(HashMap<String, Avail>);

impl Carried {
    /// 显式只匹配 UDP 的路由规则，交给的出站要能转发 UDP：一定不能的报错，部分路径不能的记警告。
    /// 没限定网络的规则（包括 `final`）不查：TCP 照样能走。
    pub(super) fn check_udp_target(&self, rule: &str, outbound: &str) -> anyhow::Result<()> {
        let udp = self.0[outbound].udp;
        if !udp.any {
            bail!("{rule}只匹配 UDP，交给的 `{outbound}` 不能转发 UDP");
        }
        if !udp.all {
            tracing::warn!(
                "{rule}只匹配 UDP，交给的 `{outbound}` 有些路径不能转发 UDP，选到它们时 UDP 不通"
            );
        }
        Ok(())
    }
}

/// 检查 detour 链上下层能不能接上（docs/design/layers.md 第 4 节）：每个节点按 [`Carriage`](crate::outbound::Carriage)
/// 声明的要求看它的 detour 能提供什么，DNS 服务器按 [`Dns::detour_needs`]。要先查过没有环、所有 detour 都存在。
///
/// 一定接不上（detour 的所有路径都不行）的报错：这个节点或 DNS 服务器根本用不了。只有部分路径接不上的记警告。
/// 节点转发 UDP 一定接不上时它就不转发 UDP（运行时报错），也只记警告：TCP 还能用。
pub(super) fn check_carriage(
    dns: &Dns,
    outbounds: &HashMap<String, Outbound>,
    order: &[&str],
) -> anyhow::Result<Carried> {
    let mut memo = HashMap::new();
    for tag in order {
        avail(tag, outbounds, &mut memo)?;
    }
    for server in dns.detour_sources() {
        let detour = dns.detour_of(server).expect("detour_sources 都有 detour");
        let needs = dns.detour_needs(server);
        let reach = meets(needs, avail(detour, outbounds, &mut memo)?);
        let what = describe(needs);
        if !reach.any {
            bail!(
                "DNS 服务器 `{server}` 经 detour `{detour}` 发不出查询：要下一跳转发 {what}，`{detour}` 的所有路径都不能"
            );
        }
        if !reach.all {
            tracing::warn!(
                "DNS 服务器 `{server}` 要下一跳转发 {what}，detour `{detour}` 的有些路径不能"
            );
        }
    }
    Ok(Carried(memo))
}

/// 出站 `tag` 能提供什么，算过的记在 `memo` 里。没有环（先查过），递归深度受 detour、分组的层数限制。
fn avail(
    tag: &str,
    outbounds: &HashMap<String, Outbound>,
    memo: &mut HashMap<String, Avail>,
) -> anyhow::Result<Avail> {
    if let Some(a) = memo.get(tag) {
        return Ok(*a);
    }
    let a = match &outbounds[tag] {
        Outbound::Group(group) => {
            let none = Reach {
                any: false,
                all: true,
            };
            let mut a = Avail {
                tcp: none,
                udp: none,
                both: none,
            };
            for m in group.members() {
                let m = avail(m.tag(), outbounds, memo)?;
                a.tcp.merge(m.tcp);
                a.udp.merge(m.udp);
                a.both.merge(m.both);
            }
            a
        }
        Outbound::Node(node) => {
            let carriage = node.carriage();
            let below = match node.detour() {
                Some(d) => avail(d, outbounds, memo)?,
                None => LOCAL,
            };
            let detour = node.detour().unwrap_or_default();
            let tcp = meets(carriage.tcp, below);
            if !tcp.any {
                bail!(
                    "`{tag}` 经 detour `{detour}` 连不上自己的服务器：要下一跳转发 {}，`{detour}` 的所有路径都不能",
                    describe(carriage.tcp)
                );
            }
            if !tcp.all {
                tracing::warn!(
                    "`{tag}` 要下一跳转发 {}，detour `{detour}` 的有些路径不能，选到它们时连不上",
                    describe(carriage.tcp)
                );
            }
            let (udp, both) = match carriage.udp {
                None => (Reach::NO, Reach::NO),
                Some(needs) => {
                    let udp = meets(needs, below);
                    if !udp.all {
                        tracing::warn!(
                            "`{tag}` 转发 UDP 要下一跳转发 {}，detour `{detour}` 的{}路径不能，经过它们时 UDP 不通",
                            describe(needs),
                            if udp.any { "有些" } else { "所有" }
                        );
                    }
                    // 同一条路径上两样都能：TCP 和 UDP 的要求合起来
                    let all = Lower {
                        stream: carriage.tcp.stream || needs.stream,
                        packet: carriage.tcp.packet || needs.packet,
                    };
                    (udp, meets(all, below))
                }
            };
            Avail { tcp, udp, both }
        }
    };
    memo.insert(tag.to_owned(), a);
    Ok(a)
}

fn describe(needs: Lower) -> &'static str {
    match (needs.stream, needs.packet) {
        (true, true) => "TCP 和 UDP",
        (false, true) => "UDP",
        _ => "TCP",
    }
}

#[cfg(test)]
mod tests {
    use crate::build::build;
    use crate::config::Config;

    /// `nodes` 是 outbounds 里的几项（每项一行，缩进两格），`servers` 是 dns.servers 里另加的几项。
    fn check(servers: &str, nodes: &str, groups: &str) -> anyhow::Result<()> {
        check_with(servers, nodes, groups, "[]")
    }

    fn check_with(servers: &str, nodes: &str, groups: &str, rules: &str) -> anyhow::Result<()> {
        let text = format!(
            "dns:
  servers:
    - {{ tag: d, address: 'udp://1.1.1.1' }}
{servers}
  final: d
inbounds: []
outbounds:
  - {{ tag: direct, type: direct }}
{nodes}
groups: [{groups}]
route: {{ rules: {rules}, final: direct }}"
        );
        build(&Config::parse(&text)?, &Default::default()).map(drop)
    }

    const NO_UDP: &str = "  - { tag: t, type: trojan, server: '1.2.3.4:443', password: p, udp: false, tls: { enabled: false } }";

    /// hysteria2 经关了 UDP 的 trojan：QUIC 要报文，一定连不上，报错。
    #[test]
    fn quic_over_stream_only() {
        let nodes = format!(
            "{NO_UDP}\n  - {{ tag: h, type: hysteria2, server: '1.2.3.5:443', password: p, detour: t }}"
        );
        let e = format!("{:#}", check("", &nodes, "").unwrap_err());
        assert!(e.contains("`h` 经 detour `t`") && e.contains("UDP"), "{e}");
        // 经 hysteria2 自己就可以（它能转发 UDP）
        let nodes = "  - { tag: h0, type: hysteria2, server: '1.2.3.6:443', password: p }
  - { tag: h, type: hysteria2, server: '1.2.3.5:443', password: p, detour: h0 }";
        check("", nodes, "").unwrap();
    }

    /// socks 经关了 UDP 的 trojan：TCP 还能用，不报错；分组里只要有一条路径能用就不报错。
    #[test]
    fn partial_paths_are_allowed() {
        let nodes =
            format!("{NO_UDP}\n  - {{ tag: s, type: socks, server: '1.2.3.5:1080', detour: t }}");
        check("", &nodes, "").unwrap();
        let nodes = format!(
            "{NO_UDP}\n  - {{ tag: h, type: hysteria2, server: '1.2.3.5:443', password: p, detour: g }}"
        );
        check(
            "",
            &nodes,
            "{ tag: g, type: selector, members: [t, direct] }",
        )
        .unwrap();
        // 成员都不能转发 UDP：报错
        let e = check("", &nodes, "{ tag: g, type: selector, members: [t] }").unwrap_err();
        assert!(format!("{e:#}").contains("`g` 的所有路径"), "{e:#}");
    }

    /// DNS 服务器经 detour：udp:// 要报文，tcp://、tls://、https:// 要流。
    #[test]
    fn dns_detour() {
        let e = check(
            "    - { tag: u, address: 'udp://8.8.8.8', detour: t }",
            NO_UDP,
            "",
        )
        .unwrap_err();
        assert!(format!("{e:#}").contains("DNS 服务器 `u`"), "{e:#}");
        check(
            "    - { tag: u, address: 'tcp://8.8.8.8', detour: t }",
            NO_UDP,
            "",
        )
        .unwrap();
    }

    /// 只匹配 UDP 的路由规则交给一定不能转发 UDP 的出站：报错。没限定网络的照常。
    #[test]
    fn udp_rule_target() {
        let rule = |network: &str| {
            format!(
                "[{{ match: {{ network: {network} }}, action: {{ type: route, outbound: t }} }}]"
            )
        };
        let e = check_with("", NO_UDP, "", &rule("udp")).unwrap_err();
        assert!(format!("{e:#}").contains("不能转发 UDP"), "{e:#}");
        check_with("", NO_UDP, "", &rule("[tcp, udp]")).unwrap();
        // 写了端口的规则 ICMP 跳过：实际也只匹配 UDP
        let e = check_with("", NO_UDP, "", &rule("[udp, icmp], port: 53")).unwrap_err();
        assert!(format!("{e:#}").contains("不能转发 UDP"), "{e:#}");
        check_with(
            "",
            NO_UDP,
            "",
            "[{ match: {}, action: { type: route, outbound: t } }]",
        )
        .unwrap();
    }
}
