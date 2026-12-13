//! tproxy 入站 `auto-rules` 的 nftables 规则（docs/design/tproxy.md 第 3 节）：只生成脚本文本，
//! 加载、删除在 linux.rs。纯函数，任何平台上都能测。

use std::fmt::Write;

use ipnet::IpNet;

/// 我们的表。名字带用途，不和用户自己的表撞名；启动时同名的表当作上次没撤掉的，整个替换。
pub const TABLE: &str = "scepter_tproxy";

/// 默认不接管的 IPv4 目标：本网、私网、共享地址、回环、链路本地、IETF 协议分配、组播、保留（含受限广播）。
const BYPASS4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// 默认不接管的 IPv6 目标：未指定、回环、IPv4 映射、唯一本地、链路本地、组播。
const BYPASS6: &[&str] = &[
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// 防火墙不能碰的目标（fake-ip 地址池也不能和它们重叠）：回环、组播、本网、未指定、IPv4 映射。
pub fn untouchable() -> Vec<IpNet> {
    [
        "0.0.0.0/8",
        "127.0.0.0/8",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "ff00::/8",
    ]
    .iter()
    .map(|s| s.parse().expect("合法的网段"))
    .collect()
}

/// 生成规则要的东西。
#[derive(Debug, Clone)]
pub struct Plan {
    /// 监听端口（TCP 和 UDP）。
    pub port: u16,
    /// 接管 IPv6（监听的是 `[::]`）。IPv4 总是接管。
    pub v6: bool,
    /// 接管本机发出的流量。
    pub local: bool,
    /// 接管从这些网卡进来的转发流量，空的时候不接管转发流量。
    pub interfaces: Vec<String>,
    /// fake-ip 地址池：排在保留网段前面，一定接管。
    pub fake: Vec<IpNet>,
    /// 用户加的不接管网段。
    pub exclude: Vec<IpNet>,
    /// 要接管的包打的标记，策略路由按它把包当成发往本机。
    pub tproxy_mark: u32,
    /// 内核自己的 socket 的标记，一律放过。
    pub own_mark: u32,
}

impl Plan {
    /// nft 脚本：先建一个空表再删掉（不存在时删不报错），再建新表，`nft -f` 一个事务里完成，
    /// 上次没撤掉的同名表被整个替换。
    pub fn script(&self) -> String {
        let mut s = String::new();
        let t = TABLE;
        let _ = writeln!(s, "add table inet {t}");
        let _ = writeln!(s, "delete table inet {t}");
        let _ = writeln!(s, "table inet {t} {{");

        let (fake4, fake6) = split(&self.fake);
        let mut bypass: Vec<IpNet> = BYPASS4
            .iter()
            .chain(BYPASS6)
            .map(|s| s.parse().expect("合法的网段"))
            .collect();
        bypass.extend(self.exclude.iter().map(IpNet::trunc));
        let (bypass4, bypass6) = split(&bypass);
        set(&mut s, "bypass4", "ipv4_addr", &bypass4);
        set(&mut s, "fake4", "ipv4_addr", &fake4);
        if self.v6 {
            set(&mut s, "bypass6", "ipv6_addr", &bypass6);
            set(&mut s, "fake6", "ipv6_addr", &fake6);
        }

        let (own, mark, port) = (self.own_mark, self.tproxy_mark, self.port);
        // 两条链开头一样的部分：不是 TCP/UDP、自己的 socket、不接管的 IP 种类
        let head = |s: &mut String| {
            let _ = writeln!(s, "    meta l4proto != {{ tcp, udp }} return");
            let _ = writeln!(s, "    meta mark {own:#x} return");
            if !self.v6 {
                let _ = writeln!(s, "    meta nfproto != ipv4 return");
            }
        };
        // 目标的筛选：回复方向（本机服务、普通转发连接的回包）、本机/广播/组播、fake-ip 一定接管、保留网段
        let targets = |s: &mut String, take: &str| {
            let _ = writeln!(s, "    ct direction reply return");
            let _ = writeln!(
                s,
                "    fib daddr type {{ local, broadcast, multicast }} return"
            );
            if !fake4.is_empty() {
                let _ = writeln!(s, "    ip daddr @fake4 {take}");
            }
            if self.v6 && !fake6.is_empty() {
                let _ = writeln!(s, "    ip6 daddr @fake6 {take}");
            }
            let _ = writeln!(s, "    ip daddr @bypass4 return");
            if self.v6 {
                let _ = writeln!(s, "    ip6 daddr @bypass6 return");
            }
            let _ = writeln!(s, "    {take}");
        };

        let _ = writeln!(s, "  chain prerouting {{");
        let _ = writeln!(
            s,
            "    type filter hook prerouting priority mangle; policy accept;"
        );
        head(&mut s);
        // 本机流量在 OUTPUT 打了标记，经 lo 绕回来；lo 上别的包不管。不接管本机流量时 lo 上的一律不管
        let mut ifaces = Vec::new();
        if self.local {
            let _ = writeln!(s, "    iifname \"lo\" meta mark != {mark:#x} return");
            ifaces.push("\"lo\"".to_string());
        }
        ifaces.extend(self.interfaces.iter().map(|i| format!("\"{i}\"")));
        let _ = writeln!(s, "    iifname != {{ {} }} return", ifaces.join(", "));
        targets(&mut s, "jump divert");
        let _ = writeln!(s, "  }}");

        // 交给监听 socket。地址写死成回环：内核先按包的四元组找已建立的 socket，找不到时按这个地址找监听的，
        // 不依赖收包网卡的地址。找不到监听 socket（内核没在运行）时丢掉，不让该接管的流量直接漏出去
        let _ = writeln!(s, "  chain divert {{");
        let _ = writeln!(
            s,
            "    meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to 127.0.0.1:{port} meta mark set {mark:#x} accept"
        );
        if self.v6 {
            let _ = writeln!(
                s,
                "    meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to [::1]:{port} meta mark set {mark:#x} accept"
            );
        }
        let _ = writeln!(s, "    counter drop");
        let _ = writeln!(s, "  }}");

        if self.local {
            // OUTPUT 上只能打标记：route 类型的链改了标记，系统重新查路由，命中策略路由的 local 路由，
            // 包从 lo 进 PREROUTING，再交给监听 socket
            let _ = writeln!(s, "  chain output {{");
            let _ = writeln!(
                s,
                "    type route hook output priority mangle; policy accept;"
            );
            head(&mut s);
            targets(&mut s, &format!("meta mark set {mark:#x} return"));
            let _ = writeln!(s, "  }}");
        }
        let _ = writeln!(s, "}}");
        s
    }
}

/// 网段按 IP 种类分开，合并重叠的。
fn split(nets: &[IpNet]) -> (Vec<IpNet>, Vec<IpNet>) {
    let merged = IpNet::aggregate(&nets.iter().map(IpNet::trunc).collect());
    merged.into_iter().partition(|n| n.addr().is_ipv4())
}

fn set(s: &mut String, name: &str, ty: &str, nets: &[IpNet]) {
    if nets.is_empty() {
        return;
    }
    let elements: Vec<String> = nets.iter().map(ToString::to_string).collect();
    let _ = writeln!(
        s,
        "  set {name} {{ type {ty}; flags interval; elements = {{ {} }} }}",
        elements.join(", ")
    );
}

/// 网卡名能不能原样放进脚本：非空、最多 15 字节（`IFNAMSIZ - 1`），只有字母、数字和 `-_.:@`，不是 `.`、`..`。
pub fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.:@".contains(&b))
}

/// 两组网段有没有重叠。
pub fn overlaps(a: &[IpNet], b: &[IpNet]) -> Option<(IpNet, IpNet)> {
    for x in a {
        for y in b {
            if x.contains(&y.network()) || y.contains(&x.network()) {
                return Some((*x, *y));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        Plan {
            port: 7893,
            v6: true,
            local: true,
            interfaces: vec!["br-lan".into()],
            fake: vec![
                "198.18.0.0/15".parse().unwrap(),
                "fc00::/18".parse().unwrap(),
            ],
            exclude: vec![
                "192.168.1.0/24".parse().unwrap(),
                "203.0.113.0/24".parse().unwrap(),
            ],
            tproxy_mark: 0x2023,
            own_mark: 0x2022,
        }
    }

    #[test]
    fn full_script() {
        let s = plan().script();
        // 一个事务里替换旧表
        assert!(s.starts_with("add table inet scepter_tproxy\ndelete table inet scepter_tproxy\n"));
        // 用户排除的私网段被默认的 192.168.0.0/16 合并掉，公网段留着
        assert!(s.contains("192.168.0.0/16"));
        assert!(!s.contains("192.168.1.0/24"));
        assert!(s.contains("203.0.113.0/24"));
        // fake-ip 排在保留网段前面：fc00::/18 在 fc00::/7 里面
        let fake6 = s.find("ip6 daddr @fake6 jump divert").unwrap();
        let bypass6 = s.find("ip6 daddr @bypass6 return").unwrap();
        assert!(fake6 < bypass6);
        assert!(s.contains("iifname != { \"lo\", \"br-lan\" } return"));
        assert!(s.contains("tproxy ip to 127.0.0.1:7893 meta mark set 0x2023 accept"));
        assert!(s.contains("tproxy ip6 to [::1]:7893 meta mark set 0x2023 accept"));
        assert!(s.contains("counter drop"));
        assert!(s.contains("chain output"));
        assert!(s.contains("meta mark 0x2022 return"));
        assert!(!s.contains("meta nfproto != ipv4 return"));
        // 括号成对
        assert_eq!(s.matches('{').count(), s.matches('}').count());
    }

    #[test]
    fn v4_only_and_forward_only() {
        let s = Plan {
            v6: false,
            local: false,
            fake: vec!["fc00::/18".parse().unwrap()],
            ..plan()
        }
        .script();
        assert!(s.contains("meta nfproto != ipv4 return"));
        assert!(!s.contains("ip6"));
        assert!(!s.contains("bypass6"));
        assert!(!s.contains("fake4"), "没有 IPv4 地址池时不建集合");
        assert!(!s.contains("chain output"));
        // 不接管本机流量：lo 进来的一律不管
        assert!(s.contains("iifname != { \"br-lan\" } return"));
        assert!(!s.contains("iifname \"lo\""));
    }

    #[test]
    fn local_only() {
        let s = Plan {
            interfaces: vec![],
            fake: vec![],
            ..plan()
        }
        .script();
        assert!(s.contains("iifname != { \"lo\" } return"));
        assert!(!s.contains("@fake"));
        assert!(s.contains("    meta mark set 0x2023 return\n"));
    }

    #[test]
    fn interface_names() {
        assert!(valid_interface("br-lan"));
        assert!(valid_interface("eth0.100"));
        assert!(valid_interface("wg0"));
        assert!(!valid_interface(""));
        assert!(!valid_interface("a\"b"));
        assert!(!valid_interface("eth 0"));
        assert!(!valid_interface("eth*"));
        assert!(!valid_interface("."));
        assert!(!valid_interface(".."));
        assert!(!valid_interface("abcdefghijklmnop"));
    }

    #[test]
    fn overlap() {
        let a: Vec<IpNet> = vec!["fc00::/18".parse().unwrap()];
        let b: Vec<IpNet> = vec!["fc00::/7".parse().unwrap()];
        assert!(overlaps(&a, &b).is_some());
        assert!(overlaps(&a, &["10.0.0.0/8".parse().unwrap()]).is_none());
    }
}
