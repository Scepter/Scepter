//! TUN、tproxy 入站的检查，和它们与 fake-ip 地址池的关系。

use std::net::IpAddr;

use anyhow::bail;
use ipnet::IpNet;

use crate::config::{TunConfig, tun_peer};

/// 检查 tproxy 入站（docs/design/tproxy.md 第 1 节）。`linux`：是不是在 Linux 上（测试里两种都测）。
pub(super) fn check_tproxy(
    listen: std::net::SocketAddr,
    hosted: bool,
    linux: bool,
) -> anyhow::Result<()> {
    if hosted {
        bail!("托管模式下不支持 tproxy 入站");
    }
    if !linux {
        bail!("tproxy 入站只支持 Linux");
    }
    if listen.port() == 0 {
        bail!("listen 要写端口（防火墙规则按端口把流量交给它）");
    }
    Ok(())
}

/// 检查 TUN 入站的设置。`hosted`：托管模式，路由、DNS 由 App 按内核给的设置（[`HostedTun`](super::HostedTun)）装进系统。
pub(super) fn check_tun(tun: &TunConfig, hosted: bool) -> anyhow::Result<()> {
    check_tun_address(&tun.address)?;
    // 网卡接不住的流量不让走，NE 里要靠 includeAllNetworks 之类的开关，还没做
    if hosted && tun.strict_route {
        bail!("托管模式下还不支持 strict-route");
    }
    if !hosted && !cfg!(desktop) {
        bail!("这个系统上内核不能自己打开 TUN 网卡，要由 App 打开后交给内核");
    }
    // IPv6 要求链路至少 1280；IPv4 也用这个下限，分片重组按它估算分片数
    if tun.mtu() < 1280 {
        bail!("mtu 至少要 1280");
    }
    if !tun.auto_route {
        if !tun.route_exclude.is_empty() {
            bail!("route-exclude 要和 auto-route 一起用");
        }
        if tun.strict_route {
            bail!("strict-route 要和 auto-route 一起用");
        }
    }
    // 托管模式下系统 DNS 由 App 设置（NEDNSSettings），内核只负责回答
    if !hosted && cfg!(target_os = "macos") && tun.system_dns {
        bail!("macOS 上还不支持 system-dns");
    }
    for net in &tun.route_exclude {
        if tun.address.iter().any(|a| net.contains(&a.addr())) {
            bail!("route-exclude 的 {net} 包含了网卡自己的地址");
        }
    }
    Ok(())
}

/// fake-ip 地址池和 TUN 的关系（docs/design/tun.md 第 5 节）：发往假 IP 的流量必须进网卡，
/// 地址池不能和网卡网段重叠（重叠的话系统把假 IP 当成本机地址）。
pub(super) fn check_fake_ip(
    fake: &[IpNet],
    tuns: &[&TunConfig],
    hosted: bool,
) -> anyhow::Result<()> {
    let overlap = |a: &IpNet, b: &IpNet| a.contains(&b.network()) || b.contains(&a.network());
    for net in fake {
        for tun in tuns {
            if let Some(a) = tun.address.iter().find(|a| overlap(&a.trunc(), net)) {
                bail!(
                    "fake-ip 地址池 {net} 和入站 {} 的网卡网段 {a} 重叠",
                    tun.tag
                );
            }
            if let Some(e) = tun.route_exclude.iter().find(|e| overlap(e, net)) {
                bail!(
                    "入站 {} 的 route-exclude {e} 和 fake-ip 地址池 {net} 重叠：发往假 IP 的流量必须进网卡",
                    tun.tag
                );
            }
        }
        if net.addr().is_ipv6()
            && !tuns.is_empty()
            && !tuns
                .iter()
                .any(|t| t.address.iter().any(|a| a.addr().is_ipv6()))
        {
            tracing::warn!(
                "fake-ip 有 IPv6 地址池 {net}，但 TUN 网卡没有 IPv6 地址：拿到假 IPv6 的应用连不上，只能退回 IPv4"
            );
        }
    }
    // 托管模式下没开 auto-route 时，地址池会加进网卡的路由（HostedTun）
    if !fake.is_empty() && !hosted && !tuns.iter().any(|t| t.auto_route) {
        tracing::warn!(
            "配了 fake-ip，但没有 TUN 入站开 auto-route：发往假 IP 的流量要自己设置路由或防火墙，才能进内核"
        );
    }
    Ok(())
}

/// 检查 TUN 网卡地址：至少一个，IPv4、IPv6 各最多一个，是普通的单播地址，
/// 网段里要有网卡地址的下一个地址。
pub(super) fn check_tun_address(address: &[IpNet]) -> anyhow::Result<()> {
    if address.is_empty() {
        bail!("address 不能为空");
    }
    for (i, net) in address.iter().enumerate() {
        if address[..i]
            .iter()
            .any(|n| n.addr().is_ipv4() == net.addr().is_ipv4())
        {
            bail!("address 里 IPv4、IPv6 各最多写一个");
        }
        let ip = net.addr();
        // 链路本地地址也不行：发往网卡下一个地址的包会被当成链路本地的包丢掉。
        // IPv4 映射的 IPv6 地址只在主机内部用（RFC 4291 2.5.5.2），不能当网卡地址
        let special = match ip {
            IpAddr::V4(a) => a.is_link_local(),
            IpAddr::V6(a) => a.is_unicast_link_local() || a.to_ipv4_mapped().is_some(),
        };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || special {
            bail!("网卡地址 {ip} 要是普通的单播地址");
        }
        if tun_peer(net).is_none() {
            bail!(
                "网段 {net} 里要有网卡地址的下一个地址（TCP 转发要用它，system-dns 也在这个地址上）"
            );
        }
    }
    Ok(())
}
