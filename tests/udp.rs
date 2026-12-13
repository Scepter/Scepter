//! UDP 的端到端测试：在本机起几个小服务器和两个内核实例，用 socks5 UDP ASSOCIATE 收发。
//!
//! ```text
//! 客户端 ─▶ 实例 B（socks 入站 → socks 出站）─▶ 实例 A（socks 入站 → direct / hijack-dns）─▶ 服务器
//! ```
#![cfg(desktop)]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use scepter::Instance;
use tokio::net::UdpSocket;

use common::{
    Client, dns_query, domain_addr, echo, fake_dns, free_port, ip_addr, server, server_on, start,
    whoami,
};
/// 另一个本机地址，用来当"不同 IP 的对方"。Windows、Linux 上整个 127/8 都是本机。
const LOCAL_2: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// 实例 A：直连，发往 53 端口的劫持成 DNS。
async fn start_a(dns: SocketAddr, port: u16) -> Instance {
    start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ port: 53 }}, action: {{ type: hijack-dns }} }}]
  final: direct"
    ))
    .await
}

/// 实例 A（见 [`start_a`]）和经过 A 的实例 B。返回两个入站端口。
async fn start_pair(dns: SocketAddr) -> (u16, u16, Instance, Instance) {
    let (port_a, port_b) = (free_port().await, free_port().await);
    let a = start_a(dns, port_a).await;
    let b = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port_b}' }}]
outbounds: [{{ tag: proxy, type: socks, server: '127.0.0.1:{port_a}' }}]
route: {{ final: proxy }}"
    ))
    .await;
    (port_a, port_b, a, b)
}

#[tokio::test]
async fn relay_and_hijack() {
    let echo = server(echo).await;
    let dns = server(fake_dns).await;
    let (port_a, port_b, a, b) = start_pair(dns).await;

    // 直连：回包的发送方是 echo 服务器
    let client = Client::associate(port_a).await;
    client.send(&[0xff], b"bad").await;
    let (from, data) = client.exchange(&ip_addr(echo), b"hello").await;
    assert_eq!(from, ip_addr(echo));
    assert_eq!(data, b"hello");
    let (_, data) = client.exchange(&ip_addr(echo), b"again").await;
    assert_eq!(data, b"again");
    let stats = a.control().stats();
    assert_eq!(stats.udp_socks_received, 3);
    assert_eq!(stats.udp_socks_invalid, 1);
    assert_eq!(stats.udp_channel_received, 2);
    assert_eq!(stats.udp_client_sent, 2);
    assert_eq!(b.control().stats().udp_socks_received, 0);

    // 经过上游 socks5
    let client = Client::associate(port_b).await;
    let (from, data) = client.exchange(&ip_addr(echo), b"via proxy").await;
    assert_eq!(from, ip_addr(echo));
    assert_eq!(data, b"via proxy");

    // 发往 53 端口的包被实例 A 劫持，由假 DNS 回答；回包的发送方是客户端原来的目标
    let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let query = dns_query();
    let (from, answer) = client.exchange(&ip_addr(target), &query).await;
    assert_eq!(from, ip_addr(target));
    assert_eq!(answer[..2], query[..2], "ID 要换回客户端的");
    assert_ne!(answer[2] & 0x80, 0, "应该是应答");
}

/// full-cone：同一个来源发往不同 IP、不同端口的目标，对方看到的都是同一个地址
/// （endpoint-independent mapping）；没联系过的地址发到这个地址的包，客户端也能收到
/// （endpoint-independent filtering）。经过上游 socks5 也一样。
#[tokio::test]
async fn full_cone() {
    let first = server(whoami).await;
    // 没有 127.0.0.2 时退回 127.0.0.1，只能验证换端口
    let other_ip = match server_on(LOCAL_2, whoami).await {
        Some(addr) => addr,
        None => {
            eprintln!("127.0.0.2 不可用，只验证换端口");
            server(whoami).await
        }
    };
    let other_port = server_on(other_ip.ip().to_string().parse().unwrap(), whoami)
        .await
        .unwrap();
    let dns = server(fake_dns).await;
    let (port_a, port_b, _a, _b) = start_pair(dns).await;

    for port in [port_a, port_b] {
        // 过滤先测，而且用全新的来源：之前联系过的地址发来的包，严格的 NAT 也会放行
        let client = Client::associate(port).await;
        let (_, mapped) = client.exchange(&ip_addr(first), b"").await;
        let mapped: SocketAddr = String::from_utf8(mapped).unwrap().parse().unwrap();
        let stranger = UdpSocket::bind((other_ip.ip(), 0)).await.unwrap();
        stranger.send_to(b"knock", mapped).await.unwrap();
        let (from, data) = client.recv().await;
        assert_eq!(
            from,
            ip_addr(stranger.local_addr().unwrap()),
            "发送方是没联系过的那个地址"
        );
        assert_eq!(data, b"knock");

        // 映射：换 IP、换端口、中间插一个被劫持的 DNS 查询，对方看到的地址都不变
        for target in [other_ip, other_port] {
            let (_, seen) = client.exchange(&ip_addr(target), b"").await;
            assert_eq!(
                seen,
                mapped.to_string().into_bytes(),
                "{target} 看到的地址变了"
            );
        }
        let dns_target: SocketAddr = "192.0.2.1:53".parse().unwrap();
        client.exchange(&ip_addr(dns_target), &dns_query()).await;
        let (_, seen) = client.exchange(&ip_addr(first), b"").await;
        assert_eq!(seen, mapped.to_string().into_bytes());
    }
}

/// 目标是域名时，direct 解析成 IP 发出去；回包的发送方是实际的 IP，不写回域名
/// （不少客户端不认域名类型的 UDP 回包，而且共用通道时回包也分不清属于哪个域名）。
#[tokio::test]
async fn domain_target_replies_from_ip() {
    let echo = server(echo).await;
    let dns = server(fake_dns).await;
    let (port_a, port_b, _a, _b) = start_pair(dns).await;

    for port in [port_a, port_b] {
        let client = Client::associate(port).await;
        let (from, data) = client
            .exchange(&domain_addr("echo.test", echo.port()), b"by name")
            .await;
        assert_eq!(from, ip_addr(echo));
        assert_eq!(data, b"by name");
        // 同一个 IP 再按 IP 发一次，两个 flow 共用通道，回包都是同一个发送方
        let (from, _) = client.exchange(&ip_addr(echo), b"by ip").await;
        assert_eq!(from, ip_addr(echo));
    }
}

/// 比 Apple 默认的 UDP 发送缓冲（9216 字节）大的包两个方向都能过：socks 入站收、direct 发出，
/// 回包 direct 收、socks 入站发回；经过上游 socks5（发往中继的 socket）也一样。
#[tokio::test]
async fn large_packets() {
    let echo = server(echo).await;
    let dns = server(fake_dns).await;
    let (port_a, port_b, _a, _b) = start_pair(dns).await;
    let big: Vec<u8> = (0..20_000u32).map(|i| i as u8).collect();
    for port in [port_a, port_b] {
        let client = Client::associate(port).await;
        let (from, data) = client.exchange(&ip_addr(echo), &big).await;
        assert_eq!(from, ip_addr(echo));
        assert!(data == big, "收到 {} 字节", data.len());
    }
}

/// 上游 socks5 断开后，经过它的通道关闭；上游恢复后，同一个关联里的下一个包重新建通道。
#[tokio::test]
async fn upstream_restart() {
    let echo = server(echo).await;
    let dns = server(fake_dns).await;
    let (port_a, port_b, a, _b) = start_pair(dns).await;

    let client = Client::associate(port_b).await;
    client.exchange(&ip_addr(echo), b"before").await;

    a.stop().await;
    let _a = start_a(dns, port_a).await;
    // 通道发现控制连接断开之前发出的包会丢，重试几次
    for _ in 0..20 {
        client.send(&ip_addr(echo), b"after").await;
        if let Some((_, data)) = client.try_recv(Duration::from_millis(250)).await {
            assert_eq!(data, b"after");
            return;
        }
    }
    panic!("上游恢复后收不到回包");
}
