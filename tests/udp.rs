//! UDP 的端到端测试：在本机起几个小服务器和两个内核实例，用 socks5 UDP ASSOCIATE 收发。
//!
//! ```text
//! 客户端 ─▶ 实例 B（socks 入站 → socks 出站）─▶ 实例 A（socks 入站 → direct / hijack-dns）─▶ 服务器
//! ```

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use spectra::{Config, Instance};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const TIMEOUT: Duration = Duration::from_secs(5);
const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// 另一个本机地址，用来当"不同 IP 的对方"。Windows、Linux 上整个 127/8 都是本机。
const LOCAL_2: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

/// 拿一个当前空闲的端口。
async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// 起一个 UDP 服务器，每收到一个包，用 `respond(数据, 发送方)` 的结果回复。
async fn server(respond: fn(&[u8], SocketAddr) -> Vec<u8>) -> SocketAddr {
    server_on(LOCAL, respond).await.unwrap()
}

/// 在 `ip` 上起一个 [`server`]。这个 IP 不能用时（比如 macOS 默认没有 127.0.0.2）返回 None。
async fn server_on(ip: Ipv4Addr, respond: fn(&[u8], SocketAddr) -> Vec<u8>) -> Option<SocketAddr> {
    let socket = UdpSocket::bind((ip, 0)).await.ok()?;
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            socket
                .send_to(&respond(&buf[..n], from), from)
                .await
                .unwrap();
        }
    });
    Some(addr)
}

/// 原样发回。
fn echo(data: &[u8], _: SocketAddr) -> Vec<u8> {
    data.to_vec()
}

/// 回复它看到的发送方地址，像 STUN 那样。
fn whoami(_: &[u8], from: SocketAddr) -> Vec<u8> {
    from.to_string().into_bytes()
}

/// 假 DNS：A 记录一律回答 127.0.0.1，其他类型回答"没有记录"。
fn fake_dns(query: &[u8], _: SocketAddr) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] |= 0x80; // 这是应答
    let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
    if qtype == 1 {
        response[7] = 1; // 1 条回答
        // 名字指回问题里的域名，A，IN，TTL 60，4 字节
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
    }
    response
}

async fn start(text: &str) -> Instance {
    Instance::start(Config::parse(text).unwrap()).await.unwrap()
}

/// 实例 A：直连，发往 53 端口的劫持成 DNS。
async fn start_a(dns: SocketAddr, port: u16) -> Instance {
    start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ port: 53 }}, action: hijack-dns }}]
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

/// socks5 地址：ATYP + 地址 + 端口。
fn ip_addr(addr: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(addr) = addr else {
        unreachable!()
    };
    let mut out = vec![1];
    out.extend_from_slice(&addr.ip().octets());
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

fn domain_addr(domain: &str, port: u16) -> Vec<u8> {
    let mut out = vec![3, domain.len() as u8];
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// 一个最简单的 socks5 UDP 客户端。
struct Client {
    /// 控制连接，关联期间要一直开着。
    _control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
}

impl Client {
    async fn associate(proxy: u16) -> Client {
        let mut control = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        control.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [5, 0]);
        // UDP ASSOCIATE，客户端地址填 0.0.0.0:0
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..4], [5, 0, 0, 1], "关联失败或中继地址不是 IPv4");
        let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        Client {
            _control: control,
            socket: UdpSocket::bind("127.0.0.1:0").await.unwrap(),
            relay: (ip, port).into(),
        }
    }

    /// 发一个包给 `dst`（socks5 地址）。
    async fn send(&self, dst: &[u8], data: &[u8]) {
        let mut packet = vec![0, 0, 0];
        packet.extend_from_slice(dst);
        packet.extend_from_slice(data);
        self.socket.send_to(&packet, self.relay).await.unwrap();
    }

    /// 等一个回包，返回它的发送方（socks5 地址）和数据。超时返回 None。
    async fn try_recv(&self, timeout: Duration) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut buf = vec![0u8; 65535];
        let (n, from) = tokio::time::timeout(timeout, self.socket.recv_from(&mut buf))
            .await
            .ok()?
            .unwrap();
        assert_eq!(from, self.relay, "回包要从中继发来");
        assert_eq!(buf[..3], [0, 0, 0]);
        let addr_len = match buf[3] {
            1 => 1 + 4 + 2,
            3 => 1 + 1 + buf[4] as usize + 2,
            atyp => panic!("回包的地址类型 {atyp}"),
        };
        Some((buf[3..3 + addr_len].to_vec(), buf[3 + addr_len..n].to_vec()))
    }

    async fn recv(&self) -> (Vec<u8>, Vec<u8>) {
        self.try_recv(TIMEOUT).await.expect("等回包超时")
    }

    /// 发一个包，等回包。
    async fn exchange(&self, dst: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        self.send(dst, data).await;
        self.recv().await
    }
}

/// 查询 example.com 的 A 记录。
fn dns_query() -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

#[tokio::test]
async fn relay_and_hijack() {
    let echo = server(echo).await;
    let dns = server(fake_dns).await;
    let (port_a, port_b, _a, _b) = start_pair(dns).await;

    // 直连：回包的发送方是 echo 服务器
    let client = Client::associate(port_a).await;
    let (from, data) = client.exchange(&ip_addr(echo), b"hello").await;
    assert_eq!(from, ip_addr(echo));
    assert_eq!(data, b"hello");
    let (_, data) = client.exchange(&ip_addr(echo), b"again").await;
    assert_eq!(data, b"again");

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
