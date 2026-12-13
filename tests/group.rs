//! 分组的端到端测试：经过 selector 的连接走哪个节点，切换之后已有的、新的连接各走哪里。
//!
//! ```text
//! 客户端 ─▶ 实例 C（socks 入站 → 分组 → socks 出站 a / b）─┬─▶ 上游 A ─▶ 服务器
//!                                                       └─▶ 上游 B ─▶ 服务器
//! ```
//!
//! 分辨走了哪个上游：TCP 发往 7 端口时，上游把目标改写到自己的"名牌"服务器，它先回一个字节报上名字；
//! UDP 用 whoami 服务器，看到的发送方就是那个上游的直连 socket。
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use scepter::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use common::{
    Client, TIMEOUT, connect_named, fake_dns, free_port, ip_addr, name_server, server, start,
    whoami,
};

/// 上游：socks 入站，直连出去；发往 7 端口的 TCP 改写到 `name` 服务器。
async fn upstream(dns: SocketAddr, name: SocketAddr) -> (u16, Instance) {
    let port = free_port().await;
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ port: 7 }}, action: {{ type: override, target: '{name}' }} }}]
  final: direct"
    ))
    .await;
    (port, instance)
}

struct Setup {
    /// 实例 C 的 socks 入站端口。
    port: u16,
    c: Instance,
    _upstreams: [Instance; 2],
}

/// 实例 C：`proxy` 在 a、b 之间选（默认 a），`backup` 只有 a。发往 `backup_port` 的走 backup，其余走 proxy。
/// `extra` 接在配置最后（比如 `limits`）。
async fn setup(backup_port: u16, extra: &str) -> Setup {
    let dns = server(fake_dns).await;
    let (port_a, a) = upstream(dns, name_server(b'A').await).await;
    let (port_b, b) = upstream(dns, name_server(b'B').await).await;
    let port = free_port().await;
    let c = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: a, type: socks, server: '127.0.0.1:{port_a}' }}
  - {{ tag: b, type: socks, server: '127.0.0.1:{port_b}' }}
groups:
  - {{ tag: proxy, type: selector, members: [a, b] }}
  - {{ tag: backup, type: selector, members: [a] }}
route:
  rules: [{{ match: {{ port: {backup_port} }}, action: {{ type: route, outbound: backup }} }}]
  final: proxy
{extra}"
    ))
    .await;
    Setup {
        port,
        c,
        _upstreams: [a, b],
    }
}

/// 切换只影响之后的连接：已有的连接继续走原来的节点，也不会被关掉。
#[tokio::test]
async fn tcp_switch() {
    let setup = setup(free_port().await, "").await;
    let control = setup.c.control();
    let (mut first, name) = connect_named(setup.port).await;
    assert_eq!(name, b'A', "默认是第一个成员");

    control.select("proxy", "b").unwrap();
    let (_, name) = connect_named(setup.port).await;
    assert_eq!(name, b'B');
    let groups = control.groups();
    let proxy = groups.iter().find(|g| g.tag == "proxy").unwrap();
    assert_eq!((proxy.kind, proxy.selected.as_str()), ("selector", "b"));

    // 原来的连接还通，还是经过 A（A 的名牌服务器在回声）
    first.write_all(b"ping").await.unwrap();
    let mut echo = [0u8; 4];
    tokio::time::timeout(TIMEOUT, first.read_exact(&mut echo))
        .await
        .expect("原来的连接断了")
        .unwrap();
    assert_eq!(&echo, b"ping");

    // 不是直接成员、不是分组：报错，选择不变
    assert!(control.select("proxy", "backup").is_err());
    assert!(control.select("nope", "a").is_err());
    let (_, name) = connect_named(setup.port).await;
    assert_eq!(name, b'B');
}

/// UDP flow 第一个包选定节点后不变；通道按实际节点共用，不按分组。
#[tokio::test]
async fn udp_switch_and_share() {
    let (w1, w2, w3) = (
        server(whoami).await,
        server(whoami).await,
        server(whoami).await,
    );
    let setup = setup(w3.port(), "").await;
    let control = setup.c.control();
    let client = Client::associate(setup.port).await;
    let seen = |data: Vec<u8>| String::from_utf8(data).unwrap();

    let (_, via_a) = client.exchange(&ip_addr(w1), b"").await;
    let via_a = seen(via_a);

    control.select("proxy", "b").unwrap();
    let (_, again) = client.exchange(&ip_addr(w1), b"").await;
    assert_eq!(seen(again), via_a, "已有的 flow 继续走 A");
    let (_, via_b) = client.exchange(&ip_addr(w2), b"").await;
    let via_b = seen(via_b);
    assert_ne!(via_b, via_a, "新的 flow 走 B");

    // 经过另一个分组走到同一个节点 a：和 w1 的 flow 共用通道，对外是同一个地址（EIM）
    let (_, shared) = client.exchange(&ip_addr(w3), b"").await;
    assert_eq!(seen(shared), via_a, "选到同一个节点的 flow 共用通道");

    // 切回 a：w2 的 flow 仍然走 B
    control.select("proxy", "a").unwrap();
    let (_, still_b) = client.exchange(&ip_addr(w2), b"").await;
    assert_eq!(seen(still_b), via_b);
}

static ASKED_A: AtomicUsize = AtomicUsize::new(0);
static ASKED_B: AtomicUsize = AtomicUsize::new(0);

fn dns_a(query: &[u8], from: SocketAddr) -> Vec<u8> {
    ASKED_A.fetch_add(1, Ordering::Relaxed);
    fake_dns(query, from)
}

fn dns_b(query: &[u8], from: SocketAddr) -> Vec<u8> {
    ASKED_B.fetch_add(1, Ordering::Relaxed);
    fake_dns(query, from)
}

/// DNS 规则的 outbound 条件看的是实际拨号的节点：经过分组走到 direct 节点 da 时，
/// 目标域名按 `outbound: da` 的规则解析，切换到 db 后按 db 的规则。
#[tokio::test]
async fn dns_sees_node() {
    let (server_a, server_b) = (server(dns_a).await, server(dns_b).await);
    // 规则都没命中时问 sc：只有按叶节点匹配到规则，sa、sb 才会被问到
    let server_c = server(fake_dns).await;
    let target = name_server(b'X').await;
    let port = free_port().await;
    let c = start(&format!(
        "dns:
  servers:
    - {{ tag: sa, address: 'udp://{server_a}' }}
    - {{ tag: sb, address: 'udp://{server_b}' }}
    - {{ tag: sc, address: 'udp://{server_c}' }}
  rules:
    - {{ match: {{ outbound: da }}, server: sa }}
    - {{ match: {{ outbound: db }}, server: sb }}
  final: sc
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: da, type: direct }}
  - {{ tag: db, type: direct }}
groups: [{{ tag: proxy, type: selector, members: [da, db] }}]
route: {{ final: proxy }}"
    ))
    .await;

    let connect = || async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.unwrap();
        // CONNECT example.com:<target 的端口>，假 DNS 把它解析成 127.0.0.1
        let mut request = vec![5, 1, 0, 3, 11];
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&target.port().to_be_bytes());
        stream.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0, "CONNECT 失败");
        let mut name = [0u8; 1];
        stream.read_exact(&mut name).await.unwrap();
        assert_eq!(name, [b'X']);
    };
    connect().await;
    let asked_a = ASKED_A.load(Ordering::Relaxed);
    assert!(asked_a > 0, "经过 da 时按 da 的规则问 sa");
    assert_eq!(ASKED_B.load(Ordering::Relaxed), 0);

    c.control().select("proxy", "db").unwrap();
    connect().await;
    assert!(
        ASKED_B.load(Ordering::Relaxed) > 0,
        "切换后按 db 的规则问 sb"
    );
    assert_eq!(ASKED_A.load(Ordering::Relaxed), asked_a);
}

/// UDP 通道总数到上限时，新的 flow 建不了通道（丢包），已有的通道照常用，
/// 选到已有通道的节点的新 flow 也照常（共用通道不占新名额）。
#[tokio::test]
async fn udp_channel_limit() {
    let (w1, w2, w3) = (
        server(whoami).await,
        server(whoami).await,
        server(whoami).await,
    );
    let setup = setup(free_port().await, "limits: { udp-channels: 1 }").await;
    let control = setup.c.control();
    let client = Client::associate(setup.port).await;

    client.exchange(&ip_addr(w1), b"").await;
    control.select("proxy", "b").unwrap();
    client.send(&ip_addr(w2), b"").await;
    assert!(
        client.try_recv(Duration::from_millis(300)).await.is_none(),
        "到了上限，经过 b 的通道建不起来"
    );
    let stats = control.stats();
    assert_eq!(stats.udp_channel_rejects, 1);
    assert_eq!(stats.udp_setup_drops, 1);
    assert_eq!(stats.udp_channel_queue_rejects, 0);
    // 经过 a 的还能用
    client.exchange(&ip_addr(w1), b"").await;
    control.select("proxy", "a").unwrap();
    client.exchange(&ip_addr(w3), b"").await;

    // 这个客户端走了（关联结束，映射和通道跟着删掉），名额还回来，新的客户端经过 b 能建通道
    drop(client);
    control.select("proxy", "b").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let client = Client::associate(setup.port).await;
        client.send(&ip_addr(w2), b"").await;
        if client.try_recv(Duration::from_millis(200)).await.is_some() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "名额没有还回来");
    }
}
