//! DNS 上游的 detour（docs/design/dns-detour.md）：查询经过节点、分组发出去，走对出口，不自锁，不走路由。
//!
//! 节点 A、B 是两个 scepter 实例的 socks 入站，各自把发往 53 端口的流量（TCP、UDP）改写到自己的假 DNS：
//! A 后面的回答 10.0.0.1，B 后面的回答 10.0.0.2。看答案就知道查询是经过谁发出去的。

mod common;

use std::net::SocketAddr;

use scepter::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use common::{TIMEOUT, dns_server, fake_dns, free_port, server, start};

/// 问题部分在报文里的结尾（名字不压缩）。
fn question_end(query: &[u8]) -> usize {
    let mut end = 12;
    while query[end] != 0 {
        end += 1 + usize::from(query[end]);
    }
    end + 5
}

/// 只留头和问题，A 查询回答 `ip`（TTL 60），别的没有记录。
fn answer(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let end = question_end(query);
    let mut a = query[..end].to_vec();
    a[2] |= 0x80;
    a[10..12].fill(0);
    if u16::from_be_bytes([query[end - 4], query[end - 3]]) == 1 {
        a[7] = 1;
        a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        a.extend_from_slice(&ip);
    }
    a
}

fn answer_a(query: &[u8], _: SocketAddr) -> Vec<u8> {
    answer(query, [10, 0, 0, 1])
}

fn answer_b(query: &[u8], _: SocketAddr) -> Vec<u8> {
    answer(query, [10, 0, 0, 2])
}

/// 节点：socks 入站，发往 53 端口的改写到 `dns`。
async fn node(dns: SocketAddr) -> (u16, Instance) {
    let resolver = server(fake_dns).await;
    let port = free_port().await;
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{resolver}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ port: 53 }}, action: {{ type: override, target: '{dns}' }} }}]
  final: direct"
    ))
    .await;
    (port, instance)
}

fn query(id: u16, domain: &str) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in domain.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// 答案里的 A 记录（最后 4 字节），没有回答时是 None。
fn ip_of(response: &[u8]) -> Option<[u8; 4]> {
    (response[7] > 0).then(|| response[response.len() - 4..].try_into().unwrap())
}

async fn ask_udp(port: u16, domain: &str) -> Option<[u8; 4]> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = query(0x1111, domain);
    socket.send_to(&q, ("127.0.0.1", port)).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(TIMEOUT, socket.recv_from(&mut buf))
        .await
        .expect("等 UDP 应答超时")
        .unwrap();
    assert_eq!(&buf[..2], &q[..2]);
    ip_of(&buf[..n])
}

async fn ask_tcp(port: u16, domain: &str) -> Option<[u8; 4]> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let q = query(0x2222, domain);
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    stream.write_all(&framed).await.unwrap();
    let len = tokio::time::timeout(TIMEOUT, stream.read_u16())
        .await
        .expect("等 TCP 应答超时")
        .unwrap();
    let mut answer = vec![0u8; len.into()];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer[..2], &q[..2]);
    ip_of(&answer)
}

const VIA_A: Option<[u8; 4]> = Some([10, 0, 0, 1]);
const VIA_B: Option<[u8; 4]> = Some([10, 0, 0, 2]);

/// 经过分组：`udp://`（UDP 经 socks 的 UDP ASSOCIATE，TCP 来的查询经 CONNECT）、`tcp://` 都走选中的节点；
/// 切换后新的查询走新节点。一条劫持所有 53 端口的路由规则不影响（内部的查询不走路由）。
#[tokio::test]
async fn via_selector() {
    let (port_a, _a) = node(dns_server(answer_a).await).await;
    let (port_b, _b) = node(dns_server(answer_b).await).await;
    let local = server(fake_dns).await;
    let port = free_port().await;
    let c = start(&format!(
        "dns:
  servers:
    - {{ tag: local, address: 'udp://{local}' }}
    - {{ tag: u, address: 'udp://192.0.2.53', detour: proxy }}
    - {{ tag: t, address: 'tcp://192.0.2.53', detour: proxy }}
  rules:
    - {{ match: {{ domain: [u.test] }}, server: u }}
    - {{ match: {{ domain: [t.test] }}, server: t }}
  final: local
inbounds: [{{ tag: dns-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: direct, type: direct }}
  - {{ tag: a, type: socks, server: '127.0.0.1:{port_a}' }}
  - {{ tag: b, type: socks, server: '127.0.0.1:{port_b}' }}
groups: [{{ tag: proxy, type: selector, members: [a, b] }}]
route:
  rules:
    - {{ match: {{ inbound: dns-in }}, action: {{ type: hijack-dns }} }}
    - {{ match: {{ port: 53 }}, action: {{ type: hijack-dns }} }}
  final: direct"
    ))
    .await;
    assert_eq!(ask_udp(port, "u.test").await, VIA_A);
    assert_eq!(ask_tcp(port, "u.test").await, VIA_A);
    assert_eq!(ask_udp(port, "t.test").await, VIA_A);
    assert_eq!(ask_tcp(port, "t.test").await, VIA_A);

    c.control().select("proxy", "b").unwrap();
    assert_eq!(ask_udp(port, "u.test").await, VIA_B);
    assert_eq!(ask_tcp(port, "u.test").await, VIA_B);
    assert_eq!(
        ask_udp(port, "t.test").await,
        VIA_B,
        "池里经过 a 的连接不借给 b"
    );
    assert_eq!(ask_tcp(port, "t.test").await, VIA_B);

    c.control().select("proxy", "a").unwrap();
    assert_eq!(ask_tcp(port, "t.test").await, VIA_A);
}

/// 不自锁：`dns-inflight: 1`，detour 是 `server` 写域名的节点，它的域名要问另一台 DNS（子查询）。
/// 父查询拨号时不拿全局名额，子查询拿得到。`tcp://` 上游、冷缓存。
#[tokio::test]
async fn no_self_lock() {
    let (port_a, _a) = node(dns_server(answer_a).await).await;
    // fake_dns 把任何域名的 A 回答成 127.0.0.1：a.test 就是本机的节点 A
    let local = server(fake_dns).await;
    let port = free_port().await;
    let _c = start(&format!(
        "dns:
  servers:
    - {{ tag: local, address: 'udp://{local}' }}
    - {{ tag: remote, address: 'tcp://192.0.2.53', detour: a }}
  rules:
    - {{ match: {{ domain: [a.test] }}, server: local }}
  final: remote
inbounds: [{{ tag: dns-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: direct, type: direct }}
  - {{ tag: a, type: socks, server: 'a.test:{port_a}', server-resolver: local }}
route:
  rules: [{{ match: {{ inbound: dns-in }}, action: {{ type: hijack-dns }} }}]
  final: direct
limits: {{ dns-inflight: 1 }}"
    ))
    .await;
    let started = std::time::Instant::now();
    assert_eq!(ask_udp(port, "x.test").await, VIA_A);
    assert_eq!(ask_udp(port, "udp.test").await, VIA_A);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "等到超时了"
    );
}

/// detour 失败（代理连不上）就是这次查询失败，不退回直连。
#[tokio::test]
async fn detour_failure_is_not_direct() {
    let dead = free_port().await;
    let local = server(fake_dns).await;
    let port = free_port().await;
    let _c = start(&format!(
        "dns:
  servers:
    - {{ tag: local, address: 'udp://{local}' }}
    - {{ tag: remote, address: 'udp://{local}', detour: a }}
  final: remote
inbounds: [{{ tag: dns-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: direct, type: direct }}
  - {{ tag: a, type: socks, server: '127.0.0.1:{dead}' }}
route:
  rules: [{{ match: {{ inbound: dns-in }}, action: {{ type: hijack-dns }} }}]
  final: direct"
    ))
    .await;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&query(1, "x.test"), ("127.0.0.1", port))
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    // 上游本来就在本机，直连的话马上能答；经过连不上的代理就没有应答
    let got = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        socket.recv_from(&mut buf),
    )
    .await;
    assert!(got.is_err(), "不该退回直连");
}

/// 假 DNS 上游：UDP 收到查询先通知 `notices`，等 `release` 放行（`gated` 时）再回答截断；TCP 回答 `ip`、记 A 查询的次数。
struct Upstream {
    addr: SocketAddr,
    notices: tokio::sync::mpsc::UnboundedReceiver<()>,
    release: tokio::sync::mpsc::UnboundedSender<()>,
    tcp_queries: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

async fn truncating_upstream(ip: [u8; 4], gated: bool) -> Upstream {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    let (notice_tx, notices) = mpsc::unbounded_channel();
    let (release, mut released) = mpsc::unbounded_channel::<()>();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let _ = notice_tx.send(());
            if gated {
                released.recv().await;
            }
            // 只有头和问题，置上 QR、TC
            let q = &buf[..n];
            let mut tc = q[..question_end(q)].to_vec();
            tc[2] |= 0x82;
            tc[10..12].fill(0);
            let _ = udp.send_to(&tc, from).await;
        }
    });
    let tcp_queries = Arc::new(AtomicUsize::new(0));
    let count = tcp_queries.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let count = count.clone();
            tokio::spawn(async move {
                while let Ok(len) = s.read_u16().await {
                    let mut q = vec![0u8; len.into()];
                    s.read_exact(&mut q).await.unwrap();
                    // 只数 A 查询：拨号时补查的 AAAA 不算
                    let end = question_end(&q);
                    if q[end - 4..end - 2] == [0, 1] {
                        count.fetch_add(1, Ordering::SeqCst);
                    }
                    let a = answer(&q, ip);
                    let mut framed = (a.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&a);
                    s.write_all(&framed).await.unwrap();
                }
            });
        }
    });
    Upstream {
        addr,
        notices,
        release,
        tcp_queries,
    }
}

/// 经过 socks 入站 `port` 连 `domain:7`（路由要解析它），不等结果。
async fn connect_domain(port: u16, domain: &str) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    let mut req = vec![5, 1, 0, 3, domain.len() as u8];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&[0, 7]);
    stream.write_all(&req).await.unwrap();
    stream
}

async fn wait_count(count: &std::sync::atomic::AtomicUsize, n: usize) {
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while count.load(std::sync::atomic::Ordering::SeqCst) < n {
        assert!(
            tokio::time::Instant::now() < deadline,
            "等不到第 {n} 个 TCP 查询"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// 截断后的 TCP 重查用这次交换选的节点：A 收到 UDP 查询之后、回答截断之前切到 B，重查还是经过 A。
/// 之后新的查询经过 B。
#[tokio::test]
async fn truncation_retry_keeps_node() {
    use std::sync::atomic::Ordering;

    let mut up_a = truncating_upstream([10, 0, 0, 1], true).await;
    let up_b = truncating_upstream([10, 0, 0, 2], false).await;
    let (port_a, _a) = node(up_a.addr).await;
    let (port_b, _b) = node(up_b.addr).await;
    let port = free_port().await;
    let c = start(&format!(
        "dns: {{ servers: [{{ tag: u, address: 'udp://192.0.2.53', detour: proxy }}], final: u }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: direct, type: direct }}
  - {{ tag: a, type: socks, server: '127.0.0.1:{port_a}' }}
  - {{ tag: b, type: socks, server: '127.0.0.1:{port_b}' }}
groups: [{{ tag: proxy, type: selector, members: [a, b] }}]
route:
  rules: [{{ match: {{ ip-cidr: 10.0.0.0/8 }}, action: {{ type: route, outbound: direct }} }}]
  final: direct"
    ))
    .await;
    let _first = connect_domain(port, "x.test").await;
    tokio::time::timeout(TIMEOUT, up_a.notices.recv())
        .await
        .expect("A 没收到 UDP 查询");
    c.control().select("proxy", "b").unwrap();
    up_a.release.send(()).unwrap();
    wait_count(&up_a.tcp_queries, 1).await;
    assert_eq!(up_b.tcp_queries.load(Ordering::SeqCst), 0, "重查换了节点");

    let _second = connect_domain(port, "y.test").await;
    wait_count(&up_b.tcp_queries, 1).await;
    assert_eq!(up_a.tcp_queries.load(Ordering::SeqCst), 1);
}

/// 不自锁（UDP 上游、冷缓存）：同 [`no_self_lock`]，但第一个查询就是经过节点的 `udp://`，节点的域名还没解析过。
/// 节点没写 `server-resolver`，由 `purpose: node` 的规则选出 local。
#[tokio::test]
async fn no_self_lock_udp_cold() {
    let (port_a, _a) = node(dns_server(answer_a).await).await;
    let local = server(fake_dns).await;
    let port = free_port().await;
    let _c = start(&format!(
        "dns:
  servers:
    - {{ tag: local, address: 'udp://{local}' }}
    - {{ tag: remote, address: 'udp://192.0.2.53', detour: a }}
  rules: [{{ match: {{ purpose: node }}, server: local }}]
  final: remote
inbounds: [{{ tag: dns-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: direct, type: direct }}
  - {{ tag: a, type: socks, server: 'a.test:{port_a}' }}
route:
  rules: [{{ match: {{ inbound: dns-in }}, action: {{ type: hijack-dns }} }}]
  final: direct
limits: {{ dns-inflight: 1 }}"
    ))
    .await;
    let started = std::time::Instant::now();
    assert_eq!(ask_udp(port, "x.test").await, VIA_A);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "等到超时了"
    );
}
