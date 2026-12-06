//! trojan 出站的端到端测试：socks 客户端 → 内核（socks 入站 → trojan 出站）→ 本机的 trojan 服务端 → 目标。
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;

use scepter::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use common::trojan::{self, BANNER, BANNER_PORT, PASSWORD, TrojanServer};
use common::{TIMEOUT, free_port, start};

/// 起一个内核，所有流量走 trojan 节点。`extra` 是 trojan 出站里额外的字段（YAML 流式映射的内容）。
async fn start_client(server: &TrojanServer, extra: &str) -> (u16, Instance) {
    start_client_tls(server, extra, "").await
}

/// 同 [`start_client`]，`tls_extra` 加在 tls 块里（以逗号开头）。
async fn start_client_tls(server: &TrojanServer, extra: &str, tls_extra: &str) -> (u16, Instance) {
    let port = free_port().await;
    let ca = server.ca.replace('\n', "\\n");
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: proxy, type: trojan, server: '{addr}', password: {PASSWORD}, {extra}
       tls: {{ enabled: true, server-name: trojan.test, trusted-certificate: \"{ca}\" {tls_extra} }} }}
route: {{ final: proxy }}",
        addr = server.addr
    ))
    .await;
    (port, instance)
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// 经过 socks5 代理连到 `dst`（socks5 地址）。
async fn socks_connect(proxy: u16, dst: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [5, 0]);
    let mut req = vec![5, 1, 0];
    req.extend_from_slice(dst);
    stream.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut reply))
        .await
        .expect("CONNECT 超时")
        .unwrap();
    assert_eq!(reply[1], 0, "CONNECT 失败");
    stream
}

/// 双向传一大段数据，原样回来。
async fn echo_roundtrip(stream: &mut TcpStream, len: usize) {
    let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
    let (mut r, mut w) = stream.split();
    let send = async {
        w.write_all(&data).await.unwrap();
    };
    let recv = async {
        let mut got = vec![0u8; len];
        r.read_exact(&mut got).await.unwrap();
        got
    };
    let (_, got) = tokio::time::timeout(TIMEOUT, async { tokio::join!(send, recv) })
        .await
        .expect("转发超时");
    assert!(got == data, "数据不一致");
}

async fn tcp_case(ws: bool, extra: &str) -> Vec<trojan::Seen> {
    let server = trojan::start(ws).await;
    let (port, _instance) = start_client(&server, extra).await;
    let echo = echo_server().await;
    let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
    echo_roundtrip(&mut stream, 1 << 20).await;

    // 服务器先说话：客户端什么都不发也要收到
    let mut stream = socks_connect(port, &common::domain_addr("banner.test", BANNER_PORT)).await;
    let mut banner = vec![0u8; BANNER.len()];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut banner))
        .await
        .expect("等 banner 超时")
        .unwrap();
    assert_eq!(banner, BANNER);

    let seen = server.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|s| s.cmd == 1));
    assert_eq!(seen[0].target, common::ip_addr(echo));
    assert_eq!(
        seen[1].target,
        common::domain_addr("banner.test", BANNER_PORT)
    );
    assert!(seen.iter().all(|s| s.sni.as_deref() == Some("trojan.test")));
    seen
}

#[tokio::test]
async fn tcp_over_tls() {
    let seen = tcp_case(false, "").await;
    // 没有 ws 时不发 ALPN
    assert_eq!(seen[0].alpn, None);
}

#[tokio::test]
async fn tcp_over_ws() {
    let seen = tcp_case(
        true,
        "transport: { type: ws, path: '/p?ed=2048', headers: { User-Agent: ua } },",
    )
    .await;
    let s = &seen[0];
    assert_eq!(s.alpn.as_deref(), Some(&b"http/1.1"[..]));
    assert_eq!(s.path.as_deref(), Some("/p?ed=2048"));
    let header = |name: &str| {
        s.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    };
    assert_eq!(header("host"), Some("trojan.test"));
    assert_eq!(header("user-agent"), Some("ua"));
}

/// 证书不对（不信任这个 CA）：连不上。
#[tokio::test]
async fn untrusted_certificate() {
    let server = trojan::start(false).await;
    let other = trojan::start(false).await;
    let port = free_port().await;
    let ca = other.ca.replace('\n', "\\n");
    let _instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: proxy, type: trojan, server: '{addr}', password: {PASSWORD},
       tls: {{ enabled: true, server-name: trojan.test, trusted-certificate: \"{ca}\" }} }}
route: {{ final: proxy }}",
        addr = server.addr
    ))
    .await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    let mut reply = [0u8; 2];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(reply[1], 0, "证书不受信任，CONNECT 应该失败");
    assert!(server.seen.lock().unwrap().is_empty());
}

/// UDP：同一来源发往两个目标共用一条 trojan 连接；陌生地址发来的包也交回来源（EIF）；
/// 另一个来源另开一条连接；空包、大包（走申请预算的路径）。
async fn udp_case(ws: bool) {
    let extra = if ws {
        "transport: { type: ws, path: /u },"
    } else {
        ""
    };
    let server = trojan::start(ws).await;
    let (port, _instance) = start_client(&server, extra).await;
    let echo = common::server(common::echo).await;
    let whoami = common::server(common::whoami).await;

    let client = common::Client::associate(port).await;
    let (from, data) = client.exchange(&common::ip_addr(echo), b"hello").await;
    assert_eq!((from, data), (common::ip_addr(echo), b"hello".to_vec()));
    // whoami 回复它看到的发送方：trojan 服务端那个 UDP socket 的地址
    let (from, data) = client.exchange(&common::ip_addr(whoami), b"?").await;
    assert_eq!(from, common::ip_addr(whoami));
    let relay: SocketAddr = String::from_utf8(data).unwrap().parse().unwrap();
    // EIF：没联系过的地址发到这个地址的包，也交给客户端
    let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stranger.send_to(b"knock", relay).await.unwrap();
    let (from, data) = client.recv().await;
    assert_eq!(from, common::ip_addr(stranger.local_addr().unwrap()));
    assert_eq!(data, b"knock");
    // 空包、大包
    let (_, data) = client.exchange(&common::ip_addr(echo), b"").await;
    assert!(data.is_empty());
    let big: Vec<u8> = (0..8000u32).map(|i| i as u8).collect();
    let (_, data) = client.exchange(&common::ip_addr(echo), &big).await;
    assert!(data == big, "大包不一致");

    // 另一个来源
    let other = common::Client::associate(port).await;
    let (_, data) = other.exchange(&common::ip_addr(echo), b"two").await;
    assert_eq!(data, b"two");

    let seen = server.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "每个来源一条连接");
    assert!(seen.iter().all(|s| s.cmd == 3));
    // 请求头里写的是建通道那个 flow 的目标
    assert!(seen.iter().all(|s| s.target == common::ip_addr(echo)));
    let frames = server.frames.lock().unwrap().clone();
    assert_eq!(frames, vec![echo, whoami, echo, echo, echo]);
}

#[tokio::test]
async fn udp_over_tls() {
    udp_case(false).await;
}

#[tokio::test]
async fn udp_over_ws() {
    udp_case(true).await;
}

/// 关掉 UDP 的节点：不建连接。
#[tokio::test]
async fn udp_disabled() {
    let server = trojan::start(false).await;
    let (port, _instance) = start_client(&server, "udp: false,").await;
    let echo = common::server(common::echo).await;
    let client = common::Client::associate(port).await;
    client.send(&common::ip_addr(echo), b"x").await;
    assert!(
        client
            .try_recv(std::time::Duration::from_millis(300))
            .await
            .is_none()
    );
    assert!(server.seen.lock().unwrap().is_empty());
}

/// ECH：写死的配置能用；配置过期时服务器拒绝并给出新配置，同一次连接里重拨一次就成功，
/// 第一条连接上一个 trojan 字节都没发（docs/design/tls.md 3.3）。
async fn ech_case(stale: bool) {
    let server = trojan::start_ech(stale).await;
    let (port, _instance) = start_client_tls(
        &server,
        "",
        &format!(
            ", ech: {{ enabled: true, config: '{}' }}",
            server.ech_config
        ),
    )
    .await;
    let echo = echo_server().await;
    let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
    echo_roundtrip(&mut stream, 64 * 1024).await;
    let seen = server.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "只有接受了 ECH 的那条连接发了 trojan 请求");
    assert!(seen[0].ech, "这条连接用的是 ECH");
    assert_eq!(
        seen[0].sni.as_deref(),
        Some("trojan.test"),
        "服务端解出了内层名字"
    );
    let accepts = server.accepts.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(accepts, if stale { 2 } else { 1 });
    if stale {
        // 被拒的那条连接上，服务端从 TLS 里一个应用字节都没读到
        let conns = wait_conns(&server, 1).await;
        assert!(
            conns.iter().any(|(ech, read)| !ech && *read == 0),
            "{conns:?}"
        );
    }
}

/// 等到至少 `n` 条连接结束，返回它们的（接受了 ECH 吗，读到的应用字节数）。
async fn wait_conns(server: &TrojanServer, n: usize) -> Vec<(bool, usize)> {
    for _ in 0..100 {
        let conns = server.conns.lock().unwrap().clone();
        if conns.len() >= n {
            return conns;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("等连接结束超时");
}

#[tokio::test]
async fn ech_static_config() {
    ech_case(false).await;
}

#[tokio::test]
async fn ech_rejected_then_retry() {
    ech_case(true).await;
}

/// 假 DNS：HTTPS 查询（类型 65）回答 `ech`（为空时回答"没有记录"），别的类型回答没有记录。
/// 返回地址和收到的 HTTPS 查询数。
async fn https_dns(ech: Vec<u8>) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    let (addr, count, _) = https_dns_with_a(ech).await;
    (addr, count)
}

/// 同 [`https_dns`]，A 查询回答 127.0.0.1、TTL 0（不缓存），另外返回 A 查询数。
#[allow(clippy::type_complexity)]
async fn https_dns_with_a(
    ech: Vec<u8>,
) -> (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    https_dns_full(ech, std::time::Duration::ZERO, 300).await
}

/// 假 DNS 的全部参数：HTTPS 的应答先等 `delay` 再发，TTL 是 `ttl`。
#[allow(clippy::type_complexity)]
async fn https_dns_full(
    ech: Vec<u8>,
    delay: std::time::Duration,
    ttl: u32,
) -> (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
) {
    let socket = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = count.clone();
    let a_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a_counter = a_count.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let socket = socket.clone();
            let ech = ech.clone();
            let (counter, a_counter) = (counter.clone(), a_counter.clone());
            let query = buf[..n].to_vec();
            tokio::spawn(async move {
                let query = &query[..];
                // 问题从 12 开始：名字、类型、类别
                let mut end = 12;
                while query[end] != 0 {
                    end += 1 + query[end] as usize;
                }
                let qtype = u16::from_be_bytes([query[end + 1], query[end + 2]]);
                let question = &query[12..end + 5];
                let mut resp = query[..2].to_vec();
                resp.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
                resp.extend_from_slice(question);
                if qtype == 65 {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    if !ech.is_empty() {
                        resp[7] = 1;
                        let mut data = vec![0, 1, 0]; // 优先级 1，目标 "."
                        data.extend_from_slice(&5u16.to_be_bytes());
                        data.extend_from_slice(&(ech.len() as u16).to_be_bytes());
                        data.extend_from_slice(&ech);
                        resp.extend_from_slice(&[0xc0, 12, 0, 65, 0, 1]);
                        resp.extend_from_slice(&ttl.to_be_bytes());
                        resp.extend_from_slice(&(data.len() as u16).to_be_bytes());
                        resp.extend(data);
                    }
                }
                if qtype == 1 {
                    a_counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    resp[7] = 1;
                    resp.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1]);
                }
                if qtype == 65 {
                    tokio::time::sleep(delay).await;
                }
                socket.send_to(&resp, from).await.unwrap();
            });
        }
    });
    (addr, count, a_count)
}

/// 内核：trojan 节点开 ECH、不写 config，从 `dns` 查 HTTPS 记录。
async fn start_dns_ech(server: &TrojanServer, dns: SocketAddr) -> (u16, Instance) {
    let port = free_port().await;
    let ca = server.ca.replace('\n', "\\n");
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: proxy, type: trojan, server: '{addr}', password: {PASSWORD},
       tls: {{ enabled: true, server-name: trojan.test, trusted-certificate: \"{ca}\", ech: {{ enabled: true, resolver: d }} }} }}
route: {{ final: proxy }}",
        addr = server.addr
    ))
    .await;
    (port, instance)
}

/// ECH 配置从 DNS 的 HTTPS 记录来；同时的几条连接只查一次，之后用缓存。
#[tokio::test]
async fn ech_from_dns() {
    use base64::Engine;
    let server = trojan::start_ech(false).await;
    let list = base64::engine::general_purpose::STANDARD
        .decode(&server.ech_config)
        .unwrap();
    let (dns, queries) = https_dns(list).await;
    let (port, _instance) = start_dns_ech(&server, dns).await;
    let echo = echo_server().await;
    let target = common::ip_addr(echo);
    let (a, b) = tokio::join!(socks_connect(port, &target), socks_connect(port, &target));
    for mut stream in [a, b] {
        echo_roundtrip(&mut stream, 1024).await;
    }
    let mut c = socks_connect(port, &common::ip_addr(echo)).await;
    echo_roundtrip(&mut c, 1024).await;
    assert_eq!(
        queries.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "合并、缓存"
    );
    let seen = server.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 3);
    assert!(
        seen.iter()
            .all(|s| s.ech && s.sni.as_deref() == Some("trojan.test"))
    );
}

/// HTTPS 记录里没有 ECH：连接失败，不退回普通 TLS（节点一个字节都没收到）。
#[tokio::test]
async fn ech_missing_in_dns_fails() {
    let server = trojan::start_ech(false).await;
    let (dns, _) = https_dns(Vec::new()).await;
    let (port, _instance) = start_dns_ech(&server, dns).await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    let mut reply = [0u8; 2];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(reply[1], 0, "查不到 ECH 配置，CONNECT 应该失败");
    // 并行建了 TCP（ECH 配置和连节点同时进行），但没有握手：TLS 层一个请求都没有
    assert!(server.seen.lock().unwrap().is_empty());
}

/// 重拨后服务器又拒绝（换了另一套密钥）：失败，一共只有两条 TCP，两条上都没有应用数据。
#[tokio::test]
async fn ech_rejected_twice_fails() {
    let server = trojan::start_ech_with(true, true).await;
    let (port, _instance) = start_client_tls(
        &server,
        "",
        &format!(
            ", ech: {{ enabled: true, config: '{}' }}",
            server.ech_config
        ),
    )
    .await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
        .await
        .unwrap();
    let mut reply = [0u8; 2];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_ne!(reply[1], 0, "两次都被拒，CONNECT 应该失败");
    let conns = wait_conns(&server, 2).await;
    assert_eq!(
        server.accepts.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "没有第三拨"
    );
    assert!(
        conns.iter().all(|(ech, read)| !ech && *read == 0),
        "{conns:?}"
    );
    assert!(server.seen.lock().unwrap().is_empty());
}

/// 节点写成域名：ECH 被拒后重拨刚才那个地址，不重新解析（DNS 给 TTL 0，重新解析就会多一次查询）。
#[tokio::test]
async fn ech_retry_does_not_resolve_again() {
    let server = trojan::start_ech(true).await;
    let (dns, _, a_queries) = https_dns_with_a(Vec::new()).await;
    let port = free_port().await;
    let ca = server.ca.replace('\n', "\\n");
    let _instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: proxy, type: trojan, server: 'trojan.test:{}', server-resolver: d, password: {PASSWORD},
       tls: {{ enabled: true, trusted-certificate: \"{ca}\", ech: {{ enabled: true, config: '{}' }} }} }}
route: {{ final: proxy }}",
        server.addr.port(),
        server.ech_config
    ))
    .await;
    let echo = echo_server().await;
    let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
    echo_roundtrip(&mut stream, 1024).await;
    assert_eq!(server.accepts.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(
        a_queries.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "只解析了一次"
    );
}

/// `client-fingerprint: chrome` 经过 ws（rustls 的服务端）和 ECH（BoringSSL 的服务端）都能用。
#[tokio::test]
async fn chrome_fingerprint() {
    let server = trojan::start(true).await;
    let (port, _instance) = start_client_tls(
        &server,
        "transport: { type: ws, path: /c },",
        ", client-fingerprint: chrome",
    )
    .await;
    let echo = echo_server().await;
    let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
    echo_roundtrip(&mut stream, 256 * 1024).await;

    let server = trojan::start_ech(true).await;
    let (port, _instance) = start_client_tls(
        &server,
        "",
        &format!(
            ", client-fingerprint: chrome, ech: {{ enabled: true, config: '{}' }}",
            server.ech_config
        ),
    )
    .await;
    let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
    echo_roundtrip(&mut stream, 64 * 1024).await;
    assert!(server.seen.lock().unwrap()[0].ech);
}

/// 在途合并：上游 300ms 才回答、TTL 0（不进缓存）。同时的两条连接只发一次 HTTPS 查询；
/// 之后的连接因为 TTL 0 没有缓存，再查一次。
#[tokio::test]
async fn ech_dns_inflight_merged() {
    use base64::Engine;
    let server = trojan::start_ech(false).await;
    let list = base64::engine::general_purpose::STANDARD
        .decode(&server.ech_config)
        .unwrap();
    let (dns, queries, _) = https_dns_full(list, std::time::Duration::from_millis(300), 0).await;
    let (port, _instance) = start_dns_ech(&server, dns).await;
    let echo = echo_server().await;
    let target = common::ip_addr(echo);
    let (a, b) = tokio::join!(socks_connect(port, &target), socks_connect(port, &target));
    for mut stream in [a, b] {
        echo_roundtrip(&mut stream, 1024).await;
    }
    assert_eq!(
        queries.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "在途合并"
    );
    let mut c = socks_connect(port, &target).await;
    echo_roundtrip(&mut c, 1024).await;
    assert_eq!(
        queries.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "TTL 0 不缓存"
    );
}

/// ws early data（header 方式）：trojan 请求头和第一段数据进了 Upgrade 请求；
/// 服务器先说话的协议 300ms 后照样通；UDP 也能用。
#[tokio::test]
async fn ws_early_data() {
    let server = trojan::start(true).await;
    let (port, _instance) = start_client(
        &server,
        "transport: { type: ws, path: /e, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol },",
    )
    .await;
    let echo = echo_server().await;
    let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
    echo_roundtrip(&mut stream, 256 * 1024).await;
    {
        let seen = server.seen.lock().unwrap();
        // 第一次写的数据（echo_roundtrip 一次写 256 KiB，early 最多 2048）都进了 early data
        assert_eq!(seen[0].early, 2048, "early data 填满了");
        assert_eq!(seen[0].path.as_deref(), Some("/e"), "header 方式不改路径");
    }

    // 服务器先说话
    let mut stream = socks_connect(port, &common::domain_addr("banner.test", BANNER_PORT)).await;
    let mut banner = vec![0u8; BANNER.len()];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut banner))
        .await
        .expect("等 banner 超时")
        .unwrap();
    assert_eq!(banner, BANNER);
    {
        let seen = server.seen.lock().unwrap();
        // 只有 trojan 请求头：56 + 2 + 1 + 地址(1+1+11+2) + 2
        assert_eq!(seen[1].early, 56 + 2 + 1 + 15 + 2);
    }

    // UDP：第一个帧和请求头一起进 early data
    let udp = common::server(common::echo).await;
    let client = common::Client::associate(port).await;
    let (_, data) = client.exchange(&common::ip_addr(udp), b"udp-early").await;
    assert_eq!(data, b"udp-early");
    let seen = server.seen.lock().unwrap().clone();
    let udp_conn = seen.iter().find(|s| s.cmd == 3).unwrap();
    assert!(
        udp_conn.early > 56 + 2 + 1 + 7 + 2,
        "第一个帧也在里面: {}",
        udp_conn.early
    );
}

/// 没开 early data 时，路径里的 `?ed=2048` 当普通查询串原样发（不改已有行为）。
#[tokio::test]
async fn ed_query_is_plain_without_early_data() {
    let server = trojan::start(true).await;
    let (port, _instance) =
        start_client(&server, "transport: { type: ws, path: '/x?ed=2048' },").await;
    let echo = echo_server().await;
    let mut stream = socks_connect(port, &common::ip_addr(echo)).await;
    echo_roundtrip(&mut stream, 1024).await;
    let seen = server.seen.lock().unwrap();
    assert_eq!(seen[0].path.as_deref(), Some("/x?ed=2048"));
    assert_eq!(seen[0].early, 0);
}
