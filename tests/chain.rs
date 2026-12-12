//! 出站分层的端到端测试（docs/design/layers.md）：不套 TLS 的协议、给 socks 套 TLS / ws、经过 detour 的链式代理。
//!
//! 客户端是 socks5 → 内核（socks 入站 → 被测的出站）。上游的 socks5 服务器是另一个内核实例（socks 入站 + 直连），
//! trojan 服务端用 tests/common/trojan.rs 里独立实现的那个。
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use scepter::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use common::trojan::{self, PASSWORD, TrojanServer};
use common::{Client, TIMEOUT, free_port, ip_addr, server, start};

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

/// 经过 socks5 代理 `proxy` 连到 `dst`：成功是 `Ok(连接)`，代理回复了失败是 `Err(错误码)`，
/// 握手中断开、超时是 `Err(0xff)`。
async fn connect_reply(proxy: u16, dst: SocketAddr) -> Result<TcpStream, u8> {
    let attempt = async {
        let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.ok()?;
        stream.write_all(&[5, 1, 0]).await.ok()?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.ok()?;
        let mut req = vec![5, 1, 0];
        req.extend_from_slice(&ip_addr(dst));
        stream.write_all(&req).await.ok()?;
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.ok()?;
        Some(if reply[1] == 0 {
            Ok(stream)
        } else {
            Err(reply[1])
        })
    };
    tokio::time::timeout(TIMEOUT, attempt)
        .await
        .ok()
        .flatten()
        .unwrap_or(Err(0xff))
}

/// 同 [`connect_reply`]，失败（不管原因）返回 None。
async fn try_connect(proxy: u16, dst: SocketAddr) -> Option<TcpStream> {
    connect_reply(proxy, dst).await.ok()
}

/// 连到 `dst`（TCP echo），来回一段数据。
async fn roundtrip(proxy: u16, dst: SocketAddr) {
    let mut stream = try_connect(proxy, dst).await.expect("CONNECT 失败");
    let data: Vec<u8> = (0..100_000).map(|i| (i * 7) as u8).collect();
    let (mut r, mut w) = stream.split();
    let send = async { w.write_all(&data).await.unwrap() };
    let recv = async {
        let mut got = vec![0u8; data.len()];
        r.read_exact(&mut got).await.unwrap();
        got
    };
    let ((), got) = tokio::time::timeout(TIMEOUT, async { tokio::join!(send, recv) })
        .await
        .expect("来回数据超时");
    assert!(got == data, "数据不对");
}

/// 经过 socks5 代理 `proxy` 的 UDP 关联发一个包给 UDP echo，等回包。
async fn udp_roundtrip(proxy: u16, dst: SocketAddr) {
    let client = Client::associate(proxy).await;
    let (from, data) = client.exchange(&ip_addr(dst), b"ping over chain").await;
    assert_eq!(from, ip_addr(dst));
    assert_eq!(data, b"ping over chain");
}

/// 上游 socks5 服务器：另一个内核，socks 入站 + 直连。返回端口。
async fn socks_server() -> (u16, Instance) {
    let port = free_port().await;
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
    ))
    .await;
    (port, instance)
}

/// 起一个客户端内核：socks 入站，路由全部交给 `final_tag`。`outbounds` 是节点列表，
/// `groups` 是分组列表（都是 YAML 流式映射，逗号分隔；没有分组时为空）。
async fn client_with_groups(outbounds: &str, groups: &str, final_tag: &str) -> (u16, Instance) {
    let port = free_port().await;
    let groups = if groups.is_empty() {
        String::new()
    } else {
        format!("\ngroups: [{groups}]")
    };
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{outbounds}]{groups}
route: {{ final: {final_tag} }}"
    ))
    .await;
    (port, instance)
}

/// 同 [`client_with_groups`]，没有分组。
async fn client(outbounds: &str, final_tag: &str) -> (u16, Instance) {
    client_with_groups(outbounds, "", final_tag).await
}

/// 转发到 `target` 的 TCP 中转，数一数接受了几条连接。abort 返回的任务就停止监听。
async fn counting_forwarder(target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut inbound, _) = listener.accept().await.unwrap();
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut outbound) = TcpStream::connect(target).await else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
        }
    });
    (addr, count, task)
}

/// 在 `target`（socks5 服务器）前面套一层：`tls` 时先接 TLS，`ws` 时再接 WebSocket，解开后原样转给它。
/// 返回地址和信任它的 CA（PEM，转义了换行，能直接写进 YAML 的双引号里）。
async fn wrapped(target: SocketAddr, tls: bool, ws: bool) -> (SocketAddr, String) {
    let (acceptor, ca) = trojan::tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                match (tls, ws) {
                    (false, false) => unreachable!("不用套"),
                    (true, false) => {
                        let Ok(mut s) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
                    }
                    (false, true) => {
                        let (mut s, _) = trojan::ws_accept(tcp).await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
                    }
                    (true, true) => {
                        let Ok(s) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let (mut s, _) = trojan::ws_accept(s).await;
                        let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
                    }
                }
            });
        }
    });
    (addr, ca.replace('\n', "\\n"))
}

/// trojan 出站的 YAML：`tls` 是否套 TLS（信任 `server` 的 CA；不套时写 `enabled: false`），
/// `extra` 是额外的字段。
fn trojan_outbound(tag: &str, server: &TrojanServer, tls: bool, extra: &str) -> String {
    let tls = if tls {
        format!(
            ", tls: {{ enabled: true, server-name: trojan.test, trusted-certificate: \"{}\" }}",
            server.ca.replace('\n', "\\n")
        )
    } else {
        ", tls: { enabled: false }".to_owned()
    };
    format!(
        "{{ tag: {tag}, type: trojan, server: '{}', password: {PASSWORD}{tls}{extra} }}",
        server.addr
    )
}

/// `tls: { enabled: false }` 就是明文 trojan，也可以只套 ws（不套 TLS）。
#[tokio::test]
async fn plain_trojan() {
    let echo = echo_server().await;
    let udp_echo = server(common::echo).await;
    for ws in [false, true] {
        let server = trojan::start_plain(ws).await;
        let extra = if ws {
            ", transport: { type: ws, path: /plain }"
        } else {
            ""
        };
        let (port, _client) = client(&trojan_outbound("t", &server, false, extra), "t").await;
        roundtrip(port, echo).await;
        udp_roundtrip(port, udp_echo).await;
        let seen = server.seen.lock().unwrap().clone();
        assert!(!seen.is_empty());
        assert!(seen.iter().all(|s| s.sni.is_none()), "没有 TLS");
        if ws {
            assert_eq!(seen[0].path.as_deref(), Some("/plain"));
            // 不套 TLS 时 Host 默认是 server 的主机名
            assert!(
                seen[0]
                    .headers
                    .iter()
                    .any(|(n, v)| n == "host" && v == "127.0.0.1"),
                "{:?}",
                seen[0].headers
            );
        }
    }
}

/// 明文的 trojan 客户端连不上要求 TLS 的服务端：关掉 tls 时确实不发 ClientHello。
#[tokio::test]
async fn plain_client_is_not_tls() {
    let echo = echo_server().await;
    let server = trojan::start(false).await;
    let (port, _client) = client(&trojan_outbound("t", &server, false, ""), "t").await;
    let stream = try_connect(port, echo).await;
    if let Some(mut stream) = stream {
        // CONNECT 在本地就成功了（trojan 没有应答），但回声回不来：TLS 服务端只会回 alert 或者断开
        stream.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 16];
        let got = tokio::time::timeout(TIMEOUT, stream.read(&mut buf)).await;
        assert!(
            !matches!(got, Ok(Ok(n)) if &buf[..n] == b"x"),
            "明文客户端不该和 TLS 服务端通"
        );
    }
    assert!(server.seen.lock().unwrap().is_empty());
}

/// socks 出站可以套 TLS、ws、TLS + ws，TCP 和 UDP 都能用（UDP 中继还是本机直接发）。
#[tokio::test]
async fn socks_over_tls_and_ws() {
    let echo = echo_server().await;
    let udp_echo = server(common::echo).await;
    let (socks, _upstream) = socks_server().await;
    let target: SocketAddr = ([127, 0, 0, 1], socks).into();
    for (tls, ws) in [(true, false), (false, true), (true, true)] {
        let (addr, ca) = wrapped(target, tls, ws).await;
        let mut fields = String::new();
        if tls {
            fields += &format!(
                ", tls: {{ enabled: true, server-name: trojan.test, trusted-certificate: \"{ca}\" }}"
            );
        }
        if ws {
            fields += ", transport: { type: ws, path: /socks }";
        }
        let (port, _client) = client(
            &format!("{{ tag: s, type: socks, server: '{addr}'{fields} }}"),
            "s",
        )
        .await;
        roundtrip(port, echo).await;
        udp_roundtrip(port, udp_echo).await;
    }
}

/// trojan 经过 socks（detour）：到 trojan 服务端的连接走 socks 的 CONNECT。trojan 的 UDP 在流上，也通。
/// 停掉中间一跳后连接失败，不会偷偷直连。
#[tokio::test]
async fn trojan_via_socks() {
    let echo = echo_server().await;
    let udp_echo = server(common::echo).await;
    let (socks, _upstream) = socks_server().await;
    let (hop, count, forwarder) = counting_forwarder(([127, 0, 0, 1], socks).into()).await;
    let server = trojan::start(false).await;
    let outbounds = format!(
        "{}, {{ tag: hop, type: socks, server: '{hop}' }}",
        trojan_outbound("exit", &server, true, ", detour: hop")
    );
    let (port, client_instance) = client(&outbounds, "exit").await;
    roundtrip(port, echo).await;
    udp_roundtrip(port, udp_echo).await;
    assert!(count.load(Ordering::SeqCst) >= 2, "TCP 和 UDP 都经过了 hop");
    assert_eq!(
        server.seen.lock().unwrap()[0].sni.as_deref(),
        Some("trojan.test")
    );

    // 连接表里记着经过的路径
    let page = serde_json::to_value(client_instance.control().connections(0, 1000, false)).unwrap();
    let conn = page["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["network"] == "tcp")
        .expect("有一条 TCP 连接");
    assert_eq!(conn["chain"], serde_json::json!(["exit"]));
    assert_eq!(conn["via"], serde_json::json!(["hop"]));

    // 停掉中间一跳：连 hop 失败，到 trojan 服务端的 TLS 都建不起来，内核回 socks 失败；也没有绕过 hop 直连服务端
    forwarder.abort();
    let _ = forwarder.await;
    let accepted = server.accepts.load(Ordering::SeqCst);
    let rep = connect_reply(port, echo).await.map(drop);
    // 明确回了失败（不是超时、断开）：连不上 hop 是本机的拒绝，回"一般失败"以外的码也可以
    assert!(
        matches!(rep, Err(code) if code != 0xff),
        "中间一跳停了: {rep:?}"
    );
    assert_eq!(
        server.accepts.load(Ordering::SeqCst),
        accepted,
        "绕过 hop 直连了服务端"
    );
}

/// socks 经过 trojan：控制连接是 trojan 的 CONNECT，发往中继的 UDP 包走 trojan 的 UDP 帧。
#[tokio::test]
async fn socks_via_trojan() {
    let echo = echo_server().await;
    let udp_echo = server(common::echo).await;
    let (socks, _upstream) = socks_server().await;
    let server = trojan::start(false).await;
    let outbounds = format!(
        "{}, {{ tag: s, type: socks, server: '127.0.0.1:{socks}', detour: t }}",
        trojan_outbound("t", &server, true, "")
    );
    let (port, _client) = client(&outbounds, "s").await;
    roundtrip(port, echo).await;
    udp_roundtrip(port, udp_echo).await;
    let seen = server.seen.lock().unwrap().clone();
    let socks_addr: SocketAddr = ([127, 0, 0, 1], socks).into();
    assert!(
        seen.iter()
            .any(|s| s.cmd == 1 && s.target == ip_addr(socks_addr)),
        "控制连接经过 trojan 连到 socks 服务器"
    );
    let frames = server.frames.lock().unwrap().clone();
    assert!(
        frames
            .iter()
            .all(|f| f.ip() == socks_addr.ip() && *f != udp_echo),
        "UDP 包发给 socks 的中继，不是直接发给目标: {frames:?}"
    );
    assert!(!frames.is_empty());
}

/// socks 经过 socks：UDP 包套两层 socks5 的包头，两层都要正确去掉。
#[tokio::test]
async fn socks_via_socks() {
    let echo = echo_server().await;
    let udp_echo = server(common::echo).await;
    let (first, _a) = socks_server().await;
    let (second, _b) = socks_server().await;
    let outbounds = format!(
        "{{ tag: s1, type: socks, server: '127.0.0.1:{first}' }}, \
         {{ tag: s2, type: socks, server: '127.0.0.1:{second}', detour: s1 }}"
    );
    let (port, _client) = client(&outbounds, "s2").await;
    roundtrip(port, echo).await;
    udp_roundtrip(port, udp_echo).await;
}

/// detour 可以是分组，三跳也行：exit 经过分组 g（选 mid），mid 经过 hop。
#[tokio::test]
async fn three_hops_through_group() {
    let echo = echo_server().await;
    let udp_echo = server(common::echo).await;
    let (a, _a) = socks_server().await;
    let (hop, hop_count, _f1) = counting_forwarder(([127, 0, 0, 1], a).into()).await;
    let (b, _b) = socks_server().await;
    let (mid, mid_count, _f2) = counting_forwarder(([127, 0, 0, 1], b).into()).await;
    let server = trojan::start_plain(false).await;
    let outbounds = format!(
        "{}, {{ tag: mid, type: socks, server: '{mid}', detour: hop }}, \
         {{ tag: hop, type: socks, server: '{hop}' }}",
        trojan_outbound("exit", &server, false, ", detour: g")
    );
    let (port, client_instance) = client_with_groups(
        &outbounds,
        "{ tag: g, type: selector, members: [mid] }",
        "exit",
    )
    .await;
    roundtrip(port, echo).await;
    udp_roundtrip(port, udp_echo).await;
    assert!(hop_count.load(Ordering::SeqCst) >= 1);
    assert!(mid_count.load(Ordering::SeqCst) >= 1);
    let page = serde_json::to_value(client_instance.control().connections(0, 1000, false)).unwrap();
    let conn = page["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["network"] == "tcp")
        .expect("有一条 TCP 连接");
    assert_eq!(conn["via"], serde_json::json!(["g/mid", "hop"]));
}

/// 假 DNS：A 马上回答 127.0.0.1，别的类型（AAAA）等 300ms 才回答（空）。
async fn slow_aaaa_dns() -> SocketAddr {
    let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 512];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            let response = common::fake_dns(&buf[..n], from);
            let socket = socket.clone();
            tokio::spawn(async move {
                if response[7] == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                }
                let _ = socket.send_to(&response, from).await;
            });
        }
    });
    addr
}

/// 两跳都写域名、`dns-inflight: 1`、AAAA 晚到：exit 拿到 A 就经 hop 拨号，它还没到的 AAAA 占着唯一的名额。
/// 拨号期间也要有人轮询它，AAAA 到了名额才还回去，hop 解析自己的域名才拿得到；否则 hop 等到 DNS 超时。
#[tokio::test]
async fn late_aaaa_frees_dns_slot() {
    let echo = echo_server().await;
    let dns = slow_aaaa_dns().await;
    let (exit, _exit) = socks_server().await;
    let (hop, _hop) = socks_server().await;
    let port = free_port().await;
    let _client = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: exit, type: socks, server: 'exit.test:{exit}', server-resolver: d, detour: hop }}
  - {{ tag: hop, type: socks, server: 'hop.test:{hop}', server-resolver: d }}
route: {{ final: exit }}
limits: {{ dns-inflight: 1 }}"
    ))
    .await;
    let started = std::time::Instant::now();
    roundtrip(port, echo).await;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "等到 DNS 超时了: {:?}",
        started.elapsed()
    );
}
