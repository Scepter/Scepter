//! hysteria2 出站的端到端测试：socks 客户端 → 内核（socks 入站 → hysteria2 出站）→ 本机的 hysteria2 服务端 → 目标。
//! 服务端见 tests/common/hysteria2.rs（quinn + rustls，协议独立实现）。
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use scepter::Instance;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use common::hysteria2::{self, CERT_NAME, Hy2Server, Options, PASSWORD};
use common::{Client, TIMEOUT, echo, free_port, ip_addr, server, start};

/// 起一个内核，所有流量走 hysteria2 节点。`extra` 是出站里额外的字段（YAML 流式映射的内容，以逗号结尾），
/// `server` 是节点地址（默认服务端自己的）。
async fn client(hy: &Hy2Server, extra: &str) -> (u16, Instance) {
    client_at(hy, &hy.addr.to_string(), extra).await
}

async fn client_at(hy: &Hy2Server, server: &str, extra: &str) -> (u16, Instance) {
    client_with(hy, server, extra, "").await
}

/// 同 [`client_at`]，`more` 是另外的出站（YAML 流式映射，整行），比如 hysteria2 的 detour。
async fn client_with(hy: &Hy2Server, server: &str, extra: &str, more: &str) -> (u16, Instance) {
    let port = free_port().await;
    let cert = hy.cert_pem.replace('\n', "\\n");
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
  - {{ tag: proxy, type: hysteria2, server: '{server}', password: {PASSWORD}, {extra}
       tls: {{ server-name: {CERT_NAME}, trusted-certificate: \"{cert}\" }} }}
{more}
route: {{ final: proxy }}"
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

/// 经过 socks5 代理连到 `dst`：成功是连接，代理回复了失败是错误码。
async fn connect(proxy: u16, dst: SocketAddr) -> Result<TcpStream, u8> {
    let attempt = async {
        let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        stream.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.unwrap();
        let mut req = vec![5, 1, 0];
        req.extend_from_slice(&ip_addr(dst));
        stream.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        match stream.read_exact(&mut reply).await {
            Ok(_) if reply[1] == 0 => Ok(stream),
            Ok(_) => Err(reply[1]),
            Err(_) => Err(0xff),
        }
    };
    tokio::time::timeout(TIMEOUT * 2, attempt)
        .await
        .unwrap_or(Err(0xfe))
}

async fn roundtrip(proxy: u16, dst: SocketAddr, size: usize) {
    let mut stream = connect(proxy, dst).await.expect("CONNECT 失败");
    let data: Vec<u8> = (0..size).map(|i| (i * 7) as u8).collect();
    let (mut r, mut w) = stream.split();
    let send = async { w.write_all(&data).await.unwrap() };
    let recv = async {
        let mut got = vec![0u8; data.len()];
        r.read_exact(&mut got).await.unwrap();
        got
    };
    let ((), got) = tokio::time::timeout(TIMEOUT * 2, async { tokio::join!(send, recv) })
        .await
        .expect("来回数据超时");
    assert!(got == data, "数据不对");
}

/// TCP：多条连接共用一条 QUIC 连接、只认证一次；认证请求带着 down。
#[tokio::test]
async fn tcp_shares_one_connection() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, _instance) = client(&hy, "down: 80 mbps,").await;
    let echo = echo_server().await;
    for _ in 0..3 {
        roundtrip(port, echo, 300_000).await;
    }
    let (a, b) = tokio::join!(roundtrip(port, echo, 50_000), roundtrip(port, echo, 50_000));
    let _ = (a, b);
    assert_eq!(hy.connections.load(Ordering::Relaxed), 1);
    let auths = hy.auths.lock().unwrap().clone();
    assert_eq!(auths, vec![(PASSWORD.to_owned(), "10000000".to_owned())]);
    assert_eq!(hy.targets.lock().unwrap()[0], echo.to_string());
}

/// 服务器先说话（目标连上就发数据）：回答和数据一起到也不丢。
#[tokio::test]
async fn server_speaks_first() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, _instance) = client(&hy, "").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        s.write_all(b"SSH-2.0-test\r\n").await.unwrap();
        let _ = s.read(&mut [0; 1]).await;
    });
    let mut stream = connect(port, addr).await.unwrap();
    let mut banner = [0u8; 14];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut banner))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&banner, b"SSH-2.0-test\r\n");
}

/// 请求已经交给了服务器、连接随后断了：这个请求报错，不换连接重发（目标不会因为重试被连两次）；
/// 之后的请求建新连接。
#[tokio::test]
async fn submitted_request_not_retried() {
    let hy = hysteria2::start(Options {
        close_on_request: Some(2),
        ..Options::default()
    })
    .await;
    let (port, _instance) = client(&hy, "").await;
    let echo = echo_server().await;
    // 第一个请求：连接建好、用过（之后不是刚建的，连接断了时本来会考虑重试）
    roundtrip(port, echo, 1000).await;
    // 第二个请求：服务器记下目标后关掉连接
    assert!(connect(port, echo).await.is_err());
    assert_eq!(hy.targets.lock().unwrap().len(), 2, "请求被重发了");
    // 之后的请求在新连接上照常
    roundtrip(port, echo, 1000).await;
    assert_eq!(hy.targets.lock().unwrap().len(), 3);
    assert_eq!(hy.connections.load(Ordering::Relaxed), 2);
}

/// 服务器连不上目标：socks 回复"连接被拒绝"（5）。
#[tokio::test]
async fn target_refused() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, _instance) = client(&hy, "").await;
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    assert_eq!(connect(port, closed).await.err(), Some(5));
}

/// 密码不对：认证失败，连接失败（不是成功后再断开）。
#[tokio::test]
async fn wrong_password() {
    let hy = hysteria2::start(Options {
        password: "other".into(),
        ..Options::default()
    })
    .await;
    let (port, _instance) = client(&hy, "").await;
    let echo = echo_server().await;
    assert!(connect(port, echo).await.is_err());
    assert_eq!(hy.targets.lock().unwrap().len(), 0);
}

/// UDP：小包、要分片的大包（两个方向），同一个通道发往两个目标用同一个会话。
#[tokio::test]
async fn udp() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, instance) = client(&hy, "").await;
    let a = server(echo).await;
    let b = server(echo).await;
    let client = Client::associate(port).await;
    let (from, data) = client.exchange(&ip_addr(a), b"hello").await;
    assert_eq!((from, data), (ip_addr(a), b"hello".to_vec()));
    let big: Vec<u8> = (0..4000).map(|i| i as u8).collect();
    let (from, data) = client.exchange(&ip_addr(b), &big).await;
    assert_eq!(from, ip_addr(b));
    assert!(data == big, "大包不对");
    let seen = hy.datagrams.lock().unwrap().clone();
    let sessions: std::collections::HashSet<u32> = seen.iter().map(|d| d.0).collect();
    assert_eq!(sessions.len(), 1, "{seen:?}");
    assert!(seen.iter().any(|d| d.2 > 1), "大包要分片：{seen:?}");
    let stats = instance.control().stats();
    assert_eq!((stats.udp_channel_sent, stats.udp_channel_received), (2, 2));
    assert!(stats.udp_outer_sent > 2 && stats.udp_outer_received > 2);
    assert_eq!(stats.udp_outer_send_failures, 0);
    assert_eq!(stats.udp_hy2_datagrams_submitted, seen.len() as u64);
    assert!(stats.udp_hy2_datagrams_received > 2);
}

/// 服务器不支持 UDP：UDP 不通，TCP 照常。
#[tokio::test]
async fn udp_disabled_by_server() {
    let hy = hysteria2::start(Options {
        udp: false,
        ..Options::default()
    })
    .await;
    let (port, instance) = client(&hy, "").await;
    let a = server(echo).await;
    let client = Client::associate(port).await;
    client.send(&ip_addr(a), b"x").await;
    assert!(client.try_recv(Duration::from_secs(1)).await.is_none());
    assert_eq!(instance.control().stats().udp_setup_drops, 1);
    roundtrip(port, echo_server().await, 1000).await;
}

/// 起一个内核，所有流量走 `outbound`（YAML 流式映射，tag 是 proxy）。
async fn client_raw(outbound: &str) -> (u16, Instance) {
    let port = free_port().await;
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{outbound}]
route: {{ final: proxy }}"
    ))
    .await;
    (port, instance)
}

/// 证书指纹（docs/design/tls.md 6.2）：只写指纹就只按指纹认（自签证书不用 insecure）；
/// 对不上时在 QUIC 握手里就失败（客户端发 bad_certificate），密码不会发出去。
#[tokio::test]
async fn certificate_sha256() {
    let hy = hysteria2::start(Options::default()).await;
    let sha256 =
        |der: &[u8]| boring::hash::hash(boring::hash::MessageDigest::sha256(), der).unwrap();
    let hex = |digest: &[u8]| {
        digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    let echo = echo_server().await;
    let node = |field: &str, pin: &str| {
        format!(
            "{{ tag: proxy, type: hysteria2, server: '{}', password: {PASSWORD},
               tls: {{ server-name: {CERT_NAME}, {field}: '{pin}' }} }}",
            hy.addr
        )
    };
    // 名字对不上也照样认：只看指纹
    let other_name = |field: &str, pin: &str| node(field, pin).replace(CERT_NAME, "other.test");
    let (port, _ok) = client_raw(&other_name(
        "certificate-sha256",
        &hex(&sha256(&hy.cert_der)),
    ))
    .await;
    roundtrip(port, echo, 1000).await;
    use base64::Engine;
    let spki = base64::engine::general_purpose::STANDARD.encode(sha256(&hy.spki_der));
    let (port, _ok) = client_raw(&node("public-key-sha256", &spki)).await;
    roundtrip(port, echo, 1000).await;
    assert!(hy.handshake_closes.lock().unwrap().is_empty());

    // 每种指纹各自确认：0x100 + 42（bad_certificate），是握手里的证书校验拒绝的，不是握手之后才断开
    for field in ["certificate-sha256", "public-key-sha256"] {
        let before = hy.handshake_closes.lock().unwrap().len();
        let (port, _bad) = client_raw(&node(field, &"00".repeat(32))).await;
        assert!(connect(port, echo).await.is_err());
        // 服务端记录是异步的，等它记下这一次
        let code = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(&code) = hy.handshake_closes.lock().unwrap().get(before) {
                    return code;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{field}: 服务端没看到握手被关"));
        assert_eq!(code, 0x12a, "{field}");
    }
    assert_eq!(hy.auths.lock().unwrap().len(), 2, "指纹对不上时不能发密码");
}

/// 不信任服务器的证书：握手失败。
#[tokio::test]
async fn untrusted_certificate() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, _instance) = client_raw(&format!(
        "{{ tag: proxy, type: hysteria2, server: '{}', password: {PASSWORD}, tls: {{ server-name: {CERT_NAME} }} }}",
        hy.addr
    ))
    .await;
    assert!(connect(port, echo_server().await).await.is_err());
    assert_eq!(hy.auths.lock().unwrap().len(), 0);
}

/// Salamander 混淆：中转解开混淆再交给服务端，TCP、UDP 都通。
#[tokio::test]
async fn salamander() {
    let hy = hysteria2::start(Options::default()).await;
    let relay = hysteria2::relay(hy.addr, 1, Some("obfs-key")).await;
    let server = format!("127.0.0.1:{}", relay.ports[0]);
    let (port, _instance) = client_at(
        &hy,
        &server,
        "obfs: { type: salamander, password: obfs-key },",
    )
    .await;
    roundtrip(port, echo_server().await, 200_000).await;
    let a = common::server(echo).await;
    let client = Client::associate(port).await;
    let big: Vec<u8> = (0..3000).map(|i| i as u8).collect();
    let (_, data) = client.exchange(&ip_addr(a), &big).await;
    assert!(data == big);
}

/// 端口跳跃：过了间隔换端口（新的本地 socket），连接不断、不重新认证。
#[tokio::test]
async fn port_hopping() {
    let hy = hysteria2::start(Options::default()).await;
    let relay = hysteria2::relay(hy.addr, 3, None).await;
    let server = format!("127.0.0.1:{}", relay.ports[0]);
    let ports = format!("{},{}", relay.ports[1], relay.ports[2]);
    let (port, _instance) = client_at(
        &hy,
        &server,
        &format!("hop-ports: '{ports}', hop-interval: 5s,"),
    )
    .await;
    let echo = echo_server().await;
    let mut stream = connect(port, echo).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(16);
    let mut buf = [0u8; 4];
    while Instant::now() < deadline {
        stream.write_all(b"ping").await.unwrap();
        tokio::time::timeout(TIMEOUT, stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        if relay.hits.lock().unwrap().len() == 3 {
            break;
        }
    }
    let hits = relay.hits.lock().unwrap().clone();
    assert!(hits.len() >= 2, "没有跳到别的端口：{hits:?}");
    assert_eq!(hy.auths.lock().unwrap().len(), 1);
}

/// 写了 up、服务器不限速：按 up 固定速率发（Brutal），上传速度接近 up。
#[tokio::test]
async fn brutal_paces_upload() {
    let hy = hysteria2::start(Options::default()).await;
    // 16 mbps = 2 MB/s
    let (port, _instance) = client(&hy, "up: 16 mbps,").await;
    let sink = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sink_addr = sink.local_addr().unwrap();
    let received = tokio::spawn(async move {
        let (mut s, _) = sink.accept().await.unwrap();
        let mut buf = vec![0u8; 65536];
        let mut total = 0usize;
        let start = Instant::now();
        while total < 6_000_000 {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            total += n;
        }
        (total, start.elapsed())
    });
    let mut stream = connect(port, sink_addr).await.unwrap();
    let data = vec![0u8; 6_000_000];
    let writer = tokio::spawn(async move {
        let _ = stream.write_all(&data).await;
        stream
    });
    let (total, elapsed) = tokio::time::timeout(Duration::from_secs(20), received)
        .await
        .unwrap()
        .unwrap();
    writer.abort();
    let rate = total as f64 / elapsed.as_secs_f64();
    // 开头有一个突发，允许偏差
    assert!(
        (1_500_000.0..2_600_000.0).contains(&rate),
        "速率 {rate:.0} B/s（{total} 字节，{elapsed:?}）"
    );
}

/// 服务器说 auto：不按 up 发（自己探测），本机回环上远快于 up。
#[tokio::test]
async fn server_rx_auto_ignores_up() {
    let hy = hysteria2::start(Options {
        rx: "auto".into(),
        ..Options::default()
    })
    .await;
    let (port, _instance) = client(&hy, "up: 8 mbps,").await;
    let echo = echo_server().await;
    let start = Instant::now();
    roundtrip(port, echo, 3_000_000).await;
    // 8 mbps 下 3 MB 要 3 秒
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
}

/// 配置检查。
#[tokio::test]
async fn config_errors() {
    let bad = [
        ("password: ''", "password"),
        ("password: x, up: 50", "带宽"),
        ("password: x, up: 50 MBs", "带宽"),
        ("password: x, hop-interval: 10s", "hop-ports"),
        ("password: x, hop-ports: '1-2', hop-interval: 1s", "5s"),
        (
            "password: x, obfs: { type: salamander, password: abc }",
            "obfs",
        ),
        (
            "password: x, tls: { insecure: true, trusted-certificate: x }",
            "insecure",
        ),
        ("password: x, tls: { pin-sha256: abc }", "pin-sha256"),
        ("password: x, tls: { certificate-sha256: abc }", "SHA-256"),
        ("password: x, tls: { enabled: false }", "协议限制"),
        ("password: x, tls: [true]", "映射"),
        ("password: x, tls: { alpn: [h3] }", "alpn"),
        ("password: x, tls: { ech: { enabled: true } }", "暂不支持"),
        ("password: x, detour: other", "detour"),
    ];
    for (fields, want) in bad {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: []
outbounds: [{{ tag: proxy, type: hysteria2, server: '127.0.0.1:443', {fields} }}]
route: {{ final: proxy }}"
        );
        let err = match async { scepter::Prepared::new(scepter::Config::parse(&text)?).await }.await
        {
            Err(e) => format!("{e:#}"),
            Ok(_) => panic!("{fields} 应该报错"),
        };
        assert!(err.contains(want), "{fields}: {err}");
    }
}

/// 换网：关掉旧连接，下一次用时重建、重新认证。
#[tokio::test]
async fn network_change_reconnects() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, instance) = client(&hy, "").await;
    let echo = echo_server().await;
    roundtrip(port, echo, 1000).await;
    instance.control().network_changed();
    roundtrip(port, echo, 1000).await;
    assert_eq!(hy.auths.lock().unwrap().len(), 2);
    instance.stop().await;
}

/// 换网、停止：马上关掉连接（服务端看到连接被关，不是等空闲超时），停止等驱动把关闭发完再返回。
#[tokio::test]
async fn reset_and_stop_close_connections() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, instance) = client(&hy, "").await;
    let echo = echo_server().await;
    roundtrip(port, echo, 1000).await;
    let closed = |n: usize| {
        let hy = &hy;
        async move {
            tokio::time::timeout(TIMEOUT, async {
                while hy.closed.load(Ordering::Relaxed) < n {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("服务端没看到连接被关");
        }
    };
    instance.control().network_changed();
    closed(1).await;
    roundtrip(port, echo, 1000).await;
    let started = Instant::now();
    instance.stop().await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    closed(2).await;
}

/// 本地关了写方向：整条流关掉。目标收到 EOF，客户端这边的连接马上结束，
/// 不会因为目标等客户端先关而一直占着连接名额。
#[tokio::test]
async fn shutdown_closes_stream() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, _instance) = client(&hy, "").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (target_eof, saw_eof) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        // 等客户端先关（像开着 keep-alive 的服务器）
        let mut req = Vec::new();
        s.read_to_end(&mut req).await.unwrap();
        let _ = target_eof.send(req);
    });
    let mut stream = connect(port, addr).await.unwrap();
    stream.write_all(b"req").await.unwrap();
    stream.shutdown().await.unwrap();
    let req = tokio::time::timeout(TIMEOUT, saw_eof)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(req, b"req");
    let mut rest = Vec::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut rest))
        .await
        .expect("客户端这边的连接没有结束")
        .unwrap();
}

/// 回复到了以后客户端才关写方向：回复照样读到，目标开着连接不关时也马上 EOF（不等目标）。
/// 回复和本地 FIN 同时到达 hy2 流这一层的时序（关闭后照样交出流里已经到了的数据）在这里卡不准，没有覆盖。
#[tokio::test]
async fn shutdown_keeps_arrived_reply() {
    let hy = hysteria2::start(Options::default()).await;
    let (port, _instance) = client(&hy, "").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut req = [0u8; 3];
        s.read_exact(&mut req).await.unwrap();
        s.write_all(b"reply").await.unwrap();
        // 不关：像开着 keep-alive 的服务器
        std::future::pending::<()>().await;
    });
    let mut stream = connect(port, addr).await.unwrap();
    stream.write_all(b"req").await.unwrap();
    // 等回复经过节点到了本地
    tokio::time::sleep(Duration::from_millis(300)).await;
    stream.shutdown().await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(TIMEOUT, stream.read_to_end(&mut got))
        .await
        .expect("关闭后读要很快结束")
        .unwrap();
    assert_eq!(got, b"reply");
}

/// 在运行时外面直接 drop 实例（宿主用 block_on 启动、回到普通线程释放）：不 panic，连接关掉。
#[test]
fn drop_outside_runtime() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (hy, instance) = rt.block_on(async {
        let hy = hysteria2::start(Options::default()).await;
        let (port, instance) = client(&hy, "").await;
        roundtrip(port, echo_server().await, 1000).await;
        (hy, instance)
    });
    drop(instance);
    rt.block_on(async {
        // 服务端看到连接被关（不是等 30 秒空闲超时）
        tokio::time::timeout(TIMEOUT, async {
            while hy.closed.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("连接没有关");
    });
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

/// detour（docs/design/layers.md 第 8 节）：QUIC 的包经 socks5 的 UDP 中继发出。TCP、UDP（含分片）都通，
/// 连接表记着经过的路径；停掉 socks 服务器后已有的连接断开、新的连不上，不会绕过它直连服务端。
#[tokio::test]
async fn via_socks() {
    let hy = hysteria2::start(Options::default()).await;
    let (socks, upstream) = socks_server().await;
    let (port, instance) = client_with(
        &hy,
        &hy.addr.to_string(),
        "detour: up,",
        &format!("  - {{ tag: up, type: socks, server: '127.0.0.1:{socks}' }}"),
    )
    .await;
    let echo = echo_server().await;
    roundtrip(port, echo, 300_000).await;
    let a = server(common::echo).await;
    let client = Client::associate(port).await;
    let (from, data) = client.exchange(&ip_addr(a), b"hello").await;
    assert_eq!((from, data), (ip_addr(a), b"hello".to_vec()));
    let big: Vec<u8> = (0..4000).map(|i| i as u8).collect();
    let (_, data) = client.exchange(&ip_addr(a), &big).await;
    assert!(data == big, "大包不对");
    assert_eq!(
        hy.connections.load(Ordering::Relaxed),
        1,
        "TCP、UDP 共用一条连接"
    );

    let page = serde_json::to_value(instance.control().connections(0, 1000, false)).unwrap();
    let conn = page["connections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["network"] == "tcp")
        .expect("有一条 TCP 连接");
    assert_eq!(conn["chain"], serde_json::json!(["proxy"]));
    assert_eq!(conn["via"], serde_json::json!(["up"]));

    // 停掉中间一跳：socks 的控制连接断了，QUIC 连接跟着断；新的请求要经它重建，连不上，也没有直连服务端
    drop(upstream);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let before = hy.connections.load(Ordering::Relaxed);
    let reply = connect(port, echo).await.map(drop);
    assert!(reply.is_err(), "中间一跳停了还能连: {reply:?}");
    assert_eq!(
        hy.connections.load(Ordering::Relaxed),
        before,
        "绕过 socks 直连了服务端"
    );
}

/// 经 detour 跳端口：每次跳跃经同一条路径开一个新的报文通道，连接不断、只认证一次。
#[tokio::test]
async fn port_hopping_via_socks() {
    let hy = hysteria2::start(Options::default()).await;
    let relay = hysteria2::relay(hy.addr, 3, None).await;
    let (socks, _upstream) = socks_server().await;
    let ports = format!("{},{}", relay.ports[1], relay.ports[2]);
    let (port, _instance) = client_with(
        &hy,
        &format!("127.0.0.1:{}", relay.ports[0]),
        &format!("hop-ports: '{ports}', hop-interval: 5s, detour: up,"),
        &format!("  - {{ tag: up, type: socks, server: '127.0.0.1:{socks}' }}"),
    )
    .await;
    let echo = echo_server().await;
    let mut stream = connect(port, echo).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(16);
    let mut buf = [0u8; 4];
    while Instant::now() < deadline {
        stream.write_all(b"ping").await.unwrap();
        tokio::time::timeout(TIMEOUT, stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        if relay.hits.lock().unwrap().len() == 3 {
            break;
        }
    }
    let hits = relay.hits.lock().unwrap().clone();
    assert!(hits.len() >= 2, "没有跳到别的端口：{hits:?}");
    assert_eq!(hy.auths.lock().unwrap().len(), 1);
}

/// hysteria2 经 hysteria2：内层的 QUIC 包是外层的 UDP 会话里的包（外层放不下时分片）。
#[tokio::test]
async fn via_hysteria2() {
    let outer = hysteria2::start(Options::default()).await;
    let inner = hysteria2::start(Options::default()).await;
    let cert = outer.cert_pem.replace('\n', "\\n");
    let (port, _instance) = client_with(
        &inner,
        &inner.addr.to_string(),
        "detour: outer,",
        &format!(
            "  - {{ tag: outer, type: hysteria2, server: '{}', password: {PASSWORD},
       tls: {{ server-name: {CERT_NAME}, trusted-certificate: \"{cert}\" }} }}",
            outer.addr
        ),
    )
    .await;
    let echo = echo_server().await;
    roundtrip(port, echo, 300_000).await;
    let a = server(common::echo).await;
    let client = Client::associate(port).await;
    let (_, data) = client.exchange(&ip_addr(a), b"hello").await;
    assert_eq!(data, b"hello");
    assert_eq!(inner.connections.load(Ordering::Relaxed), 1);
    assert_eq!(outer.connections.load(Ordering::Relaxed), 1);
    let seen = outer.datagrams.lock().unwrap().clone();
    // 外层服务端转发的 UDP 目标是内层服务端
    let target = inner.addr.to_string();
    assert!(seen.iter().any(|d| d.1 == target), "{seen:?}");
}
