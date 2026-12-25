//! direct 入站的两种用法：
//! - 当 DNS 服务器：查询直接发到入站端口，由 hijack-dns 规则交给 DNS 模块；
//! - 端口转发：规则带 `override`，把目标改成后端再交给 direct 出站。
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use common::{TIMEOUT, dns_query, dns_server, fake_dns, free_port, server, start};

/// 在同一个端口上起 TCP 和 UDP 的 echo 服务器。
async fn echo_server() -> SocketAddr {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).await.unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            udp.send_to(&buf[..n], from).await.unwrap();
        }
    });
    addr
}

fn check_answer(query: &[u8], answer: &[u8]) {
    assert_eq!(answer[..2], query[..2], "ID 要换回客户端的");
    assert_ne!(answer[2] & 0x80, 0, "应该是应答");
    assert!(answer.ends_with(&[127, 0, 0, 1]), "回答是假 DNS 给的地址");
}

#[tokio::test]
async fn serve_dns() {
    let dns = dns_server(fake_dns).await;
    let port = free_port().await;
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: dns-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ inbound: dns-in }}, action: {{ type: hijack-dns }} }}]
  final: direct"
    );
    let instance = start(&text).await;
    let query = dns_query();

    // UDP：一个包一个查询
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&query, ("127.0.0.1", port)).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let (n, from) = tokio::time::timeout(TIMEOUT, socket.recv_from(&mut buf))
        .await
        .expect("等 UDP 应答超时")
        .unwrap();
    assert_eq!(from.port(), port, "应答从入站端口发回");
    check_answer(&query, &buf[..n]);
    let stats = instance.control().stats();
    assert_eq!(stats.udp_direct_received, 1);
    assert_eq!((stats.udp_socks_received, stats.udp_tun_received), (0, 0));
    assert_eq!(stats.udp_client_sent, 1);

    // TCP：每个报文前面有 2 字节长度，一条连接上问两次
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    for _ in 0..2 {
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        stream.write_all(&framed).await.unwrap();
        let len = tokio::time::timeout(TIMEOUT, stream.read_u16())
            .await
            .expect("等 TCP 应答超时")
            .unwrap();
        let mut answer = vec![0u8; len.into()];
        stream.read_exact(&mut answer).await.unwrap();
        check_answer(&query, &answer);
    }
}

#[tokio::test]
async fn port_forward() {
    let dns = server(fake_dns).await;
    let backend = echo_server().await;
    let port = free_port().await;
    // 第一条先命中，后面同样匹配这个入站的 hijack-dns 不起作用
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: fwd-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules:
    - {{ match: {{ inbound: fwd-in }}, action: {{ type: route, outbound: direct, override: '{backend}' }} }}
    - {{ match: {{ inbound: fwd-in }}, action: {{ type: hijack-dns }} }}
  final: direct"
    );
    let _instance = start(&text).await;

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(b"over tcp").await.unwrap();
    let mut buf = [0u8; 8];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("等 TCP 回显超时")
        .unwrap();
    assert_eq!(&buf, b"over tcp");

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(b"over udp", ("127.0.0.1", port))
        .await
        .unwrap();
    let mut buf = vec![0u8; 65535];
    let (n, from) = tokio::time::timeout(TIMEOUT, socket.recv_from(&mut buf))
        .await
        .expect("等 UDP 回显超时")
        .unwrap();
    assert_eq!(from.port(), port, "回包从入站端口发回");
    assert_eq!(&buf[..n], b"over udp");
}

/// 端口转发的 flow（目标被 override 改写过）独占一个通道，上面的回包都当成入站地址发来的交给客户端。
/// 所以通道只收后端发来的包：别人往通道的外部端口发的包不能冒充后端的回包。
#[tokio::test]
async fn forward_ignores_other_senders() {
    let dns = server(fake_dns).await;
    let backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = free_port().await;
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: fwd-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ inbound: fwd-in }}, action: {{ type: route, outbound: direct, override: '{}' }} }}]
  final: direct",
        backend.local_addr().unwrap()
    );
    let _instance = start(&text).await;

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(b"hello", ("127.0.0.1", port)).await.unwrap();
    let mut buf = [0u8; 16];
    let (n, outer) = tokio::time::timeout(TIMEOUT, backend.recv_from(&mut buf))
        .await
        .expect("后端没收到转发的包")
        .unwrap();
    assert_eq!(&buf[..n], b"hello");
    // 别人先往通道的外部端口发，后端后回
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    stranger.send_to(b"spoof", outer).await.unwrap();
    backend.send_to(b"reply", outer).await.unwrap();
    let (n, from) = tokio::time::timeout(TIMEOUT, client.recv_from(&mut buf))
        .await
        .expect("等回包超时")
        .unwrap();
    assert_eq!(from.port(), port, "回包从入站端口发回");
    assert_eq!(&buf[..n], b"reply");
}

/// 只写 override 的规则改写目标后继续匹配：后面的 `port: 53` 规则看到的是新目标，把它劫持成 DNS。
/// 先改写再劫持，就是这样拆成两条写。
#[tokio::test]
async fn override_then_continue() {
    let dns = server(fake_dns).await;
    let port = free_port().await;
    let dead = free_port().await;
    // 第二条没命中的话会走到 final：一个连不上的 socks 代理，查询不会有回答
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: fwd-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: dead, type: socks, server: '127.0.0.1:{dead}' }}]
route:
  rules:
    - {{ match: {{ inbound: fwd-in }}, action: {{ type: override, target: '192.0.2.1:53' }} }}
    - {{ match: {{ port: 53 }}, action: {{ type: hijack-dns }} }}
  final: dead"
    );
    let _instance = start(&text).await;

    let query = dns_query();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(&query, ("127.0.0.1", port)).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let (n, _) = tokio::time::timeout(TIMEOUT, socket.recv_from(&mut buf))
        .await
        .expect("等 UDP 应答超时：改写后没有被后面的规则劫持")
        .unwrap();
    check_answer(&query, &buf[..n]);
}

/// stop 等所有连接、UDP 映射结束后才返回；返回后连接已经断开，端口也释放了。
#[tokio::test]
async fn stop_ends_everything() {
    let dns = server(fake_dns).await;
    let backend = echo_server().await;
    let port = free_port().await;
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: fwd-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ inbound: fwd-in }}, action: {{ type: route, outbound: direct, override: '{backend}' }} }}]
  final: direct"
    );
    let instance = start(&text).await;

    // 一条转发中的 TCP 连接和一个 UDP 映射
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(b"ping", ("127.0.0.1", port)).await.unwrap();
    let mut udp_buf = [0u8; 16];
    tokio::time::timeout(TIMEOUT, socket.recv_from(&mut udp_buf))
        .await
        .expect("等 UDP 回显超时")
        .unwrap();

    tokio::time::timeout(TIMEOUT, instance.stop())
        .await
        .expect("stop 没有结束");
    let read = tokio::time::timeout(TIMEOUT, stream.read(&mut buf))
        .await
        .expect("连接没有断开");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("端口应该已经释放");
}

/// 劫持的 DNS 查询还在等一个不回答的上游时停止：stop 不会等到查询超时，端口也释放了。
#[tokio::test]
async fn stop_with_pending_dns() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = free_port().await;
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{}' }}], final: d }}
inbounds: [{{ tag: dns-in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ inbound: dns-in }}, action: {{ type: hijack-dns }} }}]
  final: direct",
        silent.local_addr().unwrap()
    );
    let instance = start(&text).await;
    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(&dns_query(), ("127.0.0.1", port))
        .await
        .unwrap();
    // 查询已经转发到上游，上游不回答
    let mut buf = [0u8; 512];
    tokio::time::timeout(TIMEOUT, silent.recv_from(&mut buf))
        .await
        .expect("查询没有转发到上游")
        .unwrap();

    // 上游查询的时限是 5 秒，stop 要比它快得多
    tokio::time::timeout(std::time::Duration::from_secs(1), instance.stop())
        .await
        .expect("stop 在等挂着的 DNS 查询");
    UdpSocket::bind(("127.0.0.1", port))
        .await
        .expect("端口应该已经释放");
}

/// 没被规则接住、最后走直连时，direct 入站的目标就是它自己的监听地址：不连回自己（否则一圈一圈地占满名额）。
/// TCP 连接马上关掉，UDP 的 flow 建不起来，连接表里写着原因。
#[tokio::test]
async fn never_dials_itself() {
    let dns = server(fake_dns).await;
    let port = free_port().await;
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ port: 1 }}, action: {{ type: hijack-dns }} }}]
  final: direct
limits: {{ tcp-connections: 32, udp-mappings: 32 }}"
    );
    let instance = start(&text).await;
    let control = instance.control();

    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = stream.write_all(b"x").await;
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(TIMEOUT, stream.read(&mut buf))
        .await
        .expect("连接应该马上被关掉");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.send_to(b"x", ("127.0.0.1", port)).await.unwrap();
    let closed = tokio::time::timeout(TIMEOUT, async {
        loop {
            let page = control.connections(0, 100, false);
            if page.connections.iter().filter(|c| c.end.is_some()).count() >= 2 {
                return page.connections;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("TCP 连接和 UDP flow 都结束了");
    // 留一点时间：真连回自己的话，这期间会冒出更多的连接和映射
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(control.connections(0, 100, true).connections.len(), 2);
    for c in &closed {
        let error = c.error.as_deref().unwrap_or_default();
        assert!(error.contains("连回自己"), "{}: {error}", c.destination);
    }
    let stats = control.stats();
    assert_eq!((stats.tcp_connections, stats.udp_mappings), (0, 1));
}

/// 一条路由规则都没有、final 又是直连时，direct 入站的流量一定连回它自己：配置检查就报错。
#[tokio::test]
async fn static_loop_is_rejected() {
    let config = |rules: &str| {
        format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: direct, listen: '127.0.0.1:1' }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ {rules}final: direct }}"
        )
    };
    let prepare = |text: String| scepter::Prepared::new(scepter::Config::parse(&text).unwrap());
    let e = prepare(config(""))
        .await
        .err()
        .expect("应该报错")
        .to_string();
    assert!(e.contains("连回它自己"), "{e}");
    let hijack = "rules: [{ match: { inbound: in }, action: { type: hijack-dns } }], ";
    assert!(prepare(config(hijack)).await.is_ok(), "有规则接住就不报错");
}

/// 远端发完回复马上 RST，客户端读得慢：已经转发的不丢，之后才看到 RST。
#[tokio::test]
async fn reset_waits_for_slow_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = listener.local_addr().unwrap();
    let port = free_port().await;
    let instance = forward(port, remote).await;
    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut far, _) = listener.accept().await.unwrap();
    // 比两边 socket 的缓冲小得多：客户端不读，内核也写得完
    const SIZE: usize = 50_000;
    far.write_all(&vec![7; SIZE]).await.unwrap();
    // 等内核都写进客户端的 socket，远端再 RST；客户端这时还一个字节没读
    let forwarded = async {
        while instance.control().stats().download < SIZE as u64 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(TIMEOUT, forwarded).await.unwrap();
    far.set_zero_linger().unwrap();
    drop(far);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let mut got = Vec::new();
    let end = tokio::time::timeout(TIMEOUT, client.read_to_end(&mut got))
        .await
        .unwrap();
    assert_eq!(got.len(), SIZE);
    assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
}

/// 把 `port` 收到的连接都转发到 `remote`。
async fn forward(port: u16, remote: SocketAddr) -> scepter::Instance {
    start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules:
    - {{ match: {{ inbound: in }}, action: {{ type: route, outbound: direct, override: '{remote}' }} }}
  final: direct"
    ))
    .await
}

/// 远端发到一半 RST：客户端读到发过的数据以后也看到 RST，不是 EOF（那样会把截断的内容当成完整的）。
/// 远端正常关的还是 EOF。
#[tokio::test]
async fn remote_reset_reaches_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let remote = listener.local_addr().unwrap();
    let port = free_port().await;
    let _instance = forward(port, remote).await;
    for reset in [true, false] {
        let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (mut far, _) = listener.accept().await.unwrap();
        far.write_all(b"part").await.unwrap();
        let mut got = [0u8; 4];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"part");
        if reset {
            far.set_zero_linger().unwrap();
        }
        drop(far);
        let end = tokio::time::timeout(TIMEOUT, client.read(&mut got))
            .await
            .unwrap();
        if reset {
            assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
        } else {
            assert_eq!(end.unwrap(), 0);
        }
    }
}
