use crate::budget::Held;
use etherparse::PacketHeaders;

use etherparse::{SlicedPacket, TransportSlice};

use super::*;
use crate::config::Config;
use crate::outbound::Runtime;

async fn endpoint(peer: SocketAddr) -> (Arc<WireGuard>, Arc<crate::tunnel::Tunnel>) {
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{}route: {{ final: wg }}",
        fake::endpoint(peer)
    );
    let config = Config::parse(&text).unwrap();
    let tunnel = Arc::new(crate::build::build(&config, &Default::default()).unwrap());
    let wg = tunnel.endpoints()[0].clone();
    (wg, tunnel)
}

/// UDP 通道：内层包从本端地址 + 分到的端口发出，对端的回包交回通道，发送方是对端的地址。
/// 握手由第一个包触发，包在握手完成后发出。
#[tokio::test]
async fn udp_through_tunnel() {
    let mut peer = fake::Peer::new().await;
    let (wg, tunnel) = endpoint(peer.addr()).await;
    let (mut send, mut recv) = wg.connect_packet(Via::Local, tunnel.dns()).await.unwrap();
    let budget = Arc::new(crate::budget::ByteBudget::new(1 << 20));
    let to = Address::parse("10.77.0.9:53").unwrap();
    send.send_to(Held::new(&budget, b"question").unwrap(), &to)
        .unwrap();
    let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .unwrap();
    let headers = PacketHeaders::from_ip_slice(&inner).unwrap();
    let Some(etherparse::NetHeaders::Ipv4(ip, _)) = &headers.net else {
        panic!()
    };
    assert_eq!(
        (ip.source, ip.destination),
        ([10, 77, 0, 2], [10, 77, 0, 9])
    );
    let Some(etherparse::TransportHeader::Udp(udp)) = &headers.transport else {
        panic!()
    };
    assert_eq!(udp.destination_port, 53);
    assert_eq!(headers.payload.slice(), b"question");
    let before = tunnel.stats();
    assert!(before.udp_outer_sent >= 2);
    assert_eq!(before.udp_wg_decrypt_failures, 0);
    // 回包
    let mut reply = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .udp(53, udp.source_port)
        .write(&mut reply, b"answer")
        .unwrap();
    peer.send_corrupted(&reply).await;
    peer.send(&reply).await;
    tokio::time::timeout(Duration::from_secs(5), recv.ready())
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0u8; 64];
    let (range, from) = recv.try_recv(&mut buf).unwrap().unwrap();
    assert_eq!(&buf[range], b"answer");
    assert_eq!(from, to);
    let after = tunnel.stats();
    assert_eq!(after.udp_outer_received, before.udp_outer_received + 2);
    assert_eq!(after.udp_wg_decrypt_failures, 1);
    assert_eq!(after.udp_outer_send_failures, 0);
    let run = wg.current().unwrap();
    assert!(run.send_outer(&vec![0; 65535], peer.addr()).is_err());
    assert_eq!(tunnel.stats().udp_outer_send_failures, 1);
    // 对端拿别的源地址（不在它的 allowed-ips 里）发来的包不收
    let mut spoofed = Vec::new();
    PacketBuilder::ipv4([10, 99, 0, 9], [10, 77, 0, 2], 64)
        .udp(53, udp.source_port)
        .write(&mut spoofed, b"spoofed")
        .unwrap();
    peer.send(&spoofed).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), recv.ready())
            .await
            .is_err()
    );
    assert_eq!(tunnel.stats().udp_wg_filtered, 1);
    assert_eq!(tunnel.stats().udp_wg_decrypt_failures, 1);
    // 没有对端承载的目标：没有路由
    let nowhere = Address::parse("192.0.2.1:53").unwrap();
    assert!(
        send.send_to(Held::new(&budget, b"x").unwrap(), &nowhere)
            .is_err()
    );
    drop((send, recv));
    assert!(wg.shared.udp.lock().unwrap().is_empty(), "端口还回去了");
    for task in wg.shutdown() {
        let _ = task.await;
    }
}

/// 外层自己先断了、换过网：取消的任务记着，停止时照样等得到。
#[tokio::test]
async fn shutdown_waits_for_retired_tasks() {
    let (wg, tunnel) = endpoint("127.0.0.1:9".parse().unwrap()).await;
    wg.prepare(tunnel.dns()).await.unwrap();
    let running = wg.running.lock().unwrap().clone().unwrap();
    wg.invalidate(Some(&running));
    let tasks = wg.shutdown();
    assert_eq!(tasks.len(), 2, "收包和计时器");
    for task in tasks {
        let _ = task.await;
    }
    // 任务都结束了才没有别人拿着这次运行
    assert_eq!(Arc::strong_count(&running), 1);
}

#[tokio::test]
async fn udp_queue_full_is_not_closed_or_out_of_budget() {
    let addr = "127.0.0.1:9".parse().unwrap();
    let (wg, tunnel) = endpoint(addr).await;
    let (tx, rx) = mpsc::channel(1);
    wg.shared.deliver_udp(&tx, addr, b"first");
    wg.shared.deliver_udp(&tx, addr, b"full");
    assert_eq!(tunnel.stats().udp_wg_queue_rejects, 1);
    assert_eq!(tunnel.stats().udp_buffer_rejects, 0);
    drop(rx);
    wg.shared.deliver_udp(&tx, addr, b"closed");
    assert_eq!(tunnel.stats().udp_wg_queue_rejects, 1);
    assert_eq!(tunnel.stats().udp_buffer, 0);
}

/// UDP 通道里排着的回包占 `udp-buffer` 预算：接收方不取时，预算用完后来的丢掉、记拒绝，不再排；
/// 取走一个还一个，通道关掉时排着的包占的也都还回来。
#[tokio::test]
async fn udp_queue_holds_budget() {
    const BUDGET: usize = 2048;
    let mut peer = fake::Peer::new().await;
    let (wg, tunnel) = endpoint(peer.addr()).await;
    let bytes = &wg.budget;
    let _used = bytes.try_take(bytes.available() - BUDGET).unwrap();
    let (mut send, mut recv) = wg.connect_packet(Via::Local, tunnel.dns()).await.unwrap();
    let to = Address::parse("10.77.0.9:53").unwrap();
    let outgoing = Arc::new(crate::budget::ByteBudget::new(1 << 20));
    send.send_to(Held::new(&outgoing, b"question").unwrap(), &to)
        .unwrap();
    let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .unwrap();
    let headers = PacketHeaders::from_ip_slice(&inner).unwrap();
    let Some(etherparse::TransportHeader::Udp(udp)) = &headers.transport else {
        panic!()
    };
    // 每个回包 500 字节：预算只够排 4 个
    for i in 0..10u8 {
        let mut reply = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
            .udp(53, udp.source_port)
            .write(&mut reply, &[i; 500])
            .unwrap();
        peer.send(&reply).await;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while tunnel.stats().udp_buffer_rejects < 6 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("预算用完后的回包要记拒绝");
    assert_eq!(tunnel.stats().udp_buffer_rejects, 6);
    assert_eq!(tunnel.stats().udp_wg_queue_rejects, 0);
    assert_eq!(bytes.available(), BUDGET - 4 * 500);
    let mut buf = [0u8; 600];
    for i in 0..4u8 {
        tokio::time::timeout(Duration::from_secs(5), recv.ready())
            .await
            .unwrap()
            .unwrap();
        let (range, _) = recv.try_recv(&mut buf).unwrap().unwrap();
        assert_eq!(&buf[range], &[i; 500][..], "排进去的是前 4 个");
    }
    assert_eq!(bytes.available(), BUDGET, "取走了就还");
    assert_eq!(
        recv.try_recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    // 排着包的通道关掉：预算都还回来
    for _ in 0..2 {
        let mut reply = Vec::new();
        PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
            .udp(53, udp.source_port)
            .write(&mut reply, &[9; 500])
            .unwrap();
        peer.send(&reply).await;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while bytes.available() > BUDGET - 2 * 500 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop((send, recv));
    assert_eq!(bytes.available(), BUDGET);
    for task in wg.shutdown() {
        let _ = task.await;
    }
}

/// 换网（reset）：UDP 通道关掉（映射跟着结束），运行停掉；之后重新准备、重新握手照常收发。
/// 解析目标只要端点发得出去的：没有对端承载、不是要的那种 IP 的都不行。
#[tokio::test]
async fn reset_and_resolve() {
    let mut peer = fake::Peer::new().await;
    let (wg, tunnel) = endpoint(peer.addr()).await;
    let (mut old_send, mut recv) = wg.connect_packet(Via::Local, tunnel.dns()).await.unwrap();
    wg.reset();
    let closed = tokio::time::timeout(Duration::from_secs(1), recv.ready())
        .await
        .unwrap();
    assert!(closed.is_err(), "通道关了");
    assert!(wg.send_ip(&[0x45; 20]).is_err(), "运行停了");
    let (mut send, _recv) = wg.connect_packet(Via::Local, tunnel.dns()).await.unwrap();
    let budget = Arc::new(crate::budget::ByteBudget::new(1 << 20));
    let to = Address::parse("10.77.0.9:53").unwrap();
    send.send_to(Held::new(&budget, b"again").unwrap(), &to)
        .unwrap();
    let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .unwrap();
    assert!(inner.ends_with(b"again"), "重新握手后照常发");
    // 换网前的通道不借新的运行发
    assert!(
        old_send
            .send_to(Held::new(&budget, b"stale").unwrap(), &to)
            .is_err()
    );

    let dial = |dst: &'static str| {
        let dst = Box::leak(Box::new(Address::parse(dst).unwrap()));
        Dial {
            dst,
            inbound: None,
            resolved: None,
        }
    };
    assert!(
        wg.resolve_target(dial("10.77.0.9:1"), tunnel.dns(), None)
            .await
            .is_ok()
    );
    assert!(
        wg.resolve_target(dial("192.0.2.1:1"), tunnel.dns(), None)
            .await
            .is_err(),
        "没有对端承载"
    );
    assert!(
        wg.resolve_target(dial("10.77.0.9:1"), tunnel.dns(), Some(true))
            .await
            .is_err(),
        "不是要的那种"
    );
    assert!(
        wg.resolve_target(dial("[fd77::9]:1"), tunnel.dns(), Some(true))
            .await
            .is_ok()
    );
    for task in wg.shutdown() {
        let _ = task.await;
    }
    assert!(wg.prepare(tunnel.dns()).await.is_err(), "停止后不再启动");
}

/// 用户态 TCP：SYN 从本端地址发进隧道；对端回 RST 时连接马上失败（回包分给协议栈、唤醒等连接的一方）。
#[tokio::test]
async fn tcp_refused_through_stack() {
    let mut peer = fake::Peer::new().await;
    let (wg, tunnel) = endpoint(peer.addr()).await;
    let wg2 = wg.clone();
    let dns = tunnel.dns_arc().clone();
    let connecting = tokio::spawn(async move {
        let dst = Address::parse("10.77.0.9:80").unwrap();
        let dial = Dial {
            dst: &dst,
            inbound: None,
            resolved: None,
        };
        wg2.connect_tcp(Via::Local, dial, &dns).await.map(drop)
    });
    let syn = tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .unwrap();
    let headers = PacketHeaders::from_ip_slice(&syn).unwrap();
    let Some(etherparse::NetHeaders::Ipv4(ip, _)) = &headers.net else {
        panic!()
    };
    assert_eq!(
        (ip.source, ip.destination),
        ([10, 77, 0, 2], [10, 77, 0, 9])
    );
    let Some(etherparse::TransportHeader::Tcp(tcp)) = &headers.transport else {
        panic!()
    };
    assert!(tcp.syn && !tcp.ack);
    let mut rst = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .tcp(80, tcp.source_port, 0, 0)
        .rst()
        .ack(tcp.sequence_number.wrapping_add(1))
        .write(&mut rst, &[])
        .unwrap();
    peer.send(&rst).await;
    let result = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
    for task in wg.shutdown() {
        let _ = task.await;
    }
}

/// 外层经 detour（docs/design/layers.md 第 8 节）：密文经 socks5 的 UDP 中继发给对端、收回来；
/// 路径按运行定下；socks 停了，外层断开，整次运行作废（UDP 通道报错、表清空），下一次用时重新选路。
#[tokio::test]
async fn outer_via_socks() {
    let socks_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let upstream = crate::Instance::start(
        crate::Prepared::new(
            Config::parse(&format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{socks_port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
            ))
            .unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    let mut peer = fake::Peer::new().await;
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: up, type: socks, server: '127.0.0.1:{socks_port}' }}]
{}    detour: up
route: {{ final: wg }}",
        fake::endpoint(peer.addr())
    );
    let config = Config::parse(&text).unwrap();
    let tunnel = Arc::new(crate::build::build(&config, &Default::default()).unwrap());
    let wg = tunnel.endpoints()[0].clone();
    // 还没运行：只读地看一眼不定下
    assert_eq!(wg.detour_path(true).unwrap().unwrap().path(), vec!["up"]);
    assert!(wg.plan.lock().unwrap().is_none());

    // 业务先选路（定下），再按这条路径建通道
    let picked = wg.detour_path(false).unwrap().unwrap();
    assert!(wg.plan.lock().unwrap().is_some(), "选路时定下了路径");
    // 和定下的不一样的路径：放弃，不走没检查过的路径
    assert!(wg.connect_packet(Via::Local, tunnel.dns()).await.is_err());
    let (mut send, mut recv) = wg
        .connect_packet(Via::Detour(&picked), tunnel.dns())
        .await
        .unwrap();
    let budget = Arc::new(crate::budget::ByteBudget::new(1 << 20));
    let to = Address::parse("10.77.0.9:53").unwrap();
    send.send_to(Held::new(&budget, b"question").unwrap(), &to)
        .unwrap();
    let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .unwrap();
    let headers = etherparse::PacketHeaders::from_ip_slice(&inner).unwrap();
    assert_eq!(headers.payload.slice(), b"question");
    let Some(etherparse::TransportHeader::Udp(udp)) = &headers.transport else {
        panic!()
    };
    let mut reply = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .udp(53, udp.source_port)
        .write(&mut reply, b"answer")
        .unwrap();
    peer.send(&reply).await;
    tokio::time::timeout(Duration::from_secs(5), recv.ready())
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0u8; 64];
    let (range, _) = recv.try_recv(&mut buf).unwrap().unwrap();
    assert_eq!(&buf[range], b"answer");

    // 停掉 socks：控制连接断了，外层的通道报错，这次运行作废
    upstream.stop().await;
    let broken = tokio::time::timeout(Duration::from_secs(5), recv.ready())
        .await
        .expect("通道要报错，不能一直等");
    assert!(broken.is_err());
    assert!(wg.current().is_none());
    assert!(wg.plan.lock().unwrap().is_none(), "定下的路径清掉了");
    assert!(wg.shared.udp.lock().unwrap().is_empty());
    // 下一次用时经 detour 重新启动：socks 停了，起不来，也不会退回本机直接发
    let picked = wg.detour_path(false).unwrap().unwrap();
    assert!(
        wg.connect_packet(Via::Detour(&picked), tunnel.dns())
            .await
            .is_err()
    );
    for task in wg.shutdown() {
        let _ = task.await;
    }
}

/// 用户态 TCP 每条连接的缓冲上限跟着 relay-buffer 走：桌面 1 MiB，受限环境 256 KiB，最多 4 MiB。
#[test]
fn tcp_buffer_follows_relay_buffer() {
    let config = Config::parse(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{}route: {{ final: wg }}",
        fake::endpoint("127.0.0.1:51820".parse().unwrap())
    ))
    .unwrap();
    let crate::config::EndpointConfig::Wireguard(c) = &config.endpoints[0];
    let tunnel = crate::build::build(&config, &Default::default()).unwrap();
    let budget = Arc::new(crate::budget::ByteBudget::new(1 << 20));
    let with = |limits: &LimitsConfig| {
        WireGuard::new(c, tunnel.dns(), &Dialer::default(), limits, &budget)
            .unwrap()
            .tcp_buffer()
    };
    assert_eq!(with(&LimitsConfig::default()), 1 << 20);
    assert_eq!(with(&LimitsConfig::constrained()), 256 << 10);
    let big = LimitsConfig {
        relay_buffer: 1 << 20,
        ..LimitsConfig::default()
    };
    assert_eq!(with(&big), MAX_TCP_BUFFER);
}

/// 外层 socket 的内核缓冲调大了（macOS 上正好是要的大小；Linux 上受系统上限，至少不比默认的小）。
#[tokio::test]
async fn outer_socket_buffers() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sock = socket2::SockRef::from(&socket);
    let (recv, send) = (
        sock.recv_buffer_size().unwrap(),
        sock.send_buffer_size().unwrap(),
    );
    size_outer_buffers(&socket);
    assert!(sock.recv_buffer_size().unwrap() >= recv);
    assert!(sock.send_buffer_size().unwrap() >= send);
    #[cfg(target_os = "macos")]
    assert_eq!(
        (
            sock.recv_buffer_size().unwrap(),
            sock.send_buffer_size().unwrap()
        ),
        (OUTER_RECV_BUFFER, OUTER_SEND_BUFFER)
    );
}

/// 经 detour 时本机没有监听端口：detour 和 listen-port 不能同时写。
#[test]
fn detour_excludes_listen_port() {
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{}    detour: direct
    listen-port: 51820
route: {{ final: wg }}",
        fake::endpoint("127.0.0.1:51821".parse().unwrap())
    );
    let config = Config::parse(&text).unwrap();
    let e = crate::build::build(&config, &Default::default())
        .err()
        .expect("应该报错");
    assert!(format!("{e:#}").contains("listen-port"), "{e:#}");
}

struct Listener {
    wg: Arc<WireGuard>,
    tunnel: Arc<crate::tunnel::Tunnel>,
    serving: JoinHandle<anyhow::Result<()>>,
}

impl Listener {
    async fn stop(self) {
        self.serving.abort();
        let _ = self.serving.await;
        for task in self.wg.shutdown() {
            let _ = task.await;
        }
    }
}

async fn listening_peer(tcp_port: u16, route: &str, extra_peer: bool) -> (Listener, fake::Peer) {
    let prefix = if extra_peer {
        // 让真正握手的对端排在第二个，验证按公钥识别对端。
        format!(
            "      - public-key: '{}'\n        allowed-ips: [10.77.0.10/32]\n",
            fake::public_b64([3; 32])
        )
    } else {
        String::new()
    };
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
endpoints:
  - tag: wg
    type: wireguard
    address: [10.77.0.2/32]
    private-key: '{}'
    listen-port: 0
    peers:
{prefix}      - public-key: '{}'
        allowed-ips: [10.77.0.9/32]
    accept:
      - {{ network: tcp, port: {tcp_port} }}
route: {route}",
        fake::private_b64(fake::OURS),
        fake::public_b64(fake::THEIRS)
    );
    let config = Config::parse(&text).unwrap();
    let tunnel = Arc::new(crate::build::build(&config, &Default::default()).unwrap());
    let wg = tunnel.endpoints()[0].clone();
    let serving = tokio::spawn(crate::inbound::endpoint::serve(wg.clone(), tunnel.clone()));
    // 让系统分配端口，直接读实际监听地址，不先占一个端口再放开。
    let port = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(running) = wg.current()
                && let Outer::Udp { socket, .. } = &running.outer
            {
                break socket.local_addr().unwrap().port();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("WireGuard 监听未就绪");
    let mut peer = fake::Peer::new().await;
    peer.connect_to(SocketAddr::from(([127, 0, 0, 1], port)));
    (
        Listener {
            wg,
            tunnel,
            serving,
        },
        peer,
    )
}

fn syn(sport: u16, dport: u16) -> Vec<u8> {
    let mut packet = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .tcp(sport, dport, 1000, 65535)
        .syn()
        .write(&mut packet, &[])
        .unwrap();
    packet
}

/// 对端主动访问（B2）：对端握手进来，准入里的端口上先后两条连接都能拿到 SYN-ACK（每条新连接各开一个监听），
/// 不在准入里的端口没有任何回应。
#[tokio::test]
async fn accept_from_peer() {
    let (listener, mut peer) = listening_peer(8443, "{ final: direct }", true).await;
    for sport in [40000, 40001] {
        peer.send(&syn(sport, 8443)).await;
        let reply = tokio::time::timeout(Duration::from_secs(5), peer.recv())
            .await
            .unwrap();
        let headers = PacketHeaders::from_ip_slice(&reply).unwrap();
        let Some(etherparse::TransportHeader::Tcp(tcp)) = &headers.transport else {
            panic!()
        };
        assert!(tcp.syn && tcp.ack, "第 {sport} 条连接拿到 SYN-ACK");
        assert_eq!((tcp.source_port, tcp.destination_port), (8443, sport));
    }
    peer.send(&syn(40002, 22)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), peer.recv())
            .await
            .is_err(),
        "不在准入里的端口没有回应"
    );
    listener.stop().await;
}

/// 对端主动连过 TCP 之后换网：旧的协议栈（连同它的缓冲）随旧运行释放，接受任务不拿着它等对端下一个 TCP 包。
#[tokio::test]
async fn accept_releases_stopped_stack() {
    let (listener, mut peer) = listening_peer(8443, "{ final: direct }", false).await;
    peer.send(&syn(40000, 8443)).await;
    tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .expect("SYN-ACK");
    let stack = Arc::downgrade(&listener.wg.stack().unwrap());
    listener.wg.reset();
    let released = tokio::time::timeout(Duration::from_secs(2), async {
        while stack.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(released.is_ok(), "换网后旧的协议栈没有释放");
    listener.stop().await;
}

/// 对端主动的 TCP 嗅探后才被拒绝（`default`）：发 RST，不是 FIN（docs/design/sniff.md 4.1）。
#[tokio::test]
async fn accept_reset_after_sniff() {
    let route = "
  rules:
    - { match: { network: tcp }, action: { type: sniff, protocol: http } }
    - { match: { domain: blocked.test }, action: { type: reject } }
  final: direct";
    let (listener, mut peer) = listening_peer(8080, route, false).await;
    let tcp_of = |packet: &[u8]| {
        let headers = PacketHeaders::from_ip_slice(packet).unwrap();
        match headers.transport {
            Some(etherparse::TransportHeader::Tcp(tcp)) => tcp,
            _ => panic!("不是 TCP"),
        }
    };

    peer.send(&syn(40000, 8080)).await;
    let reply = tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .unwrap();
    let syn_ack = tcp_of(&reply);
    assert!(syn_ack.syn && syn_ack.ack);

    let request = b"GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
    let mut data = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .tcp(40000, 8080, 1001, 65535)
        .ack(syn_ack.sequence_number.wrapping_add(1))
        .psh()
        .write(&mut data, request)
        .unwrap();
    peer.send(&data).await;
    let reset = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let tcp = tcp_of(&peer.recv().await);
            assert!(!tcp.fin, "应该是 RST，不是 FIN");
            if tcp.rst {
                break;
            }
        }
    })
    .await;
    assert!(reset.is_ok(), "收到 RST");
    assert_eq!(listener.tunnel.stats().route_rejects, 1);
    listener.stop().await;
}

/// ping：Echo Request 从本端地址发出，ID 由端点分；对端的 Echo Reply 交回去。
#[tokio::test]
async fn echo_through_tunnel() {
    let mut peer = fake::Peer::new().await;
    let (wg, tunnel) = endpoint(peer.addr()).await;
    wg.prepare(tunnel.dns()).await.unwrap();
    let (tx, mut rx) = mpsc::channel(4);
    let budget = Arc::new(crate::budget::ByteBudget::new(1 << 20));
    let reply = EchoReplyTo {
        tx,
        flow: 1,
        request: 2,
        deadline: Instant::now() + Duration::from_secs(10),
        budget,
    };
    let dst: IpAddr = "fd77::9".parse().unwrap();
    wg.send(dst, b"ping", reply).unwrap();
    let inner = tokio::time::timeout(Duration::from_secs(5), peer.recv())
        .await
        .unwrap();
    let sliced = SlicedPacket::from_ip(&inner).unwrap();
    let Some(TransportSlice::Icmpv6(icmp)) = sliced.transport else {
        panic!()
    };
    let Icmpv6Type::EchoRequest(echo) = icmp.icmp_type() else {
        panic!()
    };
    let mut answer = Vec::new();
    PacketBuilder::ipv6(
        dst.to_string().parse::<Ipv6Addr>().unwrap().octets(),
        "fd77::2".parse::<Ipv6Addr>().unwrap().octets(),
        64,
    )
    .icmpv6(Icmpv6Type::EchoReply(echo))
    .write(&mut answer, icmp.payload())
    .unwrap();
    peer.send(&answer).await;
    let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (got.flow, got.request, got.data.data()),
        (1, 2, &b"ping"[..])
    );
    for task in wg.shutdown() {
        let _ = task.await;
    }
}
