use super::*;

/// 一次最多收 READ_BATCH 个，剩下的下次收；没有包时马上返回。
#[tokio::test]
async fn drain_udp_is_bounded() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let extra = 8;
    for i in 0..READ_BATCH + extra {
        peer.send_to(&[i as u8], socket.local_addr().unwrap())
            .unwrap();
    }
    let mut got = Vec::new();
    socket.readable().await.unwrap();
    let first = drain_udp(&socket, READ_BATCH, |data, _| got.push(data[0])).unwrap();
    assert_eq!(first, READ_BATCH);
    let mut rest = 0;
    while got.len() < READ_BATCH + extra {
        socket.readable().await.unwrap();
        rest += drain_udp(&socket, READ_BATCH, |data, _| got.push(data[0])).unwrap();
    }
    assert_eq!(rest, extra);
    assert_eq!(got, (0..(READ_BATCH + extra) as u8).collect::<Vec<_>>());
    assert_eq!(
        drain_udp(&socket, READ_BATCH, |_, _| unreachable!()).unwrap(),
        0
    );
}

/// 内核建的 UDP socket（双栈的、连接的）都能发最大的包：Apple 上默认的发送缓冲只有 9216 字节，
/// 更大的包 sendto 直接报 EMSGSIZE。
#[tokio::test]
async fn udp_sockets_send_large_packets() {
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = peer.local_addr().unwrap();
    let dialer = Dialer::default();
    let (unconnected, dual_stack) = dialer.udp_unconnected(None).await.unwrap();
    let to = match dual_stack {
        true => SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), addr.port()),
        false => addr,
    };
    let connected = dialer.udp(addr).await.unwrap();
    let mut buf = vec![0u8; MAX_PACKET];
    // IPv4 的 UDP 载荷最多 65507 字节
    for len in [20_000, 65_507] {
        let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        udp_send_now(&unconnected, &data, Some(to)).unwrap();
        udp_send_now(&connected, &data, None).unwrap();
        for _ in 0..2 {
            let (n, _) = peer.recv_from(&mut buf).await.unwrap();
            assert!(buf[..n] == data[..], "收到 {n} 字节");
        }
    }
}

/// 断开 connect 过的 UDP socket 之后，它又能发往、收到任何地址，也能再 connect。
/// Linux 上断开会换本地端口，所以先发包，对方回到它看到的地址。
#[tokio::test]
async fn udp_disconnect_dissolves() {
    let (a, b) = (
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    );
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    let socket = Dialer::default().udp(a_addr).await.unwrap();
    udp_disconnect(&socket, false);
    assert_eq!(
        socket.peer_addr().unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    udp_send_now(&socket, b"x", Some(b_addr)).unwrap();
    let mut buf = [0u8; 4];
    let (_, seen) = b.recv_from(&mut buf).await.unwrap();
    b.send_to(b"y", seen).await.unwrap();
    let (_, from) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(from, b_addr);
    socket.connect(a_addr).await.unwrap();
    udp_send_now(&socket, b"z", None).unwrap();
    assert_eq!(a.recv(&mut buf).await.unwrap(), 1);
}

/// 认得出之前的包引起的 ICMP 错误；别的错误（可能一直报下去）不认。
#[test]
fn icmp_errors() {
    use io::ErrorKind::*;
    for kind in [
        ConnectionRefused,
        ConnectionReset,
        HostUnreachable,
        NetworkUnreachable,
    ] {
        assert!(udp_icmp_error(&kind.into()), "{kind:?}");
    }
    for kind in [WouldBlock, NotConnected, PermissionDenied, Other] {
        assert!(!udp_icmp_error(&kind.into()), "{kind:?}");
    }
    #[cfg(unix)]
    {
        let code = |c| io::Error::from_raw_os_error(c);
        for c in [libc::EMSGSIZE, libc::EHOSTDOWN, libc::EACCES, libc::EPROTO] {
            assert!(udp_icmp_error(&code(c)), "{c}");
        }
        for c in [libc::EPERM, libc::ENOBUFS, libc::EBADF, libc::ENOTCONN] {
            assert!(!udp_icmp_error(&code(c)), "{c}");
        }
    }
}

/// 认得出连过去就是连回自己入站的地址：具体 IP 要相同（IPv4 映射的 IPv6 也算），
/// 通配地址的监听认本机的地址；端口不同、别人的地址、端口写 0 的监听都不算。
#[test]
fn own_listeners() {
    let a = |s: &str| s.parse::<SocketAddr>().unwrap();
    let dialer = Dialer::default().listening([
        a("127.0.0.1:1053"),
        a("0.0.0.0:2053"),
        a("[::]:3053"),
        a("0.0.0.0:0"),
    ]);
    assert!(dialer.own_listener(a("127.0.0.1:1053")));
    assert!(
        dialer.own_listener(a("[::ffff:127.0.0.1]:1053")),
        "IPv4 映射的地址"
    );
    assert!(
        dialer.own_listener(a("0.0.0.0:1053")),
        "未指定的地址就是本机"
    );
    assert!(
        !dialer.own_listener(a("127.0.0.2:1053")),
        "监听的是具体的 IP"
    );
    assert!(!dialer.own_listener(a("127.0.0.1:1054")), "端口不同");
    assert!(
        dialer.own_listener(a("127.0.0.1:2053")),
        "通配地址的监听，环回"
    );
    assert!(
        !dialer.own_listener(a("[::1]:2053")),
        "IPv4 的通配地址不收 IPv6"
    );
    assert!(!dialer.own_listener(a("192.0.2.1:2053")), "别人的地址");
    assert!(dialer.own_listener(a("[::1]:3053")));
    assert!(
        dialer.own_listener(a("127.0.0.1:3053")),
        "IPv6 的通配地址双栈，也收 IPv4"
    );
    assert!(
        !dialer.own_listener(a("127.0.0.1:0")),
        "端口写 0 的监听不知道实际端口"
    );
    // 本机网卡上的地址（有默认路由时才找得到）
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    if probe.connect("192.0.2.1:9").is_ok()
        && let Ok(local) = probe.local_addr()
        && !local.ip().is_unspecified()
    {
        assert!(
            dialer.own_listener(SocketAddr::new(local.ip(), 2053)),
            "{local}"
        );
        assert!(
            !dialer.own_listener(SocketAddr::new(local.ip(), 1053)),
            "{local}"
        );
    }
    assert!(!Dialer::default().own_listener(a("127.0.0.1:1053")));
}
