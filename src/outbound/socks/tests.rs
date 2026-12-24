use super::*;

/// 假的上游：要求用户名密码，校验通过后回复 CONNECT 成功。返回它收到的用户名和密码。
async fn fake_server(mut s: tokio::io::DuplexStream, accept: bool) -> (String, String) {
    let mut head = [0u8; 3];
    s.read_exact(&mut head).await.unwrap();
    assert_eq!(head, [5, 1, socks5::METHOD_PASSWORD]);
    s.write_all(&[5, socks5::METHOD_PASSWORD]).await.unwrap();
    assert_eq!(s.read_u8().await.unwrap(), socks5::PASSWORD_VERSION);
    let mut fields = Vec::new();
    for _ in 0..2 {
        let len = s.read_u8().await.unwrap();
        let mut buf = vec![0u8; len.into()];
        s.read_exact(&mut buf).await.unwrap();
        fields.push(String::from_utf8(buf).unwrap());
    }
    let pass = fields.pop().unwrap();
    let user = fields.pop().unwrap();
    s.write_all(&[socks5::PASSWORD_VERSION, if accept { 0 } else { 1 }])
        .await
        .unwrap();
    if accept {
        let mut req = [0u8; 3];
        s.read_exact(&mut req).await.unwrap();
        socks5::read_addr(&mut s).await.unwrap();
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    }
    (user, pass)
}

#[tokio::test]
async fn password_auth() {
    let auth = Auth {
        username: "user".into(),
        password: "secret".into(),
    };
    let dst = Address::parse("example.com:80").unwrap();
    for accept in [true, false] {
        let (mut client, server) = tokio::io::duplex(1024);
        let server = tokio::spawn(fake_server(server, accept));
        let result = handshake(&mut client, Some(&auth), socks5::CMD_CONNECT, &dst).await;
        assert_eq!(result.is_ok(), accept);
        assert_eq!(server.await.unwrap(), ("user".into(), "secret".into()));
    }
}

/// 只有"连这个目标失败"的回复码让经 detour 的拨号换下一个地址。
#[tokio::test]
async fn reply_codes() {
    let dst = Address::parse("1.2.3.4:80").unwrap();
    let cases = [
        (1, false),
        (2, false),
        (3, true),
        (4, true),
        (5, true),
        (6, true),
        (7, false),
        (8, true),
    ];
    for (rep, retry) in cases {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let fake = tokio::spawn(async move {
            let mut head = [0u8; 3];
            server.read_exact(&mut head).await.unwrap();
            server.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 3];
            server.read_exact(&mut req).await.unwrap();
            socks5::read_addr(&mut server).await.unwrap();
            server
                .write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let e = handshake(&mut client, None, socks5::CMD_CONNECT, &dst)
            .await
            .unwrap_err();
        assert_eq!(super::super::server::target_failed(&e), retry, "{rep}: {e}");
        fake.await.unwrap();
    }
}

#[test]
fn auth_config() {
    let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
    let config = crate::config::Config::parse(text).unwrap();
    let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
    let new = |u: Option<&str>, p: Option<&str>| {
        let config = SocksOutboundConfig {
            tag: "s".into(),
            server: "127.0.0.1:1080".into(),
            server_resolver: None,
            username: u.map(Into::into),
            password: p.map(Into::into),
            detour: None,
            tls: None,
            transport: None,
        };
        Socks::new(&config, &dns, &Dialer::default(), &LimitsConfig::default()).is_ok()
    };
    assert!(new(None, None));
    assert!(new(Some("u"), Some("p")));
    assert!(!new(Some("u"), None));
    assert!(!new(Some(""), Some("p")));
}

/// 经 detour 的接收端：下一跳给的范围不从 0 开始也能正确去头；不是中继发来的、坏的包丢掉；控制连接断开时 ready 报错。
#[tokio::test]
async fn relay_recv() {
    use std::collections::VecDeque;
    /// 假的下一跳：每个包放在缓冲的第 7 个字节以后，带着发送方。
    struct Lower(VecDeque<(Vec<u8>, Address)>);
    impl PacketRecv for Lower {
        fn ready(&mut self) -> PacketFuture<'_, ()> {
            Box::pin(std::future::pending())
        }
        fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
            let (data, from) = self.0.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
            buf[7..7 + data.len()].copy_from_slice(&data);
            Ok(Some((7..7 + data.len(), from)))
        }
    }
    let relay = Address::Ip("10.0.0.1:1080".parse().unwrap());
    let other = Address::Ip("10.0.0.2:1080".parse().unwrap());
    let from = Address::Ip("1.2.3.4:53".parse().unwrap());
    let mut good = Vec::new();
    socks5::encode_udp(&mut good, &from, b"hello").unwrap();
    let (client, server_side) = tokio::io::duplex(64);
    let mut recv = RelayRecv {
        lower: Box::new(Lower(VecDeque::from([
            (good.clone(), other),
            (vec![0, 0, 1], relay.clone()),
            (good, relay.clone()),
        ]))),
        relay,
        control: Box::new(client),
    };
    let mut buf = vec![0u8; 1024];
    assert!(recv.try_recv(&mut buf).unwrap().is_none(), "不是中继发来的");
    assert!(recv.try_recv(&mut buf).unwrap().is_none(), "坏包");
    let (range, got_from) = recv.try_recv(&mut buf).unwrap().unwrap();
    assert_eq!((&buf[range], got_from), (&b"hello"[..], from));
    assert_eq!(
        recv.try_recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(server_side);
    tokio::time::timeout(std::time::Duration::from_secs(5), recv.ready())
        .await
        .unwrap()
        .expect_err("控制连接断了，通道坏了");
}

/// 接收端：好包给出载荷的范围（不用再挪），坏包消费掉、返回 None，控制连接断开时 ready 报错。
#[tokio::test]
async fn packet_recv() {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let relay = socket.local_addr().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server_side, _) = listener.accept().await.unwrap();
    let mut recv = SocksRecv {
        socket,
        control: Box::new(control),
    };

    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut good = Vec::new();
    let from = Address::Ip("1.2.3.4:53".parse().unwrap());
    socks5::encode_udp(&mut good, &from, b"hello").unwrap();
    peer.send_to(&[0, 0, 1], relay).await.unwrap();
    peer.send_to(&good, relay).await.unwrap();

    let mut buf = vec![0u8; dial::MAX_PACKET];
    recv.ready().await.unwrap();
    let mut got = Vec::new();
    while got.len() < 2 {
        match recv.try_recv(&mut buf) {
            Ok(r) => got.push(r.map(|(range, from)| (buf[range].to_vec(), from))),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => recv.ready().await.unwrap(),
            Err(e) => panic!("{e}"),
        }
    }
    assert_eq!(got, vec![None, Some((b"hello".to_vec(), from))]);
    assert_eq!(
        recv.try_recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    drop(server_side);
    tokio::time::timeout(std::time::Duration::from_secs(5), recv.ready())
        .await
        .unwrap()
        .expect_err("控制连接断了，通道坏了");
}
