use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;

use anyhow::bail;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::server::{Server, Via, packet_picked, target_error};
use super::stack::{Stack, StackConfig};
use crate::config::{Secret, SocksOutboundConfig};
use crate::dial::{
    self, Budget, Dialer, Held, Packet, PacketFuture, PacketRecv, PacketSend, Stream,
};
use crate::dns::Dns;
use crate::protocol::socks5;
use crate::session::Address;

/// 上游 socks5 代理（无认证或用户名密码认证；CONNECT 和 UDP ASSOCIATE）。
/// 控制连接可以套 TLS、传输层，可以经过 detour（docs/design/layers.md）。
pub struct Socks {
    server: Server,
    stack: Stack,
    auth: Option<Auth>,
}

/// 用户名密码认证（RFC 1929）。两个都是 1 到 255 字节。
struct Auth {
    username: String,
    password: Secret,
}

impl Socks {
    pub fn new(config: &SocksOutboundConfig, dns: &Dns, dialer: &Dialer) -> anyhow::Result<Self> {
        let auth = match (&config.username, &config.password) {
            (None, None) => None,
            (Some(username), Some(password)) => {
                for (name, value) in [
                    ("username", username.as_str()),
                    ("password", password.expose()),
                ] {
                    if value.is_empty() || value.len() > 255 {
                        bail!("{name} 要在 1 到 255 字节之间");
                    }
                }
                Some(Auth {
                    username: username.clone(),
                    password: password.clone(),
                })
            }
            _ => bail!("username 和 password 要一起写"),
        };
        let server = Server::new(
            &config.server,
            config.server_resolver.as_deref(),
            &config.tag,
            dns,
            dialer,
        )?;
        let stack = Stack::new(
            StackConfig {
                tls: config.tls.as_ref(),
                transport: config.transport.as_ref(),
                server_resolver: config.server_resolver.as_deref(),
                node: &config.tag,
            },
            &server,
            dns,
        )?;
        Ok(Socks {
            server,
            stack,
            auth,
        })
    }

    /// 连这个节点要问的 DNS 服务器，见 [`Node::dns_deps`](super::Node::dns_deps)。
    pub fn dns_deps(&self) -> Vec<(String, String)> {
        self.server
            .resolver()
            .map(|(how, tag)| (how.to_owned(), tag.to_owned()))
            .into_iter()
            .chain(self.stack.dns_deps())
            .collect()
    }

    pub async fn connect(&self, via: Via<'_>, dst: &Address, dns: &Dns) -> io::Result<Stream> {
        let (mut stream, _) = self.stack.open(&self.server, via, dns, Vec::new()).await?;
        handshake(&mut stream, self.auth.as_ref(), socks5::CMD_CONNECT, dst).await?;
        Ok(stream)
    }

    /// UDP ASSOCIATE：在控制连接上申请一个 UDP 中继，之后的包都发给中继。
    /// 目标是域名时原样写进 UDP 包头，由上游解析，和 TCP 一样。
    /// 控制连接和发往中继的包走同一条路径：本机时是受保护的 UDP socket；经 detour 时是下一跳的报文通道
    /// （docs/design/layers.md 第 4 节），下一跳不能转发 UDP 时就失败，不另开本地 UDP。
    pub async fn connect_packet(
        &self,
        via: Via<'_>,
        dns: &Dns,
        budget: &Budget,
    ) -> io::Result<Packet> {
        let (mut control, server) = self.stack.open(&self.server, via, dns, Vec::new()).await?;
        // 我们还不知道自己会从哪个地址发 UDP 包，按 RFC 1928 第 6 节填 0.0.0.0:0
        let unknown = Address::Ip((Ipv4Addr::UNSPECIFIED, 0).into());
        let relay = match handshake(
            &mut control,
            self.auth.as_ref(),
            socks5::CMD_UDP_ASSOCIATE,
            &unknown,
        )
        .await?
        {
            Address::Ip(addr) if addr.port() == 0 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "上游 socks5 回复的中继端口是 0",
                ));
            }
            // 服务器监听在 0.0.0.0 时会把它原样回过来，这时中继就在我们连上的那个服务器地址上
            // （不是 socket 的 peer_addr：经 detour 时那是第一跳）
            Address::Ip(addr) if addr.ip().is_unspecified() => {
                SocketAddr::new(server.ip(), addr.port())
            }
            Address::Ip(addr) => addr,
            Address::Domain(..) => {
                return Err(io::Error::other("上游 socks5 的中继地址是域名，暂不支持"));
            }
        };
        match via {
            Via::Local => {
                let socket = Arc::new(self.server.udp(relay).await?);
                let send = SocksSend {
                    socket: socket.clone(),
                    head: Vec::new(),
                };
                Ok((Box::new(send), Box::new(SocksRecv { socket, control })))
            }
            Via::Detour(picked) => {
                let (lower_send, lower_recv) =
                    packet_picked(picked, Some(relay), relay, dns, budget).await?;
                let relay = Address::Ip(relay);
                let send = RelaySend {
                    lower: lower_send,
                    relay: relay.clone(),
                    head: Vec::new(),
                };
                let recv = RelayRecv {
                    lower: lower_recv,
                    relay,
                    control,
                };
                Ok((Box::new(send), Box::new(recv)))
            }
        }
    }
}

/// 经过上游 socks5 的报文通道的发送端。每个包加上 socks5 的 UDP 包头，发给中继。
struct SocksSend {
    /// 已经 connect 到中继，只收中继发来的包。两端共用。
    socket: Arc<UdpSocket>,
    /// 拼包头用的小缓冲，每个包都重用。包头原地加在数据前面（[`Held::prepend`]），数据不复制。
    head: Vec<u8>,
}

impl PacketSend for SocksSend {
    fn send_to(&mut self, mut packet: Held, to: &Address) -> io::Result<()> {
        socks5::encode_udp(&mut self.head, to, &[])?;
        packet.prepend(&self.head);
        // 加上包头后超过 UDP 的上限时这里会报错，这个包就丢了：UDP 包不能拆开发
        // 不等 socket 可写：发送缓冲满了就丢这个包，见 PacketSend 的约定
        dial::udp_send_now(&self.socket, packet.data(), None)
    }
}

struct SocksRecv {
    socket: Arc<UdpSocket>,
    /// 控制连接。它断开，这个 UDP 关联就结束了（RFC 1928 第 7 节），所以收包时要一直读着它。
    /// 归接收端所有：通道坏了只通过接收端报告（见 [`dial::Packet`]）。
    control: Stream,
}

impl PacketRecv for SocksRecv {
    /// 每次等都看一眼控制连接：UDP 一直有包可收时，也要及时发现它断开了。
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(async move {
            tokio::select! {
                biased;
                e = closed(&mut self.control) => Err(e),
                ready = self.socket.readable() => ready,
            }
        })
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        let n = match self.socket.try_recv(buf) {
            Ok(n) => n,
            Err(e) if dial::udp_reset(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(decode(buf, 0..n))
    }
}

/// `buf[range]` 是中继发来的一个包：去掉 socks5 的 UDP 包头，给出载荷的范围（不用再挪）和真正的发送方。坏包是 None。
fn decode(buf: &[u8], range: Range<usize>) -> Option<(Range<usize>, Address)> {
    match socks5::decode_udp(&buf[range.clone()]) {
        Ok((from, start)) => Some((range.start + start..range.end, from)),
        Err(e) => {
            tracing::debug!("丢掉上游 socks5 发来的坏包: {e}");
            None
        }
    }
}

/// 经 detour 时发往中继的发送端：加上 socks5 的 UDP 包头，交给下一跳的报文通道发往中继。
struct RelaySend {
    lower: Box<dyn PacketSend>,
    relay: Address,
    head: Vec<u8>,
}

impl PacketSend for RelaySend {
    fn send_to(&mut self, mut packet: Held, to: &Address) -> io::Result<()> {
        socks5::encode_udp(&mut self.head, to, &[])?;
        packet.prepend(&self.head);
        self.lower.send_to(packet, &self.relay)
    }
}

/// 经 detour 时的接收端：只收中继发来的包，去掉包头。控制连接断了通道就坏了。
struct RelayRecv {
    lower: Box<dyn PacketRecv>,
    relay: Address,
    control: Stream,
}

impl PacketRecv for RelayRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(async move {
            tokio::select! {
                biased;
                e = closed(&mut self.control) => Err(e),
                ready = self.lower.ready() => ready,
            }
        })
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        let Some((range, from)) = self.lower.try_recv(buf)? else {
            return Ok(None);
        };
        if from != self.relay {
            tracing::debug!("丢掉不是中继 {} 发来的包（来自 {from}）", self.relay);
            return Ok(None);
        }
        Ok(decode(buf, range))
    }
}

/// 等到控制连接断开。上游不应该在上面发数据，发了也丢掉。可以中途取消。
async fn closed<S: AsyncRead + Unpin>(control: &mut S) -> io::Error {
    let mut buf = [0u8; 64];
    loop {
        match control.read(&mut buf).await {
            Ok(0) => return io::Error::other("上游 socks5 关闭了 UDP 关联的控制连接"),
            Ok(_) => {}
            Err(e) => return e,
        }
    }
}

/// 在已经连上代理服务器的流上握手，发出请求 `cmd`，返回服务器回复的绑定地址。
/// CONNECT 成功后这条流就通到了 `dst`；UDP ASSOCIATE 的绑定地址是 UDP 中继的地址。
/// 不要求是 TCP：经过 detour、TLS、传输层的流都行。
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth: Option<&Auth>,
    cmd: u8,
    dst: &Address,
) -> io::Result<Address> {
    // 1. 协商认证方式：配了用户名密码就只提供这一种，没配就只提供无认证
    let method = match auth {
        Some(_) => socks5::METHOD_PASSWORD,
        None => socks5::METHOD_NO_AUTH,
    };
    // 每轮写完、读应答前都 flush：下面可能是 TLS、ws，不 flush 就可能没发出去，两边互等
    stream.write_all(&[socks5::VERSION, 1, method]).await?;
    stream.flush().await?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp != [socks5::VERSION, method] {
        return Err(io::Error::other(match auth {
            Some(_) => "上游 socks5 不接受用户名密码认证",
            None => "上游 socks5 不接受无认证，需要配置 username 和 password",
        }));
    }
    if let Some(auth) = auth {
        authenticate(stream, auth).await?;
    }

    // 2. 请求：CONNECT 时目标是域名就原样发给上游，由上游解析
    let mut req = vec![socks5::VERSION, cmd, 0];
    socks5::write_addr(&mut req, dst)?;
    stream.write_all(&req).await?;
    stream.flush().await?;

    // 3. 回复：VER REP RSV + 绑定地址
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    let bound = socks5::read_addr(stream).await?;
    if head[0] != socks5::VERSION || head[2] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("上游 socks5 回复头不合法: {head:?}"),
        ));
    }
    if head[1] != socks5::REPLY_SUCCEEDED {
        // 按 RFC 1928 第 6 节的错误码给出错误种类。网络/主机不可达、拒绝、TTL 过期、地址类型不支持是
        // "连这个目标失败"：经 detour 依次试地址时换下一个（比如 IPv6 不支持就试 IPv4）
        let msg = format!("上游 socks5 拒绝连接，错误码 {}", head[1]);
        return Err(match head[1] {
            socks5::REPLY_NETWORK_UNREACHABLE => {
                target_error(io::ErrorKind::NetworkUnreachable, msg)
            }
            socks5::REPLY_HOST_UNREACHABLE => target_error(io::ErrorKind::HostUnreachable, msg),
            socks5::REPLY_CONNECTION_REFUSED => target_error(io::ErrorKind::ConnectionRefused, msg),
            socks5::REPLY_TTL_EXPIRED => target_error(io::ErrorKind::TimedOut, msg),
            socks5::REPLY_ADDRESS_TYPE_NOT_SUPPORTED => {
                target_error(io::ErrorKind::Unsupported, msg)
            }
            socks5::REPLY_NOT_ALLOWED => io::Error::new(io::ErrorKind::PermissionDenied, msg),
            _ => io::Error::other(msg),
        });
    }
    Ok(bound)
}

/// 用户名密码认证（RFC 1929）：VER(1) ULEN(1) UNAME PLEN(1) PASSWD，回复 VER(1) STATUS(1)，STATUS 为 0 是成功。
async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    auth: &Auth,
) -> io::Result<()> {
    let mut req = vec![socks5::PASSWORD_VERSION];
    // 长度在 Socks::new 里检查过，不超过 255
    for field in [auth.username.as_str(), auth.password.expose()] {
        req.push(field.len() as u8);
        req.extend_from_slice(field.as_bytes());
    }
    stream.write_all(&req).await?;
    stream.flush().await?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != socks5::PASSWORD_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("上游 socks5 认证回复的版本号不对: {}", resp[0]),
        ));
    }
    if resp[1] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "上游 socks5 拒绝了用户名密码",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
            Socks::new(&config, &dns, &Dialer::default()).is_ok()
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
}
