use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::ops::Range;
use std::sync::Arc;

use anyhow::bail;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::server::{Via, packet_picked, target_error};
use super::stack::{Stack, StackConfig};
use crate::budget::{Budget, Held};
use crate::config::{LimitsConfig, Secret, SocksOutboundConfig};
use crate::dial::{self, Dialer, Packet, PacketFuture, PacketRecv, PacketSend, Stream};
use crate::dns::Dns;
use crate::protocol::socks5;
use crate::session::Address;

/// 上游 socks5 代理（无认证或用户名密码认证；CONNECT 和 UDP ASSOCIATE）。
/// 控制连接可以套 TLS、传输层，可以经过 detour（docs/design/layers.md）。
pub struct Socks {
    stack: Stack,
    auth: Option<Auth>,
}

/// 用户名密码认证（RFC 1929）。两个都是 1 到 255 字节。
struct Auth {
    username: String,
    password: Secret,
}

impl Socks {
    pub fn new(
        config: &SocksOutboundConfig,
        dns: &Dns,
        dialer: &Dialer,
        limits: &LimitsConfig,
    ) -> anyhow::Result<Self> {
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
        let stack = Stack::new(
            StackConfig {
                server: &config.server,
                tls: config.tls.as_ref(),
                transport: config.transport.as_ref(),
                server_resolver: config.server_resolver.as_deref(),
                node: &config.tag,
                limits,
            },
            dns,
            dialer,
        )?;
        Ok(Socks { stack, auth })
    }

    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    pub async fn connect(&self, via: Via<'_>, dst: &Address, dns: &Dns) -> io::Result<Stream> {
        let (mut stream, _) = self.stack.open(via, dns, Vec::new()).await?;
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
        let (mut control, server) = self.stack.open(via, dns, Vec::new()).await?;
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
                let socket = Arc::new(self.stack.server().udp(relay).await?);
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
mod tests;
