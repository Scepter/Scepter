use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use anyhow::{Context, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::dial::{self, PacketConn, PacketFuture};
use crate::dns::{Dns, Server};
use crate::protocol::socks5;
use crate::session::{Address, Metadata};

/// 上游 socks5 代理（只支持无认证；CONNECT 和 UDP ASSOCIATE）。
pub struct Socks {
    server: ServerAddr,
}

/// 代理服务器的地址。是域名时，必须指定用哪个 DNS 服务器解析它（`server-resolve`）。
enum ServerAddr {
    Ip(SocketAddr),
    Domain {
        name: String,
        port: u16,
        resolve: Arc<Server>,
    },
}

impl Socks {
    pub fn new(server: &str, server_resolve: Option<&str>, dns: &Dns) -> anyhow::Result<Self> {
        let server =
            match Address::parse(server).with_context(|| format!("server `{server}` 不合法"))? {
                Address::Ip(addr) => ServerAddr::Ip(addr),
                Address::Domain(name, port) => {
                    let Some(tag) = server_resolve else {
                        bail!("server 是域名，需要写 server-resolve 指定用哪个 DNS 服务器解析它");
                    };
                    ServerAddr::Domain {
                        name,
                        port,
                        resolve: dns.server(tag)?,
                    }
                }
            };
        Ok(Socks { server })
    }

    pub async fn connect(&self, meta: &Metadata, dns: &Dns) -> io::Result<TcpStream> {
        let mut stream = self.connect_server(dns).await?;
        handshake(&mut stream, socks5::CMD_CONNECT, &meta.dst).await?;
        Ok(stream)
    }

    /// UDP ASSOCIATE：在 TCP 控制连接上申请一个 UDP 中继，之后的包都发给中继。
    /// 目标是域名时原样写进 UDP 包头，由上游解析，和 TCP 一样。
    pub async fn connect_packet(&self, dns: &Dns) -> io::Result<SocksPacket> {
        let mut control = self.connect_server(dns).await?;
        // 我们还不知道自己会从哪个地址发 UDP 包，按 RFC 1928 第 6 节填 0.0.0.0:0
        let unknown = Address::Ip((Ipv4Addr::UNSPECIFIED, 0).into());
        let relay = match handshake(&mut control, socks5::CMD_UDP_ASSOCIATE, &unknown).await? {
            Address::Ip(addr) if addr.port() == 0 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "上游 socks5 回复的中继端口是 0",
                ));
            }
            // 服务器监听在 0.0.0.0 时会把它原样回过来，这时中继就在我们连上的那个地址上
            Address::Ip(addr) if addr.ip().is_unspecified() => {
                SocketAddr::new(control.peer_addr()?.ip(), addr.port())
            }
            Address::Ip(addr) => addr,
            Address::Domain(..) => {
                return Err(io::Error::other("上游 socks5 的中继地址是域名，暂不支持"));
            }
        };
        Ok(SocksPacket {
            socket: dial::udp(relay).await?,
            control,
        })
    }

    /// 连到代理服务器本身是一次直连。
    async fn connect_server(&self, dns: &Dns) -> io::Result<TcpStream> {
        match &self.server {
            ServerAddr::Ip(addr) => dial::tcp(*addr).await,
            ServerAddr::Domain {
                name,
                port,
                resolve,
            } => {
                let resolved = dns.lookup(resolve, name).await?;
                dial::tcp_any(&resolved.ips, *port).await
            }
        }
    }
}

/// 经过上游 socks5 的报文通道。每个包加上 socks5 的 UDP 包头，发给中继。
pub struct SocksPacket {
    /// 已经 connect 到中继，只收中继发来的包。
    socket: UdpSocket,
    /// TCP 控制连接。它断开，这个 UDP 关联就结束了（RFC 1928 第 7 节），所以收包时要一直读着它。
    /// 只有收包的任务读它，用 `readable` + `try_read` 就够了，不用加锁。
    control: TcpStream,
}

impl SocksPacket {
    /// 等到控制连接断开。上游不应该在上面发数据，发了也丢掉。
    async fn control_closed(&self) -> io::Error {
        let mut buf = [0u8; 64];
        loop {
            if let Err(e) = self.control.readable().await {
                return e;
            }
            match self.control.try_read(&mut buf) {
                Ok(0) => return io::Error::other("上游 socks5 关闭了 UDP 关联的控制连接"),
                Ok(_) => {}
                // 可读的通知可能是假的
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return e,
            }
        }
    }
}

impl PacketConn for SocksPacket {
    fn send_to(&self, buf: &[u8], to: &Address) -> io::Result<()> {
        let packet = socks5::encode_udp(to, buf)?;
        // 加上包头后超过 UDP 的上限时这里会报错，这个包就丢了：UDP 包不能拆开发
        // 不等 socket 可写：发送缓冲满了就丢这个包，见 PacketConn 的约定
        dial::udp_send_now(&self.socket, &packet, None)
    }

    fn recv_from<'a>(&'a self, buf: &'a mut [u8]) -> PacketFuture<'a, (usize, Address)> {
        Box::pin(async move {
            loop {
                let n = tokio::select! {
                    received = self.socket.recv(buf) => match received {
                        Ok(n) => n,
                        // 见 direct 的 recv_from：Windows 上收到"端口不可达"后会报这个错
                        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                        Err(e) => return Err(e),
                    },
                    e = self.control_closed() => return Err(e),
                };
                let (from, start) = match socks5::decode_udp(&buf[..n]) {
                    Ok(decoded) => decoded,
                    Err(e) => {
                        tracing::debug!("丢掉上游 socks5 发来的坏包: {e}");
                        continue;
                    }
                };
                buf.copy_within(start..n, 0);
                return Ok((n - start, from));
            }
        })
    }
}

/// 在已经连上代理服务器的流上握手，发出请求 `cmd`，返回服务器回复的绑定地址。
/// CONNECT 成功后这条流就通到了 `dst`；UDP ASSOCIATE 的绑定地址是 UDP 中继的地址。
/// 不要求是 TCP：以后经过 detour 或 TLS 的流也能用。
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    cmd: u8,
    dst: &Address,
) -> io::Result<Address> {
    // 1. 握手：版本 5，支持 1 种认证方式：无认证
    stream
        .write_all(&[socks5::VERSION, 1, socks5::METHOD_NO_AUTH])
        .await?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp != [socks5::VERSION, socks5::METHOD_NO_AUTH] {
        return Err(io::Error::other("上游 socks5 不接受无认证"));
    }

    // 2. 请求：CONNECT 时目标是域名就原样发给上游，由上游解析
    let mut req = vec![socks5::VERSION, cmd, 0];
    socks5::write_addr(&mut req, dst)?;
    stream.write_all(&req).await?;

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
        return Err(io::Error::other(format!(
            "上游 socks5 拒绝连接，错误码 {}",
            head[1]
        )));
    }
    Ok(bound)
}
