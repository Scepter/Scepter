use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::dial;
use crate::dns::{Dns, Server};
use crate::protocol::socks5;
use crate::session::{Address, Metadata};

/// 上游 socks5 代理（只支持无认证、TCP CONNECT）。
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
        // 连到代理服务器本身是一次直连
        let mut stream = match &self.server {
            ServerAddr::Ip(addr) => dial::tcp(*addr).await?,
            ServerAddr::Domain {
                name,
                port,
                resolve,
            } => {
                let resolved = dns.lookup(resolve, name).await?;
                dial::tcp_any(&resolved.ips, *port).await?
            }
        };
        handshake(&mut stream, &meta.dst).await?;
        Ok(stream)
    }
}

/// 在已经连上代理服务器的流上握手，请求连接 `dst`。成功后这条流就通到了目标。
/// 不要求是 TCP：以后经过 detour 或 TLS 的流也能用。
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    dst: &Address,
) -> io::Result<()> {
    // 1. 握手：版本 5，支持 1 种认证方式：无认证
    stream
        .write_all(&[socks5::VERSION, 1, socks5::METHOD_NO_AUTH])
        .await?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp != [socks5::VERSION, socks5::METHOD_NO_AUTH] {
        return Err(io::Error::other("上游 socks5 不接受无认证"));
    }

    // 2. 请求：CONNECT 目标。目标是域名就原样发给上游，由上游解析
    let mut req = vec![socks5::VERSION, socks5::CMD_CONNECT, 0];
    socks5::write_addr(&mut req, dst)?;
    stream.write_all(&req).await?;

    // 3. 回复：VER REP RSV + 绑定地址（读出来丢掉）
    let mut head = [0u8; 3];
    stream.read_exact(&mut head).await?;
    socks5::read_addr(stream).await?;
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
    Ok(())
}
