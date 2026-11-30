//! 连到配置里的代理节点：所有代理出站（socks、trojan……）共用。
//!
//! 节点地址是 IP，或者域名加上用哪个 DNS 服务器解析它（`server-resolve`，README 4.6，时刻 ④）。
//! 连到节点本身是一次直连；以后有了 detour，换掉的是这里的 TCP。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, bail};
use tokio::net::TcpStream;

use crate::dial::Dialer;
use crate::dns::{Dns, Server as DnsServer};
use crate::session::Address;

/// 代理节点的地址和连接它的方式。
pub struct Server {
    addr: ServerAddr,
    dialer: Dialer,
}

enum ServerAddr {
    Ip(SocketAddr),
    Domain {
        name: String,
        port: u16,
        resolve: Arc<DnsServer>,
    },
}

impl Server {
    /// `server` 是配置里的 `host:port`，`server_resolve` 是 DNS 服务器的 tag。
    pub fn new(
        server: &str,
        server_resolve: Option<&str>,
        dns: &Dns,
        dialer: &Dialer,
    ) -> anyhow::Result<Self> {
        // server 是 IP 时用不到 server-resolve，但写错了（不存在、是 fake-ip）也要报出来
        let resolve = server_resolve
            .map(|tag| dns.server(tag).context("server-resolve"))
            .transpose()?;
        let parsed = Address::parse(server).with_context(|| format!("server `{server}` 不合法"))?;
        if parsed.port() == 0 {
            bail!("server `{server}` 的端口不能是 0");
        }
        let addr = match parsed {
            Address::Ip(addr) => ServerAddr::Ip(addr),
            Address::Domain(name, port) => {
                let Some(resolve) = resolve else {
                    bail!("server 是域名，需要写 server-resolve 指定用哪个 DNS 服务器解析它");
                };
                ServerAddr::Domain {
                    name,
                    port,
                    resolve,
                }
            }
        };
        Ok(Server {
            addr,
            dialer: dialer.clone(),
        })
    }

    /// 连这个节点要问的 DNS 服务器（`server` 是域名时的 `server-resolve`），检查 DNS 拨号依赖成环时用。
    pub fn resolver(&self) -> Option<&str> {
        match &self.addr {
            ServerAddr::Ip(_) => None,
            ServerAddr::Domain { resolve, .. } => Some(&resolve.tag),
        }
    }

    /// 端口。
    pub fn port(&self) -> u16 {
        match &self.addr {
            ServerAddr::Ip(addr) => addr.port(),
            ServerAddr::Domain { port, .. } => *port,
        }
    }

    /// 主机名（域名，或者 IP 的文本形式，不带方括号和端口）。TLS 的 SNI、ws 的 Host 默认用它。
    pub fn host(&self) -> String {
        match &self.addr {
            ServerAddr::Ip(addr) => addr.ip().to_string(),
            ServerAddr::Domain { name, .. } => name.clone(),
        }
    }

    /// 建一条到节点的 TCP 连接。域名先用 `server-resolve` 解析，再 Happy Eyeballs。
    pub async fn connect(&self, dns: &Dns) -> io::Result<TcpStream> {
        match &self.addr {
            ServerAddr::Ip(addr) => self.dialer.tcp(*addr).await,
            ServerAddr::Domain {
                name,
                port,
                resolve,
            } => {
                let (resolved, late) = dns.lookup(resolve, name).await?;
                self.dialer.tcp_any(&resolved.ips, late, *port).await
            }
        }
    }

    /// 重连一个之前连上过的地址（ECH 被拒后重试用：tls.md 3.3），不重新解析。
    pub async fn redial(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        self.dialer.tcp(addr).await
    }

    /// 建一个只和 `addr` 通信的 UDP socket（socks5 的中继）。
    pub async fn udp(&self, addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
        self.dialer.udp(addr).await
    }
}
