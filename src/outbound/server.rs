//! 连到配置里的代理节点：所有代理出站（socks、trojan……）共用。
//!
//! 节点地址是 IP，或者域名加上用哪个 DNS 服务器解析它：`server-resolver`，不写时按分流表选
//! （`purpose: node`，README 4.6，时刻 ④）。连到节点本身可以是本机直接连，也可以经过 detour 选出的路径
//! （[`Via`]，docs/design/layers.md 第 2、3 节）。经过 detour 时域名还是由节点自己解析，交给下一跳的是 IP。

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, bail};

use super::Picked;
use crate::budget::Budget;
use crate::dial::{Dialer, Packet, Stream};
use crate::dns::{Dns, Purpose, Query, Server as DnsServer};
use crate::session::{Address, Dial};

/// 怎么连到节点的服务器：本机直接连，或者经过 detour 选出的路径（一个操作选一次，见 [`Picked::via`]）。
#[derive(Clone, Copy)]
pub enum Via<'a> {
    Local,
    Detour(&'a Picked),
}

/// 节点建连要问的一台 DNS 服务器：拨号依赖图里"节点 → DNS 服务器"的一条边（build/graph.rs 查环）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsDep {
    /// DNS 服务器的 tag。
    pub server: String,
    pub lookup: Lookup,
    pub how: How,
}

/// 问 DNS 做什么。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// 解析节点服务器（或 WireGuard 对端）的域名。
    Server,
    /// 查动态 ECH 配置（HTTPS 记录）。
    Ech,
}

/// 这台 DNS 服务器是怎么定下的。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum How {
    /// 配置里写的字段（`server-resolver`、`tls.ech.resolver`……）。
    Field(&'static str),
    /// 没写字段，按分流表选的（purpose=node）：说明查的是什么、命中哪一条。
    Rule(String),
}

impl fmt::Display for DnsDep {
    /// 依赖图里这条边的名字。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.how {
            How::Field(field) => f.write_str(field),
            How::Rule(label) => f.write_str(label),
        }
    }
}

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
        /// 这台服务器是怎么来的，报 DNS 拨号依赖成环时用。
        how: How,
    },
}

impl Server {
    /// `server` 是配置里的 `host:port`，`server_resolver` 是 DNS 服务器的 tag，`node` 是节点自己的 tag。
    /// `server` 是域名又没写 `server_resolver` 时，现在就按分流表选好（purpose=node，没有入站）：
    /// 分流表加载后不变，选的结果和每次拨号时再选一样。
    pub fn new(
        server: &str,
        server_resolver: Option<&str>,
        node: &str,
        dns: &Dns,
        dialer: &Dialer,
    ) -> anyhow::Result<Self> {
        // server 是 IP 时用不到 server-resolver，但写错了（不存在、是 fake-ip）也要报出来
        let resolve = server_resolver
            .map(|tag| dns.server(tag).context("server-resolver"))
            .transpose()?;
        let parsed = Address::parse(server).with_context(|| format!("server `{server}` 不合法"))?;
        if parsed.port() == 0 {
            bail!("server `{server}` 的端口不能是 0");
        }
        let addr = match parsed {
            Address::Ip(addr) => ServerAddr::Ip(addr),
            Address::Domain(name, port) => {
                let (resolve, how) = match resolve {
                    Some(resolve) => {
                        Dns::check_name(&name).with_context(|| format!("server `{server}`"))?;
                        (resolve, How::Field("server-resolver"))
                    }
                    None => {
                        let (resolve, why) = dns
                            .pick_why(&Query {
                                domain: &name,
                                inbound: None,
                                purpose: Purpose::Node(node),
                                qtype: None,
                            })
                            .with_context(|| format!("server `{server}`"))?;
                        (resolve, How::Rule(format!("解析 {name}（{why}）")))
                    }
                };
                ServerAddr::Domain {
                    name,
                    port,
                    resolve,
                    how,
                }
            }
        };
        Ok(Server {
            addr,
            dialer: dialer.clone(),
        })
    }

    /// 连这个节点要问的 DNS 服务器（`server` 是域名时）。检查 DNS 拨号依赖成环时用。
    pub fn dns_dep(&self) -> Option<DnsDep> {
        match &self.addr {
            ServerAddr::Ip(_) => None,
            ServerAddr::Domain { resolve, how, .. } => Some(DnsDep {
                server: resolve.tag.clone(),
                lookup: Lookup::Server,
                how: how.clone(),
            }),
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

    /// 建一条到节点的连接，返回连上的地址（ECH 重试时重连它；socks 的中继地址是 0.0.0.0 时换成它的 IP）。
    /// - 本机：域名先用 `server-resolver` 解析，再 Happy Eyeballs；
    /// - 经 detour：解析出的地址依次试，第一个成功的就用。不竞速：经过 trojan 这类没有应答的协议时，
    ///   "连上"不代表通了，竞速就是在几条路上重复发同一个连接。只有下一跳明确报告连这个地址失败
    ///   （[`TargetFailed`]）才换下一个。
    /// - detour 选到的是 direct 节点：同本机。
    pub async fn connect(&self, via: Via<'_>, dns: &Dns) -> io::Result<(Stream, SocketAddr)> {
        let picked = match via {
            Via::Local => {
                let tcp = match &self.addr {
                    ServerAddr::Ip(addr) => self.dialer.tcp(*addr).await?,
                    ServerAddr::Domain {
                        name,
                        port,
                        resolve,
                        ..
                    } => {
                        let (resolved, late) = dns.lookup(resolve, name).await?;
                        self.dialer.tcp_any(&resolved.ips, late, *port).await?
                    }
                };
                let addr = tcp.peer_addr()?;
                return Ok((Box::new(tcp), addr));
            }
            // 选到的是 direct（没有再往下的 detour）：和不写 detour 一样本机 Happy Eyeballs，只是记在这条路径上
            Via::Detour(picked) if picked.via.is_none() && picked.node.is_direct() => {
                return Box::pin(self.connect(Via::Local, dns)).await;
            }
            Via::Detour(picked) => picked,
        };
        let (first, late) = match &self.addr {
            ServerAddr::Ip(addr) => (vec![*addr], None),
            ServerAddr::Domain {
                name,
                port,
                resolve,
                ..
            } => {
                let (resolved, late) = dns.lookup(resolve, name).await?;
                let port = *port;
                let first = resolved
                    .ips
                    .iter()
                    .map(|ip| SocketAddr::new(*ip, port))
                    .collect();
                (first, late.map(|late| (late, port)))
            }
        };
        let mut candidates: std::collections::VecDeque<SocketAddr> = first.into();
        // 另一种地址族的结果（Late）要一直有人轮询：DNS 推动查询的任务满了时，合并查询退回由等待者推动，没人轮询的话
        // 它占着的 `dns-inflight` 名额还不回去，下一跳解析自己时可能等不到名额。所以拨号的同时也等它，到了就排到后面
        let mut late = late.map(|(late, port)| (Box::pin(late), port));
        let mut last = None;
        loop {
            let Some(addr) = candidates.pop_front() else {
                // 先到的那种地址族都不行（或者没有），再等另一种
                match late.take() {
                    Some((late, port)) => {
                        candidates
                            .extend(late.await.into_iter().map(|ip| SocketAddr::new(ip, port)));
                        if candidates.is_empty() {
                            break;
                        }
                        continue;
                    }
                    None => break,
                }
            };
            let mut dial = connect_picked(picked, addr, dns);
            let result = loop {
                match &mut late {
                    Some((pending, port)) => tokio::select! {
                        result = &mut dial => break result,
                        ips = pending => {
                            let port = *port;
                            candidates.extend(ips.into_iter().map(|ip| SocketAddr::new(ip, port)));
                            late = None;
                        }
                    },
                    None => break dial.await,
                }
            };
            match result {
                Ok(stream) => return Ok((stream, addr)),
                Err(e) => {
                    tracing::debug!("经 {picked} 连 {addr} 失败: {e}");
                    // 只有下一跳明确说"连这个地址失败"才换下一个（见 TargetFailed）
                    let retry = target_failed(&e);
                    last = Some(e);
                    if !retry {
                        break;
                    }
                }
            }
        }
        Err(last.map_or_else(|| no_address(&self.host()), unmark))
    }

    /// 解析出要发往的地址（WireGuard 这类走 UDP 的节点用：只发往一个地址，没有 TCP 那样的竞速）。
    /// 域名用 `server-resolver`（或分流表选出的服务器）解析，取第一个地址。
    pub async fn resolve(&self, dns: &Dns) -> io::Result<SocketAddr> {
        match &self.addr {
            ServerAddr::Ip(addr) => Ok(*addr),
            ServerAddr::Domain {
                name,
                port,
                resolve,
                ..
            } => {
                let (resolved, late) = dns.lookup(resolve, name).await?;
                let ip = match resolved.ips.first() {
                    Some(ip) => *ip,
                    None => match late {
                        Some(late) => *late.await.first().ok_or_else(|| no_address(name))?,
                        None => return Err(no_address(name)),
                    },
                };
                Ok(SocketAddr::new(ip, *port))
            }
        }
    }

    /// 经同一条路径重连一个之前连上过的地址（ECH 被拒后重试用：tls.md 3.3），不重新解析、不重新选 detour。
    pub async fn redial(&self, via: Via<'_>, addr: SocketAddr, dns: &Dns) -> io::Result<Stream> {
        match via {
            Via::Local => Ok(Box::new(self.dialer.tcp(addr).await?)),
            Via::Detour(picked) => connect_picked(picked, addr, dns).await.map_err(unmark),
        }
    }

    /// 本机建一个只和 `addr` 通信的 UDP socket（socks5 的中继）。
    pub async fn udp(&self, addr: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
        self.dialer.udp(addr).await
    }
}

/// 经过选出的路径连 `addr`（下一跳的服务器）：不走路由，没有入站、没有路由时的解析结果。
/// 装箱成 `dyn Future + Send`：类型上是递归的（节点 → 下一跳 → 节点……），同 DNS 的 detour。
fn connect_picked<'a>(
    picked: &'a Picked,
    addr: SocketAddr,
    dns: &'a Dns,
) -> Pin<Box<dyn Future<Output = io::Result<Stream>> + Send + 'a>> {
    Box::pin(async move {
        let dst = Address::Ip(addr);
        let dial = Dial {
            dst: &dst,
            inbound: None,
            resolved: None,
        };
        picked.connect(dial, dns).await
    })
}

/// 经过选出的路径建一个报文通道（socks5 的中继、hysteria2 和 WireGuard 的外层经 detour）。装箱的原因同 [`connect_picked`]。
/// `to`：通道只发往一个地址时是它（socks5 的中继、hysteria2 的服务器）；`first`：建通道时第一个发往的地址
/// （trojan 写进请求头）。WireGuard 一个通道发往所有对端，`to` 是 None，每个包另带地址。
pub fn packet_picked<'a>(
    picked: &'a Picked,
    to: Option<SocketAddr>,
    first: SocketAddr,
    dns: &'a Dns,
    budget: &'a Budget,
) -> Pin<Box<dyn Future<Output = io::Result<Packet>> + Send + 'a>> {
    Box::pin(async move {
        let first = Address::Ip(first);
        picked.connect_packet(dns, to, &first, budget).await
    })
}

/// 外层 UDP（hysteria2、WireGuard）经 detour 时实际怎么发：选到的是 direct 且没有更深的 detour 时和不写 detour 一样
/// 用本机受保护的 socket（同 [`Server::connect`]），其余经下一跳的报文通道。
pub fn outer_path(via: Via<'_>) -> Option<&Picked> {
    match via {
        Via::Local => None,
        Via::Detour(picked) if picked.via.is_none() && picked.node.is_direct() => None,
        Via::Detour(picked) => Some(picked),
    }
}

/// 下一跳明确报告"连这个目标失败"（socks 的 CONNECT 回复码、WireGuard 隧道里连目标被拒或超时）。
/// 只有带这个标记的错误才让 [`Server::connect`] 换下一个地址：下一跳自己连不上、认证失败、证书错误、
/// 中途断开，换地址也一样，还会把凭据多发几遍。每一层 [`Server::connect`] 返回前去掉标记：
/// A 经 B 时，B 连不上自己的服务器是 A 的路径问题，不是 A 的某个地址的问题。
#[derive(Debug)]
struct TargetFailed(String);

impl std::fmt::Display for TargetFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TargetFailed {}

/// 一个"下一跳连这个目标失败"的错误，见 [`TargetFailed`]。
pub fn target_error(kind: io::ErrorKind, msg: impl Into<String>) -> io::Error {
    io::Error::new(kind, TargetFailed(msg.into()))
}

/// 是连目标那类错误（拒绝、不可达、超时）的话，标记成"下一跳连这个目标失败"。
pub fn mark_target(e: io::Error) -> io::Error {
    match e.kind() {
        io::ErrorKind::ConnectionRefused
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::TimedOut => target_error(e.kind(), e.to_string()),
        _ => e,
    }
}

pub(super) fn target_failed(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<TargetFailed>())
}

/// 去掉 [`TargetFailed`] 标记，种类和文字不变。
fn unmark(e: io::Error) -> io::Error {
    if target_failed(&e) {
        io::Error::new(e.kind(), e.to_string())
    } else {
        e
    }
}

fn no_address(name: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("{name} 没有地址"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker() {
        let e = target_error(io::ErrorKind::ConnectionRefused, "x");
        assert!(target_failed(&e));
        // 去掉标记后种类、文字不变：上一层不会把它当成自己目标的失败
        let plain = unmark(e);
        assert!(!target_failed(&plain));
        assert_eq!(plain.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(plain.to_string(), "x");
        // 种类对的普通错误（比如连下一跳本身被拒）不算
        assert!(!target_failed(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
        assert!(target_failed(&mark_target(io::ErrorKind::TimedOut.into())));
        assert!(!target_failed(&mark_target(
            io::ErrorKind::PermissionDenied.into()
        )));
    }
}
