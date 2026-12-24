//! direct 入站：在一个端口上同时收 TCP 和 UDP，不做任何握手，
//! 原样交给 Tunnel。目标就是客户端连的地址本身（监听地址），所以要靠路由规则决定拿它做什么。
//! 最常见的用法是当 DNS 服务器：
//!
//! ```yaml
//! inbounds:
//!   - { tag: dns-in, type: direct, listen: 0.0.0.0:53 }
//! route:
//!   rules:
//!     - match: { inbound: dns-in }
//!       action: { type: hijack-dns }
//! ```
//!
//! 没有规则接住、最后交给直连时，目标就是它自己：direct 出站不连这样的地址（见 `Dialer::own_listener`），
//! 连接失败，不会连回这个端口形成环路。一条路由规则都没有、final 又是直连的配置检查时就报错。

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::ACCEPT_ERROR_DELAY;
use crate::dial;
use crate::session::{Address, Metadata, Network};
use crate::tunnel::{Reply, ReplyKind, Tunnel};
use crate::udp_stats::UdpCounters;

pub struct Listener {
    tcp: TcpListener,
    udp: UdpSocket,
}

/// 同一个地址上监听 TCP 和 UDP。端口写 0 时，UDP 用系统给 TCP 分配的那个端口。
pub async fn bind(tag: &str, listen: SocketAddr) -> anyhow::Result<Listener> {
    let tcp = super::bind_tcp(tag, listen).await?;
    let listen = tcp.local_addr()?;
    let udp = UdpSocket::bind(listen)
        .await
        .with_context(|| format!("入站 {tag} 监听 UDP {listen} 失败"))?;
    dial::configure_udp(&udp);
    tracing::info!("入站 {tag} 监听 {listen}（TCP 和 UDP）");
    Ok(Listener { tcp, udp })
}

pub async fn serve(tag: Arc<str>, listener: Listener, tunnel: Arc<Tunnel>) -> anyhow::Result<()> {
    let tcp = super::serve_tcp(&tag, listener.tcp, tunnel.shared(), |stream, peer| {
        handle(stream, peer, tag.clone(), tunnel.clone())
    });
    let udp = serve_udp(&tag, listener.udp, &tunnel);
    tokio::try_join!(tcp, udp).map(|_| ())
}

async fn handle(
    mut stream: TcpStream,
    peer: SocketAddr,
    tag: Arc<str>,
    tunnel: Arc<Tunnel>,
) -> anyhow::Result<()> {
    // 监听 0.0.0.0 时，local_addr 是客户端实际连的那个 IP
    let local = stream.local_addr()?;
    let dst = Address::from_ip(local.ip(), local.port());
    let meta = Metadata::new(tag, Network::Tcp, peer, dst);
    super::relay_tcp(&tunnel, meta, &mut stream).await
}

/// 所有客户端共用一个 [`UdpSession`](crate::tunnel)，每个来源一个映射。
/// 回包一律从监听的 socket 发出：客户端只认得这个地址。
///
/// 监听 0.0.0.0 时，UDP 拿不到客户端实际发往哪个 IP（要 IP_PKTINFO，暂时没做），目标就是
/// 0.0.0.0:端口，回包也从系统选的地址发出。只靠路由规则按入站劫持 DNS 时这不影响什么；
/// 要按目标 IP 分流，或者机器有多个地址、客户端认源地址时，监听具体的 IP。
async fn serve_udp(tag: &Arc<str>, socket: UdpSocket, tunnel: &Arc<Tunnel>) -> anyhow::Result<()> {
    let local = socket.local_addr()?;
    let dst = Address::from_ip(local.ip(), local.port());
    let mut session = tunnel.udp_session(tag.clone());
    let counters = tunnel.shared().udp_counters();
    loop {
        // 两个方向各处理一批，原因同 socks 入站
        let mut readable = false;
        tokio::select! {
            reply = session.recv() => send_reply(&socket, reply, counters),
            ready = socket.readable() => {
                if let Err(e) = ready {
                    tracing::warn!("入站 {tag} 收 UDP 包失败: {e}");
                    tokio::time::sleep(ACCEPT_ERROR_DELAY).await;
                    continue;
                }
                readable = true;
            }
        }
        session.drain_replies(dial::READ_BATCH, |reply| {
            send_reply(&socket, reply, counters)
        });
        if !readable && !dial::recv_ready(&socket) {
            continue;
        }
        let received = dial::drain_udp(&socket, dial::READ_BATCH, |data, source| {
            counters.direct_received.inc();
            session.submit(source, dst.clone(), data);
        });
        match received {
            // 收满一批可能还有：让出一次，socket 一直可读时也不霸占这个线程
            Ok(n) if n == dial::READ_BATCH => tokio::task::yield_now().await,
            Ok(_) => {}
            // 和接受 TCP 连接出错一样，不让整个入站退出
            Err(e) => {
                tracing::warn!("入站 {tag} 收 UDP 包失败: {e}");
                tokio::time::sleep(ACCEPT_ERROR_DELAY).await;
            }
        }
    }
}

/// 发回一个回包。普通 socket 上没法回 ICMP（也不会收到：这里交的包不带原包包头）。
fn send_reply(socket: &UdpSocket, reply: Reply, counters: &UdpCounters) {
    if reply.kind != ReplyKind::Data {
        return;
    }
    super::send_udp_reply(socket, reply.client, reply.data(), counters);
}
