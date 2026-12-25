//! 对端主动访问（docs/design/endpoint.md 第 6 节，B2）：对端新建、发给端点自己内层地址的 flow，
//! 过了 `accept` 准入后以端点的 tag 当入站进入路由（`inbound: <端点>` 的规则、`override` 都照常用）。
//!
//! - 准入在路由之前判断，出站模式不能扩大它；不在准入里的直接丢（TCP 不回 RST，和没开放一样）。
//! - TCP：每个新的 SYN 在目标端口上开一个监听的 socket（wireguard/stack.rs）再交给它；连上后按实际的对端地址
//!   再查一次准入，然后路由、转发。握手名额在握手结束（连上或者失败）时就还，不等转发完。
//! - UDP：一个以端点 tag 为入站的 UDP 会话，回包（发送方换回端点的地址）构造好发回隧道。
//! - ping 本端地址：本地回答（端点就是这个地址的主机）。
//! - 这一版只接受发给端点自己地址的 flow：拿端点当出口（转发到别的地址）要另外设计。
//! - 端点要一开始就运行（不等出站用到）：换网后运行被丢掉，这里隔一会儿重新准备。

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use etherparse::{Icmpv4Type, Icmpv6Type, NetSlice, PacketBuilder, SlicedPacket, TransportSlice};
use tokio::sync::mpsc;

use crate::config::AcceptConfig;
use crate::outbound::WireGuard;
use crate::outbound::wireguard::stack::Stack;
use crate::session::{Address, Metadata, Network};
use crate::tunnel::{ReplyKind, Tunnel, needs_reset};

/// 对端主动新建的包最多排多少个。
const QUEUE: usize = 256;
/// 端点没在运行时多久重新准备一次。
const RETRY: Duration = Duration::from_secs(5);
/// 同时在握手的对端主动连接最多几条（每条一个监听的 socket，两份缓冲），满了丢 SYN。
const MAX_HANDSHAKES: usize = 64;
/// 握手最多等多久。
const HANDSHAKE: Duration = Duration::from_secs(10);

/// 端点 `wg` 的主动访问，`tunnel` 是它所在的配置：一直运行到停止，或者重载换掉了这份配置。
/// 连接的任务归这里（停止时跟着取消），各占一个 `tcp-connections` 名额。
pub async fn serve(wg: Arc<WireGuard>, tunnel: Arc<Tunnel>) {
    let (tx, mut rx) = mpsc::channel(QUEUE);
    wg.set_inbound(tx);
    let tag: Arc<str> = wg.tag().into();
    // 会话只用这一份配置：准入是按它判的，放行的包不能走进新配置的规则
    let mut session = tunnel.udp_session(tag.clone());
    let (done_tx, mut done_rx) = mpsc::unbounded_channel();
    let mut state = State {
        handshakes: Default::default(),
        tasks: Default::default(),
        stack: Weak::new(),
        epoch: 0,
        done: done_tx,
    };
    let mut retry = tokio::time::interval(RETRY);
    loop {
        tokio::select! {
            _ = retry.tick() => {
                if !wg.is_running()
                    && let Err(e) = wg.prepare(tunnel.dns()).await
                {
                    // 比如 listen-port 被占了：对端连不进来，要让人看到
                    tracing::warn!("WireGuard {tag} 准备失败（{}s 后重试）: {e}", RETRY.as_secs());
                }
            }
            Some(packet) = rx.recv() => {
                handle(&wg, &tunnel, &tag, &mut session, &mut state, packet);
            }
            Some((epoch, key)) = done_rx.recv() => {
                // 换栈前的握手结束了：表已经清过，不能删掉新栈里同一个 key 的握手
                if epoch == state.epoch {
                    state.handshakes.remove(&key);
                }
            }
            Some(_) = state.tasks.join_next() => {}
            reply = session.recv() => {
                if reply.kind != ReplyKind::Data {
                    continue;
                }
                // 发回隧道的包，源地址只能是端点自己的（EIF 时可能是外面的地址：不能借隧道冒充别的地址发包）
                let Address::Ip(from) = reply.from else { continue };
                if Some(from.ip()) != wg.local_for(reply.client.ip()) {
                    continue;
                }
                if let Some(packet) = udp(from, reply.client, reply.data())
                    && packet.len() <= wg.mtu()
                {
                    let _ = wg.send_ip(&packet);
                }
            }
        }
    }
}

/// 接受任务的状态。
struct State {
    /// 在握手的连接（对端地址，本端端口）：它重传的 SYN 直接交给协议栈，不再开监听的 socket。
    handshakes: std::collections::HashSet<Key>,
    /// 连接的任务（握手、路由、转发）。
    tasks: tokio::task::JoinSet<()>,
    /// 上一次用的协议栈：换网后是新的，握手表作废。只拿弱引用、只用来比是不是同一个：
    /// 拿着它的话，换网后旧栈（连同它的缓冲）要等对端下一个 TCP 包来了才放。
    stack: Weak<Stack>,
    /// 换了几次栈：握手结束的通知带着它，旧栈的通知不动新表。
    epoch: u64,
    /// 握手结束（连上、失败、任务被取消或者 panic）的通知。
    done: mpsc::UnboundedSender<(u64, Key)>,
}

/// 握手的 key：（对端地址，本端端口）。
type Key = (SocketAddr, u16);

/// 握手结束时（不管怎么结束）通知接受任务还名额。
struct Handshake {
    epoch: u64,
    key: Key,
    done: mpsc::UnboundedSender<(u64, Key)>,
}

impl Drop for Handshake {
    fn drop(&mut self) {
        let _ = self.done.send((self.epoch, self.key));
    }
}

/// 一个对端主动发来、发给本端的包。
fn handle(
    wg: &Arc<WireGuard>,
    tunnel: &Arc<Tunnel>,
    tag: &Arc<str>,
    session: &mut crate::tunnel::UdpSession,
    state: &mut State,
    packet: Vec<u8>,
) {
    let Ok(sliced) = SlicedPacket::from_ip(&packet) else {
        return;
    };
    let (src, dst) = match &sliced.net {
        Some(NetSlice::Ipv4(ip)) => (
            IpAddr::V4(ip.header().source_addr()),
            IpAddr::V4(ip.header().destination_addr()),
        ),
        Some(NetSlice::Ipv6(ip)) => (
            IpAddr::V6(ip.header().source_addr()),
            IpAddr::V6(ip.header().destination_addr()),
        ),
        _ => return,
    };
    let rules = wg.accept_rules();
    match &sliced.transport {
        Some(TransportSlice::Udp(udp)) => {
            if !allowed(rules, Network::Udp, src, udp.destination_port()) {
                return;
            }
            session.submit(
                SocketAddr::new(src, udp.source_port()),
                Address::from_ip(dst, udp.destination_port()),
                udp.payload(),
            );
        }
        Some(TransportSlice::Icmpv4(icmp)) => {
            if let Icmpv4Type::EchoRequest(echo) = icmp.icmp_type()
                && allowed(rules, Network::Icmp, src, 0)
                && let (IpAddr::V4(src), IpAddr::V4(dst)) = (src, dst)
            {
                let mut reply = Vec::new();
                if PacketBuilder::ipv4(dst.octets(), src.octets(), 64)
                    .icmpv4(Icmpv4Type::EchoReply(echo))
                    .write(&mut reply, icmp.payload())
                    .is_ok()
                {
                    let _ = wg.send_ip(&reply);
                }
            }
        }
        Some(TransportSlice::Icmpv6(icmp)) => {
            if let Icmpv6Type::EchoRequest(echo) = icmp.icmp_type()
                && allowed(rules, Network::Icmp, src, 0)
                && let (IpAddr::V6(src), IpAddr::V6(dst)) = (src, dst)
            {
                let mut reply = Vec::new();
                if PacketBuilder::ipv6(dst.octets(), src.octets(), 64)
                    .icmpv6(Icmpv6Type::EchoReply(echo))
                    .write(&mut reply, icmp.payload())
                    .is_ok()
                {
                    let _ = wg.send_ip(&reply);
                }
            }
        }
        Some(TransportSlice::Tcp(tcp)) => {
            let port = tcp.destination_port();
            if !allowed(rules, Network::Tcp, src, port) {
                return;
            }
            let Ok(stack) = wg.stack() else { return };
            // 弱引用留着那块分配：旧栈释放了，新栈也不会分到同一个地址
            if !std::ptr::eq(state.stack.as_ptr(), Arc::as_ptr(&stack)) {
                state.handshakes.clear();
                state.stack = Arc::downgrade(&stack);
                state.epoch += 1;
            }
            let key = (SocketAddr::new(src, tcp.source_port()), port);
            // 握手中重传的 SYN：协议栈里已经有它的 socket
            if state.handshakes.contains(&key) {
                stack.deliver(packet);
                return;
            }
            if state.handshakes.len() >= MAX_HANDSHAKES {
                return;
            }
            // 名额满了 tcp_permit 自己记一次拒绝
            let Some(permit) = tunnel.shared().tcp_permit() else {
                return;
            };
            let listener = match stack.listen(wg, dst, port) {
                Ok(listener) => listener,
                Err(e) => {
                    tracing::debug!("{e}");
                    return;
                }
            };
            state.handshakes.insert(key);
            let handshake = Handshake {
                epoch: state.epoch,
                key,
                done: state.done.clone(),
            };
            let (serving, tag, task_stack) = (tunnel.clone(), tag.clone(), stack.clone());
            let wg = wg.clone();
            let task = async move {
                let _permit = permit;
                let accepted = tokio::time::timeout(HANDSHAKE, task_stack.accepted(listener)).await;
                drop(handshake);
                let result: std::io::Result<()> = async {
                    let (mut stream, remote) = accepted.map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "握手没完成")
                    })??;
                    // 监听的 socket 接的是协议栈里第一个到的 SYN：按实际的对端再查一次准入
                    if !allowed(wg.accept_rules(), Network::Tcp, remote.ip(), port) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("{remote} 不在准入里"),
                        ));
                    }
                    let mut meta =
                        Metadata::new(tag, Network::Tcp, remote, Address::from_ip(dst, port));
                    let connected = serving.connect(&mut meta).await?;
                    let served = serving.serve(&mut meta, connected, &mut stream).await;
                    // 和系统 TCP 的入站一样，serve 要客户端看到 RST 的（嗅探后才被拒绝、对端还在等数据时
                    // 转发被切断）发 RST
                    if served.as_ref().is_err_and(needs_reset) {
                        super::sent(|| Some(stream.unsent())).await;
                        stream.reset();
                    }
                    served
                }
                .await;
                if let Err(e) = result {
                    tracing::debug!("WireGuard 对端主动的连接结束: {e}");
                }
            };
            // 登记：停止时要等它们真正结束
            state.tasks.spawn(tunnel.shared().track(task));
            stack.deliver(packet);
        }
        _ => {}
    }
}

/// 准入：有一条规则允许这个（网络，源地址，目标端口）。没有规则就都不允许。
fn allowed(rules: &[AcceptConfig], network: Network, src: IpAddr, port: u16) -> bool {
    rules.iter().any(|rule| {
        (rule.network.is_empty() || rule.network.contains(&network))
            && (rule.port.is_empty() || (network != Network::Icmp && rule.port.contains(&port)))
            && (rule.source.is_empty() || rule.source.iter().any(|net| net.contains(&src)))
    })
}

/// 回给对端的内层 UDP 包。
fn udp(from: SocketAddr, to: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let builder = match (from.ip(), to.ip()) {
        (IpAddr::V4(f), IpAddr::V4(t)) => PacketBuilder::ipv4(f.octets(), t.octets(), 64),
        (IpAddr::V6(f), IpAddr::V6(t)) => PacketBuilder::ipv6(f.octets(), t.octets(), 64),
        _ => return None,
    }
    .udp(from.port(), to.port());
    let mut packet = Vec::with_capacity(builder.size(payload.len()));
    builder.write(&mut packet, payload).ok()?;
    Some(packet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_rules() {
        let rules = vec![
            AcceptConfig {
                network: vec![Network::Tcp],
                port: vec![8443],
                source: vec!["10.77.0.0/24".parse().unwrap()],
            },
            AcceptConfig {
                network: vec![Network::Icmp],
                ..Default::default()
            },
        ];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(allowed(&rules, Network::Tcp, ip("10.77.0.9"), 8443));
        assert!(
            !allowed(&rules, Network::Tcp, ip("10.77.0.9"), 22),
            "端口不对"
        );
        assert!(
            !allowed(&rules, Network::Tcp, ip("10.99.0.9"), 8443),
            "源地址不对"
        );
        assert!(
            !allowed(&rules, Network::Udp, ip("10.77.0.9"), 8443),
            "网络不对"
        );
        assert!(allowed(&rules, Network::Icmp, ip("10.99.0.9"), 0));
        assert!(
            !allowed(&[], Network::Icmp, ip("10.77.0.9"), 0),
            "没有规则都不允许"
        );
    }
}
