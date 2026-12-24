use tokio::sync::Semaphore;

use super::super::tests::tunnel;
use super::*;
use std::ops::Range;

use crate::dial::PacketFuture;

fn addr() -> SocketAddr {
    "127.0.0.1:1".parse().unwrap()
}

fn mapping(tunnel: &Arc<Tunnel>) -> (Mapping, mpsc::Receiver<Reply>) {
    let (tx, rx) = mpsc::channel(1);
    let mapping = Mapping::new(tunnel.clone(), "in".into(), addr(), Replies::new(tx));
    (mapping, rx)
}

fn dst(port: u16) -> Address {
    Address::Ip(SocketAddr::from(([192, 0, 2, 1], port)))
}

/// 删掉建立中的通道（比如独占它的 flow 被关闭）时，建立的任务跟着停掉，名额这时才还回来，
/// 不会在名额还回去之后接着拨号。
#[tokio::test]
async fn dropping_connecting_channel_stops_dial() {
    let permits = Arc::new(Semaphore::new(1));
    let permit = permits.clone().try_acquire_owned().unwrap();
    let dial = tokio::spawn(async move {
        let _permit = permit;
        std::future::pending::<()>().await
    });
    let channel = Channel {
        generation: 0,
        path: vec!["direct".into()],
        dedicated: None,
        last_tx: Instant::now(),
        state: ChannelState::Connecting {
            _dial: Task(dial.abort_handle()),
        },
    };
    assert_eq!(permits.available_permits(), 0);
    drop(channel);
    let _returned = tokio::time::timeout(std::time::Duration::from_secs(1), permits.acquire())
        .await
        .expect("拨号任务停掉了，名额还回来")
        .unwrap();
}

#[test]
fn switch_family_rotates() {
    let a = |s: &str| Address::Ip(s.parse().unwrap());
    let mut targets = vec![a("1.1.1.1:53"), a("1.0.0.1:53"), a("[::1]:53")];
    switch_family(&mut targets);
    assert_eq!(targets[0], a("[::1]:53"));
    switch_family(&mut targets);
    assert_eq!(targets[0], a("1.1.1.1:53"), "能换回来");
    let mut single = vec![Address::Domain("example.com".into(), 53)];
    switch_family(&mut single);
    assert_eq!(single.len(), 1);
}

#[test]
fn wrong_family_errors() {
    // 用真实的系统调用拿错误码，不抄常数：IPv4 socket 发往 IPv6 地址
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let e = socket.send_to(b"x", "[::1]:9").unwrap_err();
    assert!(wrong_family(&e), "{e:?}");
    assert!(wrong_family(&io::ErrorKind::NetworkDown.into()));
    assert!(wrong_family(&io::ErrorKind::NetworkUnreachable.into()));
    assert!(!wrong_family(&io::ErrorKind::WouldBlock.into()));
    assert!(!wrong_family(&io::ErrorKind::InvalidInput.into()));
}

/// 没有通道、手上也没有事的映射很快结束，其余按配置的 udp-timeout。
#[tokio::test]
async fn idle_timeout() {
    let tunnel = tunnel("limits: { udp-timeout: 3m }");
    let (mut mapping, _) = mapping(&tunnel);
    assert_eq!(mapping.idle_timeout(), NO_CHANNEL_IDLE_TIMEOUT);

    let configured = Duration::from_secs(3 * 60);
    mapping.dns_queries = 1;
    assert_eq!(mapping.idle_timeout(), configured, "还在回答 DNS");
    mapping.dns_queries = 0;
    mapping.routing = 1;
    assert_eq!(mapping.idle_timeout(), configured, "还在路由");
    mapping.routing = 0;
    // 同一个下标上先后两个通道：旧的删掉了，新的还在建立
    let old = connecting(&mut mapping);
    mapping.channels.remove(old);
    assert_eq!(mapping.idle_timeout(), NO_CHANNEL_IDLE_TIMEOUT);
    let channel = connecting(&mut mapping);
    assert_eq!(channel.index, old.index, "下标留给了新的通道");
    assert_eq!(mapping.idle_timeout(), configured, "有通道");

    // 旧通道迟到的事件不动新的通道
    let closed = |channel| Event::Closed {
        channel,
        error: io::Error::other("通道坏了"),
    };
    mapping.handle(closed(old));
    assert!(
        mapping.channels.get(channel).is_some(),
        "旧通道的关闭事件不算"
    );
    mapping.handle(Event::Connected {
        channel: old,
        result: Err(io::Error::other("旧的通道建不起来")),
        permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    });
    assert!(
        mapping.channels.get(channel).is_some(),
        "旧通道的建立结果不算"
    );
    mapping.handle(closed(channel));
    assert!(
        mapping.channels.get(channel).is_none(),
        "这个通道的关闭事件算"
    );
    assert_eq!(mapping.idle_timeout(), NO_CHANNEL_IDLE_TIMEOUT);
}

/// 放进一个还在建立的共用通道（经过 direct），返回它的编号。
fn connecting(mapping: &mut Mapping) -> ChannelId {
    connecting_via(mapping, "direct")
}

/// 放进一个还在建立的、经过节点 `node` 的共用通道，返回它的编号。
fn connecting_via(mapping: &mut Mapping, node: &str) -> ChannelId {
    let id = mapping.channels.next_id();
    let channel = Channel {
        generation: id.generation,
        path: vec![node.into()],
        dedicated: None,
        last_tx: Instant::now(),
        state: ChannelState::Connecting {
            _dial: Task(tokio::spawn(std::future::pending::<()>()).abort_handle()),
        },
    };
    mapping.channels.insert(id, channel);
    id
}
/// 什么都不做的报文通道。
struct Nop;

impl PacketSend for Nop {
    fn send_to(&mut self, _: Held, _: &Address) -> io::Result<()> {
        Ok(())
    }
}

impl PacketRecv for Nop {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(std::future::pending())
    }

    fn try_recv(&mut self, _: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

/// 旧一代的通道迟到地建好了：不能拿走新一代的名额、变成 Ready；同一代的才算。
#[tokio::test]
async fn stale_connected() {
    let tunnel = tunnel("");
    let (mut mapping, _) = mapping(&tunnel);
    // 同一个下标上，旧的通道删掉了，新的还在建立
    let old = connecting(&mut mapping);
    mapping.channels.remove(old);
    let channel = connecting(&mut mapping);
    // 每个通道的名额在自己的建立结果里
    let permits = Arc::new(Semaphore::new(2));
    let connected = |channel| Event::Connected {
        channel,
        result: Ok((
            Box::new(Nop) as Box<dyn PacketSend>,
            Box::new(Nop) as Box<dyn PacketRecv>,
        )),
        permit: permits.clone().try_acquire_owned().unwrap(),
    };
    mapping.handle(connected(old));
    assert!(matches!(
        mapping.channels.get(channel),
        Some(Channel {
            state: ChannelState::Connecting { .. },
            ..
        })
    ));
    assert_eq!(
        permits.available_permits(),
        2,
        "旧通道的结果连同名额一起丢掉"
    );
    mapping.handle(connected(channel));
    assert!(matches!(
        mapping.channels.get(channel),
        Some(Channel {
            state: ChannelState::Ready { .. },
            ..
        })
    ));
    assert_eq!(permits.available_permits(), 1, "名额交给了建好的通道");
    // 删掉通道时名额还回来
    mapping.channels.remove(channel);
    assert_eq!(permits.available_permits(), 2);
}

/// 数发出了几个包的报文通道。
struct Counting(Arc<std::sync::atomic::AtomicUsize>);

impl PacketSend for Counting {
    fn send_to(&mut self, _: Held, _: &Address) -> io::Result<()> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// 通道建好时 flow 已经被请求关闭（关闭的处理还排在后面）：攒着的包不发出去。
#[tokio::test]
async fn closed_flow_not_flushed() {
    let tunnel = tunnel("");
    let (mut mapping, _) = mapping(&tunnel);
    let dst = send(&mut mapping, 9);
    // 假装路由完了、在等通道
    let channel = connecting(&mut mapping);
    let flow = mapping.flows.get_mut(&dst).unwrap();
    flow.state = FlowState::Forward {
        channel,
        targets: vec![dst.clone()],
    };
    tunnel.shared.connections().close_all();

    let sent = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    mapping.handle(Event::Connected {
        channel,
        result: Ok((
            Box::new(Counting(sent.clone())) as Box<dyn PacketSend>,
            Box::new(Nop) as Box<dyn PacketRecv>,
        )),
        permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    });
    assert_eq!(sent.load(std::sync::atomic::Ordering::Relaxed), 0);
    mapping.close_requested();
    assert!(mapping.flows.is_empty());
}

fn send(mapping: &mut Mapping, port: u16) -> Address {
    let dst = dst(port);
    let data = Held::new(&mapping.tunnel.shared.udp_buffer, b"x").unwrap();
    mapping.send_batch((dst.clone(), data), &mut || None);
    dst
}

/// 重建同一目标后旧判决才到，随后宿主也关闭新 flow。两次判决都要还名额，都不能记拒绝。
#[tokio::test]
async fn stale_and_cancelled_routes() {
    let tunnel = tunnel("");
    let (mut mapping, _) = mapping(&tunnel);
    let dst = send(&mut mapping, 9);
    let rejected = |id| Event::Routed {
        id,
        dst: dst.clone(),
        result: Ok(Route::Reject {
            method: RejectMethod::Default,
            lease: None,
        }),
    };
    let old = mapping.flows[&dst].id;
    tunnel.shared.connections().close_all();
    mapping.close_requested();
    send(&mut mapping, 9);
    let current = mapping.flows[&dst].id;

    mapping.handle(rejected(old));
    assert_eq!(mapping.routing(), 1);
    assert_eq!(mapping.flows[&dst].id, current);
    assert_eq!(mapping.flows[&dst].pending.len(), 1);

    tunnel.shared.connections().close_all();
    mapping.handle(rejected(current));
    assert_eq!(mapping.routing(), 0);
    assert!(mapping.flows.is_empty() && mapping.rejected.is_empty());
    let stats = tunnel.stats();
    assert_eq!((stats.route_rejects, stats.udp_route_denied), (0, 0));
    assert_eq!((stats.udp_flows, stats.udp_buffer), (0, 0));
}

#[tokio::test]
async fn reject_quotes_first_eligible_packet_once() {
    let tunnel = tunnel("");
    let (mut mapping, mut replies) = mapping(&tunnel);
    mapping.source = "172.19.0.1:5000".parse().unwrap();
    let dst = send(&mut mapping, 9); // 第一个包没有原包头
    for n in [2, 3] {
        let data = tunnel
            .shared
            .udp_buffer
            .hold_quoted(&[0x45; 28], &[n])
            .unwrap();
        mapping.send_batch((dst.clone(), data), &mut || None);
    }
    mapping.handle(Event::Routed {
        id: mapping.flows[&dst].id,
        dst,
        result: Ok(Route::Reject {
            method: RejectMethod::Default,
            lease: None,
        }),
    });
    assert_eq!(replies.try_recv().unwrap().data(), &[2]);
    assert!(replies.is_empty());
    let stats = tunnel.stats();
    assert_eq!((stats.route_rejects, stats.udp_route_denied), (1, 3));
    assert_eq!(
        (
            stats.udp_flows,
            stats.udp_buffer,
            stats.udp_reply_queue_rejects
        ),
        (0, 0, 0)
    );
}

#[tokio::test]
async fn routing_full_and_setup_failure() {
    let tunnel = tunnel("");
    let (mut mapping, _rx) = mapping(&tunnel);
    for port in 1..=MAX_ROUTING {
        send(&mut mapping, port as u16);
    }
    send(&mut mapping, 9000);
    assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 1);
    // 已有的 flow 还能攒包。路由失败按丢包数记。
    let dst = send(&mut mapping, 1);
    mapping.handle(Event::Routed {
        id: mapping.flows[&dst].id,
        dst,
        result: Err(io::ErrorKind::TimedOut.into()),
    });
    assert_eq!(tunnel.stats().udp_setup_drops, 2);
    assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 1);

    // DNS 并发也在单个映射内限额，攒着的两个查询都交不出去。
    mapping.dns_queries = DNS_CONCURRENCY;
    let dst = send(&mut mapping, 2);
    mapping.handle(Event::Routed {
        id: mapping.flows[&dst].id,
        dst,
        result: Ok(Route::Dns),
    });
    assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 3);
    assert_eq!(tunnel.stats().udp_setup_drops, 2);
}

#[tokio::test]
async fn mapping_flow_and_dedicated_limits() {
    let tunnel = tunnel("");
    let (mut mapping, _rx) = mapping(&tunnel);
    // 前 MAX_DEDICATED 个 flow 各占一个通道。下一个申请独占失败，后面的还能共用。
    connecting(&mut mapping);
    for port in 1..=MAX_FLOWS + 1 {
        let dst = send(&mut mapping, port as u16);
        let mut routed = mapping.tasks.join_next().await.unwrap().unwrap();
        if port == MAX_DEDICATED + 1 {
            let Event::Routed {
                result: Ok(Route::Forward { overridden, .. }),
                ..
            } = &mut routed
            else {
                panic!("应该直连");
            };
            *overridden = true;
        }
        mapping.handle(routed);
        if port <= MAX_DEDICATED {
            let id = connecting(&mut mapping);
            mapping.channels.get_mut(id).unwrap().dedicated = Some(dst.clone());
            let FlowState::Forward { channel, .. } =
                &mut mapping.flows.get_mut(&dst).unwrap().state
            else {
                panic!("应该在等通道");
            };
            *channel = id;
        }
    }
    assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 1);
    assert_eq!(mapping.flows.len(), MAX_FLOWS);
    send(&mut mapping, 9001);
    assert_eq!(tunnel.stats().udp_mapping_limit_rejects, 2);
    assert_eq!(tunnel.stats().udp_flow_rejects, 0);
}

#[tokio::test]
async fn invalid_response_is_discarded_once() {
    struct Invalid(bool);
    impl PacketRecv for Invalid {
        fn ready(&mut self) -> PacketFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }
        fn try_recv(&mut self, _: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
            if std::mem::take(&mut self.0) {
                Ok(None)
            } else {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
    }
    let tunnel = tunnel("");
    let (tx, _rx) = mpsc::channel(1);
    let channel = ChannelId {
        index: 0,
        generation: 0,
    };
    read(
        channel,
        None,
        None,
        Box::new(Invalid(true)),
        addr(),
        tunnel.clone(),
        tx,
    )
    .await;
    assert_eq!(tunnel.stats().udp_channel_discarded, 1);
    assert_eq!(tunnel.stats().udp_channel_received, 0);
}

#[tokio::test]
async fn pending_full_and_send_failure() {
    struct Blocked;
    impl PacketSend for Blocked {
        fn send_to(&mut self, _: Held, _: &Address) -> io::Result<()> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    let tunnel = tunnel("");
    let (mut mapping, _rx) = mapping(&tunnel);
    let dst = Address::Ip(addr());
    let packet = || {
        (
            dst.clone(),
            Held::new(&tunnel.shared.udp_buffer, b"x").unwrap(),
        )
    };
    for _ in 0..=PENDING {
        mapping.send_batch(packet(), &mut || None);
    }
    assert_eq!(tunnel.stats().udp_pending_rejects, 1);
    let channel = connecting(&mut mapping);
    let flow = mapping.flows.get_mut(&dst).unwrap();
    flow.state = FlowState::Forward {
        channel,
        targets: vec![dst.clone()],
    };
    mapping.send_batch(packet(), &mut || None);
    assert_eq!(tunnel.stats().udp_pending_rejects, 2);
    mapping.handle(Event::Connected {
        channel,
        result: Ok((Box::new(Blocked), Box::new(Nop))),
        permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    });
    assert_eq!(tunnel.stats().udp_channel_send_failures, PENDING as u64);
    mapping.send_batch(packet(), &mut || None);
    let stats = tunnel.stats();
    assert_eq!(stats.udp_channel_send_failures, PENDING as u64 + 1);
    assert_eq!(
        (stats.udp_channel_sent, stats.upload, stats.udp_buffer),
        (0, 0, 0)
    );
}

/// 记下发出的每个包的报文通道。
struct Recording(Arc<std::sync::Mutex<Vec<Vec<u8>>>>);

impl PacketSend for Recording {
    fn send_to(&mut self, packet: Held, _: &Address) -> io::Result<()> {
        self.0.lock().unwrap().push(packet.data().to_vec());
        Ok(())
    }
}

/// 一批包按顺序处理：发往同一个目标的连续几个一起发、一起记账，中间夹着的新目标照样建 flow。
#[tokio::test]
async fn batch_keeps_order_and_counts_once() {
    let tunnel = tunnel("");
    let (mut mapping, _) = mapping(&tunnel);
    let held = |data: &[u8]| Held::new(&tunnel.shared.udp_buffer, data).unwrap();
    // 假装 dst(1) 的 flow 已经路由完、通道建好了
    mapping.send_batch((dst(1), held(b"0")), &mut || None);
    let channel = connecting(&mut mapping);
    let flow = mapping.flows.get_mut(&dst(1)).unwrap();
    flow.pending.clear();
    flow.state = FlowState::Forward {
        channel,
        targets: vec![dst(1)],
    };
    let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
    mapping.handle(Event::Connected {
        channel,
        result: Ok((
            Box::new(Recording(sent.clone())) as Box<dyn PacketSend>,
            Box::new(Nop) as Box<dyn PacketRecv>,
        )),
        permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    });

    let mut rest = vec![
        (dst(1), held(b"22")),
        (dst(2), held(b"x")),
        (dst(1), held(b"4444")),
    ]
    .into_iter();
    mapping.send_batch((dst(1), held(b"1")), &mut || rest.next());
    assert_eq!(*sent.lock().unwrap(), [&b"1"[..], b"22", b"4444"]);
    assert!(
        mapping.flows.contains_key(&dst(2)),
        "夹在中间的新目标建了 flow"
    );
    let page = tunnel.shared.connections().read(0, 10, true);
    let flow = page
        .connections
        .iter()
        .find(|c| c.destination.ends_with(":1"));
    assert_eq!(flow.unwrap().upload, 7, "交出去的都记进 flow 的上行");
    assert_eq!(tunnel.stats().upload, 7);
    assert_eq!(tunnel.stats().udp_channel_sent, 3);
}

/// 换了节点后，旧节点的共用通道没有 flow 用、udp-timeout 内也没经它发出过包，映射还活着也关掉，
/// 名额还回去；还在发包的通道不动。
#[tokio::test(start_paused = true)]
async fn unused_shared_channel_is_reclaimed() {
    let tunnel = tunnel("");
    let (mut mapping, _) = mapping(&tunnel);
    let permits = Arc::new(Semaphore::new(2));
    // 两个节点各一个建好的共用通道，各有一个 flow
    let old = connecting_via(&mut mapping, "a");
    let new = connecting_via(&mut mapping, "b");
    for (channel, port) in [(old, 1), (new, 2)] {
        send(&mut mapping, port);
        let flow = mapping.flows.get_mut(&dst(port)).unwrap();
        flow.pending.clear();
        flow.state = FlowState::Forward {
            channel,
            targets: vec![dst(port)],
        };
        mapping.handle(Event::Connected {
            channel,
            result: Ok((
                Box::new(Nop) as Box<dyn PacketSend>,
                Box::new(Nop) as Box<dyn PacketRecv>,
            )),
            permit: permits.clone().try_acquire_owned().unwrap(),
        });
    }
    assert_eq!(permits.available_permits(), 0);

    // 之后只有发往 dst(2) 的包：经过 b 的通道一直在用，经过 a 的没人发了
    let end = Instant::now() + tunnel.udp_timeout + RECLAIM_INTERVAL;
    while Instant::now() < end {
        tokio::time::advance(Duration::from_secs(10)).await;
        send(&mut mapping, 2);
    }
    assert!(mapping.channels.get(old).is_none(), "旧节点的通道关掉了");
    assert!(!mapping.flows.contains_key(&dst(1)), "空闲的 flow 也清掉了");
    assert!(mapping.channels.get(new).is_some(), "还在用的通道不动");
    assert!(mapping.flows.contains_key(&dst(2)));
    assert_eq!(permits.available_permits(), 1, "名额还回来了");
}

/// 一等就 panic 的接收端（出站实现里的 bug）。
struct Panics;

impl PacketRecv for Panics {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(async { panic!("出站的实现出错了") })
    }

    fn try_recv(&mut self, _: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

/// 子任务（这里是收包任务）panic 了：映射结束，flow 记下原因，panic 不往上传给会话和入站。
#[tokio::test]
async fn subtask_panic_ends_only_the_mapping() {
    let tunnel = tunnel("");
    let (mut mapping, _replies) = mapping(&tunnel);
    let dst = send(&mut mapping, 9);
    let channel = connecting(&mut mapping);
    let flow = mapping.flows.get_mut(&dst).unwrap();
    flow.state = FlowState::Forward {
        channel,
        targets: vec![dst.clone()],
    };
    mapping.handle(Event::Connected {
        channel,
        result: Ok((
            Box::new(Nop) as Box<dyn PacketSend>,
            Box::new(Panics) as Box<dyn PacketRecv>,
        )),
        permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    });

    let (_queue, rx) = mpsc::channel(1);
    let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
    let run = tokio::spawn(mapping.run(rx, permit));
    tokio::time::timeout(Duration::from_secs(5), run)
        .await
        .expect("映射结束了")
        .expect("panic 没有传出来");
    let page = tunnel.shared.connections().read(0, 10, true);
    let error = page.connections[0].error.as_deref().unwrap_or_default();
    assert!(error.contains("出错退出"), "{error}");
}

/// 全局 flow 名额满了：只清掉自己超时的 flow 腾名额，还在用的不动；删掉 flow 时名额还回去。
#[tokio::test(start_paused = true)]
async fn global_flow_limit() {
    let tunnel = tunnel("limits: { udp-flows: 2 }");
    let (mut mapping, _) = mapping(&tunnel);

    send(&mut mapping, 1);
    send(&mut mapping, 2);
    send(&mut mapping, 3);
    assert_eq!(mapping.flows.len(), 2);
    assert_eq!(tunnel.stats().udp_flow_rejects, 1);
    assert_eq!(tunnel.stats().udp_flows, 2);

    // flow 1 一直在用，flow 2 超时了：新目标拿走 flow 2 的名额
    tokio::time::advance(Duration::from_secs(60)).await;
    send(&mut mapping, 1);
    tokio::time::advance(tunnel.udp_timeout - Duration::from_secs(30)).await;
    send(&mut mapping, 3);
    assert!(mapping.flows.contains_key(&dst(1)) && mapping.flows.contains_key(&dst(3)));
    assert!(!mapping.flows.contains_key(&dst(2)));

    drop(mapping);
    assert_eq!(tunnel.stats().udp_flows, 0, "名额都还回来了");
}

/// 名额被别的映射的过期 flow 占着：被拒绝一次后，那个映射处理下一个包时清掉过期的，名额就让出来了。
#[tokio::test(start_paused = true)]
async fn flow_pressure_reclaims_other_mappings() {
    let tunnel = tunnel("limits: { udp-flows: 2 }");
    let (replies, _) = mpsc::channel(1);
    let source = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let mut a = Mapping::new(
        tunnel.clone(),
        "in".into(),
        source(1),
        Replies::new(replies.clone()),
    );
    let mut b = Mapping::new(
        tunnel.clone(),
        "in".into(),
        source(2),
        Replies::new(replies),
    );

    send(&mut a, 1);
    send(&mut a, 2);
    // a 一直在用 dst(1)，dst(2) 过期了，但 a 自己不满，不会去清
    tokio::time::advance(Duration::from_secs(60)).await;
    send(&mut a, 1);
    tokio::time::advance(tunnel.udp_timeout - Duration::from_secs(30)).await;
    send(&mut b, 9);
    assert!(b.flows.is_empty(), "全局名额被 a 的过期 flow 占着");

    send(&mut a, 1);
    assert_eq!(a.flows.len(), 1, "a 看到被拒绝过，清掉了过期的 flow");
    send(&mut b, 9);
    assert_eq!(b.flows.len(), 1);

    // 一直有拒绝时不会每个包都扫表：刚扫过，新的拒绝先记着，过了 SWEEP_INTERVAL 才再扫
    let pressure = || tunnel.shared.udp_flow_pressure.load(Ordering::Relaxed);
    tunnel
        .shared
        .udp_flow_pressure
        .fetch_add(1, Ordering::Relaxed);
    send(&mut a, 1);
    assert_ne!(a.flow_pressure, pressure(), "还在冷却，没扫");
    tokio::time::advance(SWEEP_INTERVAL).await;
    send(&mut a, 1);
    assert_eq!(a.flow_pressure, pressure(), "过了冷却期，扫了");
}
