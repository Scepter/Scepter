use std::time::Duration;

use super::*;
use crate::dial;

fn addr() -> SocketAddr {
    "127.0.0.1:1".parse().unwrap()
}

/// 预算按字节算（小包最少按 MIN_PACKET_CHARGE 算），包丢掉时还回去。
#[test]
fn budget_is_returned() {
    let min = dial::MIN_PACKET_CHARGE;
    let budget = Arc::new(dial::ByteBudget::new(2 * min + 100));
    let small = Held::new(&budget, &[0; 8]).unwrap();
    assert_eq!(budget.available(), min + 100, "空包、小包也占预算");
    let big = Held::new(&budget, &vec![0; min + 50]).unwrap();
    assert_eq!(budget.available(), 50, "大包按实际长度");
    assert!(Held::new(&budget, &[0; 1]).is_none(), "超出预算");
    drop((small, big));
    assert_eq!(budget.available(), 2 * min + 100);
}

pub(super) fn tunnel(extra: &str) -> Arc<Tunnel> {
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}
{extra}"
    );
    let config = crate::config::Config::parse(&text).unwrap();
    Arc::new(crate::config::build::build(&config, &Default::default()).unwrap())
}

/// 在同一轮塞满映射队列，任务还没机会取包。先拒绝排队，不再扣预算。
#[tokio::test]
async fn mapping_queue_full_before_budget() {
    let tunnel = tunnel("limits: { udp-buffer: 64KiB }");
    let mut session = tunnel.udp_session("in".into());
    let dst = Address::Ip(addr());
    for _ in 0..MAPPING_QUEUE {
        session.submit(addr(), dst.clone(), b"x");
    }
    assert_eq!(tunnel.stats().udp_mapping_queue_rejects, 0);
    session.submit(addr(), dst.clone(), b"x");
    assert_eq!(tunnel.stats().udp_mapping_queue_rejects, 1);
    assert_eq!(tunnel.stats().udp_buffer_rejects, 0);

    // 另一个来源还有队列位置，但预算用完了。
    session.submit("127.0.0.1:2".parse().unwrap(), dst, b"x");
    assert_eq!(tunnel.stats().udp_buffer_rejects, 1);
    assert_eq!(tunnel.stats().udp_mapping_queue_rejects, 1);
    drop(session);
    tunnel.reset();
    assert_eq!(tunnel.stats().udp_mapping_queue_rejects, 1);
    assert_eq!(tunnel.stats().udp_buffer_rejects, 1);
}

/// 回包队列满了、预算不够都丢，不等待，丢掉的包不占预算，各记一次拒绝。
#[test]
fn deliver_never_waits() {
    let tunnel = tunnel("limits: { udp-buffer: 64KiB }");
    let (tx, mut rx) = mpsc::channel(1);
    let from = Address::Ip(addr());
    deliver(&tx, &tunnel, addr(), from.clone(), &[1; 100]);
    deliver(&tx, &tunnel, addr(), from.clone(), &[2; 100]);
    assert_eq!(tunnel.stats().udp_buffer, dial::MIN_PACKET_CHARGE);
    assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
    assert_eq!(rx.try_recv().unwrap().data(), [1; 100]);
    assert!(rx.try_recv().is_err());

    let (tx, _rx) = mpsc::channel(8);
    deliver(&tx, &tunnel, addr(), from, &[0; 65 * 1024]);
    assert_eq!(tunnel.stats().udp_buffer_rejects, 1);
    assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
    let fresh = self::tunnel("");
    assert_eq!(fresh.stats().udp_buffer_rejects, 0);
    assert_eq!(fresh.stats().udp_reply_queue_rejects, 0);
}

#[test]
fn unreachable_counts_full_but_not_closed() {
    let tunnel = tunnel("");
    let (tx, rx) = mpsc::channel(1);
    let replies = Replies::new(tx);
    let client = "172.19.0.1:5000".parse().unwrap();
    let from = Address::Ip("192.0.2.1:443".parse().unwrap());
    let send = || {
        let data = tunnel
            .shared
            .udp_buffer
            .hold_quoted(&[0x45; 28], b"x")
            .unwrap();
        unreachable(&tunnel, &replies, client, from.clone(), data)
    };
    assert!(send());
    assert!(!send());
    assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
    drop(rx);
    assert!(!send());
    assert_eq!(tunnel.stats().udp_reply_queue_rejects, 1);
    assert_eq!(tunnel.stats().udp_buffer, 0);
}

/// 回 ICMP 用被拒绝的原包就地截短：预算已经用完也回得出去，截下来的部分马上还回去；
/// 每个会话每秒最多 64 个，超出的返回 false（不占那个目标的额度）。
#[test]
fn unreachable_reuses_budget() {
    let tunnel = tunnel("limits: { udp-buffer: 64KiB }");
    let (tx, mut rx) = mpsc::channel(128);
    let replies = Replies::new(tx);
    let client: SocketAddr = "172.19.0.1:5000".parse().unwrap();
    let from = Address::Ip("192.0.2.1:443".parse().unwrap());
    let mut held = tunnel
        .shared
        .udp_buffer
        .hold_quoted(&[0x45; 28], &[7; 64 * 1024])
        .unwrap();
    assert!(held.quote().is_some());
    assert_eq!(tunnel.stats().udp_buffer, 64 * 1024, "预算用完了");
    assert!(unreachable(&tunnel, &replies, client, from.clone(), held));
    assert_eq!(tunnel.stats().udp_buffer, UNREACHABLE_PAYLOAD);
    assert_eq!(tunnel.stats().udp_buffer_rejects, 0);
    let reply = rx.try_recv().unwrap();
    assert_eq!(reply.kind, ReplyKind::Unreachable);
    assert_eq!(reply.quote(), Some(&[0x45; 28][..]));
    assert_eq!(reply.data().len(), UNREACHABLE_PAYLOAD);
    drop(reply);

    // 没有原包包头（不是 TUN 交来的）、地址不该回应的不发
    held = tunnel.shared.udp_buffer.hold_quoted(&[], b"x").unwrap();
    assert!(!unreachable(&tunnel, &replies, client, from.clone(), held));
    held = tunnel
        .shared
        .udp_buffer
        .hold_quoted(&[0x45; 28], b"x")
        .unwrap();
    let loopback = "127.0.0.1:5000".parse().unwrap();
    assert!(!unreachable(
        &tunnel,
        &replies,
        loopback,
        from.clone(),
        held
    ));

    // 总限频：这一秒里已经发了 1 个，再发 63 个就到顶
    for _ in 0..63 {
        let held = tunnel
            .shared
            .udp_buffer
            .hold_quoted(&[0x45; 28], b"x")
            .unwrap();
        assert!(unreachable(&tunnel, &replies, client, from.clone(), held));
    }
    let held = tunnel
        .shared
        .udp_buffer
        .hold_quoted(&[0x45; 28], b"x")
        .unwrap();
    assert!(!unreachable(&tunnel, &replies, client, from, held));
}

/// 网络变了（reset）时，等着上游回答的 system-dns 查询结束，占着的预算还回来。
#[tokio::test]
async fn reset_ends_pending_system_dns() {
    // 上游收了查询从不回答
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{}' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}",
        silent.local_addr().unwrap()
    );
    let config = crate::config::Config::parse(&text).unwrap();
    let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
    let mut session = tunnel.udp_session("in".into());
    let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
    query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
    session.submit_dns(addr(), "172.19.0.2:53".parse().unwrap(), &query);
    assert_eq!(
        tunnel.stats().udp_buffer,
        query.len().max(dial::MIN_PACKET_CHARGE)
    );
    assert_eq!(
        tunnel.stats().upload,
        query.len() as u64,
        "system-dns 的查询记进总量"
    );

    // 等查询真的发到上游，再换网
    let mut buf = [0u8; 512];
    tokio::time::timeout(Duration::from_secs(5), silent.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    tunnel.reset();
    tokio::time::timeout(Duration::from_secs(1), async {
        while tunnel.stats().udp_buffer != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("reset 后查询应该结束、还回预算");
    assert!(session.dns.try_join_next().is_some(), "任务已经结束");
}

/// UDP flow 进连接表：上行按交出去的字节算，共用通道的下行是未知；请求关闭删掉 flow，下一个包是新记录。
#[tokio::test]
async fn udp_flow_is_tracked_and_closable() {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = echo.recv_from(&mut buf).await.unwrap();
            echo.send_to(&buf[..n], from).await.unwrap();
        }
    });
    let tunnel = tunnel("");
    let mut session = tunnel.udp_session("in".into());
    let dst = Address::Ip(echo_addr);
    session.submit(addr(), dst.clone(), b"ping");
    let reply = tokio::time::timeout(Duration::from_secs(5), session.recv())
        .await
        .unwrap();
    assert_eq!(reply.data(), b"ping");

    let page = tunnel.shared.connections().read(0, 10, true);
    let flow = page.connections.last().unwrap().clone();
    assert_eq!(
        (flow.phase, flow.upload, flow.download),
        ("active", 4, None)
    );
    let stats = tunnel.stats();
    assert_eq!(stats.udp_channel_sent, 1);
    assert_eq!(stats.udp_channel_received, 1);
    assert_eq!(stats.udp_channel_send_failures, 0);
    assert_eq!(
        (stats.upload, stats.download),
        (4, 4),
        "共用通道的回包分不到 flow，总量里有"
    );
    assert_eq!(flow.chain, ["direct"]);
    assert_eq!(flow.rule.as_deref(), Some("final"));

    assert!(tunnel.shared.connections().close(flow.id));
    // 映射在自己的任务里处理关闭请求；会话要一直有人收，映射才转得动
    let closed = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            let page = tunnel.shared.connections().read(page.next, 10, true);
            if let Some(c) = page.connections.iter().find(|c| c.id == flow.id) {
                return c.clone();
            }
            tokio::select! {
                _ = session.recv() => {}
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    })
    .await
    .expect("flow 被删掉");
    assert_eq!(closed.reason, Some(crate::tunnel::Reason::Closed));

    session.submit(addr(), dst, b"again");
    tokio::time::timeout(Duration::from_secs(5), session.recv())
        .await
        .unwrap();
    let active = tunnel
        .shared
        .connections()
        .read(0, 10, true)
        .active
        .unwrap();
    assert_eq!(active.len(), 1);
    assert_ne!(active[0].0, flow.id, "新的 flow 是新记录");
}

/// 劫持的 DNS flow 在等上游回答时被关闭：迟到的应答不再交给客户端，关闭记录的字节也不变。
#[tokio::test]
async fn closed_dns_flow_drops_late_answer() {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{}' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
route: {{ rules: [{{ match: {{ port: 53 }}, action: {{ type: hijack-dns }} }}], final: direct }}",
        upstream.local_addr().unwrap()
    );
    let config = crate::config::Config::parse(&text).unwrap();
    let tunnel = Arc::new(crate::config::build::build(&config, &Default::default()).unwrap());
    let mut session = tunnel.udp_session("in".into());
    let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
    query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
    let dst = Address::Ip("10.0.0.53:53".parse().unwrap());
    session.submit(addr(), dst, &query);

    // 查询到了上游，先不回答
    let mut buf = [0u8; 512];
    let (n, from) = tokio::time::timeout(Duration::from_secs(5), upstream.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let id = tunnel
        .shared
        .connections()
        .read(0, 10, true)
        .active
        .unwrap()[0]
        .0;
    assert!(tunnel.shared.connections().close(id));
    // 关闭由映射处理；会话要有人收，映射才转得动
    tokio::time::timeout(Duration::from_secs(1), async {
        while tunnel
            .shared
            .connections()
            .read(0, 10, true)
            .active
            .unwrap()
            .len()
            == 1
        {
            tokio::select! {
                _ = session.recv() => panic!("还没回答"),
                () = tokio::time::sleep(Duration::from_millis(10)) => {}
            }
        }
    })
    .await
    .expect("flow 被删掉");

    let mut answer = buf[..n].to_vec();
    answer[2] |= 0x80;
    upstream.send_to(&answer, from).await.unwrap();
    let late = tokio::time::timeout(Duration::from_millis(300), session.recv()).await;
    assert!(late.is_err(), "关闭之后的应答不交给客户端");
    let closed = &tunnel.shared.connections().read(0, 10, true).connections[0];
    assert_eq!(closed.reason, Some(crate::tunnel::Reason::Closed));
    assert_eq!(
        (closed.upload, closed.download),
        (query.len() as u64, Some(0))
    );
}
