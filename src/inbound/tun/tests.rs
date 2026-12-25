use etherparse::PacketBuilder;
use tokio::sync::mpsc;

use super::*;
use crate::config::{Config, InboundConfig};
use crate::session::Network;

const TIMEOUT: Duration = Duration::from_secs(5);
/// 比默认的小，测试里几 KB 的包就要分片。
const MTU: usize = 1500;
/// 客户端用网卡自己的地址发包，和系统的做法一样。
const CLIENT: [u8; 4] = [172, 19, 0, 1];
const PEER: [u8; 4] = [172, 19, 0, 2];
/// 外面的一个地址（TEST-NET-1）。
const REMOTE: [u8; 4] = [192, 0, 2, 1];

/// 测试往网卡里放的包（或者收包时的错误），和接下来写包的结果。
#[derive(Default)]
struct Inbox {
    packets: std::sync::Mutex<std::collections::VecDeque<io::Result<Vec<u8>>>>,
    ready: tokio::sync::Notify,
    writes: std::sync::Mutex<std::collections::VecDeque<io::Result<usize>>>,
    /// 可读的通知是边沿触发的，见 [`Nic::Edge`]。
    edge: bool,
}

impl Inbox {
    /// 一次放进一批（包或者收包时的错误），只通知一次：同一时刻到的一串包。
    fn push_all(&self, packets: impl IntoIterator<Item = io::Result<Vec<u8>>>) {
        self.packets.lock().unwrap().extend(packets);
        self.ready.notify_one();
    }

    fn push_result(&self, packet: io::Result<Vec<u8>>) {
        self.packets.lock().unwrap().push_back(packet);
        self.ready.notify_one();
    }

    /// 下一次写包不写出去，返回 `result`。
    fn fail_next_write(&self, result: io::Result<usize>) {
        self.writes.lock().unwrap().push_back(result);
    }
}

/// 逐包直接写的假网卡（和桌面上的 tun-rs 一样）：测试往 `inbox` 里放包，从 `sent` 里取内核写出的包。
struct FakeDevice {
    inbox: Arc<Inbox>,
    sent: mpsc::UnboundedSender<Vec<u8>>,
}

impl TunDevice for FakeDevice {
    async fn readable(&self) -> io::Result<()> {
        if self.inbox.edge {
            // 等一个通知就算可读，不看队列：没有等待者时 Notify 最多存一个通知，等待把它消耗掉
            self.inbox.ready.notified().await;
            return Ok(());
        }
        loop {
            let notified = self.inbox.ready.notified();
            if !self.inbox.packets.lock().unwrap().is_empty() {
                return Ok(());
            }
            notified.await;
        }
    }

    fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let packet = self.inbox.packets.lock().unwrap().pop_front();
        let packet = packet.ok_or(io::ErrorKind::WouldBlock)??;
        buf[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }

    async fn send(&self, packet: &[u8]) -> io::Result<usize> {
        if let Some(result) = self.inbox.writes.lock().unwrap().pop_front() {
            return result;
        }
        let _ = self.sent.send(packet.to_vec());
        Ok(packet.len())
    }
}

/// 网卡另一头的"系统"。
/// 包流的宿主（托管模式的那条路）：写出的包逐个放进 `sent`，记下每批多少个、恢复的通知。
struct FlowHost {
    sent: mpsc::UnboundedSender<Vec<u8>>,
    batches: Arc<std::sync::Mutex<Vec<usize>>>,
    resumes: Arc<std::sync::Mutex<Vec<u64>>>,
}

impl platform::TunHost for FlowHost {
    fn write(&self, packets: &platform::Packets<'_>) -> bool {
        self.batches.lock().unwrap().push(packets.len());
        for packet in packets.iter() {
            let _ = self.sent.send(packet.to_vec());
        }
        true
    }

    fn resume(&self, pause_id: u64) {
        self.resumes.lock().unwrap().push(pause_id);
    }
}

/// 测试用哪种网卡。
#[derive(Clone, Copy)]
enum Nic {
    /// 宿主的包流（[`platform::PortDevice`]）。
    Flow,
    /// 逐包直接写的网卡（[`FakeDevice`]），可读是电平触发的：没收空就一直可读（和 Unix 上的 tun-rs 一样）。
    Direct,
    /// 同上，可读是边沿触发的：一次等待消耗一个通知，不看还有没有包（和 Windows 上 wintun 的读事件一样，
    /// 它是自动复位的）。
    Edge,
}

/// 网卡怎么收发。
enum Wire {
    /// 宿主的包流（[`platform::PortDevice`]）。
    Flow {
        port: Arc<platform::TunPort>,
        batches: Arc<std::sync::Mutex<Vec<usize>>>,
        resumes: Arc<std::sync::Mutex<Vec<u64>>>,
    },
    /// 逐包直接写的网卡（[`FakeDevice`]）。
    Direct(Arc<Inbox>),
}

struct Host {
    wire: Wire,
    sent: mpsc::UnboundedReceiver<Vec<u8>>,
    /// TCP 监听的端口。测试里监听在 127.0.0.1 上，只用来占一个端口，不会真的收到连接
    port: u16,
    tunnel: Arc<crate::tunnel::Tunnel>,
    live: Arc<crate::tunnel::Live>,
    /// 入站的任务：出错结束时能看到错误。
    serving: tokio::task::JoinHandle<anyhow::Result<()>>,
}

impl Host {
    /// 起一个 TUN 入站（direct 出站、system-dns），`dns` 是上游 DNS 服务器。
    /// 发往 [`REMOTE`] 的连接改成连本机的 `echo`：TUN 不转发发往环回地址的包。
    async fn start(dns: SocketAddr, echo: SocketAddr) -> Self {
        Self::with_limits(dns, echo, "{}").await
    }

    /// 同 [`start`](Self::start)，`limits` 是配置里 limits 的值。
    async fn with_limits(dns: SocketAddr, echo: SocketAddr, limits: &str) -> Self {
        Self::with_config(dns, echo, "", limits).await
    }

    /// 同 [`with_limits`](Self::with_limits)，`rules` 是放在内置改写规则前面的规则（每条后面带逗号）。
    async fn with_config(dns: SocketAddr, echo: SocketAddr, rules: &str, limits: &str) -> Self {
        let text = format!(
                "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, system-dns: true, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}, {{ tag: socks, type: socks, server: '127.0.0.1:1' }}]
route:
  rules: [{rules} {{ match: {{ ip-cidr: 192.0.2.1/32 }}, action: {{ type: override, target: '{echo}' }} }}]
  final: direct
limits: {limits}"
            );
        Self::from_text(&text).await
    }

    /// 用完整的配置起（只能有一个 tun 入站，放在最后），网卡是宿主的包流。
    async fn from_text(text: &str) -> Self {
        Self::from_text_on(text, Nic::Flow).await
    }

    /// 同 [`from_text`](Self::from_text)，网卡是 `nic`。
    async fn from_text_on(text: &str, nic: Nic) -> Self {
        Self::from_text_with(text, nic, None).await
    }

    /// 同 [`from_text_on`](Self::from_text_on)，IPv4 的转换只用 `ports` 里的端口。
    async fn from_text_with(
        text: &str,
        nic: Nic,
        ports: Option<std::ops::RangeInclusive<u16>>,
    ) -> Self {
        let mut inputs = crate::Inputs::from(Config::parse(text).unwrap());
        // 假网卡由测试交给入站，和托管模式一样（桌面模式在 macOS 上不支持 system-dns）
        let tunnel = Arc::new(
            crate::build::build_with(
                &inputs,
                inputs.rule_sets().unwrap(),
                &Default::default(),
                true,
                None,
            )
            .unwrap(),
        );
        let Some(InboundConfig::Tun(config)) = inputs.config.inbounds.pop() else {
            unreachable!()
        };
        let (sent_tx, sent) = mpsc::unbounded_channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut iface = Iface::new("172.19.0.1/30".parse().unwrap(), listener).unwrap();
        if let Some(ports) = ports {
            iface.side.nat = Arc::new(Nat::with_ports(ports));
        }
        let listener6 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let iface6 = Iface::new("fdfe::1/126".parse().unwrap(), listener6).unwrap();
        let ifaces = vec![iface, iface6];
        let live = crate::tunnel::Live::new(tunnel.clone());
        let serving = live.clone();
        let (wire, serving) = if let Nic::Flow = nic {
            let (batches, resumes) = (Arc::default(), Arc::default());
            let flow = platform::TunPort::new(FlowHost {
                sent: sent_tx,
                batches: Arc::clone(&batches),
                resumes: Arc::clone(&resumes),
            });
            let device = platform::PortDevice::new(flow.clone());
            let task = tokio::spawn(async move { serve(&config, device, ifaces, serving).await });
            let wire = Wire::Flow {
                port: flow,
                batches,
                resumes,
            };
            (wire, task)
        } else {
            let inbox = Arc::new(Inbox {
                edge: matches!(nic, Nic::Edge),
                ..Inbox::default()
            });
            let device = FakeDevice {
                inbox: inbox.clone(),
                sent: sent_tx,
            };
            let task = tokio::spawn(async move { serve(&config, device, ifaces, serving).await });
            (Wire::Direct(inbox), task)
        };
        Host {
            wire,
            sent,
            port,
            tunnel,
            live,
            serving,
        }
    }

    async fn send(&self, packet: Vec<u8>) {
        self.send_all(vec![packet]);
    }

    /// 一次交一批（包流上是一次输入），返回输入的结果。
    fn send_all(&self, packets: Vec<Vec<u8>>) -> Option<platform::TunInput> {
        match &self.wire {
            Wire::Flow { port, .. } => {
                let input = port.input(packets.iter().map(|p| Some(&p[..])));
                assert_eq!(input.accepted, packets.len(), "{input:?}");
                Some(input)
            }
            Wire::Direct(inbox) => {
                inbox.push_all(packets.into_iter().map(Ok));
                None
            }
        }
    }

    /// 等下一个写回网卡的包，原样返回。
    async fn next_raw(&mut self) -> Vec<u8> {
        tokio::time::timeout(TIMEOUT, self.sent.recv())
            .await
            .expect("等不到包")
            .unwrap()
    }

    /// `wait` 内没有写回网卡的包。
    async fn quiet(&mut self, wait: Duration) {
        if let Ok(packet) = tokio::time::timeout(wait, self.sent.recv()).await {
            panic!("不该有包：{packet:?}");
        }
    }

    /// 等下一个写回网卡的包，返回（解析结果, 原始包）。
    async fn next(&mut self) -> (packet::Packet, Vec<u8>) {
        let packet = tokio::time::timeout(TIMEOUT, self.sent.recv())
            .await
            .expect("等不到包")
            .unwrap();
        assert!(packet::checksums_ok(&packet));
        (packet::parse(&packet).unwrap(), packet)
    }
}

fn v4(ip: [u8; 4], port: u16) -> SocketAddr {
    SocketAddr::from((ip, port))
}

fn udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    packet::udp(src, dst, payload).unwrap()
}

fn syn(src: SocketAddr, dst: SocketAddr, ack: bool) -> Vec<u8> {
    let (SocketAddr::V4(s), SocketAddr::V4(d)) = (src, dst) else {
        unreachable!()
    };
    let mut builder = PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64)
        .tcp(s.port(), d.port(), 1000, 65535)
        .syn();
    if ack {
        builder = builder.ack(1);
    }
    let mut packet = Vec::new();
    builder.write(&mut packet, &[]).unwrap();
    packet
}

/// 本机起一个 UDP 服务器，`respond` 决定怎么回。
async fn udp_server(respond: fn(&[u8]) -> Vec<u8>) -> SocketAddr {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            socket.send_to(&respond(&buf[..n]), from).await.unwrap();
        }
    });
    addr
}

/// 假 DNS：A 查询回答 127.0.0.1，别的类型回答没有记录。
fn fake_dns(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2] |= 0x80;
    // 问题的最后 4 字节是类型和类别
    if query[query.len() - 4..query.len() - 2] == [0, 1] {
        response[7] = 1;
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
    }
    response
}

#[test]
fn allowed() {
    let side = |net: &str, peer: &str| Side {
        net: net.parse().unwrap(),
        peer: peer.parse().unwrap(),
        port: 1,
        nat: Arc::new(Nat::new()),
    };
    let stack = |system_dns| Stack {
        sides: vec![
            side("172.19.0.1/30", "172.19.0.2"),
            side("fdfe::1/126", "fdfe::2"),
        ],
        system_dns,
        mtu: MTU,
    };
    let addr = |s: &str| s.parse::<SocketAddr>().unwrap();
    let on = stack(true);
    assert!(on.allowed(addr("1.1.1.1:443")));
    assert!(on.allowed(addr("172.19.0.2:53")));
    assert!(on.allowed(addr("[fdfe::2]:53")));
    // system-dns 地址只放行 53 端口，否则 direct 出去又被路由回网卡
    assert!(!on.allowed(addr("172.19.0.2:80")));
    // 广播地址、网卡自己的地址、组播
    assert!(!on.allowed(addr("172.19.0.3:137")));
    assert!(!on.allowed(addr("172.19.0.1:53")));
    assert!(!on.allowed(addr("224.0.0.251:5353")));
    assert!(!on.allowed(addr("[ff02::fb]:5353")));
    // IPv4 映射的 IPv6 地址，不管映射的是什么
    assert!(!on.allowed(addr("[::ffff:1.1.1.1]:443")));
    assert!(!on.allowed(addr("[::ffff:127.0.0.1]:443")));
    // 没开 system-dns 时，下一个地址也是网段里的普通地址
    assert!(!stack(false).allowed(addr("172.19.0.2:53")));
}

#[tokio::test]
async fn udp_dns_and_forward() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::start(dns, echo).await;
    let client = v4(CLIENT, 5000);

    // 发给 system-dns 地址的查询由 DNS 模块回答，回包的源地址是查询的目标
    let system_dns = v4(PEER, 53);
    // id 7，查 example.com 的 A 记录
    let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
    query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
    host.send(udp(client, system_dns, &query)).await;
    let (p, packet) = host.next().await;
    assert_eq!((p.src, p.dst), (system_dns, client));
    let answer = p.payload(&packet);
    assert_eq!(&answer[..2], &[0, 7]);
    assert!(answer.ends_with(&[127, 0, 0, 1]));

    // 普通 UDP 按路由直连（目标被 override 成了 echo），回包的源地址换回客户端原来的目标，
    // 否则系统认不出这个回包；空包也能来回
    let remote = v4(REMOTE, 7);
    for data in [&b"ping"[..], b""] {
        host.send(udp(client, remote, data)).await;
        let (p, packet) = host.next().await;
        assert_eq!((p.src, p.dst, p.payload(&packet)), (remote, client, data));
    }
}

/// 规则拒绝的 UDP：`default` 回 ICMP 端口不可达（引用客户端发的原包），记住的目标再来的包不重新路由，
/// ICMP 每秒最多一个；`drop` 不回应；同一个映射发往别的目标照常；切到全局模式后不再拒绝。
#[tokio::test]
async fn udp_reject() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::with_config(
            dns,
            echo,
            "{ match: { port: 9 }, action: { type: reject } }, { match: { port: 10 }, action: { type: reject, method: drop } },",
            "{}",
        )
        .await;
    let client = v4(CLIENT, 5000);
    let rejected = v4(REMOTE, 9);

    let sent = udp(client, rejected, b"knock");
    host.send(sent.clone()).await;
    let icmp = host.next_raw().await;
    assert_eq!(&icmp[12..16], &REMOTE, "ICMP 从原来的目标发出");
    assert_eq!(&icmp[16..20], &CLIENT);
    assert_eq!((icmp[20], icmp[21]), (3, 3), "端口不可达");
    assert_eq!(&icmp[28..], &sent[..], "引用整个原包");

    // 一秒内重发：直接丢，不回 ICMP
    host.send(sent.clone()).await;
    // drop：不回应
    host.send(udp(client, v4(REMOTE, 10), b"knock")).await;
    host.quiet(Duration::from_millis(300)).await;
    // 同一个映射发往别的目标照常
    let remote = v4(REMOTE, 7);
    host.send(udp(client, remote, b"ping")).await;
    assert_eq!(host.next().await.0.src, remote);

    let stats = host.tunnel.stats();
    assert_eq!(
        (stats.route_rejects, stats.route_drops),
        (2, 1),
        "记住的目标再来不算"
    );
    assert_eq!(stats.udp_route_denied, 3);
    let page = host.tunnel.shared().connections().read(0, 16, false);
    let info = page
        .connections
        .iter()
        .find(|c| c.destination == rejected.to_string())
        .unwrap();
    assert_eq!(info.reason, Some(crate::tunnel::Reason::Rejected));
    assert_eq!((info.upload, info.download), (0, Some(0)));
    assert_eq!(
        page.connections
            .iter()
            .filter(|c| c.destination == rejected.to_string())
            .count(),
        1
    );

    assert_eq!(
        host.tunnel.stats().udp_buffer,
        0,
        "回过 ICMP 的包不再占预算"
    );
    // 过了一秒再发，再回一个 ICMP，还是不重新路由
    tokio::time::sleep(Duration::from_millis(1100)).await;
    host.send(sent.clone()).await;
    assert_eq!(host.next_raw().await[20], 3);
    assert_eq!(host.tunnel.stats().route_rejects, 2);

    assert_eq!(host.tunnel.stats().udp_route_denied, 4);

    // 全局模式下规则里的拒绝不生效：下一个包就按模式重新路由
    host.tunnel.router().set_mode(crate::mode::Mode::Global);
    host.send(sent).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let page = host.tunnel.shared().connections().read(0, 16, false);
    assert!(
        page.connections
            .iter()
            .any(|c| c.destination == rejected.to_string()
                && c.rule.as_deref() == Some("mode=global"))
    );
    assert_eq!(host.tunnel.stats().route_rejects, 2);
}

/// 被拒绝的目标每个映射最多记 32 个，第 33 个挤掉最早的；从判决起记 10 秒，期间一直发包也不续期。
#[tokio::test(start_paused = true)]
async fn udp_reject_memory() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::with_config(
        dns,
        echo,
        "{ match: { ip-cidr: 198.51.100.0/24 }, action: { type: reject, method: drop } },",
        "{}",
    )
    .await;
    let client = v4(CLIENT, 5000);
    let target = |i: u8| v4([198, 51, 100, i], 443);
    let rejects = |host: &Host| host.tunnel.stats().route_rejects;
    // 让映射处理完：路由是映射的子任务
    let settle = || tokio::time::sleep(Duration::from_millis(50));

    for i in 1..=33 {
        host.send(udp(client, target(i), b"x")).await;
        settle().await;
    }
    assert_eq!(rejects(&host), 33);
    // 第 2 个还记着，第 1 个被挤掉了，要重新判决
    host.send(udp(client, target(2), b"x")).await;
    settle().await;
    assert_eq!(rejects(&host), 33);
    host.send(udp(client, target(1), b"x")).await;
    settle().await;
    assert_eq!(rejects(&host), 34);
    assert_eq!(host.tunnel.stats().udp_buffer, 0, "丢掉的包不占预算");

    // 一直往第 1 个发（每秒一个，映射不会空闲结束），到判决起 10 秒才重新判决
    for _ in 0..9 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        host.send(udp(client, target(1), b"x")).await;
        settle().await;
    }
    assert_eq!(rejects(&host), 34, "不到 10 秒，发包不续期也不重判");
    tokio::time::sleep(Duration::from_secs(1)).await;
    host.send(udp(client, target(1), b"x")).await;
    settle().await;
    assert_eq!(rejects(&host), 35);
    host.quiet(Duration::from_millis(100)).await;
}

/// 假的 ping 出口：记下发出的请求；`answer` 时马上回复两次（数据原样，重复的不能交两次），
/// 否则把回复的去处留着（`held`），测试自己决定什么时候、交什么。
struct FakeEcho {
    answer: bool,
    sent: std::sync::Mutex<Vec<IpAddr>>,
    held: std::sync::Mutex<Vec<(Vec<u8>, crate::outbound::ping::EchoReplyTo)>>,
    resets: std::sync::atomic::AtomicUsize,
}

impl FakeEcho {
    fn new(answer: bool) -> Arc<Self> {
        Arc::new(FakeEcho {
            answer,
            sent: Default::default(),
            held: Default::default(),
            resets: Default::default(),
        })
    }
}

impl crate::outbound::EchoBackend for FakeEcho {
    fn send(
        &self,
        dst: IpAddr,
        data: &[u8],
        reply: crate::outbound::ping::EchoReplyTo,
    ) -> io::Result<()> {
        self.sent.lock().unwrap().push(dst);
        if self.answer {
            let again = crate::outbound::ping::EchoReplyTo {
                tx: reply.tx.clone(),
                flow: reply.flow,
                request: reply.request,
                deadline: reply.deadline,
                budget: reply.budget.clone(),
            };
            reply.deliver(data);
            again.deliver(data);
        } else {
            self.held.lock().unwrap().push((data.to_vec(), reply));
        }
        Ok(())
    }
}

impl crate::outbound::Runtime for FakeEcho {
    fn stop_now(&self) {}

    fn reset(&self) {
        self.resets
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn shutdown(&self) -> Vec<tokio::task::JoinHandle<()>> {
        Vec::new()
    }
}

fn echo_request(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut packet = Vec::new();
    PacketBuilder::ipv4(src, dst, 64)
        .icmpv4_echo_request(id, seq)
        .write(&mut packet, data)
        .unwrap();
    packet
}

/// ping 走规则：direct 交给出口、真实回复换回客户端的地址和 ID；重复的回复只交一次；
/// reject 回主机不可达（引用原包）、drop 不回应、socks 节点不能 ping 回不可达（记成错误）；
/// 拒绝的结果记着，10 秒内同一个 ping 不再路由；全局模式下马上重新路由；换网时出口 reset。
#[tokio::test]
async fn echo_routes() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::with_config(
            dns,
            echo,
            "{ match: { network: icmp, ip-cidr: 198.51.100.1/32 }, action: { type: reject } },
             { match: { network: icmp, ip-cidr: 198.51.100.2/32 }, action: { type: reject, method: drop } },
             { match: { network: icmp, ip-cidr: 198.51.100.3/32 }, action: { type: route, outbound: socks } },
             { match: { port: 7 }, action: { type: reject } },",
            "{}",
        )
        .await;
    let backend = FakeEcho::new(true);
    host.tunnel.set_echo_backend(backend.clone());

    // 交给 direct：回复的源是 ping 的地址，ID、序号、数据都是客户端的；写了 port 的规则不命中 ICMP
    let target = [192, 0, 2, 9];
    host.send(echo_request(CLIENT, target, 0x77, 1, b"hello"))
        .await;
    let reply = host.next_raw().await;
    let sliced = etherparse::SlicedPacket::from_ip(&reply).unwrap();
    let Some(etherparse::NetSlice::Ipv4(ip)) = &sliced.net else {
        panic!("不是 IPv4")
    };
    assert_eq!(ip.header().source(), target);
    assert_eq!(ip.header().destination(), CLIENT);
    let Some(etherparse::TransportSlice::Icmpv4(icmp)) = &sliced.transport else {
        panic!("不是 ICMP")
    };
    assert_eq!(
        icmp.icmp_type(),
        etherparse::Icmpv4Type::EchoReply(etherparse::IcmpEchoHeader { id: 0x77, seq: 1 })
    );
    assert_eq!(icmp.payload(), b"hello");
    host.quiet(Duration::from_millis(200)).await;
    assert_eq!(*backend.sent.lock().unwrap(), [IpAddr::from(target)]);

    // reject：主机不可达，引用原包
    let sent = echo_request(CLIENT, [198, 51, 100, 1], 1, 1, b"x");
    host.send(sent.clone()).await;
    let icmp = host.next_raw().await;
    assert_eq!((icmp[20], icmp[21]), (3, 1), "主机不可达");
    assert_eq!(&icmp[28..], &sent[..]);
    // drop：不回应；再 ping 一次被拒绝的：记着，不重新路由（一秒内也不再回不可达）
    host.send(echo_request(CLIENT, [198, 51, 100, 2], 1, 1, b"x"))
        .await;
    host.send(sent.clone()).await;
    host.quiet(Duration::from_millis(300)).await;
    // socks 不能 ping：不可达，记成错误、不算策略拒绝
    host.send(echo_request(CLIENT, [198, 51, 100, 3], 1, 1, b"x"))
        .await;
    assert_eq!(host.next_raw().await[20..22], [3, 1]);
    let stats = host.tunnel.stats();
    assert_eq!((stats.route_rejects, stats.route_drops), (2, 1));

    let page = host.tunnel.shared().connections().read(0, 64, false);
    let find = |dst: &str| {
        page.connections
            .iter()
            .filter(|c| c.destination == dst)
            .collect::<Vec<_>>()
    };
    assert_eq!(find("198.51.100.1").len(), 1, "记着的不再记一条");
    assert_eq!(
        find("198.51.100.1")[0].reason,
        Some(crate::tunnel::Reason::Rejected)
    );
    assert_eq!(
        find("198.51.100.3")[0].reason,
        Some(crate::tunnel::Reason::Error)
    );
    let ok = find("192.0.2.9");
    assert_eq!(ok[0].network, Network::Icmp);
    assert_eq!(ok[0].source, "172.19.0.1", "ICMP 不带端口");
    assert_eq!((ok[0].upload, ok[0].download), (5, Some(5)));

    // 全局模式：规则里的拒绝不生效，记着的结果也不算数，交给模式的出站（direct）
    host.tunnel.router().set_mode(crate::mode::Mode::Global);
    host.send(echo_request(CLIENT, [198, 51, 100, 1], 1, 2, b"y"))
        .await;
    let icmp = host.next_raw().await;
    assert_eq!(icmp[20], 0, "Echo Reply");
    assert_eq!(host.tunnel.stats().route_rejects, 2);

    // 换网：出口丢掉旧 socket（由 Tunnel 统一 reset 一次）
    host.tunnel.reset();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(backend.resets.load(std::sync::atomic::Ordering::Relaxed), 1);
    let page = host.tunnel.shared().connections().read(0, 64, false);
    let ok = page
        .connections
        .iter()
        .find(|c| c.destination == "192.0.2.9")
        .unwrap();
    assert_eq!(ok.echo_id, Some(0x77));
}

/// 出口没有回复：不编造不可达，客户端只是等不到。回复按发送认：客户端重复用同一个序号时，
/// 两次发送各自的回复都交（换回同一个序号），乱序也行；过了期限的、flow 删掉后才到的、被关闭的都不交。
#[tokio::test(start_paused = true)]
async fn echo_replies_matched_by_request() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::with_config(dns, echo, "", "{}").await;
    let backend = FakeEcho::new(false);
    host.tunnel.set_echo_backend(backend.clone());
    let target = [192, 0, 2, 9];
    let take = |backend: &FakeEcho| std::mem::take(&mut *backend.held.lock().unwrap());
    let settle = || tokio::time::sleep(Duration::from_millis(50));

    // 同一个序号发两次，数据不同；先回第二次的
    host.send(echo_request(CLIENT, target, 5, 1, b"first"))
        .await;
    settle().await;
    host.send(echo_request(CLIENT, target, 5, 1, b"second"))
        .await;
    settle().await;
    host.quiet(Duration::from_millis(100)).await;
    let mut held = take(&backend);
    assert_eq!(held.len(), 2);
    let (data, reply) = held.pop().unwrap();
    reply.deliver(&data);
    let (data, reply) = held.pop().unwrap();
    reply.deliver(&data);
    for expected in [&b"second"[..], b"first"] {
        let packet = host.next_raw().await;
        assert_eq!(packet[20], 0, "Echo Reply");
        assert_eq!(&packet[26..28], &1u16.to_be_bytes(), "换回客户端的序号");
        assert_eq!(&packet[28..], expected);
    }

    // 过了期限才到的不交
    host.send(echo_request(CLIENT, target, 5, 2, b"late")).await;
    settle().await;
    let (data, reply) = take(&backend).pop().unwrap();
    tokio::time::sleep(crate::outbound::ping::ECHO_TIMEOUT).await;
    reply.deliver(&data);
    host.quiet(Duration::from_millis(100)).await;

    // flow 空闲删掉、同一个 ping 又建了新 flow 之后，旧 flow 的回复不交
    tokio::time::sleep(Duration::from_secs(11)).await;
    host.send(echo_request(CLIENT, target, 5, 3, b"old")).await;
    settle().await;
    let (old_data, old_reply) = take(&backend).pop().unwrap();
    tokio::time::sleep(Duration::from_secs(11)).await;
    host.send(echo_request(CLIENT, target, 5, 4, b"new")).await;
    settle().await;
    old_reply.deliver(&old_data);
    host.quiet(Duration::from_millis(100)).await;

    // 被宿主关闭后到的回复不交
    let (data, reply) = take(&backend).pop().unwrap();
    let page = host.tunnel.shared().connections().read(0, 64, false);
    let id = page
        .connections
        .iter()
        .rev()
        .find(|c| c.network == Network::Icmp && c.phase != "closed")
        .unwrap()
        .id;
    assert!(host.tunnel.shared().connections().close(id));
    reply.deliver(&data);
    host.quiet(Duration::from_millis(100)).await;
    assert_eq!(host.tunnel.stats().udp_buffer, 0, "丢掉的回复不占预算");
}

/// 一个 TCP SYN（可以带数据，TFO），IPv4 或 IPv6。
fn syn_packet(src: SocketAddr, dst: SocketAddr, seq: u32, payload: &[u8]) -> Vec<u8> {
    let builder = match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), 64)
        }
        _ => unreachable!(),
    }
    .tcp(src.port(), dst.port(), seq, 65535)
    .syn();
    let mut packet = Vec::new();
    builder.write(&mut packet, payload).unwrap();
    packet
}

/// 解析一个 TCP 包：（源，目标，序号，确认号，标志位）。
fn tcp_fields(packet: &[u8]) -> (SocketAddr, SocketAddr, u32, u32, u8) {
    let p = packet::parse(packet).expect("TCP 包");
    assert!(packet::checksums_ok(packet), "校验和");
    let tcp = &packet[packet.len() - 20..];
    let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
    let ack = u32::from_be_bytes(tcp[8..12].try_into().unwrap());
    (p.src, p.dst, seq, ack, tcp[13])
}

/// SYN 上就拒绝：default 回 RST（四元组、确认号含 TFO 数据，IPv4、IPv6），一秒内重传不再回、不再计；
/// drop 吞掉，重传不重新路由；ISN 不同是新连接，重新计；切到全局模式后不再拒绝，SYN 改写给系统栈。
/// SYN|ACK、校验和错的 SYN 不路由。
#[tokio::test]
async fn syn_reject() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::with_config(
            dns,
            echo,
            "{ match: { port: 9 }, action: { type: reject } }, { match: { port: 10 }, action: { type: reject, method: drop } },",
            "{}",
        )
        .await;
    let client = v4(CLIENT, 5000);
    let rejected = v4(REMOTE, 9);
    let first = syn_packet(client, rejected, 1000, b"hi");
    host.send(first.clone()).await;
    let (src, dst, seq, ack, flags) = tcp_fields(&host.next_raw().await);
    assert_eq!((src, dst), (rejected, client), "从原来的目标回给客户端");
    assert_eq!((seq, ack), (0, 1000 + 2 + 1), "确认 SYN 和 TFO 数据");
    assert_eq!(flags, 0x14, "RST|ACK");
    // 一秒内重传：不再回、不再计
    host.send(first).await;
    host.quiet(Duration::from_millis(200)).await;
    assert_eq!(host.tunnel.stats().route_rejects, 1);

    // drop：没有回应，重传不重新路由；ISN 不同的新连接重新计
    let dropped = v4(REMOTE, 10);
    host.send(syn_packet(client, dropped, 1, b"")).await;
    host.send(syn_packet(client, dropped, 1, b"")).await;
    host.quiet(Duration::from_millis(200)).await;
    assert_eq!(host.tunnel.stats().route_drops, 1);
    host.send(syn_packet(client, dropped, 99, b"")).await;
    host.quiet(Duration::from_millis(200)).await;
    assert_eq!(host.tunnel.stats().route_drops, 2);

    // SYN|ACK、校验和错的 SYN 不路由
    let mut bad = syn_packet(v4(CLIENT, 5001), rejected, 1, b"");
    let last = bad.len() - 1;
    bad[last - 3] ^= 0xff;
    host.send(bad).await;
    host.send(syn(v4(CLIENT, 5002), rejected, true)).await;
    host.quiet(Duration::from_millis(200)).await;
    assert_eq!(host.tunnel.stats().route_rejects, 3);

    // IPv6
    let client6: SocketAddr = "[fdfe::1]:5000".parse().unwrap();
    let rejected6: SocketAddr = "[2001:db8::1]:9".parse().unwrap();
    host.send(syn_packet(client6, rejected6, 7, b"")).await;
    let (src, dst, _, ack, flags) = tcp_fields(&host.next_raw().await);
    assert_eq!((src, dst, ack, flags), (rejected6, client6, 8, 0x14));

    // 全局模式：记着的拒绝不算数，SYN 改写给系统栈
    host.tunnel.router().set_mode(crate::mode::Mode::Global);
    host.send(syn_packet(client, dropped, 1, b"")).await;
    let (src, dst, seq, _, flags) = tcp_fields(&host.next_raw().await);
    assert_eq!(
        dst,
        SocketAddr::from(([172, 19, 0, 1], host.port)),
        "交给监听"
    );
    assert_eq!((src.ip(), seq, flags), (IpAddr::from(PEER), 1, 0x02));

    let page = host.tunnel.shared().connections().read(0, 64, false);
    let record = page
        .connections
        .iter()
        .find(|c| c.destination == rejected.to_string())
        .unwrap();
    assert_eq!(record.reason, Some(crate::tunnel::Reason::Rejected));
    assert_eq!(record.chain, ["reject"]);
}

/// 交给出站：SYN 改写给系统栈，路由结果等 accept（这里没有真的 accept）；重传的 SYN 用同一个转换、
/// 不再记一条；客户端 RST 了就关账；没 accept 的过期后记"握手没完成"；同一个四元组的新 SYN 落在旧转换上
/// 也重新判（切回规则模式后被拒绝）。
#[tokio::test(start_paused = true)]
async fn syn_handoff() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::with_config(
        dns,
        echo,
        "{ match: { port: 9 }, action: { type: reject } },",
        "{}",
    )
    .await;
    let client = v4(CLIENT, 6000);
    let remote = v4(REMOTE, 7);
    host.send(syn_packet(client, remote, 1, b"")).await;
    let (src, ..) = tcp_fields(&host.next_raw().await);
    host.send(syn_packet(client, remote, 1, b"")).await;
    let (again, ..) = tcp_fields(&host.next_raw().await);
    assert_eq!(src, again, "重传的 SYN 用同一个转换端口");
    let records = |host: &Host| {
        host.tunnel
            .shared()
            .connections()
            .read(0, 64, false)
            .connections
    };
    assert_eq!(records(&host).len(), 1);
    assert_eq!(records(&host)[0].phase, "connecting");

    // 客户端放弃
    let rst = {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(CLIENT, REMOTE, 64)
            .tcp(6000, 7, 2, 0)
            .rst()
            .write(&mut packet, &[])
            .unwrap();
        packet
    };
    host.send(rst).await;
    // RST 照常交给系统栈
    let (.., flags) = tcp_fields(&host.next_raw().await);
    assert_eq!(flags & 0x04, 0x04);
    assert!(records(&host)[0].error.as_deref().unwrap().contains("放弃"));

    // 新的握手：重新判（新记录）；没 accept，过期后关账
    host.send(syn_packet(client, remote, 5, b"")).await;
    host.next_raw().await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let last = records(&host).into_iter().last().unwrap();
    assert_eq!(last.error.as_deref(), Some("握手没完成"));

    // 旧转换上的新 SYN 也要判：规则拒绝的端口
    let blocked = v4(REMOTE, 9);
    host.tunnel.router().set_mode(crate::mode::Mode::Global);
    host.send(syn_packet(client, blocked, 1, b"")).await;
    host.next_raw().await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    host.tunnel.router().set_mode(crate::mode::Mode::Rule);
    host.send(syn_packet(client, blocked, 50, b"")).await;
    let (.., flags) = tcp_fields(&host.next_raw().await);
    assert_eq!(flags, 0x14, "旧转换上的新连接照样被拒绝");
}

/// 走到嗅探规则的 SYN（docs/design/sniff.md 4.1）：不在 SYN 上判，改写给系统栈，accept 后读首包续判；
/// 后面按域名的拒绝这时还不知道。嗅探规则前面能判的照样在 SYN 上判（回 RST）。
#[tokio::test]
async fn syn_stops_at_sniff() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::with_config(
        dns,
        echo,
        "{ match: { port: 9 }, action: { type: reject } },
             { match: { network: tcp }, action: { type: sniff, protocol: tls } },
             { match: { port: 443 }, action: { type: reject } },",
        "{}",
    )
    .await;
    let client = v4(CLIENT, 5100);
    host.send(syn_packet(client, v4(REMOTE, 443), 1, b"")).await;
    let (.., flags) = tcp_fields(&host.next_raw().await);
    assert_eq!(flags, 0x02, "改写给系统栈的 SYN，不是 RST");
    let records = host
        .tunnel
        .shared()
        .connections()
        .read(0, 64, false)
        .connections;
    assert_eq!(records[0].phase, "connecting");
    assert_eq!(host.tunnel.stats().route_rejects, 0);

    host.send(syn_packet(client, v4(REMOTE, 9), 1, b"")).await;
    let (.., flags) = tcp_fields(&host.next_raw().await);
    assert_eq!(flags, 0x14, "嗅探规则前面的拒绝在 SYN 上回 RST");
}

/// 要等 DNS 的判决（fake-ip 换回域名、遇到 ip-cidr 规则）：SYN 先暂存，异步判完再回 RST，
/// RST 的源地址是客户端连的假 IP。
#[tokio::test]
async fn syn_judged_async() {
    let dns = udp_server(fake_dns).await;
    let text = format!(
            "dns:
  servers: [{{ tag: d, address: 'udp://{dns}' }}, {{ tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }}]
  rules: [{{ match: {{ purpose: client, qtype: [A, AAAA, HTTPS, SVCB] }}, server: fake }}]
  final: d
inbounds: [{{ tag: tun-in, type: tun, system-dns: true, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ ip-cidr: 127.0.0.0/8 }}, action: {{ type: reject }} }}]
  final: direct"
        );
    let mut host = Host::from_text(&text).await;
    // 先问 system-dns 拿到假 IP
    let mut query = vec![0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4];
    query.extend_from_slice(b"slow\x04test\x00\x00\x01\x00\x01");
    let client = v4(CLIENT, 7000);
    host.send(udp(client, v4(PEER, 53), &query)).await;
    let (p, packet) = host.next().await;
    let answer = p.payload(&packet);
    let fake: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    assert_eq!(fake[0], 198);
    // 连假 IP：反查出 slow.test，ip-cidr 规则要解析它（127.0.0.1），拒绝
    let target = v4(fake, 443);
    host.send(syn_packet(client, target, 1, b"")).await;
    let (src, dst, _, ack, flags) = tcp_fields(&host.next_raw().await);
    assert_eq!((src, dst, ack, flags), (target, client, 2, 0x14));
    let page = host.tunnel.shared().connections().read(0, 64, false);
    let record = page
        .connections
        .iter()
        .find(|c| c.network == Network::Tcp)
        .unwrap();
    assert_eq!(record.domain.as_deref(), Some("slow.test"));
    assert_eq!(record.reason, Some(crate::tunnel::Reason::Rejected));
}

/// 等判决期间：客户端 RST 了就关账（"放弃"）；换网时暂存的和等 accept 的都记成换网；
/// 校验和错的 RST 不能清掉等 accept 的连接。上游 DNS 不回答，判决一直等着。
#[tokio::test]
async fn syn_pending_lifecycle() {
    let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = silent.local_addr().unwrap();
    let echo = udp_server(|data| data.to_vec()).await;
    let text = format!(
            "dns:
  servers: [{{ tag: d, address: 'udp://{dns}' }}, {{ tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }}]
  rules: [{{ match: {{ purpose: client, qtype: [A, AAAA, HTTPS, SVCB] }}, server: fake }}]
  final: d
inbounds: [{{ tag: tun-in, type: tun, system-dns: true, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ ip-cidr: 127.0.0.0/8 }}, action: {{ type: reject }} }}, {{ match: {{ ip-cidr: 192.0.2.1/32 }}, action: {{ type: override, target: '{echo}' }} }}]
  final: direct"
        );
    let mut host = Host::from_text(&text).await;
    let mut query = vec![0, 9, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4];
    query.extend_from_slice(b"slow\x04test\x00\x00\x01\x00\x01");
    let client = v4(CLIENT, 7100);
    host.send(udp(client, v4(PEER, 53), &query)).await;
    let (p, packet) = host.next().await;
    let answer = p.payload(&packet);
    let fake: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    let target = v4(fake, 443);
    let tcp_records = |host: &Host| {
        host.tunnel
            .shared()
            .connections()
            .read(0, 64, false)
            .connections
            .into_iter()
            .filter(|c| c.network == Network::Tcp)
            .collect::<Vec<_>>()
    };
    let rst_packet = |seq: u32| {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(CLIENT, fake, 64)
            .tcp(7100, 443, seq, 0)
            .rst()
            .write(&mut packet, &[])
            .unwrap();
        packet
    };

    // 判决等着 DNS：客户端放弃
    host.send(syn_packet(client, target, 1, b"")).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(tcp_records(&host)[0].phase, "connecting");
    host.send(rst_packet(2)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        tcp_records(&host)[0]
            .error
            .as_deref()
            .unwrap()
            .contains("放弃")
    );

    // 又一个等着的，加一个等 accept 的（直连的 192.0.2.1:7）；校验和错的 RST 清不掉等 accept 的
    host.send(syn_packet(client, target, 10, b"")).await;
    let other = v4(CLIENT, 7101);
    host.send(syn_packet(other, v4(REMOTE, 7), 1, b"")).await;
    host.next_raw().await;
    let mut bad = {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(CLIENT, REMOTE, 64)
            .tcp(7101, 7, 2, 0)
            .rst()
            .write(&mut packet, &[])
            .unwrap();
        packet
    };
    let last = bad.len() - 1;
    bad[last - 2] ^= 0xff;
    host.send(bad).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        tcp_records(&host)
            .iter()
            .all(|c| c.phase != "closed" || c.error.as_deref().unwrap_or("").contains("放弃"))
    );

    // 换网：两个都记成换网
    host.tunnel.reset();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let records = tcp_records(&host);
    assert_eq!(records.len(), 3);
    for record in &records[1..] {
        assert_eq!(
            record.reason,
            Some(crate::tunnel::Reason::NetworkChanged),
            "{record:?}"
        );
    }
    drop(silent);
}

/// TUN 经 WireGuard（假的对端）：TCP 直通（地址改写、MSS 压到隧道放得下、回包改回来、宿主关闭时两边 RST）、
/// UDP、ping 都走隧道。
#[tokio::test]
async fn wireguard_passthrough() {
    use crate::outbound::wireguard::fake;
    let mut peer = fake::Peer::new().await;
    let dns = udp_server(fake_dns).await;
    let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, system-dns: true, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
{}route:
  rules: [{{ match: {{ ip-cidr: ['10.77.0.0/24', 'fd77::/64'] }}, action: {{ type: route, outbound: wg }} }}]
  final: direct",
            fake::endpoint(peer.addr())
        );
    let mut host = Host::from_text(&text).await;
    let client = v4(CLIENT, 8000);
    let target = v4([10, 77, 0, 9], 80);
    let tcp = |seq: u32, ack: Option<u32>, syn: bool, payload: &[u8]| {
        let mut builder = PacketBuilder::ipv4(CLIENT, [10, 77, 0, 9], 64).tcp(8000, 80, seq, 65535);
        if syn {
            builder = builder.syn();
        }
        if let Some(ack) = ack {
            builder = builder.ack(ack);
        }
        let builder = builder
            .options(&[etherparse::TcpOptionElement::MaximumSegmentSize(1460)])
            .unwrap();
        let mut packet = Vec::new();
        builder.write(&mut packet, payload).unwrap();
        packet
    };
    let mss_of = |packet: &[u8]| {
        let headers = etherparse::PacketHeaders::from_ip_slice(packet).unwrap();
        let Some(etherparse::TransportHeader::Tcp(tcp)) = headers.transport else {
            panic!()
        };
        tcp.options_iterator()
            .find_map(|o| match o {
                Ok(etherparse::TcpOptionElement::MaximumSegmentSize(mss)) => Some(mss),
                _ => None,
            })
            .unwrap()
    };

    host.send(tcp(100, None, true, b"")).await;
    let inner = tokio::time::timeout(TIMEOUT, peer.recv()).await.unwrap();
    let p = packet::parse(&inner).unwrap();
    assert_eq!(p.src.ip(), IpAddr::from([10, 77, 0, 2]), "源换成端点的地址");
    assert_eq!(p.dst, target);
    assert!(packet::checksums_ok(&inner));
    assert_eq!(mss_of(&inner), 1420 - 40, "MSS 压到隧道放得下");
    let local = p.src;

    // 远端回 SYN-ACK
    let mut syn_ack = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .tcp(80, local.port(), 5000, 65535)
        .syn()
        .ack(101)
        .options(&[etherparse::TcpOptionElement::MaximumSegmentSize(1460)])
        .unwrap()
        .write(&mut syn_ack, &[])
        .unwrap();
    peer.send(&syn_ack).await;
    let back = host.next_raw().await;
    let (src, dst, seq, ack, flags) = tcp_fields_with_options(&back);
    assert_eq!(
        (src, dst, seq, ack, flags),
        (target, client, 5000, 101, 0x12)
    );
    assert_eq!(mss_of(&back), 1420 - 40);
    let records = host
        .tunnel
        .shared()
        .connections()
        .read(0, 64, false)
        .connections;
    let record = records.iter().find(|c| c.network == Network::Tcp).unwrap();
    assert_eq!(record.phase, "connecting", "客户端还没确认 SYN-ACK");

    // 数据（确认了远端的 SYN-ACK：建立）
    host.send(tcp(101, Some(5001), false, b"GET")).await;
    let inner = tokio::time::timeout(TIMEOUT, peer.recv()).await.unwrap();
    assert!(inner.ends_with(b"GET"));
    let records = host
        .tunnel
        .shared()
        .connections()
        .read(0, 64, false)
        .connections;
    let record = records.iter().find(|c| c.network == Network::Tcp).unwrap();
    assert_eq!(record.phase, "active");
    assert_eq!(record.chain, ["wg"]);

    // 隧道后面的路由器报路径 MTU：换回客户端的样子交给它（引用的是客户端发出的那个包，由客户端连的地址发来）
    host.send(tcp(104, Some(5001), false, &[7u8; 1300])).await;
    let big = tokio::time::timeout(TIMEOUT, peer.recv()).await.unwrap();
    let mut ptb = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .icmpv4(etherparse::Icmpv4Type::DestinationUnreachable(
            etherparse::icmpv4::DestUnreachableHeader::FragmentationNeeded { next_hop_mtu: 1280 },
        ))
        .write(&mut ptb, &big[..548])
        .unwrap();
    peer.send(&ptb).await;
    let back = host.next_raw().await;
    assert_eq!(
        IpAddr::from(<[u8; 4]>::try_from(&back[12..16]).unwrap()),
        target.ip(),
        "由客户端连的地址发来"
    );
    assert_eq!((back[20], back[21]), (3, 4));
    assert_eq!(u16::from_be_bytes([back[26], back[27]]), 1280);
    let quoted = packet::quoted_tcp(&back[28..]).unwrap();
    assert_eq!(
        (quoted.src, quoted.dst),
        (client, target),
        "引用换回客户端视角"
    );
    // 不合理的 MTU（不小于原包长）不转
    let mut bogus = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .icmpv4(etherparse::Icmpv4Type::DestinationUnreachable(
            etherparse::icmpv4::DestUnreachableHeader::FragmentationNeeded { next_hop_mtu: 1400 },
        ))
        .write(&mut bogus, &big[..548])
        .unwrap();
    peer.send(&bogus).await;

    // UDP、ping 也走隧道
    host.send(udp(client, v4([10, 77, 0, 9], 53), b"q")).await;
    let inner = tokio::time::timeout(TIMEOUT, peer.recv()).await.unwrap();
    let p = packet::parse(&inner).unwrap();
    assert_eq!(
        (p.src.ip(), p.dst.port()),
        (IpAddr::from([10, 77, 0, 2]), 53)
    );
    let mut reply = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .udp(53, p.src.port())
        .write(&mut reply, b"a")
        .unwrap();
    peer.send(&reply).await;
    let (p, packet) = host.next().await;
    assert_eq!(
        (p.src, p.dst, p.payload(&packet)),
        (v4([10, 77, 0, 9], 53), client, &b"a"[..])
    );

    host.send(echo_request(CLIENT, [10, 77, 0, 9], 3, 1, b"ping"))
        .await;
    let inner = tokio::time::timeout(TIMEOUT, peer.recv()).await.unwrap();
    let sliced = etherparse::SlicedPacket::from_ip(&inner).unwrap();
    let Some(etherparse::TransportSlice::Icmpv4(icmp)) = sliced.transport else {
        panic!()
    };
    let etherparse::Icmpv4Type::EchoRequest(echo) = icmp.icmp_type() else {
        panic!()
    };
    let mut answer = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 9], [10, 77, 0, 2], 64)
        .icmpv4(etherparse::Icmpv4Type::EchoReply(echo))
        .write(&mut answer, icmp.payload())
        .unwrap();
    peer.send(&answer).await;
    let reply = host.next_raw().await;
    assert_eq!(reply[20], 0, "Echo Reply 回到客户端");
    assert_eq!(&reply[24..26], &3u16.to_be_bytes(), "客户端的 ID");

    // 宿主关闭直通的连接：客户端收到 RST（序号是远端的下一个），对端也收到 RST
    let id = records
        .iter()
        .find(|c| c.network == Network::Tcp)
        .unwrap()
        .id;
    assert!(host.tunnel.shared().connections().close(id));
    let rst = tokio::time::timeout(Duration::from_secs(3), host.next_raw())
        .await
        .unwrap();
    let (src, dst, seq, _, flags) = tcp_fields_with_options(&rst);
    assert_eq!((src, dst, seq, flags), (target, client, 5001, 0x04));
    let inner = tokio::time::timeout(TIMEOUT, peer.recv()).await.unwrap();
    let (_, _, seq, _, flags) = tcp_fields_with_options(&inner);
    assert_eq!(
        (seq, flags),
        (101, 0x04),
        "对端的 RST 序号是它自己确认到的位置"
    );
}

/// 同 [`tcp_fields`]，TCP 头可以带选项。
fn tcp_fields_with_options(packet: &[u8]) -> (SocketAddr, SocketAddr, u32, u32, u8) {
    let p = packet::parse(packet).expect("TCP 包");
    assert!(packet::checksums_ok(packet), "校验和");
    let headers = etherparse::PacketHeaders::from_ip_slice(packet).unwrap();
    let Some(etherparse::TransportHeader::Tcp(tcp)) = headers.transport else {
        panic!()
    };
    let flags = (u8::from(tcp.fin))
        | (u8::from(tcp.syn) << 1)
        | (u8::from(tcp.rst) << 2)
        | (u8::from(tcp.ack) << 4);
    (
        p.src,
        p.dst,
        tcp.sequence_number,
        tcp.acknowledgment_number,
        flags,
    )
}

/// 系统 DNS 的查询不占 UDP 映射：映射名额满了也照样回答，每个查询换源端口也不会占满名额。
#[tokio::test]
async fn system_dns_needs_no_mapping() {
    let dns = udp_server(fake_dns).await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::with_limits(dns, echo, "{ udp-mappings: 1 }").await;
    let remote = v4(REMOTE, 7);

    // 唯一的映射名额给了普通 UDP，第二个来源的包丢掉
    host.send(udp(v4(CLIENT, 5000), remote, b"ping")).await;
    assert_eq!(host.next().await.0.src, remote);
    host.send(udp(v4(CLIENT, 5001), remote, b"ping")).await;

    let mut query = vec![0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
    query.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
    for port in 6000..6005 {
        let client = v4(CLIENT, port);
        host.send(udp(client, v4(PEER, 53), &query)).await;
        let (p, packet) = host.next().await;
        assert_eq!((p.src, p.dst), (v4(PEER, 53), client));
        assert_eq!(&p.payload(&packet)[..2], &[0, 7]);
    }
    let stats = host.tunnel.stats();
    assert_eq!(stats.udp_mappings, 1);
    assert_eq!(stats.udp_mapping_rejects, 1);
}

/// IPv6 的 system-dns 地址一样不建映射；超过 MTU 的应答分片写回，源地址是查询的目标。
/// 超过客户端能收的大小时换成本地的 TC 应答（docs/design/dns-transport.md 3.2）。
#[tokio::test]
async fn system_dns_ipv6_fragmented() {
    // 一个很长的应答：问题后面补 3000 字节（客户端不解析内容，这里只看地址和完整性）
    let dns = udp_server(|query| {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        answer.extend_from_slice(&[0; 3000]);
        answer
    })
    .await;
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::start(dns, echo).await;
    let client: SocketAddr = "[fdfe::1]:5000".parse().unwrap();
    let system_dns: SocketAddr = "[fdfe::2]:53".parse().unwrap();
    // 不带 OPT 的查询只能收 512 字节：拿到本地的 TC 应答（只有头和问题），没有分片
    let mut plain = vec![0, 8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7];
    plain.extend_from_slice(b"example\x03com\x00\x00\x01\x00\x01");
    host.send(udp(client, system_dns, &plain)).await;
    let (p, packet) = host.next().await;
    assert_eq!((p.src, p.dst), (system_dns, client));
    let answer = p.payload(&packet);
    assert_eq!(&answer[..2], &[0, 8]);
    assert_eq!(answer[2] & 0x82, 0x82, "QR、TC");
    assert_eq!(answer.len(), plain.len());

    // 带 OPT 声明能收 4096 字节：完整的应答分片写回
    let mut query = plain.clone();
    query[1] = 9;
    query[11] = 1;
    query.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
    host.send(udp(client, system_dns, &query)).await;

    let mut r = Reassembler::default();
    let packet = loop {
        let f = tokio::time::timeout(TIMEOUT, host.sent.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(f.len() <= MTU);
        if let Push::Done(packet) = r.push(&f) {
            break packet;
        }
    };
    let p = packet::parse(&packet).unwrap();
    assert_eq!((p.src, p.dst), (system_dns, client));
    let answer = p.payload(&packet);
    assert_eq!(
        (&answer[..2], answer.len()),
        (&[0, 9][..], query.len() + 3000)
    );
    assert_eq!(host.tunnel.stats().udp_mappings, 0);
}

#[tokio::test]
async fn bad_packets_are_dropped_alone() {
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::start(v4([127, 0, 0, 1], 53), echo).await;
    let client = v4(CLIENT, 5000);
    let remote = v4(REMOTE, 7);

    let mut fragment = udp(client, remote, &[0; 100]);
    fragment[6] |= 0x20;
    host.send(fragment).await;
    let mut zero_len = udp(client, remote, b"x");
    zero_len[24..26].fill(0);
    host.send(zero_len).await;
    host.send(vec![0x45, 0, 0]).await;
    // 发往 system-dns 地址其他端口的 TCP、网段里的广播：丢掉
    host.send(syn(client, v4(PEER, 80), false)).await;
    host.send(udp(client, v4([172, 19, 0, 3], 137), b"x")).await;
    // 不是 SYN、没有转换的 TCP 包
    host.send(syn(client, v4([1, 2, 3, 4], 80), true)).await;
    // 环回地址
    host.send(udp(client, echo, b"x")).await;

    // 上面的包都没有写回网卡，入站也还在
    host.send(udp(client, remote, b"ping")).await;
    let (p, packet) = host.next().await;
    assert_eq!((p.src, p.payload(&packet)), (remote, &b"ping"[..]));
    let stats = host.tunnel.stats();
    assert_eq!(stats.udp_tun_received, 3);
    assert_eq!(stats.udp_tun_filtered, 2);
    assert_eq!(stats.udp_client_sent, 1);
}

#[tokio::test]
async fn udp_fragments() {
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::start(v4([127, 0, 0, 1], 53), echo).await;
    let (client, remote) = (v4(CLIENT, 5000), v4(REMOTE, 7));
    let data: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();

    // 发出去的分片重组后转发，回包超过 MTU，分片写回
    for f in frag::split(&udp(client, remote, &data), MTU, 1) {
        host.send(f).await;
    }
    let mut r = Reassembler::default();
    let packet = loop {
        let f = tokio::time::timeout(TIMEOUT, host.sent.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(f.len() <= MTU);
        if let Push::Done(packet) = r.push(&f) {
            break packet;
        }
    };
    let p = packet::parse(&packet).unwrap();
    assert_eq!(
        (p.src, p.dst, p.payload(&packet)),
        (remote, client, &data[..])
    );
    let stats = host.tunnel.stats();
    assert_eq!((stats.udp_tun_received, stats.udp_client_sent), (1, 1));
}

/// 换网时没收齐的分片丢掉：换网前收到的前几片，和换网后到的其余几片拼不成包；之后的包照常。
#[tokio::test]
async fn fragments_dropped_on_network_change() {
    let echo = udp_server(|data| data.to_vec()).await;
    let mut host = Host::start(v4([127, 0, 0, 1], 53), echo).await;
    let (client, remote) = (v4(CLIENT, 5000), v4(REMOTE, 7));
    let data: Vec<u8> = (0..4000u32).map(|i| i as u8).collect();
    let whole = udp(client, remote, &data);
    let mut fragments = frag::split(&whole, MTU, 1);
    host.send(fragments.next().unwrap()).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    host.tunnel.reset();
    for f in fragments {
        host.send(f).await;
    }
    host.quiet(Duration::from_millis(300)).await;
    host.send(udp(client, remote, b"ping")).await;
    let (p, packet) = host.next().await;
    assert_eq!((p.src, p.payload(&packet)), (remote, &b"ping"[..]));
}

#[tokio::test]
async fn tcp_rewrite() {
    tcp_rewrite_on(Nic::Flow).await;
    tcp_rewrite_on(Nic::Direct).await;
}

async fn tcp_rewrite_on(nic: Nic) {
    let unused = v4([127, 0, 0, 1], 9);
    let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://{unused}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, system-dns: true, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
        );
    let mut host = Host::from_text_on(&text, nic).await;
    let client = v4(CLIENT, 5001);
    let target = v4([1, 2, 3, 4], 443);
    let listener = v4(CLIENT, host.port);

    // 客户端的 SYN 改写成从网卡的下一个地址发往监听
    host.send(syn(client, target, false)).await;
    let (p, _) = host.next().await;
    assert_eq!((p.dst, p.src.ip()), (listener, IpAddr::from(PEER)));
    let nat = p.src;

    // 重传的 SYN 用同一个转换端口
    host.send(syn(client, target, false)).await;
    assert_eq!(host.next().await.0.src, nat);

    // 系统的回包改回"目标 → 客户端"
    host.send(syn(listener, nat, true)).await;
    let (p, _) = host.next().await;
    assert_eq!((p.src, p.dst), (target, client));
}

/// 转换端口用完时新连接的 SYN 回 RST，客户端马上失败（不是悄悄丢掉、让它一遍遍重传）。
#[tokio::test]
async fn rst_when_ports_run_out() {
    let unused = v4([127, 0, 0, 1], 9);
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{unused}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
    );
    let mut host = Host::from_text_with(&text, Nic::Flow, Some(1..=1)).await;
    let target = v4([1, 2, 3, 4], 443);
    host.send(syn(v4(CLIENT, 6000), target, false)).await;
    assert_eq!(host.next().await.0.src, v4(PEER, 1));
    host.send(syn(v4(CLIENT, 6001), target, false)).await;
    let (src, dst, _, ack, flags) = tcp_fields(&host.next_raw().await);
    assert_eq!(
        (src, dst, ack, flags),
        (target, v4(CLIENT, 6001), 1001, 0x14)
    );
    let page = host.tunnel.shared().connections().read(0, 16, false);
    assert!(
        page.connections
            .iter()
            .any(|c| c.error.as_deref() == Some("转换端口用完了"))
    );
}

/// 只有判决过的 SYN 能分转换端口：带 RST 的 SYN 找不到转换就丢掉，不会建一个占着端口；
/// 同一个连接后面的包也就没有转换。正常的 SYN 照常判、照常改写。
#[tokio::test]
async fn only_judged_syn_allocates() {
    let unused = v4([127, 0, 0, 1], 9);
    let mut host = Host::start(unused, unused).await;
    let client = v4(CLIENT, 5003);
    let target = v4([1, 2, 3, 4], 443);
    let mut syn_rst = Vec::new();
    PacketBuilder::ipv4(CLIENT, [1, 2, 3, 4], 64)
        .tcp(5003, 443, 1000, 65535)
        .syn()
        .rst()
        .write(&mut syn_rst, &[])
        .unwrap();
    host.send(syn_rst).await;
    host.send(syn(client, target, true)).await;
    host.quiet(Duration::from_millis(200)).await;
    host.send(syn(client, target, false)).await;
    let (p, _) = host.next().await;
    assert_eq!((p.dst.port(), p.src.ip()), (host.port, IpAddr::from(PEER)));
}

/// 包流：一次交进来的包在一轮里处理完，写出的包整批交给宿主；一轮最多 [`ROUND_EVENTS`] 个，多的下一轮。
#[tokio::test]
async fn flow_writes_a_round_at_once() {
    let unused = v4([127, 0, 0, 1], 9);
    let mut host = Host::start(unused, unused).await;
    let client = v4(CLIENT, 5001);
    let target = v4([1, 2, 3, 4], 443);
    let listener = v4(CLIENT, host.port);
    host.send(syn(client, target, false)).await;
    let nat = host.next().await.0.src;
    let Wire::Flow { batches, .. } = &host.wire else {
        unreachable!()
    };
    let batches = batches.clone();
    assert_eq!(*batches.lock().unwrap(), [1]);

    // 系统栈的回包：一批 10 个，原地改写，一次交出去
    host.send_all(vec![syn(listener, nat, true); 10]);
    for _ in 0..10 {
        assert_eq!(host.next().await.0.src, target);
    }
    assert_eq!(*batches.lock().unwrap(), [1, 10]);

    // 40 个：一轮 32 个，剩下的下一轮
    host.send_all(vec![syn(listener, nat, true); ROUND_EVENTS + 8]);
    for _ in 0..ROUND_EVENTS + 8 {
        host.next().await;
    }
    assert_eq!(*batches.lock().unwrap(), [1, 10, ROUND_EVENTS, 8]);
}

/// 包流：一批交进来过了高水位就暂停，收包循环排空后带着同一个 id 通知继续。
#[tokio::test]
async fn flow_pauses_and_resumes() {
    let unused = v4([127, 0, 0, 1], 9);
    let host = Host::start(unused, unused).await;
    // 解析不出来的包：内核收下就丢
    let mut junk = vec![0u8; 1000];
    junk[0] = 0x45;
    let input = host.send_all(vec![junk; 200]).unwrap();
    assert_eq!(input.status, platform::TunStatus::Paused(1));
    let Wire::Flow { resumes, .. } = &host.wire else {
        unreachable!()
    };
    tokio::time::timeout(TIMEOUT, async {
        while resumes.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("等不到恢复");
    assert_eq!(*resumes.lock().unwrap(), [1]);
}

/// 一个 UDP 流一下来了一大批（比映射的队列长得多）：一个都不丢。收包不经过 tokio 的 I/O，收包循环要自己记
/// 协作额度、按时让出；一直不让出的话，网卡收空之前被它唤醒的映射任务都跑不了（多线程运行时里它在这个线程的
/// LIFO 槽里，别的线程偷不走），映射的队列满了之后的包全丢。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_burst_not_starved() {
    const BURST: usize = 1000;
    // 接收端在单独的线程上收，不受运行时调度的影响；缓冲调大，一时收得慢也不丢
    let sink = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket2::SockRef::from(&sink)
        .set_recv_buffer_size(4 << 20)
        .unwrap();
    sink.set_read_timeout(Some(TIMEOUT)).unwrap();
    let target = sink.local_addr().unwrap();
    let received = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counting = received.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        while sink.recv(&mut buf).is_ok() {
            counting.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    });
    let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ ip-cidr: 192.0.2.1/32 }}, action: {{ type: override, target: '{target}' }} }}]
  final: direct"
        );
    let host = Host::from_text_on(&text, Nic::Direct).await;
    let (client, remote) = (v4(CLIENT, 5000), v4(REMOTE, 7));
    let arrived = |n: usize| {
        let received = received.clone();
        async move {
            let waited = tokio::time::timeout(TIMEOUT, async {
                while received.load(std::sync::atomic::Ordering::Relaxed) < n {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            let got = received.load(std::sync::atomic::Ordering::Relaxed);
            assert!(waited.is_ok(), "接收端只收到 {got} 个，应该是 {n} 个");
        }
    };
    // 先建好 flow（路由、通道），后面的包直接转发
    host.send(udp(client, remote, b"first")).await;
    arrived(1).await;
    host.send_all(vec![udp(client, remote, &[7; 64]); BURST]);
    arrived(1 + BURST).await;
}

/// 可读的通知是边沿触发的网卡（[`Nic::Edge`]）：一次来了好几轮的包，收包循环要接着收完，不能没收空就回去等，
/// 否则剩下的包等不到通知，要卡到下一个新包来。收包被信号打断也一样，马上再收。
#[tokio::test]
async fn edge_triggered_burst_drains() {
    let unused = v4([127, 0, 0, 1], 9);
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{unused}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}"
    );
    let mut host = Host::from_text_on(&text, Nic::Edge).await;
    let (client, target) = (v4(CLIENT, 5001), v4([1, 2, 3, 4], 443));
    let listener = v4(CLIENT, host.port);
    host.send(syn(client, target, false)).await;
    let nat = host.next().await.0.src;
    // 系统栈的回包，三轮多一点，最前面收包时被信号打断一次
    let burst = ROUND_EVENTS * 3 + 4;
    let Wire::Direct(inbox) = &host.wire else {
        unreachable!()
    };
    inbox.push_all(
        std::iter::once(Err(io::ErrorKind::Interrupted.into()))
            .chain((0..burst).map(|_| Ok(syn(listener, nat, true)))),
    );
    for _ in 0..burst {
        assert_eq!(host.next().await.0.src, target);
    }
}

/// 网卡的错误：收包时被打断、内存或缓冲暂时不够，退避一下再收，入站不结束；写回时队列满了、只写了一部分、
/// 写失败，都只丢那一个包（不把剩下的部分当成新包再写）；别的收包错误让入站结束。
#[cfg(unix)]
#[tokio::test]
async fn device_errors() {
    let echo = udp_server(|data| data.to_vec()).await;
    let text = format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:9' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ ip-cidr: 192.0.2.1/32 }}, action: {{ type: override, target: '{echo}' }} }}]
  final: direct"
    );
    let mut host = Host::from_text_on(&text, Nic::Direct).await;
    let Wire::Direct(inbox) = &host.wire else {
        unreachable!()
    };
    let inbox = inbox.clone();
    let (client, remote) = (v4(CLIENT, 5000), v4(REMOTE, 7));
    let os = io::Error::from_raw_os_error;

    for error in [
        os(libc::ENOBUFS),
        os(libc::ENOMEM),
        io::ErrorKind::Interrupted.into(),
    ] {
        inbox.push_result(Err(error));
    }
    host.send(udp(client, remote, b"ping")).await;
    let (p, packet) = host.next().await;
    assert_eq!((p.src, p.payload(&packet)), (remote, &b"ping"[..]));

    for result in [
        Err(os(libc::ENOSPC)),
        Ok(1),
        Err(os(libc::EMSGSIZE)),
        Err(io::ErrorKind::WouldBlock.into()),
    ] {
        let before = host.tunnel.stats();
        inbox.fail_next_write(result);
        host.send(udp(client, remote, b"lost")).await;
        host.quiet(Duration::from_millis(100)).await;
        host.send(udp(client, remote, b"ping")).await;
        let (p, packet) = host.next().await;
        assert_eq!(p.payload(&packet), b"ping");
        let stats = host.tunnel.stats();
        assert_eq!(
            stats.udp_client_send_failures,
            before.udp_client_send_failures + 1
        );
        assert_eq!(stats.udp_client_sent, before.udp_client_sent + 1);
    }

    // 两个分片都写失败，仍然只丢了一个 UDP 回包。
    let before = host.tunnel.stats().udp_client_send_failures;
    for _ in 0..2 {
        inbox.fail_next_write(Err(os(libc::ENOSPC)));
    }
    for fragment in frag::split(&udp(client, remote, &[0; 2000]), MTU, 2) {
        host.send(fragment).await;
    }
    tokio::time::timeout(TIMEOUT, async {
        while host.tunnel.stats().udp_client_send_failures == before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(inbox.writes.lock().unwrap().is_empty());
    assert_eq!(host.tunnel.stats().udp_client_send_failures, before + 1);

    inbox.push_result(Err(os(libc::EBADF)));
    let result = tokio::time::timeout(TIMEOUT, &mut host.serving)
        .await
        .expect("入站该结束了")
        .unwrap();
    assert!(format!("{:#}", result.unwrap_err()).contains("从 TUN 网卡收包失败"));
}

/// 重载：记着的拒绝、ping flow、UDP 映射都不算数了，同一个来源发往同一个目标的按新规则走；
/// 已经交给系统栈、等 accept 的 SYN 照旧用判它的那份配置。
#[tokio::test]
async fn reload_reroutes() {
    let dns = udp_server(fake_dns).await;
    let (a, b) = (
        udp_server(|_| b"A".to_vec()).await,
        udp_server(|_| b"B".to_vec()).await,
    );
    let text = |rules: &str| {
        format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: tun-in, type: tun, system-dns: true, mtu: {MTU}, address: [172.19.0.1/30, 'fdfe::1/126'] }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ rules: [{rules}], final: direct }}"
        )
    };
    let udp_to = |to: SocketAddr| {
        format!(
            "{{ match: {{ network: udp, ip-cidr: 192.0.2.1/32 }}, action: {{ type: override, target: '{to}' }} }}"
        )
    };
    let reject = "{ match: { ip-cidr: 198.51.100.0/24 }, action: { type: reject } }";
    let mut host = Host::from_text(&text(&format!("{}, {reject}", udp_to(a)))).await;
    let client = v4(CLIENT, 40000);
    let (remote, refused) = (v4([192, 0, 2, 1], 9000), v4([198, 51, 100, 1], 443));

    host.send(udp(client, remote, b"x")).await;
    let (p, packet) = host.next().await;
    assert_eq!(p.payload(&packet), b"A");
    host.send(syn(client, refused, false)).await;
    let (p, packet) = host.next().await;
    assert!(p.is_rst(&packet), "旧规则拒绝");
    host.send(echo_request(CLIENT, [198, 51, 100, 1], 1, 1, b"x"))
        .await;
    let icmp = host.next_raw().await;
    assert_eq!((icmp[20], icmp[21]), (3, 1), "主机不可达");
    // 判完、写回了网卡，还没 accept
    let waiting = v4(CLIENT, 40001);
    host.send(syn(waiting, v4([192, 0, 2, 7], 443), false))
        .await;
    host.next().await;

    let inputs = crate::Inputs::from(Config::parse(&text(&udp_to(b))).unwrap());
    let next = Arc::new(
        crate::build::build_with(
            &inputs,
            inputs.rule_sets().unwrap(),
            &Default::default(),
            true,
            Some(&host.tunnel.carry()),
        )
        .unwrap(),
    );
    let backend = FakeEcho::new(true);
    next.set_echo_backend(backend.clone());
    host.live.publish(next);

    host.send(udp(client, remote, b"x")).await;
    let (p, packet) = host.next().await;
    assert_eq!(p.payload(&packet), b"B");
    // 同一个 SYN（同一个序号）重传：不再按记着的拒绝回 RST，交给系统栈
    host.send(syn(client, refused, false)).await;
    let (p, packet) = host.next().await;
    assert!(
        !p.is_rst(&packet) && p.dst.port() == host.port,
        "{:?}",
        p.dst
    );
    host.send(echo_request(CLIENT, [198, 51, 100, 1], 1, 2, b"x"))
        .await;
    assert_eq!(host.next_raw().await[20], 0, "Echo Reply");

    let page = host.tunnel.shared().connections().read(0, 64, false);
    let pending = page
        .connections
        .iter()
        .find(|c| c.source == waiting.to_string())
        .unwrap();
    assert_eq!(pending.reason, None, "等 accept 的还在");
}
