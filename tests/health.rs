//! 健康检查和自动分组的端到端测试。
//!
//! ```text
//! 客户端 ─▶ 实例 C（auto / backup 分组 → socks 出站 a、b）─┬─▶ 上游 A ─▶ 测试服务器 A
//!                                                      └─▶ 上游 B ─▶ 测试服务器 B
//! ```
//!
//! 两个上游都把发往 `PROBE_PORT` 的连接改写到各自的测试服务器，所以经过 a 和 b 的健康检查
//! 访问的是同一个测试地址，结果却可以分别控制（延迟、状态码、不回应）。
//! 业务连接发往 7 端口，被改写到各自的名牌服务器，用来分辨走了哪个上游。
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use scepter::{Control, GroupInfo, Instance};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use common::{
    Client, connect_named, fake_dns, free_port, ip_addr, name_server, server, start, whoami,
};

/// 健康检查访问的地址（不需要真的有服务，上游会改写它）。
const PROBE_PORT: u16 = 9;

/// 可控的 HTTP 测试服务器。
#[derive(Default)]
struct Behavior {
    status: AtomicU16,
    delay_ms: AtomicU64,
    /// 收到请求后一直不回。
    hang: AtomicBool,
    /// 收到了几个请求。
    requests: AtomicUsize,
    /// 挂着的请求里，有几个被对方关掉了连接。
    closed: AtomicUsize,
}

async fn http_server(behavior: Arc<Behavior>) -> SocketAddr {
    behavior.status.store(204, Ordering::Relaxed);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let behavior = behavior.clone();
            tokio::spawn(async move {
                // 读完请求头
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.ends_with(b"\r\n\r\n") {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    request.extend_from_slice(&buf[..n]);
                }
                assert!(request.starts_with(b"HEAD /generate_204 HTTP/1.1\r\n"));
                behavior.requests.fetch_add(1, Ordering::Relaxed);
                if behavior.hang.load(Ordering::Relaxed) {
                    let _ = stream.read(&mut buf).await;
                    behavior.closed.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let delay = behavior.delay_ms.load(Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let status = behavior.status.load(Ordering::Relaxed);
                let _ = stream
                    .write_all(format!("HTTP/1.1 {status} X\r\n\r\n").as_bytes())
                    .await;
            });
        }
    });
    addr
}

struct Upstream {
    port: u16,
    behavior: Arc<Behavior>,
    instance: Option<Instance>,
}

async fn upstream(dns: SocketAddr, name: u8) -> Upstream {
    let behavior = Arc::new(Behavior::default());
    let http = http_server(behavior.clone()).await;
    let named = name_server(name).await;
    let port = free_port().await;
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules:
    - {{ match: {{ port: 7 }}, action: {{ type: override, target: '{named}' }} }}
    - {{ match: {{ port: {PROBE_PORT} }}, action: {{ type: override, target: '{http}' }} }}
  final: direct"
    ))
    .await;
    Upstream {
        port,
        behavior,
        instance: Some(instance),
    }
}

struct Setup {
    port: u16,
    c: Instance,
    a: Upstream,
    b: Upstream,
}

/// 实例 C：节点 a、b 之外的节点写在 `nodes`，`groups` 是分组的配置（成员是 a、b 等），
/// 两者都是 YAML 列表项（每项一行 `  - ...`，可以为空），路由 final 到 `route`。
/// `extra` 接在配置最后（比如 `limits`）。
async fn setup(nodes: &str, groups: &str, route: &str, extra: &str) -> Setup {
    let dns = server(fake_dns).await;
    let (a, b) = (upstream(dns, b'A').await, upstream(dns, b'B').await);
    let port = free_port().await;
    let c = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds:
{nodes}
  - {{ tag: a, type: socks, server: '127.0.0.1:{}' }}
  - {{ tag: b, type: socks, server: '127.0.0.1:{}' }}
groups:
{groups}
route: {{ final: {route} }}
{extra}",
        a.port, b.port
    ))
    .await;
    Setup { port, c, a, b }
}

fn group(control: &Control, tag: &str) -> GroupInfo {
    control.groups().into_iter().find(|g| g.tag == tag).unwrap()
}

/// 等到 `done` 成立，最多 5 秒。
async fn wait_for(control: &Control, tag: &str, what: &str, done: impl Fn(&GroupInfo) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let info = group(control, tag);
        if done(&info) {
            return;
        }
        if tokio::time::Instant::now() > deadline {
            panic!("等 {what} 超时: {info:?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

const PROBE_URL: &str = "url: 'http://127.0.0.1:9/generate_204'";

/// url-test 选最快的；没被用过的分组不测（空闲）；被用到后才测，用到之前先用第一个成员。
#[tokio::test]
async fn url_test_picks_fastest() {
    let setup = setup(
        "",
        &format!("  - {{ tag: auto, type: url-test, members: [a, b], {PROBE_URL}, interval: 1m }}"),
        "auto",
        "",
    )
    .await;
    setup.a.behavior.delay_ms.store(300, Ordering::Relaxed);
    let control = setup.c.control();

    tokio::time::sleep(Duration::from_millis(200)).await;
    let info = group(&control, "auto");
    assert!(
        info.members.iter().all(|m| m.state == "unknown"),
        "没被用过的分组不测: {info:?}"
    );
    assert_eq!(setup.a.behavior.requests.load(Ordering::Relaxed), 0);

    // 第一次被用到：先用第一个成员，同时开始测
    let (_, name) = connect_named(setup.port).await;
    assert_eq!(name, b'A');
    wait_for(&control, "auto", "切到更快的 b", |g| g.selected == "b").await;
    let info = group(&control, "auto");
    assert!(info.members.iter().all(|m| m.state == "up"), "{info:?}");
    let delay = |tag: &str| {
        info.members
            .iter()
            .find(|m| m.tag == tag)
            .unwrap()
            .delay_ms
            .unwrap()
    };
    assert!(delay("a") >= 300 && delay("b") < 300, "{info:?}");

    let (_, name) = connect_named(setup.port).await;
    assert_eq!(name, b'B');
}

/// fallback：第一个不通（状态码不对，比如认证页）就用第二个；第一个恢复后要连续成功两次才切回。
/// url-test 只能看、不能手动切换。
#[tokio::test]
async fn fallback_switches_back_after_two_successes() {
    let setup = setup(
        "",
        &format!(
            "  - {{ tag: backup, type: fallback, members: [a, b], {PROBE_URL}, interval: 1m }}"
        ),
        "backup",
        "",
    )
    .await;
    setup.a.behavior.status.store(200, Ordering::Relaxed);
    let control = setup.c.control();
    control.probe("backup", None, |_| {}).unwrap();
    wait_for(&control, "backup", "离开不通的 a", |g| {
        g.selected == "b"
    })
    .await;
    let a = &group(&control, "backup").members[0];
    assert_eq!((a.state, a.error.as_deref()), ("down", Some("状态码 200")));
    assert!(
        control.select("backup", "a").is_err(),
        "fallback 不能手动切换"
    );

    // a 恢复：测一次还不切回。a 晚一点回来，看到它通了就说明这一轮测完了
    setup.a.behavior.status.store(204, Ordering::Relaxed);
    setup.a.behavior.delay_ms.store(100, Ordering::Relaxed);
    let requests = setup.a.behavior.requests.load(Ordering::Relaxed);
    control.probe("backup", None, |_| {}).unwrap();
    wait_for(&control, "backup", "a 测通一次", |g| {
        g.members[0].state == "up"
    })
    .await;
    assert!(setup.a.behavior.requests.load(Ordering::Relaxed) > requests);
    assert_eq!(group(&control, "backup").selected, "b", "只成功了一次");

    // 第二次成功后切回
    control.probe("backup", None, |_| {}).unwrap();
    wait_for(&control, "backup", "切回 a", |g| g.selected == "a").await;
    let (_, name) = connect_named(setup.port).await;
    assert_eq!(name, b'A');
}

/// 超时单独记；selector 也能手动测（用默认的期望状态码 204）。
#[tokio::test]
async fn timeout_and_selector_probe() {
    let setup = setup(
        "",
        &format!(
            "  - {{ tag: auto, type: url-test, members: [a, b], {PROBE_URL}, timeout: 300ms, interval: 1m }}
  - {{ tag: pick, type: selector, members: [auto, a, b] }}"
        ),
        "pick",
        "",
    )
    .await;
    setup.a.behavior.hang.store(true, Ordering::Relaxed);
    let control = setup.c.control();
    control.probe("auto", None, |_| {}).unwrap();
    wait_for(&control, "auto", "a 超时", |g| {
        g.members[0].state == "down"
    })
    .await;
    let info = group(&control, "auto");
    assert_eq!(info.members[0].error.as_deref(), Some("超时"));
    assert_eq!(info.selected, "b");

    // selector 的成员 auto 看它现在选中的节点（b）。手动测试用默认的地址，不可达也只是不通
    let info = group(&control, "pick");
    assert_eq!(info.kind, "selector");
    control.probe("pick", None, |_| {}).unwrap();
    assert!(control.probe("nope", None, |_| {}).is_err());
}

/// 两个分组共享一个节点 b，b 先测完：先测完的分组不能让另一个分组用上半轮的结果。
/// a、b 的延迟差在容差内，long 应当留在第一个成员 a，和结果回来的先后无关。
#[tokio::test]
async fn round_published_as_a_whole() {
    let setup = setup(
        "",
        &format!(
            "  - {{ tag: long, type: url-test, members: [a, b], {PROBE_URL}, tolerance: 1s, interval: 1m }}
  - {{ tag: short, type: url-test, members: [b], {PROBE_URL}, interval: 1m }}"
        ),
        "long",
        "",
    )
    .await;
    setup.a.behavior.delay_ms.store(300, Ordering::Relaxed);
    let control = setup.c.control();
    control.probe("long", None, |_| {}).unwrap();
    control.probe("short", None, |_| {}).unwrap();
    wait_for(&control, "long", "a、b 都测完", |g| {
        g.members.iter().all(|m| m.state == "up")
    })
    .await;
    assert_eq!(group(&control, "long").selected, "a");
    // 共享的 b 只测了一次
    assert_eq!(setup.b.behavior.requests.load(Ordering::Relaxed), 1);
}

/// 手动测试测完才通知：分组正在测时再要一次，合并进这一轮，两个都通知完成；通知时选择已经按新结果算过；
/// 成员测不通也算测完。
#[tokio::test]
async fn probe_done() {
    let setup = setup(
        "",
        &format!("  - {{ tag: auto, type: url-test, members: [a, b], {PROBE_URL}, timeout: 300ms, interval: 1m }}"),
        "auto",
        "",
    )
    .await;
    setup.a.behavior.hang.store(true, Ordering::Relaxed);
    let control = setup.c.control();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let first = tx.clone();
    control
        .probe("auto", None, move |ok| first.send(ok).unwrap())
        .unwrap();
    // 这一轮已经开始（a 收到了请求，挂着）再要一次
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while setup.a.behavior.requests.load(Ordering::Relaxed) == 0 {
        assert!(tokio::time::Instant::now() < deadline, "测试没有发出去");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    control
        .probe("auto", None, move |ok| tx.send(ok).unwrap())
        .unwrap();
    for _ in 0..2 {
        let ok = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap();
        assert_eq!(ok, Some(true));
        let info = group(&control, "auto");
        assert_eq!(
            (info.members[0].state, info.members[1].state),
            ("down", "up")
        );
        assert_eq!(info.selected, "b");
    }
    // 合并成了一轮
    assert_eq!(setup.b.behavior.requests.load(Ordering::Relaxed), 1);
}

/// 只测一个成员：别的成员不发请求。
/// 整组正在测时也马上看到它的结果，那一轮的其他结果不跟着露出来，选择等整轮；停止时没测完的一轮照样通知中断。
#[tokio::test]
async fn single_member() {
    let setup = setup(
        "",
        &format!(
            "  - {{ tag: pick, type: selector, members: [auto, a, b] }}
  - {{ tag: auto, type: url-test, members: [a, b], {PROBE_URL}, timeout: 1m, interval: 5m }}"
        ),
        "pick",
        "",
    )
    .await;
    let control = setup.c.control();
    let requests = |up: &Upstream| up.behavior.requests.load(Ordering::Relaxed);
    let states = |tag| {
        let members = group(&control, tag).members;
        members.iter().map(|m| m.state).collect::<Vec<_>>()
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let probe = |member: Option<&str>, name: &'static str| {
        let tx = tx.clone();
        control.probe("auto", member, move |ok| tx.send((name, ok)).unwrap())
    };
    assert!(probe(Some("nope"), "").is_err());

    probe(Some("b"), "b").unwrap();
    let next = async |rx: &mut tokio::sync::mpsc::UnboundedReceiver<_>| {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("没有等到通知")
            .unwrap()
    };
    assert_eq!(next(&mut rx).await, ("b", true));
    assert_eq!(states("auto"), ["unknown", "up"]);
    assert_eq!((requests(&setup.a), requests(&setup.b)), (0, 1));
    assert_eq!(group(&control, "auto").selected, "b", "不忙就马上重新选");
    assert_eq!(states("pick"), ["unknown"; 3], "条件不同的分组不受影响");

    // 整轮卡在 a 上，b 这次不通：单独测 b 马上看得到，选择等整轮
    setup.a.behavior.hang.store(true, Ordering::Relaxed);
    setup.b.behavior.status.store(500, Ordering::Relaxed);
    probe(None, "round").unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while requests(&setup.a) == 0 || requests(&setup.b) < 2 {
        assert!(tokio::time::Instant::now() < deadline, "测试没有发出去");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(states("auto"), ["unknown", "up"], "半轮的结果不发布");
    probe(Some("b"), "b").unwrap();
    assert_eq!(next(&mut rx).await, ("b", true), "没测通也算测完");
    assert_eq!(states("auto"), ["unknown", "down"]);
    assert_eq!(group(&control, "auto").selected, "b");

    probe(Some("a"), "a").unwrap();
    setup.c.stop().await;
    let mut rest = [next(&mut rx).await, next(&mut rx).await];
    rest.sort_unstable();
    assert_eq!(rest, [("a", false), ("round", false)]);
}

/// 测试挂着（默认 timeout 5 秒）时 stop 也要很快结束，而且真的关掉了测试的连接。
#[tokio::test]
async fn stop_cancels_probes() {
    let setup = setup(
        "",
        &format!("  - {{ tag: auto, type: url-test, members: [a, b], {PROBE_URL} }}"),
        "auto",
        "",
    )
    .await;
    for upstream in [&setup.a, &setup.b] {
        upstream.behavior.hang.store(true, Ordering::Relaxed);
    }
    let control = setup.c.control();
    let (tx, rx) = std::sync::mpsc::channel();
    control
        .probe("auto", None, move |ok| tx.send(ok).unwrap())
        .unwrap();
    // 两边都收到 HEAD，测试确实挂在那里
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while [&setup.a, &setup.b]
        .iter()
        .any(|u| u.behavior.requests.load(Ordering::Relaxed) == 0)
    {
        assert!(tokio::time::Instant::now() < deadline, "测试没有发出去");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let started = tokio::time::Instant::now();
    tokio::time::timeout(Duration::from_secs(1), setup.c.stop())
        .await
        .expect("stop 被测试拖住了");
    assert!(started.elapsed() < Duration::from_secs(1));
    // 停止返回前已经通知了中断，正好一次
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), [false]);
    assert!(
        control
            .probe("auto", None, |_| panic!("没受理不通知"))
            .is_err(),
        "停止后不能再测"
    );
    // 测试的连接被关掉了（经过上游转发，关闭要传过去一点时间）
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while [&setup.a, &setup.b]
        .iter()
        .any(|u| u.behavior.closed.load(Ordering::Relaxed) == 0)
    {
        assert!(tokio::time::Instant::now() < deadline, "测试的连接没有关掉");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// 正常流量拨节点失败时测它一次（被动测试）：a 的上游关掉后，下一条连接失败，
/// 不等下一次定时测试（1 分钟后）就切到 b。
#[tokio::test]
async fn failed_dial_triggers_probe() {
    let mut setup = setup(
        "",
        &format!("  - {{ tag: auto, type: url-test, members: [a, b], {PROBE_URL}, interval: 1m }}"),
        "auto",
        "",
    )
    .await;
    setup.b.behavior.delay_ms.store(100, Ordering::Relaxed);
    let control = setup.c.control();
    let (_, name) = connect_named(setup.port).await;
    assert_eq!(name, b'A');
    wait_for(&control, "auto", "第一轮测完", |g| {
        g.members.iter().all(|m| m.state == "up")
    })
    .await;
    assert_eq!(group(&control, "auto").selected, "a");

    setup.a.instance.take().unwrap().stop().await;
    // 经过 a 的连接失败了（上游不在了），socks 回复失败或者直接断开
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", setup.port))
        .await
        .unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 7])
        .await
        .unwrap();
    let mut reply = [0u8; 2];
    let failed = match stream.read_exact(&mut reply).await {
        Ok(_) => reply[1] != 0,
        Err(_) => true,
    };
    assert!(failed, "a 的上游已经关了，连接应当失败");

    wait_for(&control, "auto", "被动测试后切到 b", |g| {
        g.selected == "b"
    })
    .await;
    let (_, name) = connect_named(setup.port).await;
    assert_eq!(name, b'B');
}

/// load-balance：每条新连接轮流；同一个 UDP flow 的包只在第一个包时选一次，新 flow 轮到下一个；
/// 读状态不前进；不通的成员不参与轮流。
#[tokio::test]
async fn load_balance() {
    let setup = setup(
        "",
        &format!(
            "  - {{ tag: lb, type: load-balance, members: [a, b], {PROBE_URL}, interval: 1m }}"
        ),
        "lb",
        "",
    )
    .await;
    let control = setup.c.control();
    let mut names = Vec::new();
    for _ in 0..4 {
        for _ in 0..3 {
            group(&control, "lb");
        }
        names.push(connect_named(setup.port).await.1);
    }
    assert_eq!(names, b"ABAB");

    // UDP：同一个 flow 发三次都经过同一个节点；下一个 flow 轮到另一个
    let (w1, w2) = (server(whoami).await, server(whoami).await);
    let client = Client::associate(setup.port).await;
    let first: Vec<_> = {
        let mut seen = Vec::new();
        for _ in 0..3 {
            seen.push(client.exchange(&ip_addr(w1), b"").await.1);
        }
        seen
    };
    assert!(first.iter().all(|s| *s == first[0]), "同一个 flow 只选一次");
    let second = client.exchange(&ip_addr(w2), b"").await.1;
    assert_ne!(second, first[0], "新 flow 轮到另一个节点");

    // a 不通：之后只用 b
    setup.a.behavior.status.store(200, Ordering::Relaxed);
    control.probe("lb", None, |_| {}).unwrap();
    wait_for(&control, "lb", "a 不通", |g| g.members[0].state == "down").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..3 {
        assert_eq!(connect_named(setup.port).await.1, b'B');
    }
}

/// 父组要等子组发布了新选择再算。`p = url-test[c, z]`，`c = fallback[a, b]`，同时测：
/// a 马上失败，z 100ms，b 300ms。p 自己的一轮（c 现在的节点 a、z）先测完时 c 还在测；
/// 这时就算 p，会因为 a 不通换到 z，之后 c 换到 b 也因为容差留在 z。应当等 c 换到 b 后再算，留在 c。
#[tokio::test]
async fn parent_waits_for_child() {
    let dns = server(fake_dns).await;
    let z = upstream(dns, b'Z').await;
    z.behavior.delay_ms.store(100, Ordering::Relaxed);
    let setup = setup(
        &format!("  - {{ tag: z, type: socks, server: '127.0.0.1:{}' }}", z.port),
        &format!(
            "  - {{ tag: p, type: url-test, members: [c, z], {PROBE_URL}, tolerance: 1s, interval: 1m }}
  - {{ tag: c, type: fallback, members: [a, b], {PROBE_URL}, interval: 1m }}"
        ),
        "p",
        "",
    )
    .await;
    setup.a.behavior.status.store(200, Ordering::Relaxed);
    setup.b.behavior.delay_ms.store(300, Ordering::Relaxed);
    let control = setup.c.control();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    control.probe("c", None, |_| {}).unwrap();
    let first = tx.clone();
    control
        .probe("p", None, move |ok| first.send(("first", ok)).unwrap())
        .unwrap();
    // p 的一轮已经开始（在测 z），c 还在测 b。这时再要一次 p：合并进这一轮还是推迟到下一轮取决于 p 自己的一轮
    // 测完没有，这个中间状态不发布（面板只看到算完的结果），两种都要在第一次通知之后、按 c 的新选择算过才通知
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while z.behavior.requests.load(Ordering::Relaxed) == 0 {
        assert!(tokio::time::Instant::now() < deadline, "等 p 测 z 超时");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    control
        .probe("p", None, move |ok| tx.send(("second", ok)).unwrap())
        .unwrap();
    let mut next = async || {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(next().await, ("first", true));
    // 第一次通知时 c 已经换到 b，p 按它算过，留在 c
    assert_eq!(group(&control, "c").selected, "b");
    assert_eq!(group(&control, "p").selected, "c");
    assert_eq!(next().await, ("second", true));
    let info = group(&control, "p");
    assert!(info.members.iter().all(|m| m.state == "up"));
    assert_eq!(info.selected, "c");
}

/// 子组一轮接一轮地测时，父组也要能发布：父子都活跃、测试条件不同、并发只有 1，
/// 一轮比 interval 还长。c 的成员都不通、z 通，p 最终应当换到 z。
#[tokio::test]
async fn parent_not_starved() {
    let dns = server(fake_dns).await;
    let z = upstream(dns, b'Z').await;
    z.behavior.delay_ms.store(100, Ordering::Relaxed);
    let setup = setup(
        &format!("  - {{ tag: z, type: socks, server: '127.0.0.1:{}' }}", z.port),
        &format!(
            "  - {{ tag: p, type: url-test, members: [c, z], {PROBE_URL}, timeout: 200ms, interval: 250ms }}
  - {{ tag: c, type: fallback, members: [a, b], {PROBE_URL}, timeout: 190ms, interval: 250ms }}"
        ),
        "p",
        "limits: { probes: 1 }",
    )
    .await;
    for upstream in [&setup.a, &setup.b] {
        upstream.behavior.status.store(200, Ordering::Relaxed);
        upstream.behavior.delay_ms.store(100, Ordering::Relaxed);
    }
    let control = setup.c.control();
    // 经过 p、c 的连接让它们都活跃
    connect_named(setup.port).await;
    wait_for(&control, "p", "p 换到 z", |g| g.selected == "z").await;
}

/// detour 是 load-balance、每次探测期间都有业务连接让它轮转：探测的路径每次都变，最多重测两次就结算，
/// 手动测试的回调恰好一次，之后别的分组照常能测。
/// `auto = url-test[exit]`，`exit` 是经 `lb = load-balance[a, b]` 连到上游 Z 的 socks 节点；业务连接走 lb。
#[tokio::test]
async fn probe_path_keeps_switching() {
    let dns = server(fake_dns).await;
    let z = upstream(dns, b'Z').await;
    z.behavior.delay_ms.store(200, Ordering::Relaxed);
    let setup = setup(
        &format!(
            "  - {{ tag: exit, type: socks, server: '127.0.0.1:{}', detour: lb }}",
            z.port
        ),
        &format!(
            "  - {{ tag: auto, type: url-test, members: [exit], {PROBE_URL}, interval: 1m }}
  - {{ tag: lb, type: load-balance, members: [a, b], {PROBE_URL}, interval: 1m }}"
        ),
        "lb",
        "",
    )
    .await;
    let control = setup.c.control();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    control
        .probe("auto", None, move |ok| tx.send(ok).unwrap())
        .unwrap();
    // Z 每收到一个探测请求（挂 200ms），就发一条业务连接让 lb 轮到下一个
    let mut seen = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let ok = loop {
        assert!(tokio::time::Instant::now() < deadline, "回调没来");
        let requests = z.behavior.requests.load(Ordering::Relaxed);
        if requests > seen {
            seen = requests;
            connect_named(setup.port).await;
        }
        if let Ok(ok) = rx.try_recv() {
            break ok;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    assert!(ok);
    // 第一次 + 两次重测，之后按最后一次的结果记下
    assert_eq!(z.behavior.requests.load(Ordering::Relaxed), 3);
    assert_eq!(group(&control, "auto").members[0].state, "up");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(rx.try_recv().is_err(), "回调只能来一次");
    assert_eq!(
        z.behavior.requests.load(Ordering::Relaxed),
        3,
        "不再接着重测"
    );
    // 别的分组没有被卡住
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    control
        .probe("lb", None, move |ok| tx.send(ok).unwrap())
        .unwrap();
    let ok = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap();
    assert_eq!(ok, Some(true));
}
