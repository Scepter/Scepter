//! 重载配置的端到端测试（docs/design/reload.md）：配置在文件里，改了文件再重载。
//!
//! ```text
//! 客户端 ─▶ socks 入站 ─▶ 规则：127.0.0.1:7 改写成名牌服务器（换配置就是换它）─▶ direct
//! ```
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use scepter::api::Server;
use scepter::{Control, FileSource, Instance, Mode, Persistence, Prepared, RestartRequired};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use common::{Client, TIMEOUT, connect_named, fake_dns, free_port, ip_addr, name_server, server};

/// 一份在临时目录里的配置，和它的实例。
struct Setup {
    dir: PathBuf,
    port: u16,
    instance: Option<Instance>,
    control: Control,
}

impl Setup {
    async fn new(name: &str, body: &str) -> Setup {
        let dir =
            std::env::temp_dir().join(format!("scepter-reload-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port().await;
        write(&dir, port, body);
        let inputs = FileSource::at(dir.join("config.yaml"))
            .unwrap()
            .load(&Default::default())
            .unwrap();
        let instance = Instance::start(Prepared::new(inputs).await.unwrap())
            .await
            .unwrap();
        Setup {
            control: instance.control(),
            instance: Some(instance),
            dir,
            port,
        }
    }

    fn write(&self, body: &str) {
        write(&self.dir, self.port, body);
    }

    async fn reload(&self, body: &str) -> anyhow::Result<scepter::Reloaded> {
        self.write(body);
        tokio::time::timeout(TIMEOUT, self.control.reload())
            .await
            .expect("重载没在期限内完成")
    }

    /// 占着读配置要的锁（docs/design/storage.md 第 4 节）：重载卡在读文件，直到丢掉它。
    fn hold_files(&self) -> std::fs::File {
        let state = self.dir.join(".scepter-state/config.yaml");
        std::fs::create_dir_all(&state).unwrap();
        let file = std::fs::File::create(state.join("shared.lock")).unwrap();
        file.lock().unwrap();
        file
    }

    /// 新连接连到了谁。
    async fn name(&self) -> u8 {
        connect_named(self.port).await.1
    }

    /// 停下来，所有任务都结束了。
    async fn stop(mut self) {
        tokio::time::timeout(TIMEOUT, self.instance.take().unwrap().stop())
            .await
            .expect("没在期限内停下");
        assert_eq!(self.control.stats().tasks, 0);
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

fn write(dir: &std::path::Path, port: u16, body: &str) {
    let inbound = format!("inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]\n");
    std::fs::write(dir.join("config.yaml"), inbound + body).unwrap();
}

/// 发往端口 7 的都改写到 `target`。`more` 是别的顶层配置。
fn to(target: SocketAddr, more: &str) -> String {
    format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules: [{{ match: {{ port: 7 }}, action: {{ type: override, target: '{target}' }} }}]
  final: direct
{more}"
    )
}

async fn echoes(stream: &mut TcpStream) {
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut buf))
        .await
        .expect("等回显超时")
        .unwrap();
    assert_eq!(&buf, b"ping");
}

fn reasons(control: &Control) -> Vec<serde_json::Value> {
    let page = control.connections(0, 64, false);
    page.connections
        .iter()
        .filter_map(|c| c.reason.as_ref())
        .map(|r| serde_json::to_value(r).unwrap())
        .collect()
}

/// 已有的 TCP 连接接着用旧配置，新的用新配置；再重载一次，最早那份上的连接被切断（客户端看到出错，不是正常结束），
/// 上一份的还留着。带着旧连接也停得干净。
#[tokio::test]
async fn tcp_outlives_one_reload() {
    let (a, b, c) = (
        name_server(b'A').await,
        name_server(b'B').await,
        name_server(b'C').await,
    );
    let setup = Setup::new("tcp", &to(a, "")).await;
    let (mut first, name) = connect_named(setup.port).await;
    assert_eq!(name, b'A');

    setup.reload(&to(b, "")).await.unwrap();
    assert_eq!(setup.control.generation(), 1);
    let (mut second, name) = connect_named(setup.port).await;
    assert_eq!(name, b'B');
    echoes(&mut first).await;

    setup.reload(&to(c, "")).await.unwrap();
    assert_eq!(setup.name().await, b'C');
    let cut = tokio::time::timeout(TIMEOUT, first.read(&mut [0u8; 1])).await;
    assert!(cut.expect("最早的连接没有切断").is_err(), "要用 RST 切断");
    assert!(reasons(&setup.control).contains(&"reloaded".into()));
    echoes(&mut second).await;
    setup.stop().await;
}

/// 新配置有错、或者改了不能在运行中换的：什么都不变，已有的连接不受影响。
#[tokio::test]
async fn failure_changes_nothing() {
    let (a, b) = (name_server(b'A').await, name_server(b'B').await);
    let setup = Setup::new("failure", &to(a, "")).await;
    let (mut first, _) = connect_named(setup.port).await;

    for bad in [
        "不是配置".to_string(),
        to(b, "").replace("final: direct\n", "final: nowhere\n"),
        to(b, "rule-sets: [{ tag: list, path: missing.yaml }]"),
    ] {
        let e = setup.reload(&bad).await.unwrap_err();
        assert!(!e.is::<RestartRequired>(), "{e:#}");
    }
    let e = setup
        .reload(&to(
            b,
            "limits: { tcp-connections: 9 }\ncontrol-api: { listen: '127.0.0.1:0', secret: 0123456789abcdef-x }",
        ))
        .await
        .unwrap_err();
    let RestartRequired(changes) = e.downcast_ref().expect("要说明要重启");
    assert_eq!(changes.len(), 2, "{changes:?}");
    // 入站改了端口：换一个端口写文件
    write(&setup.dir, free_port().await, &to(b, ""));
    let e = setup.control.reload().await.unwrap_err();
    assert!(e.is::<RestartRequired>(), "{e:#}");
    std::fs::remove_file(setup.dir.join("config.yaml")).unwrap();
    assert!(setup.control.reload().await.is_err(), "文件没了");

    assert_eq!(setup.control.generation(), 0);
    echoes(&mut first).await;
    assert_eq!(setup.name().await, b'A');
    // 改对了照样能重载
    setup.reload(&to(b, "")).await.unwrap();
    assert_eq!(setup.name().await, b'B');
    setup.stop().await;
}

/// 同一个来源端口一直在发的 UDP：重载后发往同一个目标的也按新规则走，关联（和它公布的端口）还在。
#[tokio::test]
async fn udp_follows_reload() {
    let a = server(|_, _| b"A".to_vec()).await;
    let b = server(|_, _| b"B".to_vec()).await;
    let setup = Setup::new("udp", &to(a, "")).await;
    let client = Client::associate(setup.port).await;
    let target = ip_addr("127.0.0.1:7".parse().unwrap());
    assert_eq!(client.exchange(&target, b"x").await.1, b"A");
    setup.reload(&to(b, "")).await.unwrap();
    for _ in 0..3 {
        assert_eq!(client.exchange(&target, b"x").await.1, b"B");
    }
    assert!(reasons(&setup.control).contains(&"reloaded".into()));
    setup.stop().await;
}

/// 用户选过的（包括没保存下来的）重载后还在；成员没了用新配置的默认。没选过的跟着配置走。
#[tokio::test]
async fn choices_are_kept() {
    let a = name_server(b'A').await;
    let groups = |members: &str| {
        to(a, "").replace(
            "outbounds: [{ tag: direct, type: direct }]",
            &format!(
                "outbounds: [{{ tag: direct, type: direct }}, {{ tag: x, type: direct }}, {{ tag: y, type: direct }}]
groups:
  - {{ tag: picked, type: selector, members: [{members}] }}
  - {{ tag: untouched, type: selector, members: [{members}] }}"
            ),
        )
    };
    let setup = Setup::new("choices", &groups("x, y")).await;
    let selected = || -> Vec<String> {
        let groups = setup.control.groups();
        groups.into_iter().map(|g| g.selected).collect()
    };
    // 状态目录的位置被一个文件占着：保存不了，只在内存里
    std::fs::write(setup.dir.join(".scepter-state"), "").unwrap();
    let control = setup.control.clone();
    let saved = tokio::task::spawn_blocking(move || {
        control.set_mode(Mode::Global).unwrap();
        control.select("picked", "y").unwrap()
    });
    assert!(matches!(saved.await.unwrap(), Persistence::Failed(_)));
    std::fs::remove_file(setup.dir.join(".scepter-state")).unwrap();

    setup.reload(&groups("direct, x, y")).await.unwrap();
    assert_eq!(selected(), ["y", "direct"]);
    assert_eq!(setup.control.mode().mode, Mode::Global);
    setup.reload(&groups("direct, x")).await.unwrap();
    assert_eq!(selected(), ["direct", "direct"]);
    setup.stop().await;
}

/// 存着的是更早的选择、这次切到的没能存下来，新配置里又没有它了：用新配置的默认，不退回更早的。
#[tokio::test]
async fn lost_choice_uses_new_default() {
    let a = name_server(b'A').await;
    let body = |group: &str| {
        to(
            a,
            &format!("groups: [{{ tag: g, type: selector, {group} }}]"),
        )
        .replace(
            "outbounds: [",
            "outbounds: [{ tag: x, type: direct }, { tag: y, type: direct }, ",
        )
    };
    let setup = Setup::new("lost", &body("members: [x, y]")).await;
    let select = async |member: &'static str| {
        let control = setup.control.clone();
        let done = tokio::task::spawn_blocking(move || control.select("g", member));
        done.await.unwrap().unwrap()
    };
    assert_eq!(select("x").await, Persistence::Saved);
    let (state, aside) = (setup.dir.join(".scepter-state"), setup.dir.join("aside"));
    std::fs::rename(&state, &aside).unwrap();
    std::fs::write(&state, "").unwrap();
    assert!(matches!(select("y").await, Persistence::Failed(_)));
    std::fs::remove_file(&state).unwrap();
    std::fs::rename(&aside, &state).unwrap();
    let next = body("members: [x, direct], default: direct");
    setup.reload(&next).await.unwrap();
    assert_eq!(setup.control.groups()[0].selected, "direct");
    setup.stop().await;
}

/// 多线程上一边不停重载，一边有 TCP、UDP、测速、切换、接口的请求：没有一个出错，最后停得干净。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_under_load() {
    let name = name_server(b'N').await;
    let echo = server(common::echo).await;
    let api_config = format!("control-api: {{ listen: '127.0.0.1:0', secret: {SECRET} }}");
    // 两份的分组顺序、成员个数都不一样
    let body = |groups: &str| {
        to(name, &format!("groups: [{groups}]\n{api_config}"))
            .replace(
                "outbounds: [",
                "outbounds: [{ tag: x, type: direct }, { tag: y, type: direct }, ",
            )
            .replace(
                "rules: [",
                &format!("rules: [{{ match: {{ port: 9 }}, action: {{ type: route, outbound: direct, override: '{echo}' }} }}, "),
            )
            .replace("final: direct\n", "final: g\n")
    };
    // 测速只连本机，结果是不通也没关系
    let auto = |members: &str| {
        format!("{{ tag: auto, type: url-test, members: [{members}], url: 'http://{name}/' }}")
    };
    let g = |members: &str| format!("{{ tag: g, type: selector, members: [{members}] }}");
    let bodies = [
        body(&format!("{}, {}", auto("x, y"), g("x, direct, y"))),
        body(&format!("{}, {}", g("y"), auto("y"))),
    ];
    let setup = Setup::new("load", &bodies[0]).await;
    let config =
        scepter::Config::parse(&std::fs::read_to_string(setup.dir.join("config.yaml")).unwrap());
    let api = Server::bind(config.unwrap().control_api.as_ref().unwrap(), None)
        .await
        .unwrap();
    api.started(setup.control.clone());
    let addr = api.local_addr().unwrap();
    let port = setup.port;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let running = {
        let stop = stop.clone();
        move || !stop.load(std::sync::atomic::Ordering::Relaxed)
    };
    let mut load = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let running = running.clone();
        let generation = setup.control.clone();
        load.spawn(async move {
            let mut done = 0;
            while running() {
                let before = generation.generation();
                let (mut stream, name) = connect_named(port).await;
                assert_eq!(name, b'N');
                stream.write_all(b"ping").await.unwrap();
                let echoed = stream.read_exact(&mut [0u8; 4]).await;
                // 跨过了两次重载的可以被切断
                assert!(echoed.is_ok() || generation.generation() >= before + 2);
                done += usize::from(echoed.is_ok());
                // 不把本机的临时端口用光
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(done > 10, "{done}");
        });
    }
    let udp = running.clone();
    load.spawn(async move {
        let client = Client::associate(port).await;
        let target = ip_addr("127.0.0.1:9".parse().unwrap());
        let mut answered = 0;
        while udp() {
            client.send(&target, b"x").await;
            // 正好在换的时候可以丢
            answered += usize::from(client.try_recv(Duration::from_millis(50)).await.is_some());
        }
        assert!(answered > 10, "{answered}");
    });
    for path in ["/v1/groups/auto/members/y/probe", "/v1/groups/auto/probe"] {
        let running = running.clone();
        load.spawn(async move {
            let mut done = 0;
            while running() {
                let (status, body) = call(addr, "POST", path).await;
                assert_eq!(status, 202, "{body}");
                done += 1;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(done > 10, "{done}");
        });
    }
    let control = setup.control.clone();
    let network = running.clone();
    load.spawn_blocking(move || {
        while network() {
            control.select("g", "y").unwrap();
            control.groups();
            control.stats();
            // 每次切换都写盘，不能一直占着锁
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    for i in 1..=40 {
        setup.reload(&bodies[i % 2]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    while let Some(done) = load.join_next().await {
        done.unwrap();
    }
    assert_eq!(setup.control.groups()[1].selected, "y");
    api.stopped();
    setup.stop().await;
    api.shutdown().await;
}

/// 自动分组接着用原来选中的，不会一重载就先落到第一个成员（这里是连不上的）。
#[tokio::test]
async fn auto_group_keeps_its_member() {
    let a = name_server(b'A').await;
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = probe.local_addr().unwrap();
    // 只有经 direct 的测试连得上；答过一次就不再答：重载后没有新结果可用
    let answered = tokio::spawn(async move {
        let (mut stream, _) = probe.accept().await.unwrap();
        let _ = stream.read(&mut [0u8; 1024]).await;
        let reply = b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
        stream.write_all(reply).await.unwrap();
        (probe, stream)
    });
    let body = to(a, "")
        .replace(
            "outbounds: [",
            "outbounds: [{ tag: dead, type: socks, server: '127.0.0.1:1' }, ",
        )
        .replace("final: direct", "final: auto")
        + &format!(
            "groups: [{{ tag: auto, type: url-test, members: [dead, direct], url: 'http://{url}/', interval: 1h }}]"
        );
    let setup = Setup::new("auto", &body).await;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let done = move |ok| tx.send(ok).unwrap();
    setup.control.probe("auto", None, done).unwrap();
    assert!(rx.await.unwrap());
    let _hold = answered.await.unwrap();
    assert_eq!(setup.control.groups()[0].selected, "direct");
    setup.reload(&body).await.unwrap();
    assert_eq!(setup.control.groups()[0].selected, "direct");
    assert_eq!(setup.name().await, b'A');
    setup.stop().await;
}

/// 重载正在等下载时停止：马上退出，那次重载报告已经停止。
#[tokio::test]
async fn stop_cancels_reload() {
    let a = name_server(b'A').await;
    let mut setup = Setup::new("stop", &to(a, "")).await;
    // 收下连接、从不回应的下载服务器
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/list.yaml", silent.local_addr().unwrap());
    setup.write(&to(
        a,
        &format!("rule-sets: [{{ tag: list, url: '{url}' }}]"),
    ));
    let control = setup.control.clone();
    let reload = tokio::spawn(async move { control.reload().await });
    let _waiting = tokio::time::timeout(TIMEOUT, silent.accept())
        .await
        .expect("没有开始下载")
        .unwrap();
    let instance = setup.instance.take().unwrap();
    tokio::time::timeout(TIMEOUT, instance.stop())
        .await
        .expect("被重载拖住了");
    let e = reload.await.unwrap().unwrap_err();
    assert!(e.is::<scepter::Stopped>(), "{e:#}");
    assert!(setup.control.reload().await.is_err());
    std::fs::remove_dir_all(&setup.dir).unwrap();
}

/// 几个人同时要求重载：都做完，不攒下任务。
#[tokio::test]
async fn repeated_reloads() {
    let (a, b) = (name_server(b'A').await, name_server(b'B').await);
    let setup = Setup::new("repeated", &to(a, "")).await;
    setup.write(&to(b, ""));
    let all = (0..20).map(|_| setup.control.reload());
    for result in futures_util::future::join_all(all).await {
        result.unwrap();
    }
    assert_eq!(setup.control.generation(), 20);
    assert_eq!(setup.name().await, b'B');
    setup.stop().await;
}

/// 一个重载还没做完时又改了文件再要求一次：一个接一个地做，最后用的是最新的。
#[tokio::test]
async fn reloads_take_turns() {
    let (a, b) = (name_server(b'A').await, name_server(b'B').await);
    let setup = Setup::new("turns", &to(a, "")).await;
    let start = || {
        let control = setup.control.clone();
        tokio::spawn(async move { control.reload().await })
    };
    let held = setup.hold_files();
    let first = start();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let second = start();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!first.is_finished() && !second.is_finished());
    assert_eq!(setup.control.generation(), 0);
    setup.write(&to(b, ""));
    drop(held);
    first.await.unwrap().unwrap();
    second.await.unwrap().unwrap();
    assert_eq!(setup.control.generation(), 2);
    assert_eq!(setup.name().await, b'B');
    setup.stop().await;
}

/// 只有配置文本的实例没有文件可以重读。
#[tokio::test]
async fn text_only_cannot_reload() {
    let port = free_port().await;
    let text = format!(
        "inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]\n{}",
        to("127.0.0.1:9".parse().unwrap(), "")
    );
    let instance = common::start(&text).await;
    assert!(instance.control().reload().await.is_err());
    instance.stop().await;
}

/// fake-ip：重载前发出去的假地址，重载后还认得是哪个域名，再查也还是同一个。
#[tokio::test]
async fn fake_ip_survives() {
    let upstream = server(fake_dns).await;
    let (a, b) = (
        server(|_, _| b"A".to_vec()).await,
        server(|_, _| b"B".to_vec()).await,
    );
    let body = |target: SocketAddr| {
        format!(
            "dns:
  servers: [{{ tag: d, address: 'udp://{upstream}' }}, {{ tag: fake, type: fake-ip, inet4-range: 198.18.0.0/15 }}]
  rules: [{{ match: {{ purpose: client, qtype: [A] }}, server: fake }}]
  final: d
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules:
    - {{ match: {{ port: 53 }}, action: {{ type: hijack-dns }} }}
    - {{ match: {{ domain: example.com }}, action: {{ type: route, outbound: direct, override: '{target}' }} }}
  final: direct"
        )
    };
    let setup = Setup::new("fake-ip", &body(a)).await;
    let client = Client::associate(setup.port).await;
    let dns = ip_addr("192.0.2.53:53".parse().unwrap());
    let answer = client.exchange(&dns, &common::dns_query()).await.1;
    let ip: [u8; 4] = answer[answer.len() - 4..].try_into().unwrap();
    assert_eq!(ip[0], 198, "{answer:?}");
    let fake = ip_addr((ip, 9000).into());
    assert_eq!(client.exchange(&fake, b"x").await.1, b"A");
    setup.reload(&body(b)).await.unwrap();
    assert_eq!(client.exchange(&fake, b"x").await.1, b"B");
    let again = client.exchange(&dns, &common::dns_query()).await.1;
    assert_eq!(again, answer);
    setup.stop().await;
}

/// 现在这一次运行的身份。
async fn run_id(addr: SocketAddr) -> String {
    let (status, body) = call(addr, "GET", "/v1/runtime").await;
    assert_eq!(status, 200, "{body}");
    body["run_id"].as_str().expect("没有在运行").to_string()
}

async fn call(addr: SocketAddr, method: &str, path: &str) -> (u16, serde_json::Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {SECRET}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    let (head, body) = reply.split_once("\r\n\r\n").unwrap();
    let status = head[9..12].parse().unwrap();
    let body = serde_json::from_str(body).unwrap_or_else(|e| panic!("{e}: {reply}"));
    (status, body)
}

const SECRET: &str = "test-secret-0123456789";

/// 接口上的重载：成功后是新的运行身份，别处发起的重载也一样换；失败说明原因。
#[tokio::test]
async fn over_api() {
    let (a, b) = (name_server(b'A').await, name_server(b'B').await);
    let api_config = format!("control-api: {{ listen: '127.0.0.1:0', secret: {SECRET} }}");
    let setup = Setup::new("api", &to(a, &api_config)).await;
    let inputs = FileSource::at(setup.dir.join("config.yaml"))
        .unwrap()
        .load(&Default::default())
        .unwrap();
    let api = Server::bind(inputs.config().control_api.as_ref().unwrap(), None)
        .await
        .unwrap();
    api.started(setup.control.clone());
    let addr = api.local_addr().unwrap();
    let first = run_id(addr).await;

    setup.write(&to(b, &api_config));
    let (status, body) = call(addr, "POST", "/v1/reload").await;
    assert_eq!(status, 200, "{body}");
    assert_ne!(body["run_id"], first);
    assert!(body["uptime_ms"].is_u64());
    assert_eq!(setup.name().await, b'B');
    let now = run_id(addr).await;
    assert_eq!(body["run_id"], now, "回复里就是现在这一次");

    setup.control.reload().await.unwrap();
    assert_ne!(run_id(addr).await, now, "别处发起的重载也马上换身份");

    setup.write(&to(b, ""));
    let (status, body) = call(addr, "POST", "/v1/reload").await;
    assert_eq!((status, &body["code"]), (409, &"restart_required".into()));
    setup.write("坏的");
    let (status, body) = call(addr, "POST", "/v1/reload").await;
    assert_eq!((status, &body["code"]), (409, &"reload_failed".into()));
    assert_eq!(call(addr, "GET", "/v1/reload").await.0, 405);

    api.stopped();
    setup.stop().await;
    api.shutdown().await;
}
