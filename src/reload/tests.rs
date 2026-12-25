use std::path::PathBuf;
use std::sync::Weak;
use std::time::Duration;

use super::*;
use crate::{Instance, Prepared};

const KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const PEER: &str = "L+V9owNYnYz0hdZZqBpDbVA0bVD3aSbZ5pLuE4p1Dm8=";

struct Setup {
    dir: PathBuf,
    instance: Option<Instance>,
    control: crate::Control,
    core: Arc<Core>,
}

impl Setup {
    async fn new(name: &str, text: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("scepter-core-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.yaml"), text).unwrap();
        let files = FileSource::at(dir.join("config.yaml")).unwrap();
        let prepared = Prepared::new(files.load(&Default::default()).unwrap())
            .await
            .unwrap();
        let instance = Instance::start(prepared).await.unwrap();
        Setup {
            dir,
            control: instance.control(),
            core: instance.core().clone(),
            instance: Some(instance),
        }
    }

    async fn reload(&self, text: &str) -> anyhow::Result<Reloaded> {
        std::fs::write(self.dir.join("config.yaml"), text).unwrap();
        self.control.reload().await
    }

    fn tunnel(&self) -> Arc<Tunnel> {
        self.core.live.current()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn eventually(what: &str, mut ok: impl FnMut() -> bool) {
    let wait = async {
        while !ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(8), wait)
        .await
        .unwrap_or_else(|_| panic!("{what}"));
}

const GROUPED: &str = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: [{ tag: in, type: socks, listen: '127.0.0.1:0' }]
outbounds: [{ tag: a, type: direct }, { tag: b, type: direct }]
groups: [{ tag: auto, type: url-test, members: [a, b], url: 'http://127.0.0.1:1/' }]
route: { final: auto }";

/// 换到另一份配置再重载：这次运行里选过的不带过去，用那一份自己保存的；之后的切换存到那一份。
#[tokio::test]
async fn switches_config() {
    const TWO: &str = "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:1' }], final: d }
inbounds: [{ tag: in, type: socks, listen: '127.0.0.1:0' }]
outbounds: [{ tag: a, type: direct }, { tag: b, type: direct }, { tag: c, type: direct }]
groups: [{ tag: proxy, type: selector, members: [a, b, c] }]
route: { final: proxy }";
    let dir = std::env::temp_dir().join(format!("scepter-core-many-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let saved = |id: &str| dir.join("configs").join(id).join("selections.json");
    for id in ["home", "work"] {
        std::fs::create_dir_all(dir.join("configs").join(id)).unwrap();
        std::fs::write(dir.join("configs").join(id).join("config.yaml"), TWO).unwrap();
    }
    std::fs::write(saved("work"), r#"[{"group":"proxy","member":"c"}]"#).unwrap();
    std::fs::write(dir.join("current"), "home").unwrap();
    let files = FileSource::shared(&dir, dir.join("cache")).unwrap();
    let inputs = files.load(&Default::default()).unwrap();
    let instance = Instance::start(Prepared::new(inputs).await.unwrap())
        .await
        .unwrap();
    let control = instance.control();
    let selected = || control.groups()[0].selected.clone();
    control.select("proxy", "b").unwrap();
    control.set_mode(crate::Mode::Global).unwrap();

    std::fs::write(dir.join("current"), "work").unwrap();
    control.reload().await.unwrap();
    assert_eq!(selected(), "c");
    assert_eq!(control.mode().mode, crate::Mode::Global, "出站模式共用");
    control.select("proxy", "a").unwrap();
    let text = |id| std::fs::read_to_string(saved(id)).unwrap();
    assert!(text("work").contains(r#""a""#), "{}", text("work"));
    assert!(text("home").contains(r#""b""#), "{}", text("home"));

    std::fs::write(dir.join("current"), "home").unwrap();
    control.reload().await.unwrap();
    assert_eq!(selected(), "b");
    instance.stop().await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// 没有连接在用的旧配置整个释放，回收任务也结束。
#[tokio::test]
async fn old_config_is_released() {
    let setup = Setup::new("released", GROUPED).await;
    let old: Weak<Tunnel> = Arc::downgrade(&setup.tunnel());
    for _ in 0..20 {
        setup.reload(GROUPED).await.unwrap();
    }
    eventually("旧配置没有释放", || old.strong_count() == 0).await;
    eventually("回收任务没有结束", || {
        let mut tasks = setup.core.tasks();
        let retirees = &mut tasks.as_mut().unwrap().retirees;
        while let Some(done) = retirees.try_join_next() {
            done.unwrap();
        }
        retirees.is_empty()
    })
    .await;
}

/// 直接 drop 实例（没有 stop）：还拿着 Control 也不能再重载。
#[tokio::test]
async fn dropped_instance_cannot_reload() {
    let mut setup = Setup::new("dropped", GROUPED).await;
    drop(setup.instance.take());
    assert!(setup.reload(GROUPED).await.unwrap_err().is::<Stopped>());
}

/// Wi-Fi 的名字：重载之前报的新配置接着用，编号的顺序变了也对得上。换网对新旧两份都做，网络代数只加一次。
#[tokio::test]
async fn keeps_wifi_name() {
    let rules = |names: &str| GROUPED.replace("route: {", &format!("route: {{ rules: [{names}],"));
    let rule = |name: &str| format!("{{ match: {{ ssid: {name} }}, action: {{ type: reject }} }}");
    let (home, office) = (rule("Home"), rule("Office"));
    let setup = Setup::new("ssid", &rules(&home)).await;
    setup.control.set_ssid(Some("Home"));
    let old = setup.tunnel();
    setup
        .reload(&rules(&format!("{office}, {home}")))
        .await
        .unwrap();
    let epoch = || old.shared().epoch();
    let before = epoch();
    // 结果没变：不重置
    setup.control.set_ssid(Some("Home"));
    assert_eq!(epoch(), before, "名字带过来了");
    setup.control.set_ssid(Some("Office"));
    assert_eq!(epoch(), before + 1, "两份都看，只算一次");
    setup.control.network_changed();
    assert_eq!(epoch(), before + 2);
}

/// 配置换成没有写端的管道：马上报错，不会卡住（停止要等重载退出）。
#[cfg(unix)]
#[tokio::test]
async fn pipe_does_not_block() {
    let mut setup = Setup::new("pipe", GROUPED).await;
    let path = setup.dir.join("config.yaml");
    std::fs::remove_file(&path).unwrap();
    let made = std::process::Command::new("mkfifo").arg(&path).status();
    assert!(made.unwrap().success());
    let reload = tokio::time::timeout(Duration::from_secs(5), setup.control.reload());
    let e = reload.await.expect("卡住了").unwrap_err();
    assert!(format!("{e:#}").contains("普通文件"), "{e:#}");
    setup.instance.take().unwrap().stop().await;
}

/// 换下来的 DNS 不再写共用的反查表；新的照常写。
#[tokio::test]
async fn retired_dns_stops_recording() {
    use crate::dns::Via;
    use tokio::net::UdpSocket;
    // 收到查询先不答，由测试决定什么时候答
    let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let text = GROUPED
        .replace(
            "127.0.0.1:1'",
            &format!("{}'", upstream.local_addr().unwrap()),
        )
        .replace("final: d }", "final: d, reverse-mapping: true }");
    let setup = Setup::new("reverse", &text).await;
    let query = |name: &[u8]| {
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, name.len() as u8];
        q.extend_from_slice(name);
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q
    };
    let ask = |tunnel: Arc<Tunnel>, name: &'static [u8]| {
        let query = query(name);
        tokio::spawn(async move { tunnel.dns().exchange(&query, "in", Via::Udp).await })
    };
    let receive = async || {
        let mut buf = [0u8; 512];
        let (n, from) = upstream.recv_from(&mut buf).await.unwrap();
        (buf[..n].to_vec(), from)
    };
    let answer = async |(mut q, from): (Vec<u8>, std::net::SocketAddr)| {
        // 只留头和问题，去掉可能有的 OPT
        q.truncate(12 + 1 + usize::from(q[12]) + 5);
        (q[2], q[3], q[7], q[11]) = (0x81, 0x80, 1, 0);
        q.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        upstream.send_to(&q, from).await.unwrap();
    };
    let name = |tunnel: &Tunnel| match tunnel.dns().reverse([192, 0, 2, 1].into()) {
        crate::dns::Reversed::Hint(name) => Some(name.to_string()),
        _ => None,
    };
    let old = setup.tunnel();
    let late = ask(old.clone(), b"late");
    let held = receive().await;
    setup.reload(&text).await.unwrap();
    let new = setup.tunnel();

    let asked = ask(new.clone(), b"new");
    answer(receive().await).await;
    asked.await.unwrap().unwrap();
    assert_eq!(name(&new).as_deref(), Some("new"));
    // 换之前问的迟到了，和换之后才在旧的上开始的
    answer(held).await;
    late.await.unwrap().unwrap();
    let asked = ask(old, b"after");
    answer(receive().await).await;
    asked.await.unwrap().unwrap();
    assert_eq!(name(&new).as_deref(), Some("new"));
}

/// WireGuard 端点：重载后旧的停掉、端口还回来，新的在同一个端口上起来；经它的配置只剩端点时也不会误报没有入站，
/// 删掉最后一个入站来源时不换。
#[tokio::test]
async fn wireguard_moves_over() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    drop(socket);
    let text = |rest: &str| {
        format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
{rest}
route: {{ final: direct }}"
        )
    };
    let endpoint = format!(
        "endpoints:
  - tag: wg
    type: wireguard
    address: [10.77.0.2/32]
    private-key: '{KEY}'
    listen-port: {port}
    peers: [{{ public-key: '{PEER}', allowed-ips: [10.77.0.9/32] }}]
    accept: [{{ network: tcp, port: 80 }}]"
    );
    let mut setup = Setup::new("wg", &text(&endpoint)).await;
    let old = setup.tunnel().endpoints()[0].clone();
    eventually("端点没有启动", || old.is_running()).await;
    setup.reload(&text(&endpoint)).await.unwrap();
    assert!(!old.is_running(), "旧的马上停");
    let new = setup.tunnel().endpoints()[0].clone();
    eventually("新的端点没有启动", || new.is_running()).await;

    let e = setup.reload(&text("")).await.unwrap_err();
    assert!(format!("{e:#}").contains("没有配置任何入站"), "{e:#}");
    assert!(new.is_running());
    let mut instance = setup.instance.take().unwrap();
    let wait = tokio::time::timeout(Duration::from_millis(100), instance.wait()).await;
    assert!(wait.is_err(), "只有端点时 wait 也一直等");
    instance.stop().await;
}

/// 有一份远程规则集 `a`（缓存里有，地址连不上）。`extra` 接着写别的。
fn listed(extra: &str) -> String {
    format!("{GROUPED}\nrule-sets: [{{ tag: a, url: 'https://127.0.0.1:1/a' }}{extra}]\n")
}

/// 重载没成，原来那份的规则集接着更新；重载成了，新的那份接着更新，状态从头算。
#[tokio::test]
async fn rule_sets_keep_updating() {
    let mut setup = Setup::new("lists", GROUPED).await;
    let cache = crate::resource::Cache::new(&setup.dir.join(".scepter-cache"));
    let key = crate::resource::cache_key("a", "https://127.0.0.1:1/a");
    let text = "rule-set-version: 1\nentries:\n  domain: a.test\n";
    cache.store(&key, None, text).unwrap();
    assert!(setup.control.rule_sets().is_empty());
    assert!(setup.control.update_rule_sets(Some("a")).is_err());
    setup.reload(&listed("")).await.unwrap();
    let control = setup.control.clone();
    let status = || control.rule_sets().remove(0);
    assert_eq!((status().entries, status().error), (Some(1), None));
    let missing = ", { tag: b, url: 'https://127.0.0.1:1/b' }";
    let e = setup.reload(&listed(missing)).await.unwrap_err();
    assert!(format!("{e:#}").contains("规则集没有下载成：b"), "{e:#}");
    control.update_rule_sets(Some("a")).unwrap();
    eventually("没有接着更新", || status().error.is_some()).await;
    assert_eq!(status().entries, Some(1), "更新失败照样用原来的");
    setup.reload(&listed("")).await.unwrap();
    assert_eq!(status().error, None);
    control.update_rule_sets(None).unwrap();
    eventually("新的没有更新", || status().error.is_some()).await;
    setup.instance.take().unwrap().stop().await;
}
