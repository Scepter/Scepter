use std::path::PathBuf;
use std::time::Duration;

use super::*;
use crate::dns::{Purpose, Query};
use crate::resource::cache_key;
use crate::storage::FileSource;

const LIST: &str = "rule-set-version: 1\nentries:\n  domain: [+.a.test]\n";

/// 一份 url 名单 `a`，地址是 `url`，被 DNS 规则（命中的问 `hit`）和路由引用。
fn setup(name: &str, url: &str) -> (PathBuf, Arc<Inputs>) {
    let dir = std::env::temp_dir().join(format!("scepter-prepare-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let text = format!(
        "dns:
  servers: [{{ tag: hit, address: 'udp://127.0.0.1:9' }}, {{ tag: miss, address: 'udp://127.0.0.1:8' }}]
  rules: [{{ match: {{ rule-set: a }}, server: hit }}]
  final: miss
inbounds: []
outbounds: [{{ tag: direct, type: direct }}]
rule-sets: [{{ tag: a, url: '{url}' }}]
route:
  rules: [{{ match: {{ rule-set: a }}, action: {{ type: reject }} }}]
  final: direct"
    );
    std::fs::write(dir.join("config.yaml"), text).unwrap();
    let files = FileSource::shared(&dir, dir.join("cache")).unwrap();
    (dir, Arc::new(files.load(&Default::default()).unwrap()))
}

fn picks(tunnel: &Tunnel, purpose: Purpose) -> String {
    let query = Query {
        domain: "x.a.test",
        inbound: None,
        purpose,
        qtype: None,
    };
    tunnel.dns().pick(&query).tag.clone()
}

/// 下载过的直接用，不联网；节点解析自己不看规则集。
#[tokio::test]
async fn uses_what_was_downloaded() {
    let url = "https://127.0.0.1:1/a";
    let (dir, inputs) = setup("cached", url);
    let cache = inputs.cache().unwrap();
    cache.store(&cache_key("a", url), None, LIST).unwrap();
    let never = CancellationToken::new();
    let tunnel = assemble(&inputs, &Dialer::default(), false, None, &never)
        .await
        .unwrap();
    assert_eq!(picks(&tunnel, Purpose::Client), "hit");
    assert_eq!(picks(&tunnel, Purpose::Node("n")), "miss");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 缺的、缓存坏了的都要下载，下载不了就不启动，说清楚是哪一份；取消了马上返回。
#[tokio::test]
async fn refuses_to_start_without() {
    let url = "https://127.0.0.1:1/a?token=secret";
    let (dir, inputs) = setup("missing", url);
    let never = CancellationToken::new();
    for cached in [None, Some("garbage")] {
        if let Some(text) = cached {
            let cache = inputs.cache().unwrap();
            cache.store(&cache_key("a", url), None, text).unwrap();
        }
        let e = assemble(&inputs, &Dialer::default(), false, None, &never)
            .await
            .err()
            .expect("不该能启动");
        let e = format!("{e:#}");
        assert!(
            e.contains("没有下载成：a：") && !e.contains("secret"),
            "{e}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();

    let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (dir, inputs) = setup(
        "cancel",
        &format!("https://{}/", silent.local_addr().unwrap()),
    );
    let cancel = CancellationToken::new();
    let dialer = Dialer::default();
    let work = assemble(&inputs, &dialer, false, None, &cancel);
    let stop = async {
        let _held = silent.accept().await.unwrap();
        cancel.cancel();
        std::future::pending::<()>().await
    };
    let done = async {
        tokio::select! { r = work => r, () = stop => unreachable!() }
    };
    let done = tokio::time::timeout(Duration::from_secs(5), done).await;
    assert!(done.expect("没有取消").is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 内核没在运行时更新：一份失败记在它的状态里，不是整个报错。
#[tokio::test]
async fn updates_offline() {
    let (dir, inputs) = setup("offline", "https://127.0.0.1:1/a");
    let never = CancellationToken::new();
    let status = inputs.update_rule_sets(None, false, &never).await.unwrap();
    assert!(status[0].error.is_some() && status[0].size.is_none());
    assert_eq!(status[0].next_at, None);
    assert_eq!(inputs.rule_set_status().unwrap()[0].size, None);
    let unknown = inputs.update_rule_sets(Some("nope"), false, &never).await;
    assert!(unknown.is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
