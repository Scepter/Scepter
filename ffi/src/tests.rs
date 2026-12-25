use super::*;
use crate::logs::scepter_logs;
use crate::logs::scepter_set_logger;

const CONFIG: &str = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: [{ tag: t, type: tun, system-dns: true, mtu: 1500, auto-route: true, route-exclude: [192.168.0.0/16, 'fd00::/8'] }]
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }";

/// apple/config-ios.yaml 要能通过托管模式的检查，没写的 mtu、limits 用 iOS 的默认值。
#[test]
fn ios_sample_config() {
    let text = include_str!("../../apple/config-ios.yaml");
    let config = scepter::Config::parse_with(text, &ne_defaults(true)).unwrap();
    assert_eq!(config.limits.udp_mappings, 512, "iOS 上是受限环境的 limits");
    let prepared = block_on(scepter::HostedPrepared::new(config, &Default::default())).unwrap();
    let tun = prepared.settings();
    assert_eq!(tun.mtu, 4064);
    assert_eq!(tun.routes, vec!["0.0.0.0/0".parse().unwrap()]);
    assert_eq!(
        tun.dns,
        vec!["172.19.0.2".parse::<std::net::IpAddr>().unwrap()]
    );
    // macOS 的 NE：mtu 一样，limits 和桌面一样
    let config = scepter::Config::parse_with(text, &ne_defaults(false)).unwrap();
    assert_eq!(config.limits.udp_mappings, 1024);
}

/// 一个临时的数据目录，drop 时删掉。
struct Dir(std::path::PathBuf);

impl Dir {
    fn new(name: &str, config: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("scepter-ffi-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = Dir(dir);
        dir.write("config.yaml", config);
        dir
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).unwrap();
    }

    fn load(&self, gate: *const LockGate, err: *mut *mut c_char) -> *mut Inputs {
        let root = CString::new(self.0.to_str().unwrap()).unwrap();
        let cache = CString::new(self.0.join("cache").to_str().unwrap()).unwrap();
        unsafe { scepter_load(root.as_ptr(), cache.as_ptr(), gate, ptr::null(), err) }
    }

    fn inputs(&self) -> *mut Inputs {
        let mut err = ptr::null_mut();
        let inputs = self.load(ptr::null(), &mut err);
        assert!(!inputs.is_null(), "{}", take(err));
        inputs
    }

    /// 准备一次、取网卡设置、释放（不需要 tokio 运行时）：准备失败时返回 NULL，错误在 `err` 里。
    fn settings(&self, err: *mut *mut c_char) -> *mut c_char {
        let prepared = unsafe { scepter_prepare(self.inputs(), ptr::null(), err) };
        if prepared.is_null() {
            return ptr::null_mut();
        }
        let json = unsafe { scepter_prepared_settings(prepared) };
        unsafe { scepter_prepared_free(prepared) };
        json
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn take(s: *mut c_char) -> String {
    assert!(!s.is_null());
    let text = unsafe { CStr::from_ptr(s) }.to_str().unwrap().to_string();
    unsafe { scepter_string_free(s) };
    text
}

#[test]
fn tun_settings() {
    let mut err = ptr::dangling_mut::<c_char>();
    let json = Dir::new("tun", CONFIG).settings(&mut err);
    assert!(err.is_null(), "成功时清空 err");
    let json: serde_json::Value = serde_json::from_str(&take(json)).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "ipv4": {
                "address": "172.19.0.1",
                "prefix": 30,
                "routes": [{ "address": "0.0.0.0", "prefix": 0 }],
                "exclude": [{ "address": "192.168.0.0", "prefix": 16 }],
            },
            "ipv6": null,
            "mtu": 1500,
            "dns": ["172.19.0.2"],
        })
    );

    let bad = Dir::new(
        "bad",
        &CONFIG.replace("auto-route: true", "strict-route: true"),
    );
    assert!(bad.settings(&mut err).is_null());
    assert!(take(err).contains("strict-route"));
    // err 为 NULL 时不写
    assert!(unsafe { scepter_prepare(ptr::null_mut(), ptr::null(), ptr::null_mut()) }.is_null());
}

/// 规则集的 path 相对数据目录；url 的名单没下载时启动报错、不联网；取消。
#[test]
fn prepare_resources() {
    let mut err = ptr::null_mut();
    let dir = Dir::new(
            "path",
            &CONFIG.replace(
                "route: { final: direct }",
                "rule-sets: [{ tag: a, path: a.yaml }]\nroute: { final: direct, rules: [{ match: { rule-set: a }, action: { type: route, outbound: direct } }] }",
            ),
        );
    dir.write(
        "a.yaml",
        "rule-set-version: 1\nentries:\n  domain: a.test\n",
    );
    let json = dir.settings(&mut err);
    assert!(err.is_null());
    take(json);

    let dir = Dir::new(
        "url",
        &CONFIG.replace(
            "route: { final: direct }",
            "rule-sets: [{ tag: r, url: 'https://127.0.0.1:1/r.yaml' }]\nroute: { final: direct }",
        ),
    );
    // 缺的要下载，下载不了就不启动
    assert!(dir.settings(&mut err).is_null());
    assert!(take(err).contains("规则集没有下载成：r"));
    // 这一轮启动已经取消
    let cancel = scepter_cancel_new();
    unsafe { scepter_cancel_fire(cancel) };
    assert!(unsafe { scepter_prepare(dir.inputs(), cancel, &mut err) }.is_null());
    assert!(take(err).contains("已取消"));
    let inputs = dir.inputs();
    let json = unsafe { scepter_inputs_rule_sets(inputs, &mut err) };
    let status: serde_json::Value = serde_json::from_str(&take(json)).unwrap();
    assert_eq!(status[0]["tag"], "r");
    assert_eq!(status[0]["size"], serde_json::Value::Null);
    let update = |cancel, err| unsafe {
        scepter_inputs_update_rule_sets(inputs, c"r".as_ptr(), cancel, err)
    };
    assert!(update(cancel, &mut err).is_null());
    assert!(take(err).contains("已取消"));
    let status: serde_json::Value =
        serde_json::from_str(&take(update(ptr::null(), &mut err))).unwrap();
    assert!(status[0]["error"].is_string());
    unsafe {
        scepter_cancel_free(cancel);
        scepter_inputs_free(inputs);
    }
}

const GROUPS: &str = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds:
  - { tag: direct, type: direct }
groups:
  - { tag: proxy, type: selector, members: [auto, direct] }
  - { tag: auto, type: url-test, members: [direct], ui: { hidden: true } }
route: { final: proxy }";

/// 离线预览和预选：写进文件的下次读得到；坏了当作没有并说明；配置换了不写；许可成对进出。
#[test]
fn preview_and_preselect() {
    extern "C" fn enter(ctx: *mut c_void) -> bool {
        let state = unsafe { &*(ctx as *const Mutex<(i32, i32, bool)>) };
        let mut state = state.lock().unwrap();
        state.0 += i32::from(state.2);
        state.2
    }
    extern "C" fn leave(ctx: *mut c_void) {
        let state = unsafe { &*(ctx as *const Mutex<(i32, i32, bool)>) };
        state.lock().unwrap().1 += 1;
    }
    let state = Mutex::new((0, 0, true));
    let gate = LockGate {
        ctx: &state as *const _ as *mut c_void,
        enter: Some(enter),
        leave: Some(leave),
    };
    let preview = |dir: &Dir| {
        let inputs = dir.inputs();
        let mut err = ptr::dangling_mut::<c_char>();
        let json = unsafe { scepter_preview(inputs, &mut err) };
        assert!(err.is_null(), "成功时清空 err");
        unsafe { scepter_inputs_free(inputs) };
        serde_json::from_str::<serde_json::Value>(&take(json)).unwrap()
    };
    let dir = Dir::new("preview", GROUPS);
    let mut err = ptr::null_mut();
    let direct = serde_json::json!({ "tag": "direct", "type": "direct" });
    let auto = serde_json::json!({
        "tag": "auto", "type": "url-test", "members": [direct], "selected": null, "ui": { "hidden": true },
    });
    assert_eq!(preview(&dir)["groups"][0]["selected"], "auto");

    let inputs = dir.load(&gate, &mut err);
    let text = |s: &str| CString::new(s).unwrap();
    let (proxy, member, global) = (text("proxy"), text("direct"), text("global"));
    let result =
        unsafe { scepter_preselect(inputs, proxy.as_ptr(), member.as_ptr(), &gate, &mut err) };
    assert_eq!(result, 0);
    let result = unsafe { scepter_preselect_mode(inputs, global.as_ptr(), &gate, &mut err) };
    assert_eq!(result, 0);
    assert_eq!(*state.lock().unwrap(), (3, 3, true), "每次进去都出来了");
    // 按书写顺序：proxy 点名了写在后面的 auto，仍排在前面。成员不带 ui
    assert_eq!(
        preview(&dir),
        serde_json::json!({
            "groups": [{
                "tag": "proxy", "type": "selector",
                "members": [{ "tag": "auto", "type": "url-test" }, direct],
                "selected": "direct",
            }, auto],
            "mode": { "mode": "global", "global": "proxy", "direct": "direct" },
            "problems": { "selections": null, "mode": null },
        })
    );
    // 不是 selector
    let auto = text("auto");
    let result =
        unsafe { scepter_preselect(inputs, auto.as_ptr(), member.as_ptr(), &gate, &mut err) };
    assert_eq!(result, -1);
    assert!(take(err).contains("selector"));
    // 后台时间用完了：不再取锁
    state.lock().unwrap().2 = false;
    let rule = text("rule");
    let result = unsafe { scepter_preselect_mode(inputs, rule.as_ptr(), &gate, &mut err) };
    assert_eq!(result, -1);
    assert!(take(err).contains("后台"));
    // 配置换了：不写
    let mut before = [0u8; 32];
    unsafe { scepter_inputs_digest(inputs, before.as_mut_ptr()) };
    assert_ne!(before, [0u8; 32]);
    dir.write("config.yaml", &format!("{GROUPS}\n"));
    let result = unsafe { scepter_preselect_mode(inputs, rule.as_ptr(), ptr::null(), &mut err) };
    assert_eq!(result, 1);
    assert_eq!(preview(&dir)["mode"]["mode"], "global");
    unsafe { scepter_inputs_free(inputs) };

    // 坏了的当作没有，说明原因
    dir.write("selections.json", "{\"proxy\": \"direct\"}");
    let json = preview(&dir);
    assert_eq!(json["groups"][0]["selected"], "auto");
    assert!(json["problems"]["selections"].is_string());

    // 没有配置文件：NULL，不是错误
    std::fs::remove_file(dir.0.join("config.yaml")).unwrap();
    err = ptr::dangling_mut();
    assert!(dir.load(ptr::null(), &mut err).is_null());
    assert!(err.is_null());
    dir.write(
        "config.yaml",
        &GROUPS.replace("[auto, direct]", "[auto, nowhere]"),
    );
    let inputs = dir.inputs();
    assert!(unsafe { scepter_preview(inputs, &mut err) }.is_null());
    assert!(take(err).contains("nowhere"));
    unsafe { scepter_inputs_free(inputs) };
    assert!(unsafe { scepter_preview(ptr::null(), ptr::null_mut()) }.is_null());
}

/// NULL 句柄报错而不是崩溃。
#[cfg(target_vendor = "apple")]
#[test]
fn groups_api() {
    use super::instance::{
        scepter_groups, scepter_path_updated, scepter_select, scepter_set_ssid, scepter_uses_ssid,
    };
    unsafe {
        scepter_path_updated(ptr::null(), 1);
        scepter_set_ssid(ptr::null(), ptr::null());
        assert!(!scepter_uses_ssid(ptr::null()));
    }
    let mut err = ptr::null_mut();
    assert!(unsafe { scepter_groups(ptr::null(), &mut err) }.is_null());
    assert!(take(err).contains("NULL"));
    let (group, member) = (CString::new("proxy").unwrap(), CString::new("hk").unwrap());
    let result = unsafe {
        scepter_select(
            ptr::null(),
            group.as_ptr(),
            member.as_ptr(),
            ptr::null_mut(),
            &mut err,
        )
    };
    assert_eq!(result, -1);
    assert!(take(err).contains("NULL"));
    use super::instance::{
        scepter_close_all_connections, scepter_close_connection, scepter_connections,
        scepter_traffic,
    };
    assert!(unsafe { scepter_connections(ptr::null(), 0, 10, true, &mut err) }.is_null());
    assert!(take(err).contains("NULL"));
    assert!(unsafe { scepter_traffic(ptr::null(), true, 3, &mut err) }.is_null());
    assert!(take(err).contains("NULL"));
    assert_eq!(unsafe { scepter_close_connection(ptr::null(), 1) }, -1);
    assert_eq!(unsafe { scepter_close_all_connections(ptr::null()) }, -1);
}

/// 装上日志后：缓冲里有全部日志，回调只收够级别的；游标接着读。
#[test]
fn logs_api() {
    extern "C" fn collect(ctx: *mut c_void, level: i32, msg: *const c_char) {
        let seen = unsafe { &*(ctx as *const Mutex<Vec<(i32, String)>>) };
        let msg = unsafe { CStr::from_ptr(msg) }.to_str().unwrap().to_string();
        seen.lock().unwrap().push((level, msg));
    }
    let seen: &Mutex<Vec<(i32, String)>> = Box::leak(Box::new(Mutex::new(Vec::new())));
    let filter = CString::new("info").unwrap();
    let ctx = seen as *const _ as *mut c_void;
    unsafe { scepter_set_logger(Some(collect), ctx, filter.as_ptr(), 2) };
    tracing::info!("logs_api 一条 info");
    tracing::warn!("logs_api 一条 warn");
    tracing::debug!("logs_api 过滤掉的 debug");

    let mut err = ptr::null_mut();
    let page: serde_json::Value =
        serde_json::from_str(&take(unsafe { scepter_logs(0, 1000, &mut err) })).unwrap();
    let mine: Vec<&str> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["message"].as_str().unwrap())
        .filter(|m| m.starts_with("logs_api"))
        .collect();
    assert_eq!(mine, ["logs_api 一条 info", "logs_api 一条 warn"]);
    let next = page["next"].as_u64().unwrap();
    let later: serde_json::Value =
        serde_json::from_str(&take(unsafe { scepter_logs(next, 1000, &mut err) })).unwrap();
    assert!(
        !later["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["message"].as_str().unwrap().starts_with("logs_api"))
    );

    unsafe { scepter_set_logger(None, ptr::null_mut(), ptr::null(), 0) };
    let got = seen.lock().unwrap();
    let mine: Vec<_> = got
        .iter()
        .filter(|(_, m)| m.starts_with("logs_api"))
        .collect();
    assert_eq!(
        mine,
        [&(2, "logs_api 一条 warn".to_string())],
        "回调只收 WARN 以上"
    );
}
