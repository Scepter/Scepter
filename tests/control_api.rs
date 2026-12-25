//! Control API 的端到端测试（docs/design/control-api.md）：一个真的内核实例，接口监听在回环上，
//! 用一个手写的小 HTTP 客户端去读写。
//!
//! ```text
//! 客户端 ─▶ socks 入站 ─▶ selector proxy ─▶ direct 出站 a / b ─▶ 名牌服务器
//!                         url-test auto ─▶ 测试地址（本地的 204 服务器）
//! ```
#![cfg(desktop)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use scepter::api::Server;
use scepter::logs::{LogBuffer, LogLevel};
use scepter::{Config, Instance, Prepared};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use common::{TIMEOUT, connect_named, fake_dns, free_port, name_server, server};

const SECRET: &str = "test-secret-0123456789";

/// 对什么请求都回 204 的 HTTP 服务器（分组的测试地址）。
async fn no_content_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    addr
}

struct Setup {
    api: Server,
    addr: SocketAddr,
    /// socks 入站的端口。
    socks: u16,
    instance: Instance,
    logs: Arc<LogBuffer>,
}

impl Setup {
    /// 起一个实例和它的接口。`origins` 是 `allowed-origins`。
    async fn new() -> Setup {
        let dns = server(fake_dns).await;
        let name = name_server(b'N').await;
        let probe = no_content_server().await;
        let socks = free_port().await;
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://{dns}' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{socks}' }}]
outbounds:
  - {{ tag: a, type: direct }}
  - {{ tag: b, type: direct }}
groups:
  - {{ tag: proxy, type: selector, members: [a, b, auto] }}
  - {{ tag: auto, type: url-test, members: [a, b], url: 'http://{probe}/' }}
  - {{ tag: 'round robin', type: load-balance, members: [a, b], url: 'http://{probe}/' }}
route:
  rules: [{{ match: {{ port: 7 }}, action: {{ type: override, target: '{name}' }} }}]
  final: proxy
control-api:
  listen: 127.0.0.1:0
  secret: {SECRET}
  allowed-origins: ['http://panel.test']"
        );
        let config = Config::parse(&text).unwrap();
        let logs = Arc::new(LogBuffer::new(1024, 1 << 20));
        let api = Server::bind(config.control_api.as_ref().unwrap(), Some(logs.clone()))
            .await
            .unwrap();
        let addr = api.local_addr().unwrap();
        let instance = Instance::start(Prepared::new(config).await.unwrap())
            .await
            .unwrap();
        api.started(instance.control());
        Setup {
            api,
            addr,
            socks,
            instance,
            logs,
        }
    }

    async fn client(&self) -> Client {
        Client::connect(self.addr).await
    }

    async fn stop(self) {
        self.api.stopped();
        self.instance.stop().await;
        tokio::time::timeout(TIMEOUT, self.api.shutdown())
            .await
            .expect("接口没在期限内停下");
    }
}

/// 一条到接口的连接。
struct Client {
    stream: TcpStream,
    /// 读到、还没用掉的字节。
    buf: Vec<u8>,
    /// 事件流是正常结束的（读到了长度为 0 的那一块），不是连接断了。
    ended: bool,
}

struct Reply {
    status: u16,
    /// 头，名字小写。
    headers: Vec<(String, String)>,
    body: Value,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn code(&self) -> &str {
        self.body["code"].as_str().unwrap_or_default()
    }
}

/// 事件流里的一帧。
#[derive(Debug)]
struct Event {
    event: String,
    id: String,
    data: Value,
}

impl Client {
    async fn connect(addr: SocketAddr) -> Client {
        Client {
            stream: TcpStream::connect(addr).await.unwrap(),
            buf: Vec::new(),
            ended: false,
        }
    }

    async fn fill(&mut self) -> usize {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(TIMEOUT, self.stream.read(&mut chunk))
            .await
            .expect("等响应超时")
            .unwrap();
        self.buf.extend_from_slice(&chunk[..n]);
        n
    }

    async fn send(&mut self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) {
        let mut text = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
        for (name, value) in headers {
            text += &format!("{name}: {value}\r\n");
        }
        if !body.is_empty() {
            text += &format!("Content-Length: {}\r\n", body.len());
        }
        text += "\r\n";
        text += body;
        self.stream.write_all(text.as_bytes()).await.unwrap();
    }

    /// 读响应的头：状态和各个头。
    async fn head(&mut self) -> (u16, Vec<(String, String)>) {
        let end = loop {
            if let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
            assert!(self.fill().await > 0, "连接关了，没有响应");
        };
        let head = String::from_utf8(self.buf.drain(..end + 4).collect()).unwrap();
        let mut lines = head.lines();
        let status = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let headers = lines
            .filter_map(|line| line.split_once(": "))
            .map(|(n, v)| (n.to_ascii_lowercase(), v.to_string()))
            .collect();
        (status, headers)
    }

    /// 发一个请求，读完整个响应。
    async fn raw(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Reply {
        self.send(method, path, headers, body).await;
        let (status, headers) = self.head().await;
        let length: usize = headers
            .iter()
            .find(|(n, _)| n == "content-length")
            // HEAD 的响应带着长度，没有正文
            .filter(|_| method != "HEAD")
            .map_or(0, |(_, v)| v.parse().unwrap());
        while self.buf.len() < length {
            assert!(self.fill().await > 0, "响应没发完");
        }
        let body: Vec<u8> = self.buf.drain(..length).collect();
        Reply {
            status,
            headers,
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        }
    }

    /// 带令牌的请求。有请求体时带 `Content-Type: application/json`。
    async fn call(&mut self, method: &str, path: &str, body: &str) -> Reply {
        let bearer = format!("Bearer {SECRET}");
        let mut headers = vec![("Authorization", bearer.as_str())];
        if !body.is_empty() {
            headers.push(("Content-Type", "application/json"));
        }
        self.raw(method, path, &headers, body).await
    }

    async fn get(&mut self, path: &str) -> Value {
        let reply = self.call("GET", path, "").await;
        assert_eq!(reply.status, 200, "{path}: {}", reply.body);
        reply.body
    }

    /// 开事件流，返回响应的状态。之后用 [`event`](Self::event) 一帧一帧读。
    async fn subscribe(&mut self, query: &str, last_event_id: Option<&str>) -> u16 {
        let bearer = format!("Bearer {SECRET}");
        let mut headers = vec![("Authorization", bearer.as_str())];
        if let Some(id) = last_event_id {
            headers.push(("Last-Event-ID", id));
        }
        self.send("GET", &format!("/v1/events?{query}"), &headers, "")
            .await;
        let (status, headers) = self.head().await;
        if status == 200 {
            assert!(
                headers
                    .iter()
                    .any(|(n, v)| n == "content-type" && v == "text/event-stream")
            );
        }
        status
    }

    /// 读一块（分块传输的一块就是一帧）。流结束了是 None。
    async fn chunk(&mut self) -> Option<String> {
        loop {
            if let Some(line) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let size =
                    usize::from_str_radix(std::str::from_utf8(&self.buf[..line]).unwrap(), 16)
                        .unwrap();
                if self.buf.len() >= line + 2 + size + 2 {
                    let chunk: Vec<u8> = self.buf.drain(..line + 2 + size + 2).collect();
                    if size == 0 {
                        self.ended = true;
                        return None;
                    }
                    return Some(
                        String::from_utf8(chunk[line + 2..line + 2 + size].to_vec()).unwrap(),
                    );
                }
            }
            if self.fill().await == 0 {
                return None;
            }
        }
    }

    /// 下一个事件（跳过保活的注释）。
    async fn event(&mut self) -> Event {
        loop {
            let frame = self.chunk().await.expect("流结束了");
            if frame.starts_with(':') {
                continue;
            }
            let field = |name: &str| {
                frame
                    .lines()
                    .find_map(|line| line.strip_prefix(name))
                    .unwrap_or_else(|| panic!("帧里没有 {name}：{frame}"))
                    .to_string()
            };
            return Event {
                event: field("event: "),
                id: field("id: "),
                data: serde_json::from_str(&field("data: ")).unwrap(),
            };
        }
    }

    /// 一直读到名字是 `event`、而且 `matches` 的那个事件。
    async fn until(&mut self, event: &str, matches: impl Fn(&Value) -> bool) -> Event {
        loop {
            let next = self.event().await;
            if next.event == event && matches(&next.data) {
                return next;
            }
        }
    }
}

fn group<'a>(groups: &'a Value, id: &str) -> &'a Value {
    groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["id"] == id)
        .unwrap()
}

/// 没带令牌、带错了都是 401，而且回完就关；预检不要令牌，只认名单里的来源。
#[tokio::test]
async fn auth_and_cors() {
    let setup = Setup::new().await;
    let mut client = setup.client().await;
    let reply = client.raw("GET", "/v1/runtime", &[], "").await;
    assert_eq!((reply.status, reply.code()), (401, "unauthorized"));
    assert_eq!(reply.header("www-authenticate"), Some("Bearer"));
    assert_eq!(reply.header("connection"), Some("close"));
    assert_eq!(client.fill().await, 0, "回完 401 要关连接");

    let mut client = setup.client().await;
    let wrong = [("Authorization", "Bearer test-secret-012345678X")];
    assert_eq!(
        client.raw("GET", "/v1/runtime", &wrong, "").await.status,
        401
    );
    let mut client = setup.client().await;
    let basic = [("Authorization", "Basic dGVzdDp0ZXN0")];
    assert_eq!(
        client.raw("GET", "/v1/runtime", &basic, "").await.status,
        401
    );

    // 预检
    let mut client = setup.client().await;
    let preflight = |origin: &'static str| {
        [
            ("Origin", origin),
            ("Access-Control-Request-Method", "PUT"),
            (
                "Access-Control-Request-Headers",
                "authorization, content-type",
            ),
        ]
    };
    let reply = client
        .raw("OPTIONS", "/v1/mode", &preflight("http://panel.test"), "")
        .await;
    assert_eq!(reply.status, 204);
    assert_eq!(
        reply.header("access-control-allow-origin"),
        Some("http://panel.test")
    );
    assert!(
        reply
            .header("access-control-allow-headers")
            .unwrap()
            .contains("Scepter-Run")
    );
    let reply = client
        .raw("OPTIONS", "/v1/mode", &preflight("http://evil.test"), "")
        .await;
    assert_eq!((reply.status, reply.code()), (403, "forbidden_origin"));
    assert_eq!(reply.header("access-control-allow-origin"), None);

    // 名单里的来源的请求带 CORS 头，别的不带
    let bearer = format!("Bearer {SECRET}");
    let mut client = setup.client().await;
    let listed = [
        ("Authorization", bearer.as_str()),
        ("Origin", "http://panel.test"),
    ];
    let reply = client.raw("GET", "/v1/mode", &listed, "").await;
    assert_eq!(
        reply.header("access-control-allow-origin"),
        Some("http://panel.test")
    );
    let other = [
        ("Authorization", bearer.as_str()),
        ("Origin", "http://evil.test"),
    ];
    let reply = client.raw("GET", "/v1/mode", &other, "").await;
    assert_eq!(
        (reply.status, reply.header("access-control-allow-origin")),
        (200, None)
    );
    setup.stop().await;
}

/// 运行信息、出站模式、各种拒绝。
#[tokio::test]
async fn runtime_mode_and_errors() {
    let setup = Setup::new().await;
    let mut client = setup.client().await;
    let runtime = client.get("/v1/runtime").await;
    assert_eq!(runtime["api_version"], "1.3");
    assert_eq!(runtime["features"], json!(["rule-sets", "logs"]));
    let run = runtime["run_id"].as_str().unwrap().to_string();
    assert!(runtime["uptime_ms"].is_u64() && runtime["started_at"].is_u64());

    assert_eq!(
        client.get("/v1/mode").await,
        json!({ "run_id": run, "mode": "rule", "global_target": "proxy", "direct_target": "a" })
    );
    let reply = client.call("PUT", "/v1/mode", r#"{"mode":"global"}"#).await;
    assert_eq!((reply.status, &reply.body["mode"]), (200, &json!("global")));
    // 只有配置文本：没有地方保存
    let disabled = json!({ "status": "disabled", "error": null });
    assert_eq!(reply.body["persistence"], disabled);
    assert_eq!(setup.instance.control().mode().mode, scepter::Mode::Global);
    // HEAD 同 GET，没有正文
    let reply = client.call("HEAD", "/v1/mode", "").await;
    assert_eq!(reply.status, 200);
    assert!(reply.header("content-length").unwrap() != "0");

    for (method, path, body, status, code) in [
        (
            "PUT",
            "/v1/mode",
            r#"{"mode":"fast"}"#,
            400,
            "invalid_request",
        ),
        (
            "PUT",
            "/v1/mode",
            r#"{"mode":"rule","x":1}"#,
            400,
            "invalid_request",
        ),
        ("PUT", "/v1/mode", "", 400, "invalid_request"),
        ("GET", "/v1/nothing", "", 404, "not_found"),
        ("GET", "/v2/mode", "", 404, "not_found"),
        ("GET", "/v1/groups/nobody", "", 404, "not_found"),
        ("GET", "/v1/connections?limit=0", "", 400, "invalid_request"),
        (
            "GET",
            "/v1/connections?limit=257",
            "",
            400,
            "invalid_request",
        ),
        ("GET", "/v1/logs?level=loud", "", 400, "invalid_request"),
        (
            "GET",
            "/v1/connections/counters",
            "",
            400,
            "invalid_request",
        ),
        ("GET", "/v1/events", "", 400, "invalid_request"),
        (
            "GET",
            "/v1/events?topics=mode,weather",
            "",
            400,
            "invalid_request",
        ),
    ] {
        let reply = client.call(method, path, body).await;
        assert_eq!(
            (reply.status, reply.code()),
            (status, code),
            "{method} {path} {body}"
        );
        assert_eq!(
            reply.header("content-type"),
            Some("application/problem+json")
        );
    }
    let reply = client.call("DELETE", "/v1/mode", "").await;
    assert_eq!((reply.status, reply.code()), (405, "method_not_allowed"));
    assert_eq!(reply.header("allow"), Some("GET, HEAD, PUT"));

    // 请求体要是 JSON；条件写不支持，不能当没带
    let bearer = format!("Bearer {SECRET}");
    let auth = ("Authorization", bearer.as_str());
    let reply = client
        .raw(
            "PUT",
            "/v1/mode",
            &[auth, ("Content-Type", "text/plain")],
            r#"{"mode":"rule"}"#,
        )
        .await;
    assert_eq!(
        (reply.status, reply.code()),
        (415, "unsupported_media_type")
    );
    let conditional = [
        auth,
        ("Content-Type", "application/json"),
        ("If-Match", "\"1\""),
    ];
    let reply = client
        .raw("PUT", "/v1/mode", &conditional, r#"{"mode":"rule"}"#)
        .await;
    assert_eq!(
        (reply.status, reply.code()),
        (400, "precondition_unsupported")
    );

    // 带了运行头就要对得上
    let json_type = ("Content-Type", "application/json");
    let stale = [auth, json_type, ("Scepter-Run", "0000000000000000")];
    let reply = client
        .raw("PUT", "/v1/mode", &stale, r#"{"mode":"rule"}"#)
        .await;
    assert_eq!((reply.status, reply.code()), (409, "stale_run"));
    assert_eq!(
        setup.instance.control().mode().mode,
        scepter::Mode::Global,
        "没执行"
    );
    let current = [auth, json_type, ("Scepter-Run", run.as_str())];
    let reply = client
        .raw("PUT", "/v1/mode", &current, r#"{"mode":"rule"}"#)
        .await;
    assert_eq!(reply.status, 200);

    // 不合法的 HTTP 回完就关
    client
        .stream
        .write_all(b"GET /v1/mode HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let (status, _) = client.head().await;
    assert_eq!(status, 400, "没有 Host");
    setup.stop().await;
}

/// 分组：列表、手动切换（之后的连接走新成员）、测一轮。
#[tokio::test]
async fn groups_select_and_probe() {
    let setup = Setup::new().await;
    let mut client = setup.client().await;
    let groups = client.get("/v1/groups").await;
    let ids: Vec<&str> = groups["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["proxy", "auto", "round robin"], "配置里的顺序");
    let proxy = group(&groups, "proxy");
    assert_eq!(
        (&proxy["type"], &proxy["selected"]),
        (&json!("selector"), &json!("a"))
    );
    assert_eq!(
        proxy["members"][2],
        json!({ "id": "auto", "tag": "auto", "type": "url-test", "state": "unknown", "delay_ms": null, "error": null, "probe": null })
    );
    assert_eq!(
        proxy["probe"],
        json!({ "requested": "0", "completed": "0", "last_result": null })
    );
    assert_eq!(proxy["ui"], Value::Null);
    // 轮流用的分组没有"选中的那一个"
    assert_eq!(group(&groups, "round robin")["selected"], Value::Null);

    // 路径里的 id 是百分号编码的
    let one = client.get("/v1/groups/round%20robin").await;
    assert_eq!(one["group"]["tag"], "round robin");

    let reply = client
        .call("PUT", "/v1/groups/proxy/selection", r#"{"member":"b"}"#)
        .await;
    assert_eq!(
        (reply.status, &reply.body["group"]["selected"]),
        (200, &json!("b"))
    );
    let (_stream, name) = connect_named(setup.socks).await;
    assert_eq!(name, b'N');
    let page = client.get("/v1/connections").await;
    assert_eq!(page["connections"][0]["chain"], json!(["proxy", "b"]));

    let reply = client
        .call(
            "PUT",
            "/v1/groups/proxy/selection",
            r#"{"member":"nobody"}"#,
        )
        .await;
    assert_eq!((reply.status, reply.code()), (422, "invalid_member"));
    let reply = client
        .call("PUT", "/v1/groups/auto/selection", r#"{"member":"a"}"#)
        .await;
    assert_eq!((reply.status, reply.code()), (409, "not_selectable"));
    let reply = client
        .call("PUT", "/v1/groups/nobody/selection", r#"{"member":"a"}"#)
        .await;
    assert_eq!((reply.status, reply.code()), (404, "not_found"));

    // 测一轮：马上回 202，进度在分组上；测完 completed 追上 requested，成员有了结果
    let reply = client.call("POST", "/v1/groups/auto/probe", "").await;
    assert_eq!(reply.status, 202);
    assert_eq!(reply.body["group"]["probe"]["requested"], "1");
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    let done = loop {
        let one = client.get("/v1/groups/auto").await;
        if one["group"]["probe"]["completed"] == "1" {
            break one;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "测试没在期限内结束：{one}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(done["group"]["probe"]["last_result"], "completed");
    for member in done["group"]["members"].as_array().unwrap() {
        assert_eq!(member["state"], "up", "{member}");
        assert!(member["delay_ms"].is_u64());
        assert_eq!(member["probe"], Value::Null, "整组测的不算成员单独测的");
    }

    // 只测一个成员：进度在成员上，分组的不变，别的成员不测
    let reply = client
        .call("POST", "/v1/groups/round%20robin/members/b/probe", "")
        .await;
    assert_eq!(reply.status, 202);
    assert_eq!(reply.body["group"]["members"][1]["probe"]["requested"], "1");
    let one = loop {
        let one = client.get("/v1/groups/round%20robin").await;
        if one["group"]["members"][1]["probe"]["completed"] == "1" {
            break one;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "测试没在期限内结束：{one}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let members = &one["group"]["members"];
    assert_eq!(members[1]["probe"]["last_result"], "completed");
    assert_eq!(members[1]["state"], "up");
    assert_eq!(members[0]["probe"], Value::Null);
    assert_eq!(one["group"]["probe"]["requested"], "0");
    let missing = "/v1/groups/auto/members/nobody/probe";
    let reply = client.call("POST", missing, "").await;
    assert_eq!((reply.status, reply.code()), (404, "not_found"));
    let reply = client.call("GET", missing, "").await;
    assert_eq!((reply.status, reply.code()), (405, "method_not_allowed"));
    setup.stop().await;
}

/// 连接：按游标读、问计数、关一条、全部关。ID 带着运行，别的运行的关不到。
#[tokio::test]
async fn connections_counters_and_close() {
    let setup = Setup::new().await;
    let mut client = setup.client().await;
    let run = client.get("/v1/runtime").await["run_id"]
        .as_str()
        .unwrap()
        .to_string();

    let first = client.get("/v1/connections").await;
    assert_eq!(
        (&first["reset"], &first["connections"]),
        (&json!(true), &json!([]))
    );
    let cursor = first["next"].as_str().unwrap().to_string();

    let (mut one, _) = connect_named(setup.socks).await;
    let (_two, _) = connect_named(setup.socks).await;
    one.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    one.read_exact(&mut echoed).await.unwrap();

    let page = client
        .get(&format!("/v1/connections?cursor={cursor}&limit=1"))
        .await;
    assert_eq!(
        (&page["reset"], &page["more"]),
        (&json!(false), &json!(true))
    );
    let row = &page["connections"][0];
    let id = row["id"].as_str().unwrap().to_string();
    assert!(id.starts_with(&format!("{run}-")));
    assert_eq!(
        (&row["network"], &row["inbound"], &row["phase"]),
        (&json!("tcp"), &json!("in"), &json!("active"))
    );
    assert_eq!(row["destination"], "127.0.0.1:7");
    assert!(row["override"].is_string(), "规则改写了目标：{row}");
    assert!(row["upload"].is_string() && row["ended_at"].is_null());
    let rest = client
        .get(&format!(
            "/v1/connections?cursor={}",
            page["next"].as_str().unwrap()
        ))
        .await;
    assert_eq!(rest["connections"].as_array().unwrap().len(), 1);
    assert_eq!(rest["more"], false);
    let cursor = rest["next"].as_str().unwrap().to_string();

    // 计数：活跃的给数，不认识的、别的运行的算不活跃
    let foreign = "0000000000000000-1";
    let counters = client
        .get(&format!("/v1/connections/counters?ids={id},{foreign},junk"))
        .await;
    assert_eq!(
        counters["counters"],
        json!([{ "id": id, "upload": "5", "download": "6" }])
    );
    assert_eq!(counters["inactive"], json!([foreign, "junk"]));
    assert!(counters["sampled_ms"].is_u64());

    // 别的运行的 ID 关不到这次运行的连接
    let reply = client
        .call("DELETE", &format!("/v1/connections/{foreign}"), "")
        .await;
    assert_eq!((reply.status, reply.code()), (404, "not_found"));
    let reply = client
        .call("DELETE", &format!("/v1/connections/{id}"), "")
        .await;
    assert_eq!((reply.status, &reply.body["accepted"]), (202, &json!(true)));
    // 受理不等于已经关了：等它出现在变化里
    let mut buf = [0u8; 1];
    assert_eq!(
        tokio::time::timeout(TIMEOUT, one.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0),
        0,
        "连接被关了"
    );
    let page = client
        .get(&format!("/v1/connections?cursor={cursor}"))
        .await;
    let closed = &page["connections"][0];
    assert_eq!(
        (&closed["id"], &closed["phase"], &closed["reason"]),
        (&json!(id), &json!("closed"), &json!("closed"))
    );
    assert!(closed["ended_at"].is_u64());
    let reply = client
        .call("DELETE", &format!("/v1/connections/{id}"), "")
        .await;
    assert_eq!(reply.status, 404, "已经不活跃");

    let reply = client.call("POST", "/v1/connections/close-all", "").await;
    assert_eq!(
        (reply.status, &reply.body["accepted_count"]),
        (202, &json!(1))
    );
    // 游标是别的运行的、写法不对的：从头读，并且说明
    let page = client
        .get("/v1/connections?cursor=0000000000000000.5.0")
        .await;
    assert_eq!(page["reset"], true);
    setup.stop().await;
}

/// 流量、统计、日志。
#[tokio::test]
async fn traffic_stats_and_logs() {
    let setup = Setup::new().await;
    let mut client = setup.client().await;
    let (mut stream, _) = connect_named(setup.socks).await;
    stream.write_all(b"0123456789").await.unwrap();
    let mut echoed = [0u8; 10];
    stream.read_exact(&mut echoed).await.unwrap();

    let traffic = client.get("/v1/traffic").await;
    assert_eq!(traffic["reset"], true, "第一次是时间窗的全量");
    assert_eq!(
        (&traffic["upload"], &traffic["download"]),
        (&json!("10"), &json!("11"))
    );
    assert_eq!(traffic["connections"], 1);
    let next = traffic["next"].as_str().unwrap();
    let again = client.get(&format!("/v1/traffic?cursor={next}")).await;
    assert_eq!(
        (&again["reset"], &again["from"]),
        (&json!(false), &traffic["to"])
    );

    let stats = client.get("/v1/stats").await;
    assert_eq!(
        (&stats["upload"], &stats["tcp_connections"]),
        (&json!("10"), &json!(1))
    );
    assert!(
        stats["counters"]["udp_socks_received"].is_string(),
        "累计计数是字符串"
    );
    assert!(
        stats.get("udp_socks_received").is_none(),
        "诊断计数不在顶层"
    );

    // 日志：按级别过滤，游标按扫过的位置前进
    setup.logs.push(LogLevel::Info, "一");
    setup.logs.push(LogLevel::Debug, "二");
    setup.logs.push(LogLevel::Warn, "三");
    let page = client.get("/v1/logs?level=info").await;
    let messages: Vec<&str> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["message"].as_str().unwrap())
        .collect();
    assert_eq!(messages, ["一", "三"]);
    assert_eq!(
        (&page["reset"], &page["records"][0]["seq"]),
        (&json!(true), &json!("1"))
    );
    assert_eq!(page["records"][1]["level"], "warn");
    let next = page["next"].as_str().unwrap().to_string();
    setup.logs.push(LogLevel::Error, "四");
    let page = client.get(&format!("/v1/logs?cursor={next}&limit=1")).await;
    assert_eq!(
        (&page["reset"], &page["records"][0]["message"]),
        (&json!(false), &json!("四"))
    );
    setup.stop().await;
}

/// 规则集：状态、更新一份和全部、事件流。
#[tokio::test]
async fn rule_sets() {
    let dir = std::env::temp_dir().join(format!("scepter-api-lists-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let url = "https://127.0.0.1:1/a?token=secret";
    // 缓存里先放一份：启动不等下载
    std::fs::create_dir_all(dir.join(".scepter-cache/rule-sets")).unwrap();
    let digest = <sha2::Sha256 as sha2::Digest>::digest(format!("a\n{url}"));
    let key: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(
        dir.join(format!(".scepter-cache/rule-sets/{key}.cache")),
        "\"1\"\nrule-set-version: 1\nentries:\n  domain: [a.test, b.test]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("config.yaml"),
        format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:0' }}]
outbounds: [{{ tag: direct, type: direct }}]
rule-sets: [{{ tag: a, url: '{url}', interval: 2h, detour: direct }}, {{ tag: local, inline: {{ domain: x.test }} }}]
route: {{ final: direct }}
control-api: {{ listen: 127.0.0.1:0, secret: {SECRET} }}"
        ),
    )
    .unwrap();
    let files = scepter::FileSource::at(dir.join("config.yaml")).unwrap();
    let inputs = files.load(&Default::default()).unwrap();
    let api = Server::bind(inputs.config().control_api.as_ref().unwrap(), None)
        .await
        .unwrap();
    let instance = Instance::start(Prepared::new(inputs).await.unwrap())
        .await
        .unwrap();
    api.started(instance.control());
    let mut client = Client::connect(api.local_addr().unwrap()).await;

    let body = client.get("/v1/rule-sets").await;
    let lists = body["rule_sets"].as_array().unwrap();
    assert_eq!(lists.len(), 1, "只有远程的");
    let a = &lists[0];
    assert_eq!((&a["id"], &a["entries"]), (&json!("a"), &json!(2)));
    assert_eq!(a["url"], "https://127.0.0.1:1/a");
    assert_eq!(
        (&a["interval_seconds"], &a["detour"]),
        (&json!(7200), &json!("direct"))
    );
    assert!(a["next_update_at"].as_u64() > a["checked_at"].as_u64());

    let mut events = Client::connect(api.local_addr().unwrap()).await;
    assert_eq!(events.subscribe("topics=rule-sets", None).await, 200);
    let first = events.until("rule-sets", |_| true).await;
    assert_eq!(first.data["rule_sets"][0]["error"], Value::Null);

    let path = "/v1/rule-sets/update";
    let missing = client.call("POST", path, r#"{"id":"local"}"#).await;
    assert_eq!((missing.status, missing.code()), (404, "not_found"));
    for body in [r#"{"id":"a"}"#, ""] {
        let reply = client.call("POST", path, body).await;
        assert_eq!(reply.status, 202);
        assert_eq!(reply.body["rule_sets"][0]["id"], "a");
        let done = |page: &Value| {
            let a = &page["rule_sets"][0];
            a["updating"] == false && a["error"].is_string()
        };
        let done = events.until("rule-sets", done).await;
        assert_eq!(
            done.data["rule_sets"][0]["entries"], 2,
            "失败了照样用原来的"
        );
        assert!(!done.data.to_string().contains("secret"));
    }
    api.stopped();
    instance.stop().await;
    api.shutdown().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 事件流：各主题的第一份；之后变了才来；带着续传标记重连，能接着读的接着读。
#[tokio::test]
async fn event_stream() {
    let setup = Setup::new().await;
    let mut client = setup.client().await;
    let mut stream = setup.client().await;
    assert_eq!(
        stream
            .subscribe("topics=mode,groups,traffic,connections,logs", None)
            .await,
        200
    );

    let hello = stream.event().await;
    assert_eq!(hello.event, "hello");
    let run = hello.data["run_id"].as_str().unwrap().to_string();
    assert_eq!(
        hello.data["topics"],
        json!(["mode", "groups", "traffic", "connections", "logs"])
    );
    // 第一圈：每个主题一帧，分组一个一帧
    let mode = stream.event().await;
    assert_eq!(
        (mode.event.as_str(), &mode.data["mode"]),
        ("mode", &json!("rule"))
    );
    let first = stream.event().await;
    assert_eq!(
        (first.event.as_str(), &first.data["group"]["id"]),
        ("group", &json!("proxy"))
    );
    let traffic = stream.event().await;
    assert_eq!(
        (traffic.event.as_str(), &traffic.data["reset"]),
        ("traffic", &json!(true))
    );
    let connections = stream.event().await;
    assert_eq!(connections.event, "connections");
    assert_eq!(
        (&connections.data["reset"], &connections.data["connections"]),
        (&json!(true), &json!([]))
    );
    stream
        .until("group", |g| g["group"]["id"] == "round robin")
        .await;

    // 切模式、切分组、测一轮、开一条连接：各自的事件
    client.call("PUT", "/v1/mode", r#"{"mode":"direct"}"#).await;
    let mode = stream.until("mode", |_| true).await;
    assert_eq!(
        (&mode.data["mode"], &mode.data["run_id"]),
        (&json!("direct"), &json!(run))
    );

    client
        .call("PUT", "/v1/groups/proxy/selection", r#"{"member":"b"}"#)
        .await;
    stream
        .until("group", |g| {
            g["group"]["id"] == "proxy" && g["group"]["selected"] == "b"
        })
        .await;

    client.call("POST", "/v1/groups/auto/probe", "").await;
    let probed = stream
        .until("group", |g| {
            g["group"]["id"] == "auto" && g["group"]["probe"]["completed"] == "1"
        })
        .await;
    assert_eq!(probed.data["group"]["probe"]["last_result"], "completed");

    let (_tcp, _) = connect_named(setup.socks).await;
    let opened = stream
        .until("connections", |c| c["connections"] != json!([]))
        .await;
    assert_eq!(opened.data["reset"], false);
    let id = opened.data["connections"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    setup.logs.push(LogLevel::Warn, "看这里");
    let logs = stream
        .until("logs", |l| {
            l["records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["message"] == "看这里")
        })
        .await;
    // 流量每秒一帧，接着上一帧
    let tick = stream.until("traffic", |_| true).await;
    assert_eq!(tick.data["reset"], false);
    let resume = [logs.id.as_str(), tick.id.as_str()]
        .into_iter()
        .max_by_key(|id| id.len())
        .unwrap()
        .to_string();
    drop(stream);

    // 重连：模式、分组重发；连接、日志从上次的位置接着读（没有新的就不发），不重来
    setup.logs.push(LogLevel::Warn, "断线期间");
    let mut stream = setup.client().await;
    assert_eq!(
        stream
            .subscribe("topics=mode,groups,connections,logs", Some(&tick.id))
            .await,
        200
    );
    assert_eq!(stream.event().await.event, "hello");
    assert_eq!(stream.event().await.event, "mode");
    let logs = stream.until("logs", |_| true).await;
    assert_eq!(
        logs.data["reset"], false,
        "接着读：{}（标记 {resume}）",
        logs.data
    );
    let messages: Vec<&str> = logs.data["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["message"].as_str().unwrap())
        .collect();
    assert!(
        messages.contains(&"断线期间") && !messages.contains(&"看这里"),
        "{messages:?}"
    );
    client
        .call("DELETE", &format!("/v1/connections/{id}"), "")
        .await;
    let closed = stream.until("connections", |_| true).await;
    assert_eq!(closed.data["reset"], false, "连接也接着读");
    assert_eq!(closed.data["connections"][0]["phase"], "closed");

    // 标记是别的运行的：连接从头来
    let mut other = setup.client().await;
    let foreign = "1;0000000000000000;0000000000000000;5.0;3;2;trace";
    assert_eq!(
        other.subscribe("topics=connections", Some(foreign)).await,
        200
    );
    assert_eq!(
        other.until("connections", |_| true).await.data["reset"],
        true
    );

    // 运行结束：stopped，然后是没有运行的 hello；流正常结束
    setup.api.stopped();
    let stopped = stream.until("stopped", |_| true).await;
    assert_eq!(stopped.data["run_id"], json!(run));
    assert_eq!(
        stream.until("hello", |_| true).await.data["run_id"],
        Value::Null
    );
    let reply = client.call("GET", "/v1/mode", "").await;
    assert_eq!((reply.status, reply.code()), (503, "not_running"));
    assert_eq!(client.get("/v1/runtime").await["run_id"], Value::Null);
    setup.stop().await;
    // 停服务不再发什么（运行已经结束过了），只把流正常结束
    assert_eq!(stream.chunk().await, None);
    assert!(stream.ended, "停服务时流要正常结束，不是直接断开");
    while other.chunk().await.is_some() {}
    assert!(other.ended);
}

/// 名额：事件流满了回 429；不发请求的新连接占不住位置，新来的把最早的挤掉。
#[tokio::test]
async fn limits() {
    let setup = Setup::new().await;
    let mut streams = Vec::new();
    for _ in 0..16 {
        let mut stream = setup.client().await;
        assert_eq!(stream.subscribe("topics=mode", None).await, 200);
        streams.push(stream);
    }
    let mut extra = setup.client().await;
    assert_eq!(extra.subscribe("topics=mode", None).await, 429);
    // 关掉一条就又能开
    streams.pop();
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    loop {
        let mut again = setup.client().await;
        if again.subscribe("topics=mode", None).await == 200 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "名额没还回来");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // 17 条连上不说话的连接：第一条被挤掉；带令牌的请求照样进得来
    let mut idle = Vec::new();
    for _ in 0..17 {
        idle.push(setup.client().await);
        // 让服务端按这个顺序接到
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(idle[0].fill().await, 0, "最早的那条被关了");
    let mut client = setup.client().await;
    assert_eq!(client.call("GET", "/v1/mode", "").await.status, 200);
    // 前面开着的都关掉（收到 429 的那条也占着一个正式的名额）
    drop((idle, streams, extra));

    // 正式的名额（48）满了：新连接的写请求回 503，而且没有执行
    let mut held = vec![client];
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while held.len() < 48 {
        let mut next = setup.client().await;
        match next.call("GET", "/v1/mode", "").await.status {
            200 => held.push(next),
            // 上面关掉的那些连接，服务端还没都收拾完
            503 => {
                assert!(tokio::time::Instant::now() < deadline, "名额没还回来");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            other => panic!("{other}"),
        }
    }
    let mut late = setup.client().await;
    let reply = late.call("PUT", "/v1/mode", r#"{"mode":"direct"}"#).await;
    assert_eq!((reply.status, reply.code()), (503, "too_many_connections"));
    assert_eq!(
        held[0].get("/v1/mode").await["mode"],
        "rule",
        "被拒绝的请求不能执行"
    );
    setup.stop().await;
}

/// 新连接迟迟不发完请求：到时间就关，不回复。
#[tokio::test(start_paused = true)]
async fn slow_first_request_is_dropped() {
    let setup = Setup::new().await;
    let mut client = setup.client().await;
    client
        .stream
        .write_all(b"GET /v1/mode HTTP/1.1\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 16];
    assert_eq!(client.stream.read(&mut buf).await.unwrap(), 0);
    setup.stop().await;
}

/// Unix socket：只有属主能连，可以不要令牌；路径上有别的东西时不动它。
#[cfg(unix)]
#[tokio::test]
async fn unix_socket() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("scepter-api-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("control.sock");
    let config = |path: &std::path::Path| -> scepter::config::ControlApiConfig {
        let text = format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:0' }}]
outbounds: [{{ tag: direct, type: direct }}]
route: {{ final: direct }}
control-api: {{ listen: 'unix:{}' }}",
            path.display()
        );
        Config::parse(&text).unwrap().control_api.unwrap()
    };
    let api = Server::bind(&config(&path), None).await.unwrap();
    assert_eq!(api.local_addr(), None);
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // 在用的 socket 不抢
    assert!(Server::bind(&config(&path), None).await.is_err());

    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    stream
        .write_all(b"GET /v1/runtime HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
    assert!(
        reply.contains(r#""run_id":null"#) && reply.contains(r#""features":["rule-sets"]"#),
        "{reply}"
    );
    api.shutdown().await;
    assert!(!path.exists(), "停止时删掉 socket 文件");

    // 路径上是普通文件：报错，文件还在
    let file = dir.join("plain");
    std::fs::write(&file, "x").unwrap();
    assert!(Server::bind(&config(&file), None).await.is_err());
    assert!(file.exists());
    // 上次没清掉的 socket（没人在听）：换掉
    let stale = dir.join("stale.sock");
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    let api = Server::bind(&config(&stale), None).await.unwrap();
    api.shutdown().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 经接口切换的保存下来，重启后恢复；没能保存照样生效，响应里说明。
#[tokio::test]
async fn choices_survive_restart() {
    let dir = std::env::temp_dir().join(format!("scepter-api-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.yaml");
    let port = free_port().await;
    std::fs::write(
        &path,
        format!(
            "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: socks, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: a, type: direct }}, {{ tag: b, type: direct }}]
groups: [{{ tag: proxy, type: selector, members: [a, b] }}]
route: {{ final: proxy }}
control-api: {{ listen: '127.0.0.1:0', secret: {SECRET} }}"
        ),
    )
    .unwrap();
    let start = || async {
        let files = scepter::FileSource::at(&path).unwrap();
        let inputs = files.load(&Default::default()).unwrap();
        let api = Server::bind(inputs.config().control_api.as_ref().unwrap(), None)
            .await
            .unwrap();
        let instance = Instance::start(Prepared::new(inputs).await.unwrap())
            .await
            .unwrap();
        api.started(instance.control());
        let client = Client::connect(api.local_addr().unwrap()).await;
        (api, instance, client)
    };
    let select = |member: &str| json!({ "member": member }).to_string();

    let (api, instance, mut client) = start().await;
    let reply = client
        .call("PUT", "/v1/groups/proxy/selection", &select("b"))
        .await;
    let saved = json!({ "status": "saved", "error": null });
    assert_eq!((reply.status, &reply.body["persistence"]), (200, &saved));
    let reply = client.call("PUT", "/v1/mode", r#"{"mode":"direct"}"#).await;
    assert_eq!(reply.body["persistence"], saved);
    let control = instance.control();
    instance.stop().await;
    // 停止之后的切换不执行，不写盘
    assert!(control.set_mode(scepter::Mode::Global).is_err());
    let reply = client.call("PUT", "/v1/mode", r#"{"mode":"rule"}"#).await;
    assert_eq!((reply.status, reply.code()), (503, "not_running"));
    api.shutdown().await;

    let (api, instance, mut client) = start().await;
    assert_eq!(client.get("/v1/mode").await["mode"], "direct");
    let group = client.get("/v1/groups/proxy").await;
    assert_eq!(group["group"]["selected"], "b");
    // 状态目录的位置被一个文件占着：建不了，切换照样生效
    std::fs::remove_dir_all(dir.join(".scepter-state")).unwrap();
    std::fs::write(dir.join(".scepter-state"), "").unwrap();
    let reply = client
        .call("PUT", "/v1/groups/proxy/selection", &select("a"))
        .await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body["group"]["selected"], "a");
    assert_eq!(reply.body["persistence"]["status"], "failed");
    assert!(reply.body["persistence"]["error"].is_string());
    instance.stop().await;
    api.shutdown().await;
    std::fs::remove_dir_all(&dir).unwrap();
}
