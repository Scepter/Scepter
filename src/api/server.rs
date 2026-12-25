//! Control API 的服务：监听、连接的名额、鉴权、路由和各个端点（docs/design/control-api.md）。

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::events::{self, Subscription};
use super::http::{Conn, Io, Method, ReadError, Request, Response};
use super::model::{self, Problem};
use super::pages::{self, ConnCursor};
use super::run::{Run, random_id};
use crate::config::{ControlApiConfig, ControlListen};
use crate::control::{Control, RestartRequired};
use crate::logs::{LogBuffer, LogLevel};
use crate::mode::Mode;
use crate::storage::{Persistence, Stopped};

/// 还没发过带令牌的请求的连接最多几条。满了挤掉最早的那条：不带令牌的人占不住名额。
const FRESH_LIMIT: usize = 16;
/// 发过带令牌的请求的连接最多几条（事件流也在里面）。
const ESTABLISHED_LIMIT: usize = 48;
/// 同时的事件流最多几条。
const STREAM_LIMIT: usize = 16;
/// 新连接的每个请求要在这么久里发完（发过带令牌的请求之前）。
const FRESH_TIMEOUT: Duration = Duration::from_secs(5);
/// 一个请求从第一个字节到发完最多多久。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// keep-alive 的连接空闲多久关掉。
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// 写一个响应、一个事件最多多久。
pub(super) const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// 停服务时等连接自己收尾（回完手上的请求、把事件流正常结束）最多多久，过了就直接断开。
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

/// 连接页的行数：默认和最多。
const CONNECTIONS_DEFAULT: usize = 64;
const CONNECTIONS_MAX: usize = 256;
/// 一次最多问几条连接的计数。
const COUNTERS_MAX: usize = 64;
/// 日志页的条数：默认和最多。
const LOGS_DEFAULT: usize = 200;
const LOGS_MAX: usize = 500;

/// 跨域预检允许的方法和请求头。
const CORS_METHODS: &str = "GET, HEAD, PUT, POST, DELETE";
const CORS_HEADERS: &str = "Authorization, Content-Type, Last-Event-ID, Scepter-Run";

/// 运行中的 Control API 服务。跟着进程，不跟着某一次运行：内核启动好了告诉它（[`started`](Self::started)），
/// 停止之前告诉它（[`stopped`](Self::stopped)）；没有运行中的内核时，要内核的端点回 `503 not_running`。
pub struct Server {
    shared: Arc<Shared>,
    tasks: TaskTracker,
    /// 监听时所在的运行时。
    runtime: Handle,
    local: Option<SocketAddr>,
    /// Unix socket 的文件，和绑定时它的设备号、inode：停止时还是这一个才删。
    socket: Option<(PathBuf, u64, u64)>,
}

pub(super) struct Shared {
    /// 没有就不鉴权（只有 Unix socket 可以）。
    secret: Option<Box<str>>,
    origins: Vec<String>,
    pub logs: Option<Arc<LogBuffer>>,
    pub process_id: String,
    pub run: watch::Sender<Option<Arc<Run>>>,
    streams: Arc<Semaphore>,
    /// 服务在停：不再接受连接，空闲的连接关掉，事件流正常结束。
    pub closing: CancellationToken,
    /// 直接断开所有连接（等不到它们自己收尾时）。
    cancel: CancellationToken,
    table: Mutex<Table>,
}

/// 连接的名额。
#[derive(Default)]
struct Table {
    next: u64,
    /// 还没发过带令牌的请求的连接，按来的先后，和踢掉它的开关。
    fresh: VecDeque<(u64, CancellationToken)>,
    established: usize,
}

enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

impl Listener {
    async fn accept(&self) -> std::io::Result<Box<dyn Io>> {
        match self {
            Listener::Tcp(listener) => {
                let (stream, _) = listener.accept().await?;
                // 事件一帧一帧发，不攒
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream))
            }
            #[cfg(unix)]
            Listener::Unix(listener) => Ok(Box::new(listener.accept().await?.0)),
        }
    }
}

impl Server {
    /// 监听 `config.listen`，开始接受连接。必须在 tokio 运行时里调用。地址被占用等问题在这里返回。
    ///
    /// `logs`：进程的日志缓冲，给了才有日志的端点和主题（宿主把它装进自己的 subscriber，见 [`crate::logs`]）。
    pub async fn bind(
        config: &ControlApiConfig,
        logs: Option<Arc<LogBuffer>>,
    ) -> anyhow::Result<Server> {
        config.check().context("control-api")?;
        let (listener, local, socket) = match &config.listen {
            ControlListen::Tcp(addr) => {
                let listener = TcpListener::bind(addr)
                    .await
                    .with_context(|| format!("Control API 监听 {addr} 失败"))?;
                let local = listener.local_addr()?;
                if !local.ip().to_canonical().is_loopback() {
                    tracing::warn!(
                        "Control API 在 {local} 上是明文 HTTP：同一个网络里的人能看到令牌，不要暴露到不可信的网络"
                    );
                }
                (Listener::Tcp(listener), Some(local), None)
            }
            #[cfg(unix)]
            ControlListen::Unix(path) => {
                let (listener, device, inode) = bind_unix(path)?;
                (
                    Listener::Unix(listener),
                    None,
                    Some((path.clone(), device, inode)),
                )
            }
            #[cfg(not(unix))]
            ControlListen::Unix(_) => anyhow::bail!("这个系统不支持 Unix socket"),
        };
        tracing::info!("Control API 监听在 {}", config.listen);
        let shared = Arc::new(Shared {
            secret: config.secret.as_ref().map(|s| s.expose().into()),
            origins: config.allowed_origins.clone(),
            logs,
            process_id: random_id(),
            run: watch::Sender::new(None),
            streams: Arc::new(Semaphore::new(STREAM_LIMIT)),
            closing: CancellationToken::new(),
            cancel: CancellationToken::new(),
            table: Mutex::default(),
        });
        let tasks = TaskTracker::new();
        tasks.spawn(accept(shared.clone(), listener, tasks.clone()));
        Ok(Server {
            shared,
            tasks,
            runtime: Handle::current(),
            local,
            socket,
        })
    }

    /// 实际监听的 TCP 地址（配置里端口写 0 时看它）。Unix socket 是 None。
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local
    }

    /// 内核启动好了：之后的请求读写这一次运行。开着的事件流收到新的 `hello`。
    ///
    /// 重载了配置也当成新的一次运行：有新的身份，开着的事件流再收一遍 `hello`。
    pub fn started(&self, control: Control) {
        let changes = control.changes();
        self.shared
            .run
            .send_replace(Some(Arc::new(Run::new(control))));
        let shared = self.shared.clone();
        let follow = async move {
            tokio::select! {
                () = shared.closing.cancelled() => {}
                () = follow_reloads(&shared, changes) => {}
            }
        };
        // 调用的线程可能不在运行时里
        self.tasks.spawn_on(follow, &self.runtime);
    }

    /// 内核要停了（在 `Instance::stop` 之前调）：之后要内核的端点回 `503 not_running`，事件流收到 `stopped`。
    pub fn stopped(&self) {
        // 本来就没有运行时不通知：开着的事件流不用再收一遍没有运行的 `hello`
        self.shared.run.send_if_modified(|run| run.take().is_some());
    }

    /// 停止服务：不再接受连接；手上的请求回完、事件流正常结束（最多等 [`SHUTDOWN_GRACE`]，
    /// 过了直接断开）；等连接的任务都结束。
    pub async fn shutdown(self) {
        self.stopped();
        self.shared.closing.cancel();
        self.tasks.close();
        if tokio::time::timeout(SHUTDOWN_GRACE, self.tasks.wait())
            .await
            .is_err()
        {
            self.shared.cancel.cancel();
            self.tasks.wait().await;
        }
    }
}

impl Drop for Server {
    /// 没走 [`shutdown`](Self::shutdown)（比如内核启动失败，宿主直接返回）也断开连接、删掉 socket 文件，只是不等任务结束。
    fn drop(&mut self) {
        self.shared.closing.cancel();
        self.shared.cancel.cancel();
        #[cfg(unix)]
        if let Some((path, device, inode)) = &self.socket {
            use std::os::unix::fs::MetadataExt;
            // 路径上还是绑定的那个文件才删：运行期间被换成别的东西（别的程序的 socket）就不动
            let ours = std::fs::symlink_metadata(path)
                .is_ok_and(|meta| meta.dev() == *device && meta.ino() == *inode);
            if ours {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// 在 `path` 上建 Unix socket，只有属主能连（0600）。返回监听和这个文件的设备号、inode。
///
/// 路径上已经有东西时：不是 socket 不动它、报错；是 socket 而且有人在听，报在用；
/// 连它被明确拒绝（没有人在听）才当成上次没清掉的删掉——连不上还有别的原因（没权限），那些不能删。
#[cfg(unix)]
fn bind_unix(path: &std::path::Path) -> anyhow::Result<(tokio::net::UnixListener, u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            anyhow::bail!("{} 已经存在，而且不是 socket", path.display());
        }
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(_) => anyhow::bail!("{} 上已经有程序在监听", path.display()),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
            Err(e) => anyhow::bail!(
                "{} 已经存在，确认不了它是不是上次留下的（{e}）：请手动处理",
                path.display()
            ),
        }
        std::fs::remove_file(path)
            .with_context(|| format!("删除上次留下的 {} 失败", path.display()))?;
    }
    let listener = tokio::net::UnixListener::bind(path)
        .with_context(|| format!("Control API 监听 {} 失败", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("设置 {} 的权限失败", path.display()))?;
    let meta = std::fs::symlink_metadata(path)
        .with_context(|| format!("读 {} 的信息失败", path.display()))?;
    Ok((listener, meta.dev(), meta.ino()))
}

async fn accept(shared: Arc<Shared>, listener: Listener, tasks: TaskTracker) {
    loop {
        let io = tokio::select! {
            () = shared.closing.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok(io) => io,
                Err(e) => {
                    // 多半是描述符用完了：歇一下，不空转
                    tracing::debug!("Control API 接受连接失败: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let kick = shared.cancel.child_token();
        let id = {
            let mut table = shared.table();
            table.next += 1;
            // 新连接的名额满了：挤掉等得最久的那条（正常的客户端连上就发请求，等着不发的才会排到最前）
            if table.fresh.len() >= FRESH_LIMIT
                && let Some((_, oldest)) = table.fresh.pop_front()
            {
                oldest.cancel();
            }
            let id = table.next;
            table.fresh.push_back((id, kick.clone()));
            id
        };
        let shared = shared.clone();
        tasks.spawn(async move {
            let mut established = false;
            tokio::select! {
                () = kick.cancelled() => {}
                () = serve(&shared, Conn::new(io), id, &mut established) => {}
            }
            let mut table = shared.table();
            if established {
                table.established -= 1;
            } else {
                table.fresh.retain(|(fresh, _)| *fresh != id);
            }
        });
    }
}

/// 一个请求处理完要回什么。
enum Reply {
    Response(Response),
    /// 开事件流（已经占了一个流的名额）。
    Stream(
        Subscription,
        OwnedSemaphorePermit,
        Vec<(&'static str, String)>,
    ),
}

async fn serve(shared: &Arc<Shared>, mut conn: Conn, id: u64, established: &mut bool) {
    loop {
        let read = async {
            if *established {
                conn.read_request(IDLE_TIMEOUT, REQUEST_TIMEOUT).await
            } else {
                // 新连接：等第一个字节和读完整个请求合起来一个期限
                let read = conn.read_request(FRESH_TIMEOUT, FRESH_TIMEOUT);
                match tokio::time::timeout(FRESH_TIMEOUT, read).await {
                    Ok(result) => result,
                    Err(_) => Err(ReadError::Closed),
                }
            }
        };
        // 服务在停：等着下一个请求的连接直接关；读到了的请求照常回完
        let read = tokio::select! {
            () = shared.closing.cancelled() => return,
            read = read => read,
        };
        let request = match read {
            Ok(request) => request,
            Err(ReadError::Closed) => return,
            Err(ReadError::Bad(status, detail)) => {
                let problem = Problem::new(status, "invalid_request", detail);
                let _ = write(&mut conn, &problem_response(problem), true).await;
                return;
            }
        };
        // 先占正式的名额再执行：占不到就不能执行（不然写操作做了，客户端却收到 503）
        let authorized = shared.authorized(&request);
        if authorized && !*established {
            match shared.establish(id) {
                Establish::Done => *established = true,
                // 已经被挤掉了，踢它的开关马上生效
                Establish::Gone => return,
                Establish::Full => {
                    let busy = Problem::new(503, "too_many_connections", "连接太多，稍后再试");
                    let _ = write(&mut conn, &problem_response(busy), true).await;
                    return;
                }
            }
        }
        match shared.handle(&request, authorized).await {
            Reply::Response(response) => {
                // 没过鉴权的回完就关：不让它占着连接一直试
                let close = request.close || !authorized && response.status == 401;
                if write(&mut conn, &response, close).await.is_err() || close {
                    return;
                }
            }
            Reply::Stream(subscription, _permit, headers) => {
                events::run(&mut conn, shared, subscription, headers).await;
                return;
            }
        }
    }
}

async fn write(conn: &mut Conn, response: &Response, close: bool) -> std::io::Result<()> {
    match tokio::time::timeout(WRITE_TIMEOUT, conn.respond(response, close)).await {
        Ok(result) => result,
        Err(_) => Err(std::io::ErrorKind::TimedOut.into()),
    }
}

fn json(status: u16, body: &impl Serialize) -> Response {
    let mut response = Response::empty(status).with("Cache-Control", "no-store");
    response.body = serde_json::to_vec(body).unwrap_or_default();
    response.with("Content-Type", "application/json")
}

fn problem_response(problem: Problem) -> Response {
    let mut response = Response::empty(problem.status).with("Cache-Control", "no-store");
    response.body = serde_json::to_vec(&problem).unwrap_or_default();
    response.with("Content-Type", "application/problem+json")
}

/// 定长时间的比较：花的时间不随第一个不同的字节在哪而变。
fn same_secret(given: &[u8], secret: &[u8]) -> bool {
    let mut diff = given.len() ^ secret.len();
    for (i, byte) in secret.iter().enumerate() {
        diff |= usize::from(byte ^ given.get(i).copied().unwrap_or(0));
    }
    diff == 0
}

type Handled = Result<Response, Problem>;

/// 新连接换正式名额的结果。
enum Establish {
    Done,
    /// 正式的名额满了。
    Full,
    /// 这条连接已经不在新连接里（被后来的挤掉了）。
    Gone,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetMode {
    mode: Mode,
}

/// `POST /v1/rule-sets/update` 的请求体。
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRuleSet {
    id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetSelection {
    member: String,
}

/// 内核的策略状态每变一次就看看是不是重载了，到这次运行结束。
async fn follow_reloads(shared: &Shared, mut changes: watch::Receiver<()>) {
    let mut run = shared.run.subscribe();
    while run.borrow_and_update().is_some() {
        shared.renew();
        tokio::select! {
            changed = changes.changed() => if changed.is_err() { return },
            changed = run.changed() => if changed.is_err() { return },
        }
    }
}

impl Shared {
    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 连接 `id` 发了带令牌的请求：从新连接的名额换到正式的名额（一把锁里确认它还在、换过去）。
    fn establish(&self, id: u64) -> Establish {
        let mut table = self.table();
        let Some(at) = table.fresh.iter().position(|(fresh, _)| *fresh == id) else {
            return Establish::Gone;
        };
        if table.established >= ESTABLISHED_LIMIT {
            return Establish::Full;
        }
        table.fresh.remove(at);
        table.established += 1;
        Establish::Done
    }

    /// 这个请求过了鉴权没有。没配令牌时都算过；预检不算（它不带令牌，也不执行什么）。
    fn authorized(&self, request: &Request) -> bool {
        if request.method == Method::Options {
            return false;
        }
        let Some(secret) = &self.secret else {
            return true;
        };
        request
            .header("authorization")
            .and_then(|value| {
                let (scheme, token) = value.split_once(' ')?;
                scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
            })
            .is_some_and(|token| same_secret(token.as_bytes(), secret.as_bytes()))
    }

    /// 现在这一次运行。刚重载完、通知还没到的也在这里换掉。
    pub fn current(&self) -> Option<Arc<Run>> {
        self.renew();
        self.run.borrow().clone()
    }

    /// 处理一个请求。`authorized`：[`authorized`](Self::authorized) 的结果。
    async fn handle(&self, request: &Request, authorized: bool) -> Reply {
        // 在名单里的来源才回 CORS 头；别的来源照常处理，只是浏览器不让那个网页读响应。
        // 不靠 Origin 拦请求：每个请求都要令牌，令牌不是浏览器会自动带上的东西
        let cors: Vec<(&'static str, String)> = match request.header("origin") {
            Some(origin) if self.origins.iter().any(|o| o == origin) => vec![
                ("Access-Control-Allow-Origin", origin.to_string()),
                ("Vary", "Origin".to_string()),
            ],
            _ => Vec::new(),
        };
        let finish = |result: Handled| {
            let mut response = result.unwrap_or_else(problem_response);
            response.headers.extend(cors.iter().cloned());
            Reply::Response(response)
        };
        // 预检不带令牌（浏览器不让带），只回答这个来源能不能用
        if request.method == Method::Options {
            let preflight = request.header("access-control-request-method").is_some();
            let result = if !preflight {
                Ok(Response::empty(204).with("Allow", "OPTIONS, GET, HEAD, PUT, POST, DELETE"))
            } else if cors.is_empty() {
                Err(Problem::new(
                    403,
                    "forbidden_origin",
                    "这个来源不在 control-api.allowed-origins 里",
                ))
            } else {
                Ok(Response::empty(204)
                    .with("Access-Control-Allow-Methods", CORS_METHODS)
                    .with("Access-Control-Allow-Headers", CORS_HEADERS)
                    .with("Access-Control-Max-Age", "600"))
            };
            return finish(result);
        }
        if !authorized {
            let denied = problem_response(Problem::new(
                401,
                "unauthorized",
                "要带 Authorization: Bearer <control-api.secret>",
            ))
            .with("WWW-Authenticate", "Bearer");
            return finish(Ok(denied));
        }
        let path: Vec<&str> = request.path.iter().map(String::as_str).collect();
        if path == ["v1", "events"] {
            return self.events(request, cors.clone()).unwrap_or_else(&finish);
        }
        finish(self.route(request, &path).await)
    }

    /// 重载过了就换成新的一次运行。
    pub fn renew(&self) {
        self.run.send_if_modified(|run| match run {
            Some(old) if !old.is_current() => {
                *run = Some(Arc::new(old.renewed()));
                true
            }
            _ => false,
        });
    }

    async fn reload(&self, request: &Request) -> Handled {
        let run = self.writing(request)?;
        if let Err(e) = run.control.reload().await {
            if e.is::<Stopped>() {
                return Err(Problem::not_running());
            }
            let code = match e.is::<RestartRequired>() {
                true => "restart_required",
                false => "reload_failed",
            };
            return Err(Problem::new(409, code, format!("{e:#}")));
        }
        // 回复里就是新的 run_id
        self.renew();
        self.runtime()
    }

    async fn route(&self, request: &Request, path: &[&str]) -> Handled {
        use Method::{Delete, Get, Post, Put};
        // HEAD 同 GET，正文由连接那一层去掉
        let method = match request.method {
            Method::Head => Get,
            method => method,
        };
        let allow = |allowed: &'static str| {
            let mut problem = problem_response(Problem::new(
                405,
                "method_not_allowed",
                format!("这个路径支持 {allowed}"),
            ));
            problem.headers.push(("Allow", allowed.to_string()));
            Ok(problem)
        };
        match (path, method) {
            (["v1", "runtime"], Get) => self.runtime(),
            (["v1", "runtime"], _) => allow("GET, HEAD"),
            (["v1", "reload"], Post) => self.reload(request).await,
            (["v1", "reload"], _) => allow("POST"),
            (["v1", "mode"], Get) => self.mode(request),
            (["v1", "mode"], Put) => self.set_mode(request).await,
            (["v1", "mode"], _) => allow("GET, HEAD, PUT"),
            (["v1", "groups"], Get) => self.groups(request),
            (["v1", "groups"], _) => allow("GET, HEAD"),
            (["v1", "groups", id], Get) => self.group(request, id),
            (["v1", "groups", _], _) => allow("GET, HEAD"),
            (["v1", "groups", id, "selection"], Put) => self.select(request, id).await,
            (["v1", "groups", _, "selection"], _) => allow("PUT"),
            (["v1", "groups", id, "probe"], Post) => self.probe(request, id, None),
            (["v1", "groups", _, "probe"], _) => allow("POST"),
            (["v1", "groups", id, "members", member, "probe"], Post) => {
                self.probe(request, id, Some(member))
            }
            (["v1", "groups", _, "members", _, "probe"], _) => allow("POST"),
            (["v1", "rule-sets"], Get) => self.rule_sets(request),
            (["v1", "rule-sets"], _) => allow("GET, HEAD"),
            (["v1", "rule-sets", "update"], Post) => self.update_rule_sets(request),
            (["v1", "rule-sets", "update"], _) => allow("POST"),
            (["v1", "connections"], Get) => self.connections(request),
            (["v1", "connections"], _) => allow("GET, HEAD"),
            (["v1", "connections", "counters"], Get) => self.counters(request),
            (["v1", "connections", "counters"], _) => allow("GET, HEAD"),
            (["v1", "connections", "close-all"], Post) => self.close_all(request),
            (["v1", "connections", "close-all"], _) => allow("POST"),
            (["v1", "connections", id], Delete) => self.close(request, id),
            (["v1", "connections", _], _) => allow("DELETE"),
            (["v1", "traffic"], Get) => self.traffic(request),
            (["v1", "traffic"], _) => allow("GET, HEAD"),
            (["v1", "stats"], Get) => self.stats(request),
            (["v1", "stats"], _) => allow("GET, HEAD"),
            (["v1", "logs"], Get) => self.logs(request),
            (["v1", "logs"], _) => allow("GET, HEAD"),
            _ => Err(Problem::not_found("没有这个路径")),
        }
    }

    /// 现在这一次运行。请求带了 `Scepter-Run` 时要对得上：客户端以为的那一次已经不在了就不执行。
    fn running(&self, request: &Request) -> Result<Arc<Run>, Problem> {
        let run = self.current().ok_or_else(Problem::not_running)?;
        match request.header("scepter-run") {
            Some(expected) if expected != run.id => Err(Problem::new(
                409,
                "stale_run",
                "Scepter-Run 指的那一次运行已经不是现在这一次",
            )),
            _ => Ok(run),
        }
    }

    /// 在现在这一次运行上读和配置有关的东西。读的时候正好重载了，读到的可能是别的配置：重来一次
    /// （带了 `Scepter-Run` 的这时就对不上了）。
    fn read<T>(
        &self,
        request: &Request,
        read: impl Fn(&Arc<Run>) -> Result<T, Problem>,
    ) -> Result<(Arc<Run>, T), Problem> {
        loop {
            let run = self.running(request)?;
            let value = read(&run);
            if run.is_current() {
                return Ok((run, value?));
            }
        }
    }

    /// 写请求的公共检查，返回这一次运行。
    fn writing(&self, request: &Request) -> Result<Arc<Run>, Problem> {
        // 没实现条件写：带了条件的请求不能当成没带来执行，那样客户端会以为防住了覆盖
        for header in ["if-match", "if-none-match", "if-unmodified-since"] {
            if request.header(header).is_some() {
                return Err(Problem::new(
                    400,
                    "precondition_unsupported",
                    "这个接口不支持条件写（If-Match 等）",
                ));
            }
        }
        if !request.body.is_empty() {
            let kind = request.header("content-type").unwrap_or_default();
            let kind = kind.split(';').next().unwrap_or_default().trim();
            if !kind.eq_ignore_ascii_case("application/json") {
                return Err(Problem::new(
                    415,
                    "unsupported_media_type",
                    "请求体要是 application/json",
                ));
            }
        }
        self.running(request)
    }

    fn body<'a, T: Deserialize<'a>>(request: &'a Request) -> Result<T, Problem> {
        serde_json::from_slice(&request.body)
            .map_err(|e| Problem::invalid(format!("请求体不对：{e}")))
    }

    fn runtime(&self) -> Handled {
        let run = self.current();
        Ok(json(
            200,
            &model::Runtime {
                api_version: model::API_VERSION,
                scepter_version: env!("CARGO_PKG_VERSION"),
                process_id: &self.process_id,
                run_id: run.as_ref().map(|run| run.id.as_str()),
                started_at: run.as_ref().map(|run| run.started_at),
                uptime_ms: run
                    .as_ref()
                    .map(|run| run.control.connection_counters(&[]).0),
                features: ["rule-sets"]
                    .into_iter()
                    .chain(self.logs.as_ref().map(|_| "logs"))
                    .collect(),
            },
        ))
    }

    fn mode(&self, request: &Request) -> Handled {
        let (run, mode) = self.read(request, |run| Ok(run.control.mode()))?;
        Ok(json(200, &model::ModeState::new(&run.id, mode)))
    }

    /// 切换要等保存（等锁、写盘），放到阻塞线程上。客户端断开、服务停止都不打断已经开始的：
    /// 阻塞线程上的那段照样做完。
    async fn change(
        run: &Arc<Run>,
        change: impl FnOnce(&Control) -> anyhow::Result<Persistence> + Send + 'static,
    ) -> Result<model::Persistence, Problem> {
        let owned = run.clone();
        let result = tokio::task::spawn_blocking(move || change(&owned.control))
            .await
            .unwrap_or_else(|e| Err(e.into()));
        match result {
            Ok(persistence) => Ok(persistence.into()),
            Err(e) if e.is::<Stopped>() => Err(Problem::not_running()),
            Err(e) => Err(Problem::new(500, "internal", format!("{e:#}"))),
        }
    }

    async fn set_mode(&self, request: &Request) -> Handled {
        let run = self.writing(request)?;
        let SetMode { mode } = Self::body(request)?;
        let persistence = Self::change(&run, move |control| control.set_mode(mode)).await?;
        // 说的是这一次切换的结果：回复之前别人可能又切走了，那由事件流告诉客户端
        let mut state = model::ModeState::new(&run.id, run.control.mode());
        state.mode = mode;
        Ok(json(200, &model::Changed { state, persistence }))
    }

    fn groups(&self, request: &Request) -> Handled {
        let (run, groups) = self.read(request, |run| Ok(run.groups()))?;
        Ok(json(
            200,
            &model::Groups {
                run_id: &run.id,
                groups,
            },
        ))
    }

    /// 按 id 找分组：它在配置里是第几个，和现在的样子。
    fn find(run: &Run, id: &str) -> Result<(usize, model::Group), Problem> {
        run.groups()
            .into_iter()
            .enumerate()
            .find(|(_, group)| group.id == id)
            .ok_or_else(|| Problem::not_found(format!("没有分组 `{id}`")))
    }

    /// 操作之后再读一遍 `before`。期间重载了的话读到的是别的配置，还用原来那份。
    fn reread(run: &Run, before: model::Group) -> model::Group {
        match Self::find(run, &before.id) {
            Ok((_, now)) if run.is_current() => now,
            _ => before,
        }
    }

    fn group(&self, request: &Request, id: &str) -> Handled {
        let (run, (_, group)) = self.read(request, |run| Self::find(run, id))?;
        Ok(json(
            200,
            &model::OneGroup {
                run_id: &run.id,
                group,
            },
        ))
    }

    async fn select(&self, request: &Request, id: &str) -> Handled {
        self.writing(request)?;
        let SetSelection { member } = Self::body(request)?;
        let (run, (_, group)) = self.read(request, |run| Self::find(run, id))?;
        if group.kind != "selector" {
            return Err(Problem::new(
                409,
                "not_selectable",
                format!("分组 `{id}` 是 {}，只有 selector 能手动切换", group.kind),
            ));
        }
        let Some(target) = group.members.iter().find(|m| m.id == member) else {
            return Err(Problem::new(
                422,
                "invalid_member",
                format!("`{member}` 不是分组 `{id}` 的直接成员"),
            ));
        };
        let (name, tag) = (group.tag.clone(), target.tag.clone());
        let persistence = Self::change(&run, move |control| control.select(&name, &tag)).await?;
        let mut group = Self::reread(&run, group);
        // 同 set_mode
        group.selected = Some(member);
        let state = model::OneGroup {
            run_id: &run.id,
            group,
        };
        Ok(json(200, &model::Changed { state, persistence }))
    }

    /// 测整个分组；给了 `member` 就只测这一个直接成员。
    fn probe(&self, request: &Request, id: &str, member: Option<&str>) -> Handled {
        self.writing(request)?;
        let (run, group, member, accepted) = loop {
            let (run, (index, group)) = self.read(request, |run| Self::find(run, id))?;
            let member = member
                .map(|id| group.members.iter().position(|m| m.id == id))
                .map(|at| at.ok_or_else(|| Problem::not_found("分组里没有这个成员")))
                .transpose()?;
            let tags = (&*group.tag, member.map(|at| &*group.members[at].tag));
            let accepted = run.probes.request(&run.control, (index, member), tags);
            match accepted {
                Ok(accepted) => break (run, group, member, accepted),
                // 刚好重载了，原来的调度器停了：在新的上再来
                Err(_) if !run.is_current() => {}
                // 内核不受理就是在停了
                Err(_) => return Err(Problem::not_running()),
            }
        };
        // 成员是现在的样子，进度是受理那一刻的：客户端要等的是自己这一轮的编号
        let mut group = Self::reread(&run, group);
        match member {
            None => group.probe = accepted.into(),
            Some(at) => group.members[at].probe = Some(accepted.into()),
        }
        Ok(json(
            202,
            &model::OneGroup {
                run_id: &run.id,
                group,
            },
        ))
    }

    fn rule_sets(&self, request: &Request) -> Handled {
        let (run, rule_sets) = self.read(request, |run| Ok(run.rule_sets()))?;
        let run_id = &run.id;
        Ok(json(200, &model::RuleSets { run_id, rule_sets }))
    }

    /// 更新一份，没有请求体就是全部。受理就回复现在的样子。
    fn update_rule_sets(&self, request: &Request) -> Handled {
        self.writing(request)?;
        let id = match request.body.is_empty() {
            true => None,
            false => Some(Self::body::<UpdateRuleSet>(request)?.id),
        };
        let (run, rule_sets) = loop {
            let run = self.running(request)?;
            match run.update_rule_sets(id.as_deref()) {
                Ok(Some(rule_sets)) => break (run, rule_sets),
                // 刚好重载了，什么都没做：带了 `Scepter-Run` 的这时就对不上了，没带的在新的上再来
                Ok(None) => {}
                Err(e) if e.is::<Stopped>() => return Err(Problem::not_running()),
                Err(e) => return Err(Problem::not_found(format!("{e:#}"))),
            }
        };
        let run_id = &run.id;
        Ok(json(202, &model::RuleSets { run_id, rule_sets }))
    }

    fn connections(&self, request: &Request) -> Handled {
        let run = self.running(request)?;
        let limit = limit(request, CONNECTIONS_DEFAULT, CONNECTIONS_MAX)?;
        let cursor = request
            .param("cursor")
            .and_then(|text| ConnCursor::parse(&run.id, text));
        Ok(json(200, &pages::connections(&run, cursor, limit).body))
    }

    fn counters(&self, request: &Request) -> Handled {
        let run = self.running(request)?;
        let ids: Vec<&str> = request
            .param("ids")
            .ok_or_else(|| Problem::invalid("要带 ids（用逗号分开的连接 ID）"))?
            .split(',')
            .filter(|id| !id.is_empty())
            .collect();
        if ids.len() > COUNTERS_MAX {
            return Err(Problem::invalid(format!("ids 最多 {COUNTERS_MAX} 个")));
        }
        // 不是这次运行的、写法不对的 ID：和已经关了的一样，算不活跃
        let known: Vec<(&str, u64)> = ids
            .iter()
            .filter_map(|id| Some((*id, model::parse_connection_id(&run.id, id)?)))
            .collect();
        let seqs: Vec<u64> = known.iter().map(|(_, seq)| *seq).collect();
        let (sampled_ms, read) = run.control.connection_counters(&seqs);
        let mut counters = Vec::new();
        let mut inactive: Vec<String> = ids
            .iter()
            .filter(|id| !known.iter().any(|(k, _)| k == *id))
            .map(|id| id.to_string())
            .collect();
        for ((id, _), counter) in known.into_iter().zip(read) {
            match counter {
                Some((upload, download)) => counters.push(model::Counter {
                    id: id.to_string(),
                    upload: upload.to_string(),
                    download: download.map(|n| n.to_string()),
                }),
                None => inactive.push(id.to_string()),
            }
        }
        Ok(json(
            200,
            &model::Counters {
                run_id: &run.id,
                sampled_ms,
                counters,
                inactive,
            },
        ))
    }

    fn close(&self, request: &Request, id: &str) -> Handled {
        let run = self.writing(request)?;
        // ID 里带着运行：别的运行的连接在这里不存在，不会关错
        let accepted = model::parse_connection_id(&run.id, id)
            .is_some_and(|seq| run.control.close_connection(seq));
        if !accepted {
            return Err(Problem::not_found(format!("没有活跃的连接 `{id}`")));
        }
        Ok(json(
            202,
            &model::Accepted {
                run_id: &run.id,
                accepted: true,
            },
        ))
    }

    fn close_all(&self, request: &Request) -> Handled {
        let run = self.writing(request)?;
        Ok(json(
            202,
            &model::AcceptedCount {
                run_id: &run.id,
                accepted_count: run.control.close_all_connections(),
            },
        ))
    }

    fn traffic(&self, request: &Request) -> Handled {
        let run = self.running(request)?;
        let cursor = request
            .param("cursor")
            .and_then(|text| pages::parse_traffic_cursor(&run.id, text));
        Ok(json(
            200,
            &model::Traffic::new(&run.id, cursor, run.control.traffic(cursor)),
        ))
    }

    fn stats(&self, request: &Request) -> Handled {
        let run = self.running(request)?;
        Ok(json(
            200,
            &model::StatsModel::new(&run.id, run.control.stats()),
        ))
    }

    fn logs(&self, request: &Request) -> Handled {
        let buffer = self.logs.as_ref().ok_or_else(|| {
            Problem::not_found("这个进程没有日志缓冲（runtime 的 features 里没有 logs）")
        })?;
        let limit = limit(request, LOGS_DEFAULT, LOGS_MAX)?;
        let level = level(request, "level")?;
        let cursor = request
            .param("cursor")
            .and_then(|text| pages::parse_log_cursor(&self.process_id, text));
        Ok(json(
            200,
            &pages::logs(buffer, &self.process_id, cursor, limit, level).body,
        ))
    }

    /// `GET /v1/events`：检查订阅，占一个流的名额。
    fn events(
        &self,
        request: &Request,
        cors: Vec<(&'static str, String)>,
    ) -> Result<Reply, Handled> {
        if !matches!(request.method, Method::Get | Method::Head) {
            let mut problem = problem_response(Problem::new(
                405,
                "method_not_allowed",
                "这个路径支持 GET, HEAD",
            ));
            problem.headers.push(("Allow", "GET, HEAD".to_string()));
            return Err(Ok(problem));
        }
        let subscription = Subscription::parse(request, self).map_err(Err)?;
        if request.method == Method::Head {
            return Err(Ok(Response::empty(200)
                .with("Content-Type", "text/event-stream")
                .with("Cache-Control", "no-store")));
        }
        let permit = self.streams.clone().try_acquire_owned().map_err(|_| {
            Err(Problem::new(
                429,
                "too_many_streams",
                format!("同时最多 {STREAM_LIMIT} 条事件流"),
            ))
        })?;
        Ok(Reply::Stream(subscription, permit, cors))
    }
}

/// `limit` 参数：没写用默认的，写了要在 `1..=max` 里。
fn limit(request: &Request, default: usize, max: usize) -> Result<usize, Problem> {
    match request.param("limit") {
        None => Ok(default),
        Some(text) => model::decimal(text)
            .map(|n| n as usize)
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(|| Problem::invalid(format!("limit 要在 1 到 {max} 之间"))),
    }
}

/// 日志级别的参数：没写是全部（`trace`）。
pub(super) fn level(request: &Request, name: &str) -> Result<LogLevel, Problem> {
    match request.param(name) {
        None => Ok(LogLevel::Trace),
        Some(text) => model::parse_level(text).ok_or_else(|| {
            Problem::invalid(format!("{name} 要是 error、warn、info、debug、trace 之一"))
        }),
    }
}
