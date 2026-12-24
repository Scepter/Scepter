//! 流式代理节点的下层：服务器地址 → 连接（本机或经 detour）→（可选）TLS →（可选）传输层，
//! 各个流式代理协议共用，见 docs/design/layers.md 第 2 节。
//!
//! 协议（socks、trojan……）只管自己的握手：拿到 [`Stack::open`] 给的流，写自己的请求头、读应答。
//! 服务器怎么解析、套不套 TLS、套哪种传输层、经不经过 detour，都和协议无关。

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, bail};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::server::{DnsDep, How, Lookup, Server, Via, outer_path};
use super::{Picked, Runtime, grpc};
use crate::config::{
    EchConfig, GrpcConfig, LimitsConfig, Secret, TlsConfig, TransportConfig, WsConfig,
};
use crate::dial::{Dialer, Stream};
use crate::dns::{Dns, Purpose, Query};
use crate::transport::grpc as h2;
use crate::transport::tls::TlsStream;
use crate::transport::tls_config::{self, Carrier, Scene};
use crate::transport::{tls, ws};

/// 一个流式节点的服务器、TLS 和传输层，build 时建好。
pub struct Stack {
    server: Server,
    tls: Option<NodeTls>,
    transport: Transport,
}

/// TLS（或裸的流）上面、协议下面的一层。
enum Transport {
    None,
    /// 每条代理连接一条 WebSocket。
    Ws(Arc<ws::Request>),
    /// 代理连接是共用的 HTTP/2 连接上的一个流（docs/design/grpc.md）。
    Grpc(Arc<grpc::Pool>),
}

/// 节点的 TLS：连接器、ECH，和实际发的 ALPN。
struct NodeTls {
    connector: tls::Connector,
    /// 开了 ECH 时，ECHConfigList 从哪来。
    ech: Option<EchSource>,
    /// 能用的 ALPN：TLS 里实际发的（没写时 ws 是 http/1.1），grpc 时只有 h2。按它筛 HTTPS 记录。
    alpn: Vec<String>,
}

/// ECHConfigList 从哪来（docs/design/tls.md 3.1）。
enum EchSource {
    /// 配置里写死的。
    Static(Arc<[u8]>),
    /// 查 `name` 的 HTTPS 记录，问 `server`。`how`：这台服务器是怎么来的（报 DNS 拨号依赖成环时用）。
    Dns {
        server: Arc<crate::dns::Server>,
        name: String,
        how: How,
    },
}

/// 节点在配置里的设置，建 [`Stack`] 用。
pub struct StackConfig<'a> {
    /// `host:port`。
    pub server: &'a str,
    pub tls: Option<&'a TlsConfig>,
    pub transport: Option<&'a TransportConfig>,
    pub server_resolver: Option<&'a str>,
    /// 节点自己的 tag（按分流表选 ECH 的 DNS 服务器时用）。
    pub node: &'a str,
    pub limits: &'a LimitsConfig,
}

impl Stack {
    pub fn new(config: StackConfig<'_>, dns: &Dns, dialer: &Dialer) -> anyhow::Result<Self> {
        let server = Server::new(
            config.server,
            config.server_resolver,
            config.node,
            dns,
            dialer,
        )?;
        let carrier = match config.transport {
            None => Carrier::Raw,
            Some(TransportConfig::Ws(_)) => Carrier::Ws,
            Some(TransportConfig::Grpc(_)) => Carrier::Grpc,
        };
        let settings = match config.tls {
            None => None,
            Some(tls) => tls_config::settings(tls, Scene::Stream(carrier)).context("tls")?,
        };
        // SNI 和证书校验用的名字；ws、grpc 的 host 默认也用它。不开 TLS 时就是 server 的主机名
        let server_name = match settings.as_ref().and_then(|t| t.server_name) {
            Some(name) => name.to_owned(),
            None => server.host(),
        };
        let transport = match config.transport {
            None => Transport::None,
            Some(TransportConfig::Ws(ws)) => {
                Transport::Ws(Arc::new(ws_request(ws, &server_name).context("transport")?))
            }
            Some(TransportConfig::Grpc(grpc)) => {
                let request =
                    grpc_request(grpc, &server_name, settings.is_some()).context("transport")?;
                let windows = grpc_windows(config.limits);
                Transport::Grpc(Arc::new(grpc::Pool::new(config.node, request, windows)))
            }
        };
        let tls = match settings {
            None => None,
            Some(settings) => {
                Some(node_tls(settings, &server_name, carrier, &config, dns).context("tls")?)
            }
        };
        Ok(Stack {
            server,
            tls,
            transport,
        })
    }

    pub fn server(&self) -> &Server {
        &self.server
    }

    /// 连这个节点要问的 DNS 服务器：`server` 是域名时解析它的，要从 DNS 查 ECH 时查 ECH 的。
    /// 见 [`Node::dns_deps`](super::Node::dns_deps)。
    pub fn dns_deps(&self) -> Vec<DnsDep> {
        let ech = match self.tls.as_ref().and_then(|t| t.ech.as_ref()) {
            Some(EchSource::Dns { server, how, .. }) => Some(DnsDep {
                server: server.tag.clone(),
                lookup: Lookup::Ech,
                how: how.clone(),
            }),
            _ => None,
        };
        self.server.dns_dep().into_iter().chain(ech).collect()
    }

    /// 有 ws 传输层时它的请求设置。
    #[cfg(test)]
    pub fn ws(&self) -> Option<&Arc<ws::Request>> {
        match &self.transport {
            Transport::Ws(request) => Some(request),
            _ => None,
        }
    }

    /// 有 grpc 传输层时它的请求设置。
    #[cfg(test)]
    pub fn grpc(&self) -> Option<&h2::Request> {
        match &self.transport {
            Transport::Grpc(pool) => Some(pool.request()),
            _ => None,
        }
    }

    /// 有共用的连接时是它的管理者：随换网 reset、随停止回收（见 [`Node::runtime`](super::Node::runtime)）。
    pub fn runtime(&self) -> Option<Arc<dyn Runtime>> {
        match &self.transport {
            Transport::Grpc(pool) => Some(pool.clone()),
            Transport::None | Transport::Ws(_) => None,
        }
    }

    /// 经 `via` 连到服务器，握完 TLS 和传输层，写出 `prefix`（协议的首段，可以是空的）并 flush，返回之后透传的流
    /// 和连上的服务器地址。ws early data 时握手推迟到第一次写，`prefix` 和第一段数据一起进 Upgrade 请求
    /// （docs/design/tls.md 第 4 节）。grpc 时是共用连接上的一个新流，没有能用的连接才真的去连。
    pub async fn open(
        &self,
        via: Via<'_>,
        dns: &Dns,
        prefix: Vec<u8>,
    ) -> io::Result<(Stream, SocketAddr)> {
        let (mut stream, addr): (Stream, _) = match &self.transport {
            Transport::None => self.lower(via, dns).await?,
            Transport::Ws(request) => {
                let (lower, addr) = self.lower(via, dns).await?;
                if request.early.is_some() {
                    let early = ws::EarlyStream::new(lower, request.clone(), prefix);
                    return Ok((Box::new(early), addr));
                }
                (Box::new(ws::connect(lower, request).await?), addr)
            }
            Transport::Grpc(pool) => {
                // 选到末端是 direct 时和不写 detour 一样走本机（outer_path），连接也共用
                let path = outer_path(via).map(Picked::path).unwrap_or_default();
                let stream = pool.open(path, || self.lower(via, dns)).await?;
                let addr = stream.peer();
                (Box::new(stream), addr)
            }
        };
        if !prefix.is_empty() {
            stream.write_all(&prefix).await?;
            stream.flush().await?;
        }
        Ok((stream, addr))
    }

    /// 同 [`open`](Self::open)，但交出 TLS 流本身，什么都不写：给要绕过 TLS 直通的协议用（vless 的 `flow`）。
    /// 只在开了 TLS、没有传输层时能用，由协议在加载配置时检查。
    pub async fn open_tls(&self, via: Via<'_>, dns: &Dns) -> io::Result<TlsStream<Opaque>> {
        let (Some(tls), Transport::None) = (&self.tls, &self.transport) else {
            return Err(io::Error::other("节点没有开 TLS，或者有传输层"));
        };
        Ok(self.secure(tls, via, dns).await?.0)
    }

    /// 连到服务器、握完 TLS（没开就是裸的流）：传输层下面的部分。
    async fn lower(&self, via: Via<'_>, dns: &Dns) -> io::Result<(Stream, SocketAddr)> {
        match &self.tls {
            None => self.server.connect(via, dns).await,
            Some(tls) => {
                let (stream, addr) = self.secure(tls, via, dns).await?;
                Ok((Box::new(stream), addr))
            }
        }
    }

    /// 连到服务器、握完 TLS。
    async fn secure(
        &self,
        tls: &NodeTls,
        via: Via<'_>,
        dns: &Dns,
    ) -> io::Result<(TlsStream<Opaque>, SocketAddr)> {
        let server = &self.server;
        match &tls.ech {
            None => {
                let (stream, addr) = server.connect(via, dns).await?;
                Ok((tls.connector.connect(Opaque(stream)).await?, addr))
            }
            Some(source) => {
                // 连节点和查 ECH 配置同时进行；两个都好了才握手（ECH 的 ClientHello 要等配置）
                let ((stream, addr), configs) = tokio::try_join!(
                    server.connect(via, dns),
                    ech_configs(source, server, &tls.connector, &tls.alpn, dns)
                )?;
                let stream = connect_ech(tls, server, via, dns, stream, addr, &configs).await?;
                Ok((stream, addr))
            }
        }
    }
}

/// ECH 握手（tls.md 3.3）：被拒绝、服务器给了新配置时，经**同一条路径**重连**刚才连上的那个地址**再试一次
/// （不重新解析：新解析出的 IP 可能是另一套配置；不重新选 detour）。第一条连接上什么都没发。
/// 两次都在调用方（Tunnel、映射）的时限里。
async fn connect_ech(
    tls: &NodeTls,
    server: &Server,
    via: Via<'_>,
    dns: &Dns,
    stream: Stream,
    addr: SocketAddr,
    configs: &[u8],
) -> io::Result<TlsStream<Opaque>> {
    let retry = match tls.connector.connect_ech(Opaque(stream), configs).await {
        Ok(stream) => return Ok(stream),
        Err(tls::EchError::Fatal(e)) => return Err(e),
        Err(tls::EchError::Retry(retry)) => retry,
    };
    tracing::debug!("{addr} 拒绝了 ECH 配置，用它给的新配置重连一次");
    let stream = server.redial(via, addr, dns).await?;
    match tls.connector.connect_ech(Opaque(stream), &retry).await {
        Ok(stream) => Ok(stream),
        Err(tls::EchError::Fatal(e)) => Err(e),
        Err(tls::EchError::Retry(_)) => Err(io::Error::other("服务器又拒绝了它自己给的 ECH 配置")),
    }
}

/// 建节点的 TLS（trojan.md 第 1 节、tls.md）。`settings` 已经按场景检查过（tls_config.rs）：
/// ws 时 ALPN 只有 http/1.1、grpc 时有 h2，ECH 不和 insecure、指纹一起。
fn node_tls(
    settings: tls_config::Settings<'_>,
    server_name: &str,
    carrier: Carrier,
    config: &StackConfig<'_>,
    dns: &Dns,
) -> anyhow::Result<NodeTls> {
    // 没写时按传输层给；要求对方选中的也由它定
    let (alpn, require) = match carrier {
        Carrier::Raw => (settings.alpn.to_vec(), tls::Require::Any),
        Carrier::Ws => (or_default(settings.alpn, "http/1.1"), tls::Require::Http1),
        Carrier::Grpc => (or_default(settings.alpn, "h2"), tls::Require::H2),
    };
    let ech = match settings.ech {
        Some(ech) => Some(
            ech_source(ech, server_name, config.server_resolver, config.node, dns)
                .context("ech")?,
        ),
        None => None,
    };
    let connector = tls::Connector::new(
        settings.trust,
        server_name,
        &alpn,
        require,
        settings.fingerprint,
    )?;
    // 写死的配置让 BoringSSL 实际解析一遍：外形对、内容坏的在加载时就报出来
    if let Some(EchSource::Static(list)) = &ech {
        connector.check_ech_config(list).context("ech.config")?;
    }
    if ech.is_some() && server_name.parse::<std::net::IpAddr>().is_ok() {
        bail!("ech 要求 server-name 是域名（ECH 保护的就是它）");
    }
    // 只能用 h2 时，只支持别的协议的 HTTPS 记录不能用，写了也不算
    let alpn = match carrier {
        Carrier::Grpc => vec!["h2".to_owned()],
        Carrier::Raw | Carrier::Ws => alpn,
    };
    Ok(NodeTls {
        connector,
        ech,
        alpn,
    })
}

fn or_default(alpn: &[String], default: &str) -> Vec<String> {
    if alpn.is_empty() {
        vec![default.to_owned()]
    } else {
        alpn.to_vec()
    }
}

/// 擦除了类型的流，加上 `Debug`（BoringSSL 取错误栈要求流是 `Debug`，见 [`tls::Connector::connect_ech`]）。
pub struct Opaque(pub Stream);

impl fmt::Debug for Opaque {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Stream")
    }
}

impl AsyncRead for Opaque {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for Opaque {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.0.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// 拿到 ECHConfigList：写死的直接用（build 时检查过），DNS 的查（有缓存），
/// 在候选里挑第一个 TLS 库认的（坏的那条不卡住后面能用的）。查不到就失败，不退回普通 TLS（tls.md 3.2）。
async fn ech_configs(
    source: &EchSource,
    server: &Server,
    tls: &tls::Connector,
    alpn: &[String],
    dns: &Dns,
) -> io::Result<Arc<[u8]>> {
    match source {
        EchSource::Static(list) => Ok(list.clone()),
        EchSource::Dns {
            server: resolver,
            name,
            ..
        } => {
            let candidates = dns.lookup_ech(resolver, name, server.port(), alpn).await?;
            for list in candidates.iter() {
                match tls.check_ech_config(list) {
                    Ok(()) => return Ok(list.as_slice().into()),
                    Err(e) => tracing::debug!("{name} 的一个 ECH 配置不能用，换下一个: {e:#}"),
                }
            }
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{name} 的 HTTPS 记录里没有能用的 ECH 配置"),
            ))
        }
    }
}

/// 检查 ECH 的设置（tls.md 第 3 节）。
fn ech_source(
    config: &EchConfig,
    server_name: &str,
    server_resolver: Option<&str>,
    node: &str,
    dns: &Dns,
) -> anyhow::Result<EchSource> {
    use base64::Engine;
    match &config.config {
        Some(text) => {
            if config.query_name.is_some() || config.resolver.is_some() {
                bail!("写了 config 就不查 DNS，query-name 和 resolver 不能一起写");
            }
            // 先限长度再解码：8 KiB 的 base64 最多解出 6 KiB
            if text.len() > 8 * 1024 {
                bail!("config 太长");
            }
            let list = base64::engine::general_purpose::STANDARD
                .decode(text.trim())
                .context("config 不是合法的 base64")?;
            tls::check_ech_config_list(&list).context("config")?;
            Ok(EchSource::Static(list.into()))
        }
        None => {
            // 查谁：query-name，默认 server-name。只决定查谁，ECH 保护的还是 server-name。
            // 可以是 _8443._https.example.com 这样的服务名；最多一个末尾的点
            let raw = config.query_name.as_deref().unwrap_or(server_name);
            let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
            let valid = !name.is_empty()
                && name.len() <= 253
                && name.parse::<std::net::IpAddr>().is_err()
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                });
            if !valid {
                bail!("query-name `{raw}` 不是合法的域名");
            }
            // 用哪个 DNS 服务器查：resolver，其次是写出来的 server-resolver，都没写就按分流表选。
            // 不能用节点地址按分流表选出的那台：节点域名和 ECH 的查询名可能命中不同的规则
            let (resolver, how) = match (config.resolver.as_deref(), server_resolver) {
                (Some(tag), _) => (
                    dns.server(tag)
                        .with_context(|| format!("resolver `{tag}`"))?,
                    How::Field("tls.ech.resolver"),
                ),
                (None, Some(tag)) => (
                    dns.server(tag)
                        .with_context(|| format!("server-resolver `{tag}`"))?,
                    How::Field("server-resolver（查 ECH）"),
                ),
                (None, None) => {
                    let (resolver, why) = dns.pick_why(&Query {
                        domain: &name,
                        inbound: None,
                        purpose: Purpose::Node(node),
                        qtype: None,
                    })?;
                    (resolver, How::Rule(format!("查 {name} 的 ECH（{why}）")))
                }
            };
            if resolver.fake().is_some() {
                bail!("DNS 服务器 `{}` 是 fake-ip，查不了 ECH 配置", resolver.tag);
            }
            Ok(EchSource::Dns {
                server: resolver,
                name,
                how,
            })
        }
    }
}

fn ws_request(config: &WsConfig, server_name: &str) -> anyhow::Result<ws::Request> {
    let path = &config.path;
    if !path.starts_with('/') {
        // 不回显路径：里面可能有令牌
        bail!("path 要以 / 开头");
    }
    if path
        .chars()
        .any(|c| c.is_ascii_control() || c == ' ' || c == '#')
    {
        bail!("path 里不能有空格、控制字符和 #");
    }
    let host = host_or(&config.host, server_name)?;
    const RESERVED: &[&str] = &[
        "host",
        "upgrade",
        "connection",
        "content-length",
        "transfer-encoding",
    ];
    for (name, value) in &config.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host" {
            bail!("Host 头写在 host 字段里");
        }
        if RESERVED.contains(&lower.as_str()) || lower.starts_with("sec-websocket-") {
            bail!("请求头 `{name}` 由 WebSocket 握手自己设置，不能写");
        }
        header_ok(name, value)?;
    }
    let early = early_data(config, path, &host)?;
    Ok(ws::Request {
        path: path.to_string(),
        host,
        headers: config
            .headers
            .iter()
            .map(|(n, v)| (n.clone(), v.expose().to_string()))
            .collect(),
        early,
    })
}

/// `host` 字段（ws 的 Host 头、grpc 的 `:authority`），不写时用 `server_name`。
fn host_or(host: &Option<String>, server_name: &str) -> anyhow::Result<String> {
    match host {
        Some(host) => {
            if !authority_ok(host) {
                bail!("host `{host}` 不合法，要写成 域名、域名:端口、[IPv6] 或 [IPv6]:端口");
            }
            Ok(host.clone())
        }
        // IPv6 要加方括号；不带端口。默认值也要检查：不开 TLS 时 server 的主机名没经过 TLS 名字的检查
        None => {
            let host = if server_name.contains(':') {
                format!("[{server_name}]")
            } else {
                server_name.to_string()
            };
            if !authority_ok(&host) {
                bail!("默认的 Host `{host}` 不合法，请写 host");
            }
            Ok(host)
        }
    }
}

/// 用户写的请求头的名字和值能不能放进请求。
fn header_ok(name: &str, value: &Secret) -> anyhow::Result<()> {
    if name.is_empty() || !name.bytes().all(is_token) {
        bail!("请求头的名字 `{name}` 不合法");
    }
    if !header_value_ok(value.expose()) {
        // 不带值：可能是令牌
        bail!("请求头 `{name}` 的值里不能有换行等控制字符");
    }
    Ok(())
}

/// 检查 grpc 的设置，拼好请求（docs/design/grpc.md 第 1 节）。
fn grpc_request(config: &GrpcConfig, server_name: &str, tls: bool) -> anyhow::Result<h2::Request> {
    let name = config.service_name.as_str();
    if name.is_empty() {
        bail!("service-name 不能为空");
    }
    // 原样放进路径，不转义：服务端有的比较转义前的，有的比较转义后的，要转义的话写成服务端认的那种
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/%".contains(&b);
    if !name.bytes().all(allowed) {
        bail!("service-name 里只能有字母、数字和 -._~!$&'()*+,;=:@/，别的字符写成 %XX");
    }
    let mut escapes = name.split('%').skip(1).map(str::as_bytes);
    if !escapes.all(|s| s.len() >= 2 && s[..2].iter().all(u8::is_ascii_hexdigit)) {
        bail!("service-name 里的 % 后面要有两位十六进制数字");
    }
    // 以 / 开头是完整的路径；否则是服务名，方法固定是 Tun
    let path = if name.starts_with('/') {
        name.to_owned()
    } else {
        format!("/{name}/Tun")
    };
    let host = host_or(&config.host, server_name)?;
    const RESERVED: &[&str] = &[
        "connection",
        "content-length",
        "content-type",
        "keep-alive",
        "proxy-connection",
        "te",
        "transfer-encoding",
        "upgrade",
    ];
    let mut seen = std::collections::HashSet::new();
    for (name, value) in &config.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "host" {
            bail!("Host 头写在 host 字段里");
        }
        if RESERVED.contains(&lower.as_str()) || lower.starts_with("grpc-") {
            bail!("请求头 `{name}` 由 gRPC 自己设置，不能写");
        }
        header_ok(name, value)?;
        if !seen.insert(lower) {
            bail!("请求头 `{name}` 写了两次");
        }
    }
    let headers: Vec<_> = config
        .headers
        .iter()
        .map(|(n, v)| (n.clone(), v.expose().to_string()))
        .collect();
    h2::Request::new(tls, &host, &path, &headers)
}

/// HTTP/2 的缓冲：整条连接的接收窗口和 hysteria2 一样用 `limits.quic-window`，单个流是它的四分之一；
/// 发送方向每个流一个转发缓冲那么多（`limits.relay-buffer`），一次读满的正好一次交出去。
fn grpc_windows(limits: &LimitsConfig) -> h2::Windows {
    // HTTP/2 的窗口最大 2^31-1，最小用协议的默认值（更小要对方先收到 SETTINGS 才生效）
    let connection = limits.quic_window.clamp(64 * 1024, i32::MAX as usize) as u32;
    h2::Windows {
        connection,
        stream: (connection / 4).max(64 * 1024),
        send: limits.relay_buffer,
    }
}

/// early data 的设置（docs/design/tls.md 第 4 节）。
fn early_data(config: &WsConfig, path: &str, host: &str) -> anyhow::Result<Option<ws::EarlyData>> {
    let max = config.max_early_data;
    if max == 0 {
        if config.early_data_header_name.is_some() {
            bail!("写了 early-data-header-name，要再写 max-early-data");
        }
        return Ok(None);
    }
    if max > 4096 {
        bail!("max-early-data 最大 4096");
    }
    let header = match &config.early_data_header_name {
        None => None,
        Some(name) => {
            let lower = name.to_ascii_lowercase();
            if name.is_empty() || !name.bytes().all(is_token) {
                bail!("early-data-header-name `{name}` 不合法");
            }
            // Sec-WebSocket-Protocol 是 early data 的常见约定，可以；别的握手自己的头不行
            let reserved = [
                "host",
                "upgrade",
                "connection",
                "content-length",
                "transfer-encoding",
            ];
            if reserved.contains(&lower.as_str())
                || (lower.starts_with("sec-websocket-") && lower != "sec-websocket-protocol")
            {
                bail!("early-data-header-name 不能是 `{name}`（WebSocket 握手自己的头）");
            }
            if config
                .headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case(name))
            {
                bail!("early-data-header-name `{name}` 和 headers 里的重复了");
            }
            Some(name.clone())
        }
    };
    // 按最长的 early data 估算整个 GET 不超过 8 KiB（只在开了 early data 时限制，不让已有配置升级后失败）
    // 线上是不补 = 的 base64
    let encoded = base64::encoded_len(max, false).unwrap_or(usize::MAX);
    let fixed = "GET  HTTP/1.1\r\nHost: \r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Key: 0123456789012345678901==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        .len();
    let headers: usize = config
        .headers
        .iter()
        .map(|(n, v)| n.len() + v.expose().len() + 4)
        .sum();
    let early_header = header.as_ref().map_or(0, |n| n.len() + 4);
    let total = fixed + path.len() + host.len() + headers + early_header + encoded;
    if total > 8 * 1024 {
        bail!(
            "开了 early data 后整个请求头约 {total} 字节，超过 8 KiB，调小 max-early-data 或者请求头"
        );
    }
    Ok(Some(ws::EarlyData { max, header }))
}

/// `Host` 头的值：`host[:port]`，host 是域名、IPv4 或者方括号里的 IPv6，端口是 1 到 65535。
fn authority_ok(authority: &str) -> bool {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip, after)) = rest.split_once(']') else {
            return false;
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match after {
            "" => return true,
            _ => match after.strip_prefix(':') {
                Some(port) => ("ok", Some(port)),
                None => return false,
            },
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b));
    let port_ok = port.is_none_or(|p| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().is_ok_and(|p| p != 0)
    });
    host_ok && port_ok
}

/// HTTP 头的名字只能是 token 字符（RFC 9110 5.6.2）。
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// 头的值不能有控制字符（尤其是换行，会写坏请求）。
fn header_value_ok(value: &str) -> bool {
    !value.chars().any(|c| c.is_control() && c != '\t')
}

#[cfg(test)]
mod tests;
