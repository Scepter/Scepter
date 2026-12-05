//! 节点的流：连到服务器 →（可选）TLS →（可选）传输层，各个流式代理协议共用，见 docs/design/layers.md 第 2 节。
//!
//! 协议（socks、trojan……）只管自己的握手：拿到 [`Stack::open`] 给的流，写自己的请求头、读应答。
//! 套不套 TLS、套哪种传输层、经不经过 detour，都和协议无关。

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, bail};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::server::{Server, Via};
use crate::config::{EchConfig, TlsConfig, TransportConfig, WsConfig};
use crate::dial::Stream;
use crate::dns::{Dns, Purpose, Query};
use crate::transport::{tls, ws};

/// 一个节点的 TLS 和传输层设置，build 时建好。
pub struct Stack {
    tls: Option<NodeTls>,
    ws: Option<Arc<ws::Request>>,
}

/// 节点的 TLS：连接器、ECH，和实际发的 ALPN。
struct NodeTls {
    connector: tls::Connector,
    /// 开了 ECH 时，ECHConfigList 从哪来。
    ech: Option<EchSource>,
    /// TLS 里实际发的 ALPN（ws 没写时是 http/1.1）。按它筛 HTTPS 记录。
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
        how: String,
    },
}

/// 节点在配置里的设置，建 [`Stack`] 用。
pub struct StackConfig<'a> {
    pub tls: Option<&'a TlsConfig>,
    pub transport: Option<&'a TransportConfig>,
    pub server_resolve: Option<&'a str>,
    /// 节点自己的 tag（按分流表选 ECH 的 DNS 服务器时用）。
    pub node: &'a str,
}

impl Stack {
    pub fn new(config: StackConfig<'_>, server: &Server, dns: &Dns) -> anyhow::Result<Self> {
        let tls_config = match config.tls {
            None => None,
            Some(tls) if tls.enabled => Some(tls),
            Some(tls) => {
                if tls.server_name.is_some()
                    || tls.alpn.is_some()
                    || tls.insecure.is_some()
                    || tls.certificate.is_some()
                    || tls.client_fingerprint.is_some()
                    || tls.ech.is_some()
                {
                    bail!("tls.enabled 是 false，不能再写别的 TLS 设置");
                }
                None
            }
        };
        // SNI 和证书校验用的名字；ws 的 Host 默认也用它。不开 TLS 时就是 server 的主机名
        let server_name = match tls_config.and_then(|t| t.server_name.as_ref()) {
            Some(name) if name.is_empty() => bail!("tls.server-name 不能为空"),
            Some(name) => name.clone(),
            None => server.host(),
        };
        let ws = match config.transport {
            None => None,
            Some(TransportConfig::Ws(ws)) => {
                Some(Arc::new(ws_request(ws, &server_name).context("transport")?))
            }
        };
        let tls = match tls_config {
            None => None,
            Some(tls_config) => Some(
                node_tls(tls_config, &server_name, ws.is_some(), &config, dns).context("tls")?,
            ),
        };
        Ok(Stack { tls, ws })
    }

    /// 连这个节点要额外问的 DNS 服务器：要从 DNS 查 ECH 时查 ECH 的（服务器地址的解析另算，见 [`Server::resolver`]）。
    pub fn dns_deps(&self) -> Option<(String, String)> {
        match self.tls.as_ref().and_then(|t| t.ech.as_ref()) {
            Some(EchSource::Dns { server, how, .. }) => Some((how.clone(), server.tag.clone())),
            _ => None,
        }
    }

    /// 有 ws 传输层时它的请求设置。
    #[cfg(test)]
    pub fn ws(&self) -> Option<&Arc<ws::Request>> {
        self.ws.as_ref()
    }

    /// 经 `via` 连到 `server`，握完 TLS 和传输层，写出 `prefix`（协议的首段，可以是空的）并 flush，返回之后透传的流
    /// 和连上的服务器地址。ws early data 时握手推迟到第一次写，`prefix` 和第一段数据一起进 Upgrade 请求
    /// （docs/design/tls.md 第 4 节）。
    pub async fn open(
        &self,
        server: &Server,
        via: Via<'_>,
        dns: &Dns,
        prefix: Vec<u8>,
    ) -> io::Result<(Stream, SocketAddr)> {
        let (lower, addr): (Stream, _) = match &self.tls {
            None => server.connect(via, dns).await?,
            Some(tls) => match &tls.ech {
                None => {
                    let (stream, addr) = server.connect(via, dns).await?;
                    (Box::new(tls.connector.connect(Opaque(stream)).await?), addr)
                }
                Some(source) => {
                    // 连节点和查 ECH 配置同时进行；两个都好了才握手（ECH 的 ClientHello 要等配置）
                    let ((stream, addr), configs) = tokio::try_join!(
                        server.connect(via, dns),
                        ech_configs(source, server, &tls.connector, &tls.alpn, dns)
                    )?;
                    let stream = connect_ech(tls, server, via, dns, stream, addr, &configs).await?;
                    (Box::new(stream), addr)
                }
            },
        };
        let mut stream: Stream = match &self.ws {
            Some(request) if request.early.is_some() => {
                let early = ws::EarlyStream::new(lower, request.clone(), prefix);
                return Ok((Box::new(early), addr));
            }
            Some(request) => Box::new(ws::connect(lower, request).await?),
            None => lower,
        };
        if !prefix.is_empty() {
            stream.write_all(&prefix).await?;
            stream.flush().await?;
        }
        Ok((stream, addr))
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
) -> io::Result<tls::TlsStream<Opaque>> {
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

/// 建节点的 TLS（trojan.md 第 1 节、tls.md）。
fn node_tls(
    tls_config: &TlsConfig,
    server_name: &str,
    has_ws: bool,
    config: &StackConfig<'_>,
    dns: &Dns,
) -> anyhow::Result<NodeTls> {
    let insecure = tls_config.insecure.unwrap_or(false);
    let alpn: &[String] = tls_config.alpn.as_deref().unwrap_or_default();
    let trust = match (&tls_config.certificate, insecure) {
        (Some(_), true) => bail!("certificate 和 insecure 不能同时写"),
        (Some(pem), false) => tls::Trust::Pem(pem.clone()),
        (None, true) => tls::Trust::Insecure,
        (None, false) => tls::Trust::Builtin,
    };
    // ws 只能跑在 HTTP/1.1 上：写了 h2 的话，两种都支持的 CDN 会选 h2，握手就失败了
    if has_ws && let Some(other) = alpn.iter().find(|p| *p != "http/1.1") {
        bail!("alpn 里的 `{other}` 用不了：WebSocket 只能跑在 http/1.1 上");
    }
    let ech = match &tls_config.ech {
        Some(ech) if ech.enabled => Some(
            ech_source(
                ech,
                insecure,
                server_name,
                config.server_resolve,
                config.node,
                dns,
            )
            .context("ech")?,
        ),
        Some(ech)
            if ech.config.is_some() || ech.query_server_name.is_some() || ech.resolve.is_some() =>
        {
            bail!("ech 写了设置但没有 enabled: true");
        }
        _ => None,
    };
    let fingerprint = match &tls_config.client_fingerprint {
        Some(name) => tls::Fingerprint::parse(name)?,
        None => tls::Fingerprint::None,
    };
    let connector = tls::Connector::new(trust, server_name, alpn, has_ws, fingerprint)?;
    // 写死的配置让 BoringSSL 实际解析一遍：外形对、内容坏的在加载时就报出来
    if let Some(EchSource::Static(list)) = &ech {
        connector.check_ech_config(list).context("ech.config")?;
    }
    if ech.is_some() && server_name.parse::<std::net::IpAddr>().is_ok() {
        bail!("ech 要求 server-name 是域名（ECH 保护的就是它）");
    }
    let alpn = if has_ws && alpn.is_empty() {
        vec!["http/1.1".to_string()]
    } else {
        alpn.to_vec()
    };
    Ok(NodeTls {
        connector,
        ech,
        alpn,
    })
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
    insecure: bool,
    server_name: &str,
    server_resolve: Option<&str>,
    node: &str,
    dns: &Dns,
) -> anyhow::Result<EchSource> {
    use base64::Engine;
    // 被拒绝时要靠验证外层证书才能信服务器给的新配置
    if insecure {
        bail!("ECH 不能和 tls.insecure 一起用");
    }
    match &config.config {
        Some(text) => {
            if config.query_server_name.is_some() || config.resolve.is_some() {
                bail!("写了 config 就不查 DNS，query-server-name 和 resolve 不能一起写");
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
            // 查谁：query-server-name，默认 server-name。只决定查谁，ECH 保护的还是 server-name。
            // 可以是 _8443._https.example.com 这样的服务名；最多一个末尾的点
            let raw = config.query_server_name.as_deref().unwrap_or(server_name);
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
                bail!("query-server-name `{raw}` 不是合法的域名");
            }
            // 用哪个 DNS 服务器查：resolve，其次是写出来的 server-resolve，都没写就按分流表选。
            // 不能用节点地址按分流表选出的那台：节点域名和 ECH 的查询名可能命中不同的规则
            let (resolver, how) = match (config.resolve.as_deref(), server_resolve) {
                (Some(tag), _) => (
                    dns.server(tag)
                        .with_context(|| format!("resolve `{tag}`"))?,
                    "tls.ech.resolve".to_owned(),
                ),
                (None, Some(tag)) => (
                    dns.server(tag)
                        .with_context(|| format!("server-resolve `{tag}`"))?,
                    "server-resolve（查 ECH）".to_owned(),
                ),
                (None, None) => {
                    let (resolver, why) = dns.pick_why(&Query {
                        domain: &name,
                        inbound: None,
                        purpose: Purpose::Node(node),
                        qtype: None,
                    })?;
                    (resolver, format!("查 {name} 的 ECH（{why}）"))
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
        bail!("path `{}` 要以 / 开头", ws::redact_query(path));
    }
    if path
        .chars()
        .any(|c| c.is_ascii_control() || c == ' ' || c == '#')
    {
        bail!(
            "path `{}` 里不能有空格、控制字符和 #",
            ws::redact_query(path)
        );
    }
    let host = match &config.host {
        Some(host) => {
            if !authority_ok(host) {
                bail!("host `{host}` 不合法，要写成 域名、域名:端口、[IPv6] 或 [IPv6]:端口");
            }
            host.clone()
        }
        // IPv6 要加方括号；不带端口（同 mihomo）。默认值也要检查：不开 TLS 时 server 的主机名没经过 TLS 名字的检查
        None => {
            let host = if server_name.contains(':') {
                format!("[{server_name}]")
            } else {
                server_name.to_string()
            };
            if !authority_ok(&host) {
                bail!("默认的 Host `{host}` 不合法，请写 host");
            }
            host
        }
    };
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
        if name.is_empty() || !name.bytes().all(is_token) {
            bail!("请求头的名字 `{name}` 不合法");
        }
        if !header_value_ok(value) {
            // 不带值：可能是令牌
            bail!("请求头 `{name}` 的值里不能有换行等控制字符");
        }
    }
    let early = early_data(config, path, &host)?;
    Ok(ws::Request {
        path: path.clone(),
        host,
        headers: config.headers.clone(),
        early,
    })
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
            // Sec-WebSocket-Protocol 是 Xray 的约定，可以；别的握手自己的头不行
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
        .map(|(n, v)| n.len() + v.len() + 4)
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
mod tests {
    use super::*;
    use crate::config::TrojanOutboundConfig;
    use crate::dial::Dialer;
    use crate::outbound::Trojan;

    fn ws(path: &str, host: Option<&str>, headers: &[(&str, &str)]) -> anyhow::Result<ws::Request> {
        let config = WsConfig {
            path: path.into(),
            host: host.map(Into::into),
            headers: headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect(),
            max_early_data: 0,
            early_data_header_name: None,
        };
        ws_request(&config, "sni.example.com")
    }

    /// 8 KiB 的估算和线上一致：放得下的最长配置，真发出去的 GET 正好 8192 字节，再长一个字节就拒绝。
    #[tokio::test]
    async fn early_get_limit_is_exact() {
        use tokio::io::AsyncReadExt;
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
        let config = crate::config::Config::parse(text).unwrap();
        let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
        for header in ["", ", early-data-header-name: Sec-WebSocket-Protocol"] {
            let build = |pad: usize| {
                let yaml = format!(
                    "{{ tag: t, server: 'a.example.com:443', server-resolve: d, password: p, \
                     transport: {{ type: ws, path: /ws, max-early-data: 4096{header}, headers: {{ X-Pad: '{}' }} }} }}",
                    "a".repeat(pad)
                );
                let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&yaml).unwrap();
                Trojan::new(&config, &dns, &Dialer::default())
            };
            let pad = (1..4096).rev().find(|&pad| build(pad).is_ok()).unwrap();
            let trojan = build(pad).unwrap();
            let request = trojan.stack().ws().cloned().unwrap();
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let _ = ws::connect_early(client, &request, &[7u8; 4096]).await;
            });
            let mut got = Vec::new();
            while !got.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                server.read_exact(&mut byte).await.unwrap();
                got.push(byte[0]);
            }
            assert_eq!(got.len(), 8192, "header = {header:?}");
        }
    }

    /// 配置的检查：在 YAML 里写一个 trojan 出站，看 build 报不报错、报什么。
    #[test]
    fn config_checks() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
        let config = crate::config::Config::parse(text).unwrap();
        let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
        let build = |yaml: &str| -> anyhow::Result<Trojan> {
            let yaml = format!(
                "{{ tag: t, server: 'a.example.com:443', server-resolve: d, password: p, {yaml} }}"
            );
            let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&yaml)?;
            Trojan::new(&config, &dns, &Dialer::default())
        };
        let error = |yaml: &str| format!("{:#}", build(yaml).err().expect(yaml));

        let ok = build("transport: { type: ws, host: 'cdn.example.com:8443' }").unwrap();
        assert!(ok.udp(), "udp 默认开");
        assert!(!build("udp: false").unwrap().udp());
        build("tls: { enabled: true, alpn: [h2, http/1.1] }").unwrap();
        build("tls: { enabled: true, server-name: 1.2.3.4, insecure: true }").unwrap();

        assert!(
            error("tls: { enabled: true, alpn: [h2], insecure: false }, transport: { type: ws }")
                .contains("h2")
        );
        assert!(
            error("tls: { enabled: true, insecure: true, certificate: x }").contains("insecure")
        );
        assert!(error("tls: { enabled: true, certificate: 'not pem' }").contains("certificate"));
        assert!(error("tls: { enabled: true, server-name: '' }").contains("server-name"));
        assert!(
            error("tls: { enabled: true, ech: true }").contains("ech"),
            "不认识的字段要报错"
        );
        assert!(error("transport: { type: grpc }").contains("grpc"));
        build("tls: { enabled: true, client-fingerprint: chrome }").unwrap();
        build("tls: { enabled: true, client-fingerprint: none }").unwrap();
        assert!(error("tls: { enabled: true, client-fingerprint: firefox }").contains("firefox"));
        // early data 的设置
        build("transport: { type: ws, max-early-data: 2048, early-data-header-name: Sec-WebSocket-Protocol }").unwrap();
        build("transport: { type: ws, max-early-data: 2048 }").unwrap();
        assert!(error("transport: { type: ws, max-early-data: 5000 }").contains("4096"));
        assert!(
            error("transport: { type: ws, early-data-header-name: X-Ed }")
                .contains("max-early-data")
        );
        assert!(
            error("transport: { type: ws, max-early-data: 10, early-data-header-name: Host }")
                .contains("Host")
        );
        assert!(error("transport: { type: ws, max-early-data: 10, early-data-header-name: Sec-WebSocket-Key }").contains("Sec-WebSocket-Key"));
        assert!(
            error("transport: { type: ws, max-early-data: 10, early-data-header-name: 'a b' }")
                .contains("不合法")
        );
        assert!(error("transport: { type: ws, max-early-data: 10, early-data-header-name: X-Ed, headers: { x-ed: 'v' } }").contains("重复"));
        let long = "a".repeat(3000);
        assert!(
            error(&format!(
                "transport: {{ type: ws, max-early-data: 4096, headers: {{ X-Long: '{long}' }} }}"
            ))
            .contains("8 KiB")
        );
        // 路径的错误里不带查询串（可能是令牌）
        let e = error("transport: { type: ws, path: '/p?token=t0ken#x' }");
        assert!(!e.contains("t0ken"), "{e}");
        // ECH 的设置
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let list = b64(&tls::test_ech_config_list("public.example"));
        build(&format!(
            "tls: {{ enabled: true, ech: {{ enabled: true, config: '{list}' }} }}"
        ))
        .unwrap();
        // 外形对（总长度、一个 ECHConfig）但内容是坏的：加载时就报错，不等到连接
        let fake = b64(&[0, 5, 0xfe, 0x0d, 0, 1, 0]);
        assert!(
            error(&format!(
                "tls: {{ enabled: true, ech: {{ enabled: true, config: '{fake}' }} }}"
            ))
            .contains("ECH 配置不合法")
        );
        build("tls: { enabled: true, ech: { enabled: true } }").unwrap(); // 用节点的 server-resolve 查
        build("tls: { enabled: true, ech: { enabled: true, resolve: d, query-server-name: x.example } }").unwrap();
        assert!(
            error("tls: { enabled: true, insecure: true, ech: { enabled: true } }")
                .contains("insecure")
        );
        assert!(error("tls: { enabled: true, ech: { config: x } }").contains("enabled"));
        assert!(
            error("tls: { enabled: true, ech: { enabled: true, config: '!!' } }")
                .contains("base64")
        );
        assert!(
            error("tls: { enabled: true, ech: { enabled: true, config: 'AAA=' } }")
                .contains("config")
        );
        assert!(
            error(&format!(
                "tls: {{ enabled: true, ech: {{ enabled: true, config: '{list}', resolve: d }} }}"
            ))
            .contains("resolve")
        );
        assert!(
            error("tls: { enabled: true, ech: { enabled: true, resolve: nope } }").contains("nope")
        );
        assert!(
            error("tls: { enabled: true, ech: { enabled: true, query-server-name: 1.2.3.4 } }")
                .contains("域名")
        );
        for bad in ["a..b", "a b.example", "-", ".", "a.example.."] {
            assert!(
                error(&format!(
                    "tls: {{ enabled: true, ech: {{ enabled: true, query-server-name: '{bad}' }} }}"
                ))
                .contains("query-server-name"),
                "{bad}"
            );
        }
        build("tls: { enabled: true, ech: { enabled: true, query-server-name: _8443._https.a.example. } }")
            .unwrap();
        assert!(
            error("tls: { enabled: true, server-name: 1.2.3.4, ech: { enabled: true } }")
                .contains("域名")
        );
        // server 是 IP、没有 server-resolve 也没写 resolve：按分流表选（这里落到 dns.final）
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
            "{ tag: t, server: '1.2.3.4:443', password: p, tls: { enabled: true, server-name: a.example, ech: { enabled: true } } }",
        )
        .unwrap();
        let deps = Trojan::new(&config, &dns, &Dialer::default())
            .unwrap()
            .dns_deps();
        assert_eq!(
            deps,
            [(
                "查 a.example 的 ECH（dns.final）".to_owned(),
                "d".to_owned()
            )]
        );

        let long = vec!["x".repeat(200); 8].join(", ");
        assert!(error(&format!("tls: {{ enabled: true, alpn: [{long}] }}")).contains("alpn"));
        let e = format!(
            "{:#}",
            serde_yaml_ng::from_str::<TrojanOutboundConfig>(
                "{ tag: t, server: 'a:1', password: '' }"
            )
            .map_err(anyhow::Error::from)
            .and_then(|c| Trojan::new(&c, &dns, &Dialer::default()))
            .err()
            .unwrap()
        );
        assert!(e.contains("password"), "{e}");
        // server 是域名可以不写 server-resolve（按分流表选）；端口不能是 0
        let bare = |server: &str| {
            let config: TrojanOutboundConfig =
                serde_yaml_ng::from_str(&format!("{{ tag: t, server: '{server}', password: p }}"))
                    .unwrap();
            Trojan::new(&config, &dns, &Dialer::default()).is_ok()
        };
        assert!(bare("a.example.com:443"));
        assert!(bare("1.2.3.4:443"));
        assert!(!bare("1.2.3.4:0"));
        // 密码不出现在 Debug 里
        let config: TrojanOutboundConfig =
            serde_yaml_ng::from_str("{ tag: t, server: '1.2.3.4:443', password: hunter2 }")
                .unwrap();
        assert!(!format!("{config:?}").contains("hunter2"));
    }

    /// `tls` 不写就是明文；写了就要写 `enabled`；`enabled: false` 不能再写别的字段（哪怕是默认值）；`tls: null` 报错
    /// （docs/design/layers.md 第 1 节）。socks 也一样。
    #[test]
    fn tls_switch() {
        let text = "dns: { servers: [{ tag: d, address: 'udp://1.1.1.1' }], final: d }
inbounds: []
outbounds: []
route: { final: x }";
        let config = crate::config::Config::parse(text).unwrap();
        let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
        let trojan = |fields: &str| -> anyhow::Result<Trojan> {
            let yaml = format!(
                "{{ tag: t, server: 'a.example.com:443', server-resolve: d, password: p, {fields} }}"
            );
            let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&yaml)?;
            Trojan::new(&config, &dns, &Dialer::default())
        };
        let socks = |fields: &str| -> anyhow::Result<crate::outbound::Socks> {
            let yaml =
                format!("{{ tag: s, server: 'a.example.com:1080', server-resolve: d, {fields} }}");
            let config: crate::config::SocksOutboundConfig = serde_yaml_ng::from_str(&yaml)?;
            crate::outbound::Socks::new(&config, &dns, &Dialer::default())
        };
        let check = |build: &dyn Fn(&str) -> anyhow::Result<()>| {
            build("").unwrap();
            build("tls: { enabled: false }").unwrap();
            build("tls: { enabled: true }").unwrap();
            build("transport: { type: ws }").unwrap();
            for (fields, want) in [
                ("tls: {}", "enabled"),
                ("tls: { server-name: a.example }", "enabled"),
                ("tls: null", "null"),
                (
                    "tls: { enabled: false, insecure: false }",
                    "enabled 是 false",
                ),
                ("tls: { enabled: false, alpn: [] }", "enabled 是 false"),
                (
                    "tls: { enabled: false, server-name: a.example }",
                    "enabled 是 false",
                ),
                (
                    "tls: { enabled: false, ech: { enabled: true } }",
                    "enabled 是 false",
                ),
            ] {
                let e = format!("{:#}", build(fields).expect_err(fields));
                assert!(e.contains(want), "{fields}: {e}");
            }
        };
        check(&|f| trojan(f).map(drop));
        check(&|f| socks(f).map(drop));
        // 写成 null 不当成没写：enabled: false 时写了 null 也算写了（detour: null 见 config::build 的测试）
        for fields in [
            "tls: { enabled: false, ech: null }",
            "tls: { enabled: false, server-name: null }",
            "tls: { enabled: false, certificate: null }",
            "tls: { enabled: true, server-name: ~ }",
            "tls: { enabled: true, ech: { enabled: true, config: null } }",
            "tls: { enabled: true, ech: { enabled: true, query-server-name: null } }",
            "tls: { enabled: true, ech: { enabled: true, resolve: null } }",
            "transport: { type: ws, host: null }",
        ] {
            assert!(trojan(fields).is_err(), "{fields}");
            assert!(socks(fields).is_err(), "{fields}");
        }
        // 不开 TLS 时 ws 的默认 Host 是 server 的主机名，也要合法
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
            "{ tag: t, server: '1.2.3.4:80', password: p, transport: { type: ws } }",
        )
        .unwrap();
        let ip = Trojan::new(&config, &dns, &Dialer::default()).unwrap();
        assert_eq!(ip.stack().ws().unwrap().host, "1.2.3.4");
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
            "{ tag: t, server: '[::1]:80', password: p, transport: { type: ws } }",
        )
        .unwrap();
        let ip = Trojan::new(&config, &dns, &Dialer::default()).unwrap();
        assert_eq!(ip.stack().ws().unwrap().host, "[::1]");
        // 明文 ws 的 Host 默认是 server 的主机名；开了 TLS 默认是 server-name
        let plain = trojan("transport: { type: ws }").unwrap();
        assert_eq!(plain.stack().ws().unwrap().host, "a.example.com");
        let tls =
            trojan("tls: { enabled: true, server-name: sni.example }, transport: { type: ws }")
                .unwrap();
        assert_eq!(tls.stack().ws().unwrap().host, "sni.example");
        let ignored = trojan("tls: { enabled: false }, transport: { type: ws }").unwrap();
        assert_eq!(ignored.stack().ws().unwrap().host, "a.example.com");
        // socks 的动态 ECH 也要算进 DNS 依赖（检查环用）
        let s = socks("tls: { enabled: true, ech: { enabled: true, resolve: d } }").unwrap();
        assert_eq!(
            s.dns_deps(),
            [
                ("server-resolve".to_owned(), "d".to_owned()),
                ("tls.ech.resolve".to_owned(), "d".to_owned())
            ]
        );
    }

    /// 没写 server-resolve、tls.ech.resolve 时按分流表选（purpose=node）：节点地址和 ECH 的查询名各选各的，
    /// ECH 只继承写出来的 server-resolve，不继承按节点地址选出的那台。
    #[test]
    fn resolver_from_rules() {
        let text = "dns:
  servers:
    - { tag: f, address: 'udp://1.1.1.1' }
    - { tag: n, address: 'udp://1.1.1.2' }
    - { tag: e, address: 'udp://1.1.1.3' }
    - { tag: x, address: 'udp://1.1.1.4' }
    - { tag: l, address: 'udp://1.1.1.5' }
  rules:
    - match: { purpose: dial }
      server: x
    - match: { purpose: node, outbound: only }
      server: l
    - match: { domain: node.example }
      server: n
    - match: { domain: ech.example }
      server: e
  final: f
inbounds: []
outbounds: []
route: { final: x }";
        let config = crate::config::Config::parse(text).unwrap();
        let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
        let deps = |tag: &str, extra: &str| {
            let yaml = format!(
                "{{ tag: {tag}, server: 'node.example:443', password: p, {extra} \
                 tls: {{ enabled: true, ech: {{ enabled: true, query-server-name: ech.example }} }} }}"
            );
            let config: TrojanOutboundConfig = serde_yaml_ng::from_str(&yaml).unwrap();
            Trojan::new(&config, &dns, &Dialer::default())
                .unwrap()
                .dns_deps()
                .into_iter()
                .map(|(how, tag)| format!("{how} -> {tag}"))
                .collect::<Vec<_>>()
        };
        // purpose: dial 的规则接不住节点解析；节点地址、ECH 查询名分别命中自己的规则
        assert_eq!(
            deps("t", ""),
            [
                "解析 node.example（dns.rules 第 3 条） -> n",
                "查 ech.example 的 ECH（dns.rules 第 4 条） -> e",
            ]
        );
        // 写了 server-resolve：节点地址和 ECH 都问它
        assert_eq!(
            deps("t", "server-resolve: x,"),
            ["server-resolve -> x", "server-resolve（查 ECH） -> x"]
        );
        // tls.ech.resolve 优先于 server-resolve
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
            "{ tag: t, server: 'node.example:443', server-resolve: n, password: p, \
             tls: { enabled: true, ech: { enabled: true, resolve: e } } }",
        )
        .unwrap();
        let picked: Vec<_> = Trojan::new(&config, &dns, &Dialer::default())
            .unwrap()
            .dns_deps()
            .into_iter()
            .map(|(how, tag)| format!("{how} -> {tag}"))
            .collect();
        assert_eq!(picked, ["server-resolve -> n", "tls.ech.resolve -> e"]);
        // outbound 条件点名节点
        assert_eq!(
            deps("only", ""),
            [
                "解析 node.example（dns.rules 第 2 条） -> l",
                "查 ech.example 的 ECH（dns.rules 第 2 条） -> l",
            ]
        );
    }

    #[test]
    fn ws_settings() {
        let r = ws("/a?ed=2048", None, &[("User-Agent", "x")]).unwrap();
        assert_eq!(r.host, "sni.example.com");
        assert_eq!(r.path, "/a?ed=2048");
        assert_eq!(
            ws("/", Some("cdn.example.com"), &[]).unwrap().host,
            "cdn.example.com"
        );
        assert_eq!(
            ws_request(
                &WsConfig {
                    path: "/".into(),
                    host: None,
                    headers: vec![],
                    max_early_data: 0,
                    early_data_header_name: None,
                },
                "::1"
            )
            .unwrap()
            .host,
            "[::1]"
        );

        assert!(ws("a", None, &[]).is_err());
        assert!(ws("/a b", None, &[]).is_err());
        assert!(ws("/a#b", None, &[]).is_err());
        assert!(ws("/", Some("a\r\nb"), &[]).is_err());
        for good in ["cdn.example.com:8443", "[::1]", "[::1]:8443", "1.2.3.4"] {
            assert_eq!(ws("/", Some(good), &[]).unwrap().host, good);
        }
        for bad in [
            "", "a\tb", "a:x", "a:0", "a:70000", "[::1", "[x]", "[::1]x", "a/b", "a:",
        ] {
            assert!(ws("/", Some(bad), &[]).is_err(), "{bad}");
        }
        assert!(ws("/", None, &[("Host", "x")]).is_err());
        assert!(ws("/", None, &[("Sec-WebSocket-Key", "x")]).is_err());
        assert!(ws("/", None, &[("Bad Name", "x")]).is_err());
        assert!(ws("/", None, &[("X", "a\nb")]).is_err());
    }
}
