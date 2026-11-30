//! trojan 出站：节点 TCP → TLS → WebSocket（可选）→ trojan，见 docs/design/trojan.md。

use std::future::poll_fn;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, bail};
use bytes::BufMut;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_util::io::poll_read_buf;

use super::server::Server;
use crate::config::{TransportConfig, TrojanOutboundConfig, WsConfig};
use crate::dial::{Budget, Dialer, Held, Packet, PacketFuture, PacketRecv, PacketSend, Stream};
use crate::dns::{Dns, Purpose, Query};
use crate::protocol::trojan::{self, KEY_LEN, UdpHead};
use crate::session::Address;
use crate::transport::{tls, ws};

pub struct Trojan {
    server: Server,
    /// 密码算出的 key，不留明文。
    key: [u8; KEY_LEN],
    udp: bool,
    tls: tls::Connector,
    /// 开了 ECH 时，ECHConfigList 从哪来。
    ech: Option<EchSource>,
    /// TLS 里实际发的 ALPN（ws 没写时是 http/1.1）。按它筛 HTTPS 记录。
    alpn: Vec<String>,
    ws: Option<Arc<ws::Request>>,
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

impl Trojan {
    /// 连这个节点要问的 DNS 服务器和它是怎么来的：`server` 是域名时解析它的，要从 DNS 查 ECH 时查 ECH 的
    /// （见 [`ech_source`]）。见 [`Node::dns_deps`](super::Node::dns_deps)。
    pub fn dns_deps(&self) -> Vec<(String, String)> {
        let mut deps = Vec::new();
        if let Some((how, tag)) = self.server.resolver() {
            deps.push((how.to_owned(), tag.to_owned()));
        }
        if let Some(EchSource::Dns { server, how, .. }) = &self.ech {
            deps.push((how.clone(), server.tag.clone()));
        }
        deps
    }

    pub fn new(config: &TrojanOutboundConfig, dns: &Dns, dialer: &Dialer) -> anyhow::Result<Self> {
        if config.password.is_empty() {
            bail!("password 不能为空");
        }
        let server = Server::new(
            &config.server,
            config.server_resolve.as_deref(),
            &config.tag,
            dns,
            dialer,
        )?;
        let tls_config = &config.tls;
        let trust = match (&tls_config.certificate, tls_config.insecure) {
            (Some(_), true) => bail!("tls.certificate 和 tls.insecure 不能同时写"),
            (Some(pem), false) => tls::Trust::Pem(pem.clone()),
            (None, true) => tls::Trust::Insecure,
            (None, false) => tls::Trust::Builtin,
        };
        let server_name = match &tls_config.server_name {
            Some(name) if name.is_empty() => bail!("tls.server-name 不能为空"),
            Some(name) => name.clone(),
            None => server.host(),
        };
        let ws = match &config.transport {
            None => None,
            Some(TransportConfig::Ws(ws)) => {
                Some(Arc::new(ws_request(ws, &server_name).context("transport")?))
            }
        };
        // ws 只能跑在 HTTP/1.1 上：写了 h2 的话，两种都支持的 CDN 会选 h2，握手就失败了
        if ws.is_some()
            && let Some(other) = tls_config.alpn.iter().find(|p| *p != "http/1.1")
        {
            bail!("tls.alpn 里的 `{other}` 用不了：WebSocket 只能跑在 http/1.1 上");
        }
        let ech = match &tls_config.ech {
            Some(ech) if ech.enabled => Some(
                ech_source(
                    ech,
                    tls_config.insecure,
                    &server_name,
                    config.server_resolve.as_deref(),
                    &config.tag,
                    dns,
                )
                .context("tls.ech")?,
            ),
            Some(ech)
                if ech.config.is_some()
                    || ech.query_server_name.is_some()
                    || ech.resolve.is_some() =>
            {
                bail!("tls.ech 写了设置但没有 enabled: true");
            }
            _ => None,
        };
        let fingerprint = match &tls_config.client_fingerprint {
            Some(name) => tls::Fingerprint::parse(name).context("tls")?,
            None => tls::Fingerprint::None,
        };
        let tls = tls::Connector::new(
            trust,
            &server_name,
            &tls_config.alpn,
            ws.is_some(),
            fingerprint,
        )
        .context("tls")?;
        // 写死的配置让 BoringSSL 实际解析一遍：外形对、内容坏的在加载时就报出来
        if let Some(EchSource::Static(list)) = &ech {
            tls.check_ech_config(list).context("tls.ech.config")?;
        }
        if ech.is_some() && server_name.parse::<std::net::IpAddr>().is_ok() {
            bail!("tls.ech 要求 server-name 是域名（ECH 保护的就是它）");
        }
        let alpn = if ws.is_some() && tls_config.alpn.is_empty() {
            vec!["http/1.1".to_string()]
        } else {
            tls_config.alpn.clone()
        };
        Ok(Trojan {
            server,
            key: trojan::key(&config.password),
            udp: config.udp,
            tls,
            ech,
            alpn,
            ws,
        })
    }

    pub fn udp(&self) -> bool {
        self.udp
    }

    pub async fn connect(&self, dst: &Address, dns: &Dns) -> io::Result<Stream> {
        self.open(dns, trojan::CMD_CONNECT, dst).await
    }

    /// UDP 通道：一条 `CMD=3` 的 trojan 连接，见 docs/design/trojan.md 3.3。
    /// `first` 是建通道的那个 flow 的目标，写进请求头；之后每个帧带自己的目标。
    pub async fn connect_packet(
        &self,
        dns: &Dns,
        first: &Address,
        budget: &Budget,
    ) -> io::Result<Packet> {
        let stream = self.open(dns, trojan::CMD_UDP_ASSOCIATE, first).await?;
        let (queue_tx, queue_rx) = mpsc::channel(SEND_QUEUE);
        let send = UdpSend {
            queue: queue_tx,
            head: Vec::with_capacity(trojan::MAX_UDP_HEAD),
        };
        let recv = UdpRecv {
            stream,
            queue: queue_rx,
            writing: None,
            unflushed: false,
            rbuf: Vec::new(),
            head: None,
            permit: None,
            skip: 0,
            budget: budget.clone(),
        };
        Ok((Box::new(send), Box::new(recv)))
    }

    /// 连到节点、握完手、发出请求头（已经 flush），返回之后透传数据的流。
    /// 请求头不等第一段数据：服务器先说话的协议客户端一直不写（docs/design/trojan.md 3.1）。
    async fn open(&self, dns: &Dns, cmd: u8, dst: &Address) -> io::Result<Stream> {
        let tls = match &self.ech {
            None => {
                let tcp = self.server.connect(dns).await?;
                self.tls.connect(tcp).await?
            }
            Some(source) => {
                // 连节点和查 ECH 配置同时进行；两个都好了才握手（ECH 的 ClientHello 要等配置）
                let (tcp, configs) = tokio::try_join!(
                    self.server.connect(dns),
                    ech_configs(source, &self.server, &self.tls, &self.alpn, dns)
                )?;
                self.connect_ech(tcp, &configs).await?
            }
        };
        let mut header = Vec::with_capacity(trojan::MAX_HEADER);
        trojan::write_header(&mut header, &self.key, cmd, dst)?;
        let mut stream: Stream = match &self.ws {
            // early data：ws 握手推迟到第一次写，trojan 的请求头和第一段数据一起进 Upgrade 请求
            Some(request) if request.early.is_some() => {
                return Ok(Box::new(ws::EarlyStream::new(tls, request.clone(), header)));
            }
            Some(request) => Box::new(ws::connect(tls, request).await?),
            None => Box::new(tls),
        };
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok(stream)
    }
}

impl Trojan {
    /// ECH 握手（tls.md 3.3）：被拒绝、服务器给了新配置时，用新配置重连**刚才连上的那个地址**
    /// 再试一次（不重新解析：新解析出的 IP 可能是另一套配置）。第一条连接上什么都没发。
    /// 两次都在调用方（Tunnel、映射）的时限里。
    async fn connect_ech(
        &self,
        tcp: tokio::net::TcpStream,
        configs: &[u8],
    ) -> io::Result<tls::TlsStream<tokio::net::TcpStream>> {
        let peer = tcp.peer_addr()?;
        let retry = match self.tls.connect_ech(tcp, configs).await {
            Ok(stream) => return Ok(stream),
            Err(tls::EchError::Fatal(e)) => return Err(e),
            Err(tls::EchError::Retry(retry)) => retry,
        };
        tracing::debug!("{peer} 拒绝了 ECH 配置，用它给的新配置重连一次");
        let tcp = self.server.redial(peer).await?;
        match self.tls.connect_ech(tcp, &retry).await {
            Ok(stream) => Ok(stream),
            Err(tls::EchError::Fatal(e)) => Err(e),
            Err(tls::EchError::Retry(_)) => {
                Err(io::Error::other("服务器又拒绝了它自己给的 ECH 配置"))
            }
        }
    }
}

/// 检查 ECH 的设置（tls.md 第 3 节）：写死的配置，或者从 DNS 查。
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
    config: &crate::config::EchConfig,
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

/// UDP 通道的发送队列能排几个包。排队的包都占着 `udp-buffer` 预算，所以总量另有上限；
/// 个数要够接住一阵突发（QUIC 一次发十几个包），映射的任务一口气处理完才轮到收包任务去写。
const SEND_QUEUE: usize = 64;
/// 帧的数据比这长时，先向 `udp-buffer` 申请额度再收进缓冲；短的不申请（每个通道最多多占这么多）。
const SMALL_FRAME: usize = 2 * 1024;
/// 每次从流里至少读多少字节。
const READ_CHUNK: usize = 2 * 1024;
/// 收完一个大的帧后，读缓冲缩回这么大。
const KEEP_READ_CAPACITY: usize = 4 * 1024;
/// 一次 `ready` 里最多写几个帧、处理几个丢掉的帧，到了就让出（先唤醒自己），读写两个方向谁也饿不着谁。
const BATCH: usize = 32;

/// UDP 通道的发送端：加上帧头放进队列就返回，由接收端写进流（docs/design/trojan.md 3.3「谁来写」）。
struct UdpSend {
    queue: mpsc::Sender<Held>,
    /// 拼帧头用，每个包重用。帧头原地加在数据前面，数据不复制。
    head: Vec<u8>,
}

impl PacketSend for UdpSend {
    fn send_to(&mut self, mut packet: Held, to: &Address) -> io::Result<()> {
        self.head.clear();
        // 超过 65535 字节的包放不进一个帧，丢掉（不拆成几个帧：那样就不是一个包了）
        trojan::write_udp_head(&mut self.head, to, packet.data().len())?;
        packet.prepend(&self.head);
        match self.queue.try_send(packet) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(io::ErrorKind::WouldBlock.into()),
            // 接收端没了：映射正在删这个通道
            Err(TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

/// UDP 通道的接收端，拥有整条流：[`ready`](PacketRecv::ready) 同时推进"把队列里的帧写进流"和"读帧"。
/// 映射的收包任务一直在 `ready` 和 `try_recv` 之间循环，所以写也一直有人推进；
/// 队列来了新包时 `poll_recv` 登记过的唤醒会叫醒它。读写的进度都存在这里，`ready` 中途取消不丢、不重发。
struct UdpRecv {
    stream: Stream,
    queue: mpsc::Receiver<Held>,
    /// 正在写的帧，和写到了哪里。写完才丢掉，预算才还回去。
    writing: Option<(Held, usize)>,
    /// 写过帧还没 flush。TLS、ws 不 flush 可能不发出去。
    unflushed: bool,
    /// 读上来、还没交出去的字节。`head` 是 Some 时从当前帧的数据开始。
    rbuf: Vec<u8>,
    /// 当前帧的帧头（已经从 `rbuf` 去掉）。
    head: Option<UdpHead>,
    /// 当前帧向 `udp-buffer` 申请的额度，交出去时还回去（映射交给会话时会再按回包申请）。
    permit: Option<OwnedSemaphorePermit>,
    /// 申请不到额度的帧还有多少字节没读完，读到就扔掉，下一帧照样对齐。
    skip: usize,
    budget: Budget,
}

impl UdpRecv {
    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.poll_write(cx)?;
        self.poll_read(cx)
    }

    /// 把队列里的帧写进流，写完 flush。底层写满（Pending）时停下，不影响读：
    /// 两边发送缓冲都满时，收包还得继续，对方才能腾出地方。
    fn poll_write(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        let mut frames = 0;
        loop {
            if let Some((packet, offset)) = &mut self.writing {
                let data = &packet.data()[*offset..];
                match Pin::new(&mut self.stream).poll_write(cx, data) {
                    Poll::Ready(Ok(0)) => return Err(io::ErrorKind::WriteZero.into()),
                    Poll::Ready(Ok(n)) => {
                        *offset += n;
                        if *offset == packet.data().len() {
                            self.writing = None;
                            self.unflushed = true;
                            frames += 1;
                        }
                    }
                    Poll::Ready(Err(e)) => return Err(e),
                    Poll::Pending => return Ok(()),
                }
            } else if frames >= BATCH {
                // 队列里可能还有，让出一次再写
                cx.waker().wake_by_ref();
                break;
            } else {
                match self.queue.poll_recv(cx) {
                    Poll::Ready(Some(packet)) => self.writing = Some((packet, 0)),
                    // 没有包了（Pending 已经登记了唤醒），或者发送端没了
                    Poll::Ready(None) | Poll::Pending => break,
                }
            }
        }
        if self.unflushed {
            match Pin::new(&mut self.stream).poll_flush(cx) {
                Poll::Ready(Ok(())) => self.unflushed = false,
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => {}
            }
        }
        Ok(())
    }

    /// 读到有一个完整的帧为止。
    fn poll_read(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut skipped = 0;
        loop {
            // 先处理缓冲里已有的：扔掉要跳过的、解析帧头
            if self.skip > 0 {
                let n = self.skip.min(self.rbuf.len());
                self.rbuf.drain(..n);
                self.skip -= n;
            }
            let need = if self.skip > 0 {
                self.skip
            } else if let Some(head) = &self.head {
                if self.rbuf.len() >= head.len {
                    return Poll::Ready(Ok(()));
                }
                head.len - self.rbuf.len()
            } else {
                match trojan::decode_udp_head(&self.rbuf)? {
                    Ok(head) => {
                        self.rbuf.drain(..head.size);
                        if head.len > SMALL_FRAME && self.rbuf.len() < head.len {
                            match self.budget.try_acquire(head.len) {
                                Some(permit) => self.permit = Some(permit),
                                None => {
                                    tracing::debug!(
                                        "UDP 缓冲预算不够，丢掉 trojan 发来的 {} 字节的包",
                                        head.len
                                    );
                                    self.skip = head.len;
                                    skipped += 1;
                                    if skipped >= BATCH {
                                        cx.waker().wake_by_ref();
                                        return Poll::Pending;
                                    }
                                    continue;
                                }
                            }
                        }
                        self.head = Some(head);
                        continue;
                    }
                    Err(needed) => needed - self.rbuf.len(),
                }
            };
            // 不够，从流里再读。跳过的数据也读进缓冲再扔，最多读 READ_CHUNK
            let want = if self.skip > 0 {
                need.min(READ_CHUNK)
            } else {
                need.max(READ_CHUNK)
            };
            // 读进 Vec 还没初始化的空间（poll_read_buf），不用每次先清零：大帧分很多小段到达、
            // 或者只是入队把收包任务叫醒时，同一段空间不会被一遍遍清零
            self.rbuf.reserve(want);
            let mut spare = (&mut self.rbuf).limit(want);
            let result = poll_read_buf(Pin::new(&mut self.stream), cx, &mut spare);
            match result {
                Poll::Ready(Ok(0)) => {
                    let clean = self.rbuf.is_empty() && self.head.is_none() && self.skip == 0;
                    return Poll::Ready(Err(if clean {
                        io::Error::new(
                            io::ErrorKind::ConnectionAborted,
                            "服务器关闭了 trojan 的 UDP 连接",
                        )
                    } else {
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "trojan 的 UDP 帧没收完连接就断了",
                        )
                    }));
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    /// 缓冲里有完整的帧就交出去：拷进 `buf`，返回长度和发送方。返回值同 [`PacketRecv::try_recv`]：
    /// `Ok(None)` 是丢掉了一个包，没有完整的帧时返回 `WouldBlock`。
    fn take(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, Address)>> {
        if self.head.is_none() && self.skip == 0 {
            match trojan::decode_udp_head(&self.rbuf)? {
                // 只有整个帧都在缓冲里才拿出来：没收完的交给 ready 去收（申请额度也在那里）
                Ok(head) if self.rbuf.len() >= head.size + head.len => {
                    self.rbuf.drain(..head.size);
                    self.head = Some(head);
                }
                _ => return Err(io::ErrorKind::WouldBlock.into()),
            }
        }
        let Some(head) = &self.head else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        if self.rbuf.len() < head.len {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let len = head.len;
        let head = self.head.take().expect("刚看过");
        let fits = buf.len() >= len;
        if fits {
            buf[..len].copy_from_slice(&self.rbuf[..len]);
        }
        self.rbuf.drain(..len);
        self.permit = None;
        if self.rbuf.capacity() > KEEP_READ_CAPACITY && self.rbuf.len() <= KEEP_READ_CAPACITY {
            self.rbuf.shrink_to(KEEP_READ_CAPACITY);
        }
        if !fits {
            // 调用方的缓冲比帧小（映射给的是 MAX_PACKET，不会发生）：丢掉这个包
            tracing::debug!("收包缓冲放不下 trojan 发来的 {len} 字节的包，丢掉");
            return Ok(None);
        }
        Ok(Some((len, head.addr)))
    }
}

impl PacketRecv for UdpRecv {
    fn ready(&mut self) -> PacketFuture<'_, ()> {
        Box::pin(poll_fn(move |cx| self.poll_ready(cx)))
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<(Range<usize>, Address)>> {
        Ok(self.take(buf)?.map(|(len, from)| (0..len, from)))
    }
}

/// 检查 ws 的设置，定下 Host（docs/design/trojan.md 第 1 节的表）。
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
        // IPv6 要加方括号；不带端口（同 mihomo）
        None if server_name.contains(':') => format!("[{server_name}]"),
        None => server_name.to_string(),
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
    use std::time::Duration;
    use tokio::io::{AsyncRead, ReadBuf};
    use tokio::io::{AsyncReadExt, DuplexStream};
    use tokio::sync::Semaphore;

    /// 直接在一条管道上建 UDP 通道两端，另一头是"服务器"。
    fn channel(capacity: usize, budget: usize) -> (UdpSend, UdpRecv, DuplexStream, Arc<Semaphore>) {
        let (mine, theirs) = tokio::io::duplex(capacity);
        let budget = Arc::new(Semaphore::new(budget));
        let rejected = REJECTED.with(|r| r.clone());
        let (tx, rx) = mpsc::channel(SEND_QUEUE);
        let send = UdpSend {
            queue: tx,
            head: Vec::new(),
        };
        let recv = UdpRecv {
            stream: Box::new(mine),
            queue: rx,
            writing: None,
            unflushed: false,
            rbuf: Vec::new(),
            head: None,
            permit: None,
            skip: 0,
            budget: Budget::new(budget.clone(), move || {
                rejected.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }),
        };
        (send, recv, theirs, budget)
    }

    thread_local! {
        /// 这个测试线程上预算不够被拒绝的次数。
        static REJECTED: Arc<std::sync::atomic::AtomicU64> = Arc::default();
    }

    fn rejected() -> u64 {
        REJECTED.with(|r| r.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn held(budget: &Arc<Semaphore>, data: &[u8]) -> Held {
        Held::with_headroom(budget, data, crate::dial::HEADROOM).unwrap()
    }

    fn frame(from: &str, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        trojan::write_udp(&mut out, &Address::parse(from).unwrap(), data).unwrap();
        out
    }

    /// 等一个包。
    async fn next(recv: &mut UdpRecv) -> (Vec<u8>, Address) {
        let mut buf = vec![0u8; 65535];
        loop {
            match recv.try_recv(&mut buf) {
                Ok(Some((range, from))) => return (buf[range].to_vec(), from),
                Ok(None) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    tokio::time::timeout(Duration::from_secs(5), recv.ready())
                        .await
                        .expect("等包超时")
                        .unwrap()
                }
                Err(e) => panic!("{e}"),
            }
        }
    }

    /// 对方一直不说话：只靠入队把收包任务叫醒，包也要发出去。
    #[tokio::test]
    async fn send_wakes_reader() {
        let (mut send, mut recv, mut server, budget) = channel(4096, 1 << 20);
        let reader = tokio::spawn(async move {
            // 一直等，直到通道关闭
            let _ = recv.ready().await;
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        send.send_to(held(&budget, b"hi"), &Address::parse("1.2.3.4:53").unwrap())
            .unwrap();
        let expected = frame("1.2.3.4:53", b"hi");
        let mut got = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut got))
            .await
            .expect("入队后没人写")
            .unwrap();
        assert_eq!(got, expected);
        reader.abort();
        // 写完才还预算
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(budget.available_permits(), 1 << 20);
    }

    /// 写被堵住（对方不读）时照样收包；对方开始读后，写完的部分不重发。
    #[tokio::test]
    async fn write_blocked_still_reads() {
        let (mut send, mut recv, mut server, budget) = channel(256, 1 << 20);
        let to = Address::parse("1.2.3.4:53").unwrap();
        for _ in 0..4 {
            send.send_to(held(&budget, &[7; 200]), &to).unwrap();
        }
        server
            .write_all(&frame("5.6.7.8:9", b"back"))
            .await
            .unwrap();
        let (data, from) = next(&mut recv).await;
        assert_eq!(
            (data.as_slice(), from),
            (&b"back"[..], Address::parse("5.6.7.8:9").unwrap())
        );
        // 现在对方读：4 个帧完整、按顺序
        let reader = tokio::spawn(async move {
            loop {
                if recv.ready().await.is_err() {
                    break;
                }
            }
        });
        let one = frame("1.2.3.4:53", &[7; 200]);
        let mut got = vec![0u8; one.len() * 4];
        tokio::time::timeout(Duration::from_secs(5), server.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, one.repeat(4));
        reader.abort();
    }

    /// 对方一直在发：上行的包也能发出去，不被下行饿死。
    #[tokio::test]
    async fn downlink_does_not_starve_uplink() {
        let (mut send, mut recv, server, budget) = channel(64 * 1024, 1 << 20);
        let (mut server_read, mut server_write) = tokio::io::split(server);
        let flood = tokio::spawn(async move {
            let f = frame("5.6.7.8:9", &[1; 100]);
            while server_write.write_all(&f).await.is_ok() {}
        });
        // 先收几个，确认在下行
        next(&mut recv).await;
        send.send_to(held(&budget, b"up"), &Address::parse("1.2.3.4:53").unwrap())
            .unwrap();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 65535];
            loop {
                if recv.ready().await.is_err() {
                    break;
                }
                while let Ok(Some(_)) = recv.try_recv(&mut buf) {}
            }
        });
        let expected = frame("1.2.3.4:53", b"up");
        let mut got = vec![0u8; expected.len()];
        tokio::time::timeout(Duration::from_secs(5), server_read.read_exact(&mut got))
            .await
            .expect("上行被饿死")
            .unwrap();
        assert_eq!(got, expected);
        flood.abort();
        reader.abort();
    }

    /// 帧一个字节一个字节地到，每到一个字节都取消一次 ready：正好收到一次，不丢不重。
    #[tokio::test]
    async fn ready_is_cancel_safe() {
        let (_send, mut recv, mut server, _budget) = channel(65536, 1 << 20);
        let mut bytes = frame("a.com:80", &[9; 3000]);
        bytes.extend(frame("1.2.3.4:5", b"next"));
        for b in &bytes {
            server.write_all(&[*b]).await.unwrap();
            // 只 poll 一次（读到这个字节），然后取消
            let mut ready = recv.ready();
            poll_fn(|cx| {
                let _ = ready.as_mut().poll(cx);
                Poll::Ready(())
            })
            .await;
        }
        let (data, from) = next(&mut recv).await;
        assert_eq!(data, vec![9; 3000]);
        assert_eq!(from, Address::parse("a.com:80").unwrap());
        let (data, _) = next(&mut recv).await;
        assert_eq!(data, b"next");
    }

    /// 预算不够收大帧：扔掉这一帧，下一帧照样对齐；交出去时额度还回去。
    #[tokio::test]
    async fn big_frame_without_budget_is_skipped() {
        let (_send, mut recv, mut server, budget) = channel(65536, 4000);
        let mut bytes = frame("1.2.3.4:5", &[1; 5000]);
        bytes.extend(frame("1.2.3.4:5", &[2; 3000]));
        bytes.extend(frame("1.2.3.4:5", b"small"));
        // 分两次写，让大帧不能一次就在缓冲里收齐
        server.write_all(&bytes[..100]).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_millis(10), recv.ready()).await;
        server.write_all(&bytes[100..]).await.unwrap();
        let (data, _) = next(&mut recv).await;
        assert_eq!(data, vec![2; 3000]);
        let (data, _) = next(&mut recv).await;
        assert_eq!(data, b"small");
        assert_eq!(budget.available_permits(), 4000);
        assert_eq!(rejected(), 1, "扔掉的帧记一次拒绝");
    }

    /// 服务器正好在帧之间关闭、在帧中间断开，都让通道报错。
    #[tokio::test]
    async fn eof_closes_channel() {
        for cut in [0, 5] {
            let (_send, mut recv, mut server, _budget) = channel(4096, 1 << 20);
            server
                .write_all(&frame("1.2.3.4:5", b"hello")[..cut])
                .await
                .unwrap();
            drop(server);
            let e = recv.ready().await.unwrap_err();
            let kind = if cut == 0 {
                io::ErrorKind::ConnectionAborted
            } else {
                io::ErrorKind::UnexpectedEof
            };
            assert_eq!(e.kind(), kind);
        }
    }

    /// 写失败：通道坏了，ready 报错（对方一直不发，错误只能来自写）。
    #[tokio::test]
    async fn write_error_closes_channel() {
        struct BrokenWrite;
        impl AsyncRead for BrokenWrite {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for BrokenWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let (mut send, mut recv, _server, budget) = channel(4096, 1 << 20);
        recv.stream = Box::new(BrokenWrite);
        send.send_to(held(&budget, b"x"), &Address::parse("1.2.3.4:5").unwrap())
            .unwrap();
        let e = tokio::time::timeout(Duration::from_secs(5), recv.ready())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionReset);
    }

    /// 最大的包（65535 字节、域名地址）两个方向都能过，额度用完还回去。
    #[tokio::test]
    async fn largest_packet() {
        let (mut send, mut recv, mut server, budget) = channel(1 << 20, 1 << 20);
        let to = Address::Domain("a".repeat(255), 9);
        let data: Vec<u8> = (0..65535u32).map(|i| i as u8).collect();
        send.send_to(held(&budget, &data), &to).unwrap();
        let expected = frame(&format!("{}:9", "a".repeat(255)), &data);
        // 下行：同一个帧原样发回来，分两段到
        server.write_all(&expected[..1000]).await.unwrap();
        let reader = async {
            let mut got = vec![0u8; expected.len()];
            server.read_exact(&mut got).await.unwrap();
            server.write_all(&expected[1000..]).await.unwrap();
            got
        };
        let (got, (back, from)) = tokio::join!(reader, next(&mut recv));
        assert!(got == expected, "上行的帧不对");
        assert!(back == data, "下行的包不对");
        assert_eq!(from, to);
        assert_eq!(budget.available_permits(), 1 << 20);
    }

    /// 调用方的缓冲放不下：丢掉这个包，下一个照样收。
    #[tokio::test]
    async fn small_buffer_drops_packet() {
        let (_send, mut recv, mut server, _budget) = channel(4096, 1 << 20);
        let mut bytes = frame("1.2.3.4:5", &[1; 100]);
        bytes.extend(frame("1.2.3.4:5", b"ok"));
        server.write_all(&bytes).await.unwrap();
        recv.ready().await.unwrap();
        let mut small = [0u8; 10];
        assert!(recv.try_recv(&mut small).unwrap().is_none());
        let (range, _) = recv.try_recv(&mut small).unwrap().unwrap();
        assert_eq!(&small[range], b"ok");
    }

    /// 太大的包、队列满了：只丢这个包。
    #[tokio::test]
    async fn send_limits() {
        let (mut send, _recv, _server, budget) = channel(4096, 1 << 20);
        let to = Address::parse("1.2.3.4:5").unwrap();
        let too_big = Held::new(&budget, &vec![0; 65536]).unwrap();
        assert_eq!(
            send.send_to(too_big, &to).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        for _ in 0..SEND_QUEUE {
            send.send_to(held(&budget, b"x"), &to).unwrap();
        }
        assert_eq!(
            send.send_to(held(&budget, b"x"), &to).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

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
            let request = trojan.ws.clone().unwrap();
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
        assert!(ok.udp, "udp 默认开");
        assert!(!build("udp: false").unwrap().udp);
        build("tls: { alpn: [h2, http/1.1] }").unwrap();
        build("tls: { server-name: 1.2.3.4, insecure: true }").unwrap();

        assert!(
            error("tls: { alpn: [h2], insecure: false }, transport: { type: ws }").contains("h2")
        );
        assert!(error("tls: { insecure: true, certificate: x }").contains("insecure"));
        assert!(error("tls: { certificate: 'not pem' }").contains("certificate"));
        assert!(error("tls: { server-name: '' }").contains("server-name"));
        assert!(
            error("tls: { ech: true }").contains("ech"),
            "不认识的字段要报错"
        );
        assert!(error("transport: { type: grpc }").contains("grpc"));
        build("tls: { client-fingerprint: chrome }").unwrap();
        build("tls: { client-fingerprint: none }").unwrap();
        assert!(error("tls: { client-fingerprint: firefox }").contains("firefox"));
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
            "tls: {{ ech: {{ enabled: true, config: '{list}' }} }}"
        ))
        .unwrap();
        // 外形对（总长度、一个 ECHConfig）但内容是坏的：加载时就报错，不等到连接
        let fake = b64(&[0, 5, 0xfe, 0x0d, 0, 1, 0]);
        assert!(
            error(&format!(
                "tls: {{ ech: {{ enabled: true, config: '{fake}' }} }}"
            ))
            .contains("ECH 配置不合法")
        );
        build("tls: { ech: { enabled: true } }").unwrap(); // 用节点的 server-resolve 查
        build("tls: { ech: { enabled: true, resolve: d, query-server-name: x.example } }").unwrap();
        assert!(error("tls: { insecure: true, ech: { enabled: true } }").contains("insecure"));
        assert!(error("tls: { ech: { config: x } }").contains("enabled"));
        assert!(error("tls: { ech: { enabled: true, config: '!!' } }").contains("base64"));
        assert!(error("tls: { ech: { enabled: true, config: 'AAA=' } }").contains("config"));
        assert!(
            error(&format!(
                "tls: {{ ech: {{ enabled: true, config: '{list}', resolve: d }} }}"
            ))
            .contains("resolve")
        );
        assert!(error("tls: { ech: { enabled: true, resolve: nope } }").contains("nope"));
        assert!(
            error("tls: { ech: { enabled: true, query-server-name: 1.2.3.4 } }").contains("域名")
        );
        for bad in ["a..b", "a b.example", "-", ".", "a.example.."] {
            assert!(
                error(&format!(
                    "tls: {{ ech: {{ enabled: true, query-server-name: '{bad}' }} }}"
                ))
                .contains("query-server-name"),
                "{bad}"
            );
        }
        build("tls: { ech: { enabled: true, query-server-name: _8443._https.a.example. } }")
            .unwrap();
        assert!(error("tls: { server-name: 1.2.3.4, ech: { enabled: true } }").contains("域名"));
        // server 是 IP、没有 server-resolve 也没写 resolve：按分流表选（这里落到 dns.final）
        let config: TrojanOutboundConfig = serde_yaml_ng::from_str(
            "{ tag: t, server: '1.2.3.4:443', password: p, tls: { server-name: a.example, ech: { enabled: true } } }",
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
        assert!(error(&format!("tls: {{ alpn: [{long}] }}")).contains("alpn"));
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
                 tls: {{ ech: {{ enabled: true, query-server-name: ech.example }} }} }}"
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
             tls: { ech: { enabled: true, resolve: e } } }",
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
