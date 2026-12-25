//! vless 出站：请求头、应答头和流上的 UDP 帧，见 docs/design/vless.md。
//! 下面套不套 TLS、传输层，经不经过 detour，由 [`Stack`] 决定（docs/design/layers.md）；`flow` 见 [`Vision`]。

use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, ready};

use anyhow::{Context, bail};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::framed;
use super::server::Via;
use super::stack::{Stack, StackConfig};
use super::vision::Vision;
use crate::budget::Budget;
use crate::config::{LimitsConfig, VlessFlow, VlessOutboundConfig};
use crate::dial::{Dialer, Packet, Stream};
use crate::dns::Dns;
use crate::protocol::vless::{self, Uuid};
use crate::session::Address;
use crate::transport::tls::NoCloseNotify;

pub struct Vless {
    uuid: Uuid,
    flow: Option<VlessFlow>,
    udp: bool,
    stack: Stack,
}

impl Vless {
    pub fn new(
        config: &VlessOutboundConfig,
        dns: &Dns,
        dialer: &Dialer,
        limits: &LimitsConfig,
    ) -> anyhow::Result<Self> {
        let uuid = vless::parse_uuid(config.uuid.expose())
            .context("uuid 不是合法的 UUID，这里不显示它的值")?;
        if config.flow.is_some() {
            if config.tls.enabled == Some(false) {
                bail!("flow 要在 TLS 上才能用，tls.enabled 要是 true");
            }
            if config.transport.is_some() {
                bail!("flow 要直接跑在 TLS 上，不能和 transport 一起写");
            }
        }
        let stack = Stack::new(
            StackConfig {
                server: &config.server,
                tls: Some(&config.tls),
                transport: config.transport.as_ref(),
                server_resolver: config.server_resolver.as_deref(),
                node: &config.tag,
                limits,
            },
            dns,
            dialer,
        )?;
        Ok(Vless {
            uuid,
            flow: config.flow,
            udp: config.udp,
            stack,
        })
    }

    pub fn udp(&self) -> bool {
        self.udp
    }

    pub fn stack(&self) -> &Stack {
        &self.stack
    }

    pub async fn connect(&self, via: Via<'_>, dst: &Address, dns: &Dns) -> io::Result<Stream> {
        let request = vless::tcp_request(&self.uuid, self.flow_name(), dst)?;
        self.open(via, dns, request, None).await
    }

    /// UDP 通道：一条 mux 连接上的一个 UDP 会话。`first` 是建通道的那个 flow 的目标，之后每个帧带自己的目标。
    pub async fn connect_packet(
        &self,
        via: Via<'_>,
        dns: &Dns,
        first: &Address,
        budget: &Budget,
    ) -> io::Result<Packet> {
        let request = vless::udp_request(&self.uuid, self.flow_name());
        let stream = self
            .open(via, dns, request, Some(&vless::udp_open(first)?))
            .await?;
        Ok(framed::channel(stream, &vless::UDP, first, budget))
    }

    fn flow_name(&self) -> Option<&'static str> {
        self.flow.map(|VlessFlow::Vision| vless::FLOW_VISION)
    }

    /// 连到节点，发出请求头和 UDP 通道的第一个帧（已经 flush），返回之后透传数据的流。
    /// 不等应答头：服务端有数据要发时才发它（docs/design/vless.md 第 3 节）。
    async fn open(
        &self,
        via: Via<'_>,
        dns: &Dns,
        mut request: Vec<u8>,
        udp_open: Option<&[u8]>,
    ) -> io::Result<Stream> {
        match self.flow {
            None => {
                request.extend_from_slice(udp_open.unwrap_or_default());
                let (stream, _) = self.stack.open(via, dns, request).await?;
                Ok(Box::new(Reply::new(stream)))
            }
            Some(VlessFlow::Vision) => {
                let tls = self.stack.open_tls(via, dns).await?;
                let mut stream = Vision::new(Reply::new(tls), self.uuid, request, udp_open)?;
                stream.flush().await?;
                Ok(Box::new(stream))
            }
        }
    }
}

/// 第一次读时去掉应答头的流，写原样往下传。
pub struct Reply<S> {
    inner: S,
    state: ReplyState,
}

enum ReplyState {
    /// 应答头的前两个字节，收到了几个。
    Head([u8; 2], usize),
    /// 附加信息还有多少字节要跳过。
    Skip(usize),
    Done,
}

impl<S> Reply<S> {
    pub fn new(inner: S) -> Self {
        Reply {
            inner,
            state: ReplyState::Head([0; 2], 0),
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Reply<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                ReplyState::Done => return Pin::new(&mut this.inner).poll_read(cx, buf),
                ReplyState::Head(head, have) => {
                    let started = *have > 0;
                    let n = ready!(poll_some(&mut this.inner, cx, &mut head[*have..]))
                        .map_err(|e| if started { mid_reply(e) } else { e })?;
                    if n == 0 {
                        // 一个字节都没回就关了（UUID 不对、目标连不上）：和 trojan 一样当成对方关了连接
                        return Poll::Ready(match have {
                            0 => Ok(()),
                            _ => Err(truncated()),
                        });
                    }
                    *have += n;
                    if *have == head.len() {
                        this.state = ReplyState::Skip(vless::decode_reply(*head)?);
                    }
                }
                ReplyState::Skip(0) => this.state = ReplyState::Done,
                ReplyState::Skip(left) => {
                    let mut addons = [0; 255];
                    let n = ready!(poll_some(&mut this.inner, cx, &mut addons[..*left]))
                        .map_err(mid_reply)?;
                    if n == 0 {
                        return Poll::Ready(Err(truncated()));
                    }
                    *left -= n;
                }
            }
        }
    }
}

/// 应答收到一半时读出的错。
fn mid_reply(e: io::Error) -> io::Error {
    NoCloseNotify::or_truncated(e, truncated)
}

fn truncated() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "vless 的应答没收完连接就断了")
}

/// 读进 `buf`，返回读了几个字节，0 是 EOF。
pub fn poll_some<S: AsyncRead + Unpin>(
    stream: &mut S,
    cx: &mut TaskContext<'_>,
    buf: &mut [u8],
) -> Poll<io::Result<usize>> {
    let mut buf = ReadBuf::new(buf);
    ready!(Pin::new(stream).poll_read(cx, &mut buf))?;
    Poll::Ready(Ok(buf.filled().len()))
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Reply<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    /// 配置的检查。
    #[tokio::test]
    async fn config() {
        const UUID: &str = "11223344-5566-7788-99aa-bbccddeeff00";
        let config = Config::parse(
            "dns: { servers: [{ tag: d, address: 'udp://127.0.0.1:9' }], final: d }
inbounds: []
outbounds: [{ tag: direct, type: direct }]
route: { final: direct }",
        )
        .unwrap();
        let dns = Dns::new(&config.dns, &config.limits, &Dialer::default()).unwrap();
        let build = |uuid: &str, fields: &str| -> anyhow::Result<Vless> {
            let yaml = format!("{{ tag: t, server: '1.2.3.4:443', uuid: {uuid}, {fields} }}");
            let config: VlessOutboundConfig = serde_yaml_ng::from_str(&yaml)?;
            Vless::new(&config, &dns, &Dialer::default(), &LimitsConfig::default())
        };
        const VISION: &str = "flow: xtls-rprx-vision";
        for ok in [
            "tls: { enabled: false }",
            "tls: { enabled: true }, transport: { type: ws }",
            "udp: false, tls: { enabled: true }, flow: xtls-rprx-vision",
        ] {
            build(UUID, ok).map(drop).expect(ok);
        }
        for (fields, reason) in [
            ("udp: true".to_owned(), "tls"),
            (format!("{VISION}, tls: {{ enabled: false }}"), "flow"),
            (
                format!("{VISION}, tls: {{ enabled: true }}, transport: {{ type: ws }}"),
                "flow",
            ),
            ("tls: { enabled: true }, flow: other".to_owned(), "other"),
        ] {
            let e = format!("{:#}", build(UUID, &fields).err().expect(&fields));
            assert!(e.contains(reason), "{fields}: {e}");
        }
        // 报错、调试输出都不带 UUID
        for bad in ["SECRET-UUID", "12345678"] {
            let e = build(bad, "tls: { enabled: false }").err().unwrap();
            assert!(!format!("{e:#}").contains(bad), "{e:#}");
        }
    }
}
