//! trojan 出站：协议本身（请求头、流上的 UDP 帧），见 docs/design/trojan.md。
//! 下面套不套 TLS、传输层，经不经过 detour，由 [`Stack`] 决定（docs/design/layers.md）。

use std::io;

use anyhow::bail;

use super::framed;
use super::server::Via;
use super::stack::{Stack, StackConfig};
use crate::budget::Budget;
use crate::config::{LimitsConfig, TrojanOutboundConfig};
use crate::dial::{Dialer, Packet, Stream};
use crate::dns::Dns;
use crate::protocol::trojan::{self, KEY_LEN};
use crate::session::Address;

pub struct Trojan {
    /// 密码算出的 key，不留明文。
    key: [u8; KEY_LEN],
    udp: bool,
    stack: Stack,
}

impl Trojan {
    pub fn new(
        config: &TrojanOutboundConfig,
        dns: &Dns,
        dialer: &Dialer,
        limits: &LimitsConfig,
    ) -> anyhow::Result<Self> {
        if config.password.expose().is_empty() {
            bail!("password 不能为空");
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
        Ok(Trojan {
            key: trojan::key(config.password.expose()),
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
        self.open(via, dns, trojan::CMD_CONNECT, dst).await
    }

    /// UDP 通道：一条 `CMD=3` 的 trojan 连接，见 docs/design/trojan.md 3.3。
    /// `first` 是建通道的那个 flow 的目标，写进请求头；之后每个帧带自己的目标。
    pub async fn connect_packet(
        &self,
        via: Via<'_>,
        dns: &Dns,
        first: &Address,
        budget: &Budget,
    ) -> io::Result<Packet> {
        let stream = self
            .open(via, dns, trojan::CMD_UDP_ASSOCIATE, first)
            .await?;
        Ok(framed::channel(stream, &trojan::UDP, first, budget))
    }

    /// 连到节点、握完 TLS 和传输层（都是可选的）、发出请求头（已经 flush），返回之后透传数据的流。
    /// 请求头不等第一段数据：服务器先说话的协议客户端一直不写（docs/design/trojan.md 3.1）。
    /// ws early data 时请求头和第一段数据一起进 Upgrade 请求。
    async fn open(&self, via: Via<'_>, dns: &Dns, cmd: u8, dst: &Address) -> io::Result<Stream> {
        let mut header = Vec::with_capacity(trojan::MAX_HEADER);
        trojan::write_header(&mut header, &self.key, cmd, dst)?;
        let (stream, _) = self.stack.open(via, dns, header).await?;
        Ok(stream)
    }
}
