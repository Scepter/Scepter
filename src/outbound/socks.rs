use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::direct;
use crate::dns::Dns;
use crate::session::{Address, Metadata};
use crate::socks5;

/// 上游 socks5 代理（只支持无认证、TCP CONNECT）。
pub struct Socks {
    server: Address,
}

impl Socks {
    pub fn new(server: Address) -> Self {
        Socks { server }
    }

    pub async fn connect(&self, meta: &Metadata, dns: &Dns) -> io::Result<TcpStream> {
        // 连到代理服务器本身是一次直连
        let mut stream = direct::dial(&self.server, None, dns).await?;

        // 1. 握手：版本 5，支持 1 种认证方式：无认证
        stream
            .write_all(&[socks5::VERSION, 1, socks5::METHOD_NO_AUTH])
            .await?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp != [socks5::VERSION, socks5::METHOD_NO_AUTH] {
            return Err(io::Error::other("上游 socks5 不接受无认证"));
        }

        // 2. 请求：CONNECT 目标。目标是域名就原样发给上游，由上游解析
        let mut req = vec![socks5::VERSION, socks5::CMD_CONNECT, 0];
        socks5::write_addr(&mut req, &meta.dst)?;
        stream.write_all(&req).await?;

        // 3. 回复：VER REP RSV + 绑定地址（读出来丢掉）
        let mut head = [0u8; 3];
        stream.read_exact(&mut head).await?;
        socks5::read_addr(&mut stream).await?;
        if head[1] != socks5::REPLY_SUCCEEDED {
            return Err(io::Error::other(format!(
                "上游 socks5 拒绝连接，错误码 {}",
                head[1]
            )));
        }
        Ok(stream)
    }
}
