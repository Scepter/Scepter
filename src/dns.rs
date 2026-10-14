//! DNS 模块。
//!
//! 第一版直接用系统解析。以后换成设计文档里的 servers + rules + cache，
//! 只改这个文件的内部，调用方（路由、出站）的接口不变。

use std::io;
use std::net::IpAddr;

/// 是谁在问。现在还用不上，但从第一天就带着，以后 DNS 规则要按它区分。
#[derive(Clone, Copy, Debug)]
pub enum Purpose {
    /// 客户端发来的 DNS 查询（以后的 DNS 入站、hijack-dns 用）。
    #[allow(dead_code)]
    Client,
    /// 路由规则需要 IP 才能判断。
    Route,
    /// 出站准备连接，需要 IP。
    Dial,
}

pub struct Dns;

impl Dns {
    pub fn new() -> Self {
        Dns
    }

    pub async fn resolve(&self, domain: &str, purpose: Purpose) -> io::Result<Vec<IpAddr>> {
        // lookup_host 需要一个端口，随便给 0，只取 IP 部分
        let ips: Vec<IpAddr> = tokio::net::lookup_host((domain, 0))
            .await?
            .map(|addr| addr.ip())
            .collect();
        tracing::debug!(?purpose, "解析 {domain} -> {ips:?}");
        if ips.is_empty() {
            return Err(io::Error::other(format!("{domain} 没有解析结果")));
        }
        Ok(ips)
    }
}
