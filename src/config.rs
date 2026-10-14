//! 配置文件结构。只是"把 YAML 读成 Rust 结构体"，不做业务逻辑。
//! 字段是 .tmp/dns-design/config.yaml 的一个最小子集。

use std::net::SocketAddr;

use anyhow::Context;
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Config {
    pub inbounds: Vec<InboundConfig>,
    pub outbounds: Vec<OutboundConfig>,
    pub route: RouteConfig,
}

impl Config {
    /// 从文本解析。只收文本、不读文件：配置从哪来（文件、App 传入、远程下载）是外壳的事。
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        serde_yaml_ng::from_str(text).context("配置格式错误")
    }
}

/// `type` 字段决定是哪一种入站。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum InboundConfig {
    Socks { tag: String, listen: SocketAddr },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum OutboundConfig {
    Direct {
        tag: String,
    },
    /// 上游 socks5 代理，`server` 写成 `host:port`。
    Socks {
        tag: String,
        server: String,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// 所有规则都没命中时用的出站。
    #[serde(rename = "final")]
    pub final_outbound: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RuleConfig {
    #[serde(rename = "match")]
    pub matcher: MatchConfig,
    pub outbound: String,
}

/// 同一条规则里，不同字段之间是"且"，同一字段的列表内是"或"。不写的字段不参与判断。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct MatchConfig {
    /// 入站 tag。
    #[serde(default)]
    pub inbound: Vec<String>,
    /// 目标端口。
    #[serde(default)]
    pub port: Vec<u16>,
    /// `example.com` 只匹配它本身；`+.example.com` 匹配它本身和所有子域名。
    #[serde(default)]
    pub domain: Vec<String>,
    /// 需要 IP 才能判断：目标是域名时，走到这里才解析（惰性解析）。
    #[serde(default)]
    pub ip_cidr: Vec<IpNet>,
}
