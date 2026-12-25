//! `control-api`：Control API 监听在哪、谁能用（docs/design/control-api.md 第 3 节）。
//!
//! 内核只解析、检查；监听和服务在 [`crate::api`]，由宿主（CLI）启动。托管模式不起这个服务。

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::bail;
use serde::{Deserialize, Deserializer};

use super::Secret;

/// 令牌最短多少字节。
const SECRET_MIN: usize = 16;
/// 令牌最长多少字节（要放进一个请求头）。
const SECRET_MAX: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ControlApiConfig {
    pub listen: ControlListen,
    /// Bearer 令牌。TCP 监听必须有；Unix socket 可以不写（靠文件权限）。
    #[serde(default)]
    pub secret: Option<Secret>,
    /// 允许跨域访问的网页来源（`scheme://host[:port]`），精确匹配。
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// 允许在回环以外的地址上用明文 HTTP 监听。接口没有 TLS：同一个网络里的人能看到令牌。
    #[serde(default)]
    pub allow_plaintext: bool,
}

/// 监听地址：`127.0.0.1:9090` 这样的 TCP 地址，或者 `unix:/路径`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlListen {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

impl fmt::Display for ControlListen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlListen::Tcp(addr) => write!(f, "{addr}"),
            ControlListen::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

impl<'de> Deserialize<'de> for ControlListen {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        if let Some(path) = text.strip_prefix("unix:") {
            if path.is_empty() {
                return Err(serde::de::Error::custom("unix: 后面要写 socket 的路径"));
            }
            return Ok(ControlListen::Unix(PathBuf::from(path)));
        }
        text.parse().map(ControlListen::Tcp).map_err(|_| {
            serde::de::Error::custom(format!(
                "`{text}` 不是监听地址，写成 127.0.0.1:9090 或 unix:/路径"
            ))
        })
    }
}

impl ControlApiConfig {
    /// 检查。和启动时的检查是同一个（[`build_with`](super::build::build_with)）。
    pub(crate) fn check(&self) -> anyhow::Result<()> {
        match &self.listen {
            ControlListen::Tcp(addr) => {
                if self.secret.is_none() {
                    bail!("在 TCP 地址上监听必须写 secret（本机别的用户和程序也连得上回环地址）");
                }
                if !addr.ip().to_canonical().is_loopback() && !self.allow_plaintext {
                    bail!(
                        "{addr} 不是回环地址。接口是明文 HTTP，同一个网络里的人能看到令牌；\
                         确实要这样用，写 allow-plaintext: true"
                    );
                }
            }
            ControlListen::Unix(path) => {
                if !cfg!(unix) {
                    bail!("这个系统不支持 Unix socket");
                }
                if !path.is_absolute() {
                    bail!("Unix socket 的路径要写绝对路径");
                }
            }
        }
        if let Some(secret) = &self.secret {
            let secret = secret.expose();
            if secret.len() < SECRET_MIN {
                bail!("secret 至少 {SECRET_MIN} 字节");
            }
            if secret.len() > SECRET_MAX {
                bail!("secret 最长 {SECRET_MAX} 字节");
            }
            // 要原样放进 Authorization 头：只收看得见的 ASCII，不含空格
            if !secret.bytes().all(|b| b.is_ascii_graphic()) {
                bail!("secret 只能用看得见的 ASCII 字符，不能有空格");
            }
        }
        for origin in &self.allowed_origins {
            if !valid_origin(origin) {
                bail!(
                    "allowed-origins 里的 `{origin}` 不是网页来源，写成 https://panel.example 或 http://localhost:5173（没有路径，结尾没有 /）"
                );
            }
        }
        Ok(())
    }
}

/// 浏览器 `Origin` 头的样子：`scheme://host[:port]`，小写的 scheme，没有路径。
fn valid_origin(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    matches!(scheme, "http" | "https")
        && !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> anyhow::Result<ControlApiConfig> {
        let config: ControlApiConfig = serde_yaml_ng::from_str(text)?;
        config.check()?;
        Ok(config)
    }

    const SECRET: &str = "secret: 0123456789abcdef";

    #[test]
    fn listen_and_secret() {
        let tcp = parse(&format!("listen: 127.0.0.1:9090\n{SECRET}")).unwrap();
        assert_eq!(
            tcp.listen,
            ControlListen::Tcp("127.0.0.1:9090".parse().unwrap())
        );
        assert!(parse(&format!("listen: '[::1]:9090'\n{SECRET}")).is_ok());
        // TCP 上一定要令牌，回环也是
        assert!(parse("listen: 127.0.0.1:9090").is_err());
        // 回环以外要明说接受明文
        assert!(parse(&format!("listen: 0.0.0.0:9090\n{SECRET}")).is_err());
        assert!(parse(&format!("listen: 192.168.1.1:9090\n{SECRET}")).is_err());
        assert!(
            parse(&format!(
                "listen: 0.0.0.0:9090\n{SECRET}\nallow-plaintext: true"
            ))
            .is_ok()
        );
        // 令牌的长度和字符
        assert!(parse("listen: 127.0.0.1:9090\nsecret: short").is_err());
        assert!(parse("listen: 127.0.0.1:9090\nsecret: '0123456789 abcdef'").is_err());
        assert!(parse("listen: 127.0.0.1:9090\nsecret: 令牌令牌令牌令牌令牌令牌").is_err());
        assert!(parse("listen: nonsense").is_err());
        assert!(parse("listen: 'unix:'").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket() {
        let unix = parse("listen: unix:/run/scepter/control.sock").unwrap();
        assert_eq!(
            unix.listen,
            ControlListen::Unix("/run/scepter/control.sock".into())
        );
        assert!(parse("listen: unix:relative.sock").is_err());
    }

    #[test]
    fn origins() {
        let ok = format!(
            "listen: 127.0.0.1:9090\n{SECRET}\nallowed-origins: ['https://panel.example', 'http://localhost:5173', 'http://[::1]:80']"
        );
        assert!(parse(&ok).is_ok());
        for bad in [
            "panel.example",
            "https://panel.example/",
            "ftp://a",
            "*",
            "null",
            "https://",
        ] {
            let text = format!("listen: 127.0.0.1:9090\n{SECRET}\nallowed-origins: ['{bad}']");
            assert!(parse(&text).is_err(), "{bad}");
        }
    }

    /// 令牌不出现在调试输出里。
    #[test]
    fn secret_is_redacted() {
        let config = parse(&format!("listen: 127.0.0.1:9090\n{SECRET}")).unwrap();
        assert!(!format!("{config:?}").contains("0123456789abcdef"));
    }
}
