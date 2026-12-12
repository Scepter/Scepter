//! 配置里不能出现在日志、错误、调试输出中的值。
//!
//! 配置类型都派生 `Debug`，加载失败的错误会进日志：机密和可能带令牌的地址用这里的类型，
//! 格式化时就不会带出原值，不用逐个结构体手写 `Debug`。

use std::fmt;
use std::ops::Deref;

use serde::{Deserialize, Deserializer};

/// 机密（口令、私钥、预共享密钥、WebSocket 头的值）。调试输出只显示 `<redacted>`，用的时候 [`expose`](Self::expose)。
///
/// 只接受字符串：写成别的类型（不加引号的数字）时，错误里不带原值。serde 默认的类型错误会把值写进去。
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Secret {
    fn from(s: &str) -> Self {
        Secret(s.to_string())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl serde::de::Visitor<'_> for Visitor {
            type Value = String;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("字符串（数字等要加引号）")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<String, E> {
                Ok(v.to_string())
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<String, E> {
                Ok(v)
            }
        }
        // 其余类型走 Visitor 默认的 invalid_type，会带上值；换成固定的错误
        d.deserialize_str(Visitor).map(Secret).map_err(|_| {
            serde::de::Error::custom("要写成字符串（数字等要加引号），这里不显示它的值")
        })
    }
}

/// 可能带令牌的地址（URL、WebSocket 路径）：用户信息、查询串和片段常用来放密钥。
/// 调试输出去掉这几部分，其余照常；用的时候按 `&str` 读。
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Url(String);

impl Url {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 能放心打印的样子，见 [`mask_url`]。
    pub fn masked(&self) -> String {
        mask_url(&self.0)
    }
}

/// 地址（URL 或路径）能放心打印的样子：去掉用户信息、查询串和片段，`https://user:pw@host/p?k=v#f` → `https://…@host/p?…`。
pub fn mask_url(url: &str) -> String {
    let (head, tail) = match url.find(['?', '#']) {
        Some(i) => (&url[..i], "?…"),
        None => (url, ""),
    };
    // `scheme://authority/path`，或者不带 scheme 的 `//authority/path`
    // 先认 `//`：不然路径里的 `://` 会被当成 scheme 的分隔
    let split = match head.strip_prefix("//") {
        Some(rest) => Some(("//".to_string(), rest)),
        None => head
            .split_once("://")
            .filter(|(scheme, _)| !scheme.contains('/'))
            .map(|(scheme, rest)| (format!("{scheme}://"), rest)),
    };
    let head = match split {
        Some((prefix, rest)) => match rest.split_once('/') {
            Some((authority, path)) => format!("{prefix}{}/{path}", mask_user(authority)),
            None => format!("{prefix}{}", mask_user(rest)),
        },
        None => head.to_string(),
    };
    format!("{head}{tail}")
}

fn mask_user(authority: &str) -> String {
    match authority.rsplit_once('@') {
        Some((_, host)) => format!("…@{host}"),
        None => authority.to_string(),
    }
}

impl Deref for Url {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Url {
    fn from(s: &str) -> Self {
        Url(s.to_string())
    }
}

impl fmt::Debug for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.masked(), f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_masking() {
        let cases = [
            ("https://a.example/x", "https://a.example/x"),
            ("https://u:p@a.example/x?k=v#f", "https://…@a.example/x?…"),
            ("https://u@a.example", "https://…@a.example"),
            ("/ws?token=t", "/ws?…"),
            ("udp://1.1.1.1", "udp://1.1.1.1"),
            ("https://a.example#frag", "https://a.example?…"),
            ("//u:p@a.example/#f", "//…@a.example/?…"),
            ("//u:p@h/p/https://x.example", "//…@h/p/https://x.example"),
        ];
        for (raw, masked) in cases {
            assert_eq!(Url::from(raw).masked(), masked, "{raw}");
        }
    }

    #[test]
    fn secret_hidden() {
        assert_eq!(format!("{:?}", Secret::from("hunter2")), "<redacted>");
    }
}
