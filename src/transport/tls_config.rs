//! 配置里的 `tls` 块按场景检查（docs/design/tls.md 第 6 节）：TCP 上的节点、QUIC 上的节点、DNS 的加密上游
//! 共用一个 [`TlsConfig`]，哪些字段在哪个场景能写由这里决定。
//!
//! 报错分开两种：**协议限制**（这个场景的协议不允许，以后也不会支持）和**暂不支持**（协议允许，只是还没做）。

use anyhow::{anyhow, bail};

use super::tls::{Fingerprint, Pins, Trust};
use crate::config::{EchConfig, TlsConfig};

/// `tls` 块用在哪。
#[derive(Clone, Copy, Debug)]
pub enum Scene {
    /// TCP 上的节点（socks、trojan）：TLS 可选。上面套的传输层决定 ALPN。
    Stream(Carrier),
    /// QUIC 上的节点：TLS 一定有、ALPN 由协议定死。`protocol` 是协议名（报错用），`alpn` 是它的 ALPN。
    Quic {
        protocol: &'static str,
        alpn: &'static str,
    },
    /// DNS 的加密上游：`scheme` 是 `tls` 或 `https`。
    Dns { scheme: &'static str },
}

/// 节点的 TLS 上面是什么。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    /// 代理协议直接跑在 TLS 上。
    Raw,
    Ws,
    Grpc,
}

impl Scene {
    /// 报错里的场景名。
    fn name(self) -> String {
        match self {
            Scene::Stream(_) => "节点".to_owned(),
            Scene::Quic { protocol, .. } => protocol.to_owned(),
            Scene::Dns { scheme } => format!("{scheme}:// 上游"),
        }
    }
}

/// 检查过的设置。
pub struct Settings<'a> {
    pub trust: Trust,
    /// 写出来的 `server-name`（不写时由调用方给默认值）。
    pub server_name: Option<&'a str>,
    /// 写出来的 `alpn`，没写是空的（默认值由调用方按场景给）。
    pub alpn: &'a [String],
    pub fingerprint: Fingerprint,
    /// 开了的 ECH（`enabled: true`）。
    pub ech: Option<&'a EchConfig>,
}

/// 按场景检查 `tls` 块。返回 `None` 是不开 TLS（只有 TCP 上的节点能写 `enabled: false`）。
pub fn settings(config: &TlsConfig, scene: Scene) -> anyhow::Result<Option<Settings<'_>>> {
    let place = scene.name();
    let protocol_limit =
        |field: &str, why: &str| anyhow!("{place} 的 tls 不能写 {field}（协议限制：{why}）");
    let unsupported = |field: &str| anyhow!("{place} 的 tls 还不支持 {field}（暂不支持）");

    // enabled
    match (scene, config.enabled) {
        (Scene::Stream(_), None) => {
            bail!("写了 tls 就要写 enabled（true 或 false）：不替你决定加不加密")
        }
        (Scene::Stream(_), Some(false)) => {
            if config.server_name.is_some()
                || config.alpn.is_some()
                || config.trusted_certificate.is_some()
                || config.certificate_sha256.is_some()
                || config.public_key_sha256.is_some()
                || config.insecure.is_some()
                || config.client_fingerprint.is_some()
                || config.ech.is_some()
            {
                bail!("tls.enabled 是 false，不能再写别的 TLS 设置");
            }
            return Ok(None);
        }
        (Scene::Quic { .. }, Some(false)) => {
            return Err(protocol_limit("enabled: false", "QUIC 只能跑在 TLS 1.3 上"));
        }
        (Scene::Dns { scheme }, Some(false)) => {
            return Err(protocol_limit(
                "enabled: false",
                &format!("{scheme}:// 本身就是 TLS，不要加密就用 tcp:// 或 udp://"),
            ));
        }
        _ => {}
    }

    if config.server_name.as_deref() == Some("") {
        bail!("tls.server-name 不能为空");
    }

    // 列表写了就不能是空的（YAML 里由 present_list 挡住，这里挡住直接构造配置的调用方）
    for (field, list) in [
        ("alpn", &config.alpn),
        ("certificate-sha256", &config.certificate_sha256),
        ("public-key-sha256", &config.public_key_sha256),
    ] {
        if list.as_ref().is_some_and(Vec::is_empty) {
            bail!("tls.{field} 不能是空列表（不要就别写）");
        }
    }

    // alpn
    let alpn = config.alpn.as_deref().unwrap_or_default();
    if config.alpn.is_some() {
        match scene {
            Scene::Stream(Carrier::Ws) => {
                if let Some(other) = alpn.iter().find(|p| *p != "http/1.1") {
                    bail!(
                        "alpn 里的 `{other}` 用不了：WebSocket 现在只能跑在 http/1.1 上（HTTP/2 上的 WebSocket 暂不支持）"
                    );
                }
            }
            Scene::Stream(Carrier::Grpc) => {
                if !alpn.iter().any(|p| p == "h2") {
                    bail!("alpn 里要有 h2：gRPC 只能跑在 HTTP/2 上（不写 alpn 就是 h2）");
                }
            }
            Scene::Stream(Carrier::Raw) => {}
            Scene::Quic { protocol, alpn } => {
                return Err(protocol_limit(
                    "alpn",
                    &format!("{protocol} 的认证必须协商出 {alpn}，内核固定发它，去掉这一项"),
                ));
            }
            Scene::Dns { .. } => return Err(unsupported("alpn")),
        }
    }

    // 服务器身份四选一
    let written: Vec<&str> = [
        ("trusted-certificate", config.trusted_certificate.is_some()),
        ("certificate-sha256", config.certificate_sha256.is_some()),
        ("public-key-sha256", config.public_key_sha256.is_some()),
        ("insecure", config.insecure == Some(true)),
    ]
    .into_iter()
    .filter_map(|(name, written)| written.then_some(name))
    .collect();
    if let [a, b, ..] = written[..] {
        bail!(
            "{a} 和 {b} 只能写一个（服务器身份四选一：trusted-certificate、certificate-sha256、public-key-sha256、insecure）"
        );
    }
    let parse = |list: &[String], field: &str| -> anyhow::Result<Vec<[u8; 32]>> {
        list.iter()
            .map(|text| Pins::parse(text).map_err(|e| anyhow::anyhow!("{field}: {e}")))
            .collect()
    };
    let trust = if let Some(pem) = &config.trusted_certificate {
        Trust::Pem(pem.clone())
    } else if let Some(list) = &config.certificate_sha256 {
        Trust::Pins(Pins::Certificate(parse(list, "certificate-sha256")?))
    } else if let Some(list) = &config.public_key_sha256 {
        Trust::Pins(Pins::PublicKey(parse(list, "public-key-sha256")?))
    } else if config.insecure == Some(true) {
        if let Scene::Dns { .. } = scene {
            return Err(unsupported("insecure"));
        }
        Trust::Insecure
    } else {
        Trust::Builtin
    };

    // client-fingerprint
    let fingerprint = match (&config.client_fingerprint, scene) {
        (None, _) => Fingerprint::Default,
        (Some(name), Scene::Stream(_)) => Fingerprint::parse(name)?,
        (Some(_), _) => return Err(unsupported("client-fingerprint")),
    };

    // ech
    let ech = match &config.ech {
        None => None,
        Some(_) if !matches!(scene, Scene::Stream(_)) => return Err(unsupported("ech")),
        Some(ech) => match ech.enabled {
            None => bail!("写了 ech 就要写 ech.enabled（true 或 false）"),
            Some(false) => {
                if ech.config.is_some() || ech.query_name.is_some() || ech.resolver.is_some() {
                    bail!("ech.enabled 是 false，不能再写别的 ECH 设置");
                }
                None
            }
            Some(true) => {
                match trust {
                    // 被拒绝时要先验证外层 public_name 的证书，才能采信服务器给的新配置（RFC 9849 6.1.6）
                    Trust::Insecure => bail!(
                        "ech 不能和 insecure 一起写（协议限制：ECH 被拒时要验证外层证书才能信服务器给的新配置）"
                    ),
                    // 指纹认的是内层的服务器，不能拿去比外层 public_name 的证书
                    Trust::Pins(_) => {
                        bail!(
                            "ech 还不能和证书指纹一起写（暂不支持：外层 public_name 的证书另用什么认还没做）"
                        )
                    }
                    _ => {}
                }
                Some(ech)
            }
        },
    };

    Ok(Some(Settings {
        trust,
        server_name: config.server_name.as_deref(),
        alpn,
        fingerprint,
        ech,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(yaml: &str, scene: Scene) -> anyhow::Result<bool> {
        let config: TlsConfig = serde_yaml_ng::from_str(yaml)?;
        settings(&config, scene).map(|s| s.is_some())
    }

    const STREAM: Scene = Scene::Stream(Carrier::Raw);
    const WS: Scene = Scene::Stream(Carrier::Ws);
    const GRPC: Scene = Scene::Stream(Carrier::Grpc);
    const HY2: Scene = Scene::Quic {
        protocol: "hysteria2",
        alpn: "h3",
    };
    const DOT: Scene = Scene::Dns { scheme: "tls" };

    fn err(yaml: &str, scene: Scene) -> String {
        format!("{:#}", check(yaml, scene).expect_err(yaml))
    }

    #[test]
    fn enabled_rules() {
        assert!(err("{ server-name: a.test }", STREAM).contains("要写 enabled"));
        assert!(!check("{ enabled: false }", STREAM).unwrap());
        // false 时连默认值也不能写
        assert!(err("{ enabled: false, insecure: false }", STREAM).contains("不能再写别的"));
        assert!(check("{}", HY2).unwrap());
        assert!(check("{ enabled: true }", HY2).unwrap());
        assert!(err("{ enabled: false }", HY2).contains("协议限制"));
        assert!(err("{ enabled: false }", DOT).contains("协议限制"));
    }

    #[test]
    fn alpn_by_scene() {
        assert!(check("{ enabled: true, alpn: h2 }", STREAM).unwrap());
        assert!(check("{ enabled: true, alpn: [http/1.1] }", WS).unwrap());
        assert!(err("{ enabled: true, alpn: [h2] }", WS).contains("暂不支持"));
        assert!(check("{ enabled: true, alpn: [h2, http/1.1] }", GRPC).unwrap());
        assert!(err("{ enabled: true, alpn: [http/1.1] }", GRPC).contains("要有 h2"));
        assert!(err("{ enabled: true, alpn: [] }", STREAM).contains("空列表"));
        assert!(err("{ alpn: [h3] }", HY2).contains("协议限制"));
        assert!(err("{ alpn: [dot] }", DOT).contains("暂不支持"));
    }

    #[test]
    fn identity_is_one_of_four() {
        let pin = "00".repeat(32);
        assert!(
            err(
                &format!("{{ enabled: true, insecure: true, certificate-sha256: '{pin}' }}"),
                STREAM
            )
            .contains("只能写一个")
        );
        assert!(
            err(
                &format!(
                    "{{ enabled: true, certificate-sha256: '{pin}', public-key-sha256: '{pin}' }}"
                ),
                STREAM
            )
            .contains("只能写一个")
        );
        // insecure: false 只是默认值
        assert!(
            check(
                &format!(
                    "{{ enabled: true, insecure: false, certificate-sha256: ['{pin}', '{pin}'] }}"
                ),
                STREAM
            )
            .unwrap()
        );
        assert!(check(&format!("{{ certificate-sha256: '{pin}' }}"), DOT).unwrap());
        assert!(err("{ insecure: true }", DOT).contains("暂不支持"));
        assert!(
            err("{ enabled: true, certificate-sha256: 'abc' }", STREAM).contains("不是 SHA-256")
        );
    }

    /// 直接构造配置（不经过 YAML）时，空列表也要挡住：空的指纹列表永远认不了服务器。
    #[test]
    fn empty_lists_rejected() {
        for config in [
            TlsConfig {
                certificate_sha256: Some(vec![]),
                ..TlsConfig::default()
            },
            TlsConfig {
                public_key_sha256: Some(vec![]),
                ..TlsConfig::default()
            },
            TlsConfig {
                enabled: Some(true),
                alpn: Some(vec![]),
                ..TlsConfig::default()
            },
        ] {
            let e = format!("{:#}", settings(&config, HY2).err().unwrap());
            assert!(e.contains("空列表"), "{e}");
        }
    }

    #[test]
    fn pin_formats() {
        let hex = "ab".repeat(32);
        let colons = vec!["AB"; 32].join(":");
        let dashes = vec!["ab"; 32].join("-");
        let spaces = vec!["ab"; 32].join(" ");
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode([0xab; 32]);
        for text in [hex, colons, dashes, spaces, b64] {
            assert_eq!(Pins::parse(&text).unwrap(), [0xab; 32], "{text}");
        }
        // 31 字节的 base64（长度对不上）、坏字符
        let short = base64::engine::general_purpose::STANDARD.encode([0xab; 31]);
        assert!(Pins::parse(&short).is_err());
        assert!(Pins::parse(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn fingerprint_and_ech_by_scene() {
        assert!(check("{ enabled: true, client-fingerprint: chrome }", STREAM).unwrap());
        assert!(err("{ enabled: true, client-fingerprint: none }", STREAM).contains("default"));
        assert!(err("{ client-fingerprint: chrome }", HY2).contains("暂不支持"));
        assert!(err("{ ech: { enabled: true } }", HY2).contains("暂不支持"));
        assert!(err("{ ech: { enabled: true } }", DOT).contains("暂不支持"));
        assert!(err("{ enabled: true, ech: {} }", STREAM).contains("ech.enabled"));
        assert!(
            err(
                "{ enabled: true, ech: { enabled: false, config: x } }",
                STREAM
            )
            .contains("不能再写")
        );
        assert!(!check("{ enabled: true, ech: { enabled: false } }", STREAM).is_err());
        assert!(
            err(
                "{ enabled: true, insecure: true, ech: { enabled: true } }",
                STREAM
            )
            .contains("协议限制")
        );
        let pin = "00".repeat(32);
        assert!(
            err(
                &format!(
                    "{{ enabled: true, certificate-sha256: '{pin}', ech: {{ enabled: true }} }}"
                ),
                STREAM
            )
            .contains("暂不支持")
        );
    }

    #[test]
    fn unknown_and_old_names_are_unknown_fields() {
        for old in ["certificate: x", "pin-sha256: x", "verification: full"] {
            assert!(err(&format!("{{ enabled: true, {old} }}"), STREAM).contains("unknown field"));
        }
    }
}
