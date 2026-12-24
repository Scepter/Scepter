//! 叠在节点的流上的 TLS 和传输层，各协议共用。

use std::fmt;

use serde::Deserialize;

use super::de::{present_list, present_map};
use super::secret::{Secret, Url};

/// TLS 客户端设置：TCP 上的节点、QUIC 上的节点、DNS 的加密上游共用这一个块，字段含义处处相同；
/// 哪些字段在哪个场景能写由场景检查（`transport::tls_config`，docs/design/tls.md 第 6 节）。
/// 所有字段写成 `null` 都报错（不当成没写）。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct TlsConfig {
    /// TLS 可选的场景（TCP 上的节点）必须写，`false` 时不能再写别的字段；QUIC、加密 DNS 只能是 `true`。
    #[serde(default)]
    pub enabled: Option<bool>,
    /// SNI 和证书校验用的名字，不写由场景给（节点是 server 的主机名，DNS 是地址里的 IP）。
    #[serde(default)]
    pub server_name: Option<String>,
    /// 按偏好排序的 ALPN，不写由场景定。
    #[serde(default, deserialize_with = "present_list")]
    pub alpn: Option<Vec<String>>,
    /// 服务器身份四选一（tls.md 6.2）：只信任这些证书（PEM 文本，CA 或自签的服务器证书）。
    #[serde(default)]
    pub trusted_certificate: Option<String>,
    /// 只按服务器叶子证书（完整 DER）的 SHA-256 认，命中任一个就行。
    #[serde(default, deserialize_with = "present_list")]
    pub certificate_sha256: Option<Vec<String>>,
    /// 只按服务器叶子证书里公钥（完整 DER 的 SubjectPublicKeyInfo）的 SHA-256 认，命中任一个就行。
    #[serde(default, deserialize_with = "present_list")]
    pub public_key_sha256: Option<Vec<String>>,
    /// 不校验服务器身份。
    #[serde(default)]
    pub insecure: Option<bool>,
    /// ClientHello 照着谁的样子发：`default`（默认，BoringSSL 自己的）或 `chrome`。见 docs/design/tls.md 第 2 节。
    #[serde(default)]
    pub client_fingerprint: Option<String>,
    /// Encrypted Client Hello，见 docs/design/tls.md 第 3 节。
    #[serde(default, deserialize_with = "present_map")]
    pub ech: Option<EchConfig>,
}

/// ECH 的设置。`enabled: true` 就是"必须用上真正的 ECH"，用不上连接就失败。
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct EchConfig {
    /// 写了 `ech` 就必须写（`ech: {}` 不能悄悄当成没开）；`false` 时不能再写别的。
    #[serde(default)]
    pub enabled: Option<bool>,
    /// 写死的 ECHConfigList（标准 base64，含 2 字节总长度）。不写就查 DNS 的 HTTPS 记录。
    #[serde(default)]
    pub config: Option<String>,
    /// 查谁的 HTTPS 记录，默认 `tls.server-name`。
    #[serde(default)]
    pub query_name: Option<String>,
    /// 用哪个 DNS 服务器查。不写时用节点写出来的 `server-resolver`，也没写时按查询名查分流表（purpose=node），
    /// 不沿用按节点地址选出的那台。
    #[serde(default)]
    pub resolver: Option<String>,
}

/// 代理协议下面、TLS 上面的传输层。
#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum TransportConfig {
    Ws(WsConfig),
    Grpc(GrpcConfig),
}

/// docs/design/grpc.md 第 1 节。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct GrpcConfig {
    /// 服务名，请求的路径是 `/<服务名>/Tun`；以 `/` 开头时是完整的路径。
    pub service_name: String,
    /// `:authority`，不写用 TLS 的名字。
    #[serde(default)]
    pub host: Option<String>,
    /// 其他请求头。
    #[serde(default, deserialize_with = "ordered_map")]
    pub headers: Vec<(String, Secret)>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct WsConfig {
    /// 请求路径，可以带查询串。
    #[serde(default = "root_path")]
    pub path: Url,
    /// `Host` 头，不写用 TLS 的名字。
    #[serde(default)]
    pub host: Option<String>,
    /// 其他请求头，按书写顺序发出。
    #[serde(default, deserialize_with = "ordered_map")]
    pub headers: Vec<(String, Secret)>,
    /// early data 最多放多少字节，0 是不用（docs/design/tls.md 第 4 节）。
    #[serde(default)]
    pub max_early_data: usize,
    /// early data 放在哪个请求头里（常见的约定是 `Sec-WebSocket-Protocol`）。不写就接在路径后面。
    #[serde(default)]
    pub early_data_header_name: Option<String>,
}

/// 把 YAML 的映射按书写顺序读成列表。
fn ordered_map<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<(String, Secret)>, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Vec<(String, Secret)>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("名字到值的映射")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            // 值可能是令牌（Authorization、Cookie），读成 Secret
            let mut out = Vec::new();
            while let Some(entry) = map.next_entry()? {
                out.push(entry);
            }
            Ok(out)
        }
    }
    d.deserialize_map(Visitor)
}

fn root_path() -> Url {
    "/".into()
}
