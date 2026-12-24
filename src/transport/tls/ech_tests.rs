use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use boring::pkey::PKey;
use boring::ssl::{SslAcceptor, SslEchKeys};
use tokio::io::{DuplexStream, ReadBuf};

use super::*;

const INNER: &str = "inner.test";
const PUBLIC: &str = "public.test";

/// 一个 ECH 密钥：单个 ECHConfig 和 HPKE 私钥。
pub struct EchKey {
    pub config: Vec<u8>,
    private: Vec<u8>,
}

pub fn ech_key(id: u8, public_name: &str) -> EchKey {
    use boring_sys as ffi;
    let name = std::ffi::CString::new(public_name).unwrap();
    // SAFETY: 都是 BoringSSL 的公开接口，按文档用；分配的内存都释放了
    unsafe {
        let key = ffi::EVP_HPKE_KEY_new();
        assert_eq!(
            ffi::EVP_HPKE_KEY_generate(key, ffi::EVP_hpke_x25519_hkdf_sha256()),
            1
        );
        let mut out = std::ptr::null_mut();
        let mut len = 0;
        assert_eq!(
            ffi::SSL_marshal_ech_config(&mut out, &mut len, id, key, name.as_ptr(), 32),
            1
        );
        let config = std::slice::from_raw_parts(out, len).to_vec();
        ffi::OPENSSL_free(out.cast());
        let mut private = vec![0u8; 64];
        let mut plen = 0;
        assert_eq!(
            ffi::EVP_HPKE_KEY_private_key(key, private.as_mut_ptr(), &mut plen, private.len()),
            1
        );
        private.truncate(plen);
        ffi::EVP_HPKE_KEY_free(key);
        EchKey { config, private }
    }
}

/// ECHConfigList：2 字节总长度 + 这些 ECHConfig。
pub fn list(configs: &[&[u8]]) -> Vec<u8> {
    let body: Vec<u8> = configs.concat();
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend(body);
    out
}

/// 服务端：证书签给 `sans`，带这些 ECH 密钥（bool：是不是发给客户端的 retry config）。
fn server(sans: &[&str], keys: &[(&EchKey, bool)]) -> (String, SslAcceptor) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut leaf =
        rcgen::CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
    leaf.distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf.signed_by(&key, &ca).unwrap();

    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder
        .set_certificate(&X509::from_pem(leaf.pem().as_bytes()).unwrap())
        .unwrap();
    builder
        .set_private_key(&PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap())
        .unwrap();
    if !keys.is_empty() {
        let mut ech = SslEchKeys::builder().unwrap();
        for (k, retry) in keys {
            let hpke = boring::hpke::HpkeKey::dhkem_p256_sha256(&k.private).unwrap();
            ech.add_key(*retry, &k.config, hpke).unwrap();
        }
        builder.set_ech_keys(&ech.build()).unwrap();
    }
    (ca.pem(), builder.build())
}

/// 记下写出去的所有字节。
struct Tee {
    inner: DuplexStream,
    written: Arc<Mutex<Vec<u8>>>,
}

impl AsyncRead for Tee {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Tee {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
        self.written.lock().unwrap().extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl std::fmt::Debug for Tee {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tee")
    }
}

/// 握一次手。返回客户端的结果、写出的字节、服务端看到的（接受了 ECH 吗，SNI）。
async fn attempt(
    ca: &str,
    acceptor: &SslAcceptor,
    configs: &[u8],
) -> (
    Result<TlsStream<Tee>, EchError>,
    Vec<u8>,
    Option<(bool, Option<String>)>,
) {
    let (client, srv) = tokio::io::duplex(64 * 1024);
    let acceptor = acceptor.clone();
    let server = tokio::spawn(async move {
        let s = tokio_boring::accept(&acceptor, srv).await.ok()?;
        let ssl = s.ssl();
        let seen = (
            ssl.ech_accepted(),
            ssl.servername(boring::ssl::NameType::HOST_NAME)
                .map(String::from),
        );
        // 保持连接，直到客户端看完结果
        let _keep = s;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        Some(seen)
    });
    let written = Arc::new(Mutex::new(Vec::new()));
    let tee = Tee {
        inner: client,
        written: written.clone(),
    };
    let connector = Connector::new(
        Trust::Pem(ca.into()),
        INNER,
        &[],
        Require::Any,
        Fingerprint::Default,
    )
    .unwrap();
    let result = connector.connect_ech(tee, configs).await;
    let seen = server.await.unwrap();
    let written = written.lock().unwrap().clone();
    (result, written, seen)
}

fn leaked(written: &[u8]) -> bool {
    written.windows(INNER.len()).any(|w| w == INNER.as_bytes())
}

/// 第一个 ClientHello 里 server_name 扩展的名字（外层 SNI）。
fn outer_sni(written: &[u8]) -> Option<String> {
    let hello = written.get(5..)?;
    let mut p = 4 + 2 + 32;
    p += 1 + usize::from(*hello.get(p)?);
    p += 2 + usize::from(u16::from_be_bytes([*hello.get(p)?, *hello.get(p + 1)?]));
    p += 1 + usize::from(*hello.get(p)?);
    let end = p + 2 + usize::from(u16::from_be_bytes([*hello.get(p)?, *hello.get(p + 1)?]));
    p += 2;
    while p + 4 <= end {
        let t = u16::from_be_bytes([hello[p], hello[p + 1]]);
        let l = usize::from(u16::from_be_bytes([hello[p + 2], hello[p + 3]]));
        let v = hello.get(p + 4..p + 4 + l)?;
        if t == 0 {
            // list 长度(2) 类型(1) 名字长度(2) 名字
            let n = usize::from(u16::from_be_bytes([v[3], v[4]]));
            return String::from_utf8(v[5..5 + n].to_vec()).ok();
        }
        p += 4 + l;
    }
    None
}

#[tokio::test]
async fn accepted() {
    let key = ech_key(1, PUBLIC);
    // 证书只签内层的名字：接受了 ECH 就按内层验
    let (ca, acceptor) = server(&[INNER], &[(&key, true)]);
    let (result, written, seen) = attempt(&ca, &acceptor, &list(&[&key.config])).await;
    let stream = result.unwrap();
    assert!(stream.ssl().ech_accepted());
    assert_eq!(
        seen,
        Some((true, Some(INNER.into()))),
        "服务端解出了内层的名字"
    );
    assert!(!leaked(&written), "内层的名字不能以明文出现在线上");
    assert_eq!(
        outer_sni(&written).as_deref(),
        Some(PUBLIC),
        "外层 SNI 是 public_name"
    );
}

/// 接受了 ECH、证书却只签了外层的名字：要按内层验，失败。
#[tokio::test]
async fn accepted_with_outer_cert_fails() {
    let key = ech_key(1, PUBLIC);
    let (ca, acceptor) = server(&[PUBLIC], &[(&key, true)]);
    let (result, written, _) = attempt(&ca, &acceptor, &list(&[&key.config])).await;
    assert!(
        matches!(result, Err(EchError::Fatal(_))),
        "{:?}",
        result.map(|_| ())
    );
    assert!(!leaked(&written));
}

/// 不校验证书的设置不能用 ECH：一个字节都不发。
#[tokio::test]
async fn insecure_refuses_ech() {
    let key = ech_key(1, PUBLIC);
    let (client, _srv) = tokio::io::duplex(4096);
    let written = Arc::new(Mutex::new(Vec::new()));
    let tee = Tee {
        inner: client,
        written: written.clone(),
    };
    let connector = Connector::new(
        Trust::Insecure,
        INNER,
        &[],
        Require::Any,
        Fingerprint::Default,
    )
    .unwrap();
    let result = connector.connect_ech(tee, &list(&[&key.config])).await;
    assert!(matches!(result, Err(EchError::Fatal(_))));
    assert!(written.lock().unwrap().is_empty());
}

/// 客户端拿着旧密钥：服务器拒绝、给出新配置；用新配置再连一次成功。
#[tokio::test]
async fn rejected_then_retry() {
    let old = ech_key(1, PUBLIC);
    let new = ech_key(2, PUBLIC);
    let (ca, acceptor) = server(&[INNER, PUBLIC], &[(&new, true)]);
    let (result, written, _) = attempt(&ca, &acceptor, &list(&[&old.config])).await;
    let Err(EchError::Retry(retry)) = result else {
        panic!("应该是 Retry: {result:?}", result = result.map(|_| ()));
    };
    assert_eq!(retry, list(&[&new.config]));
    assert!(!leaked(&written));
    let (result, written, seen) = attempt(&ca, &acceptor, &retry).await;
    assert!(result.is_ok());
    assert_eq!(seen, Some((true, Some(INNER.into()))));
    assert!(!leaked(&written));
}

/// 被拒绝时外层证书（public_name）验证不过：不能信它给的新配置，不重试。
#[tokio::test]
async fn rejected_with_bad_outer_cert() {
    let old = ech_key(1, PUBLIC);
    let new = ech_key(2, PUBLIC);
    let (ca, acceptor) = server(&[INNER], &[(&new, true)]);
    let (result, written, _) = attempt(&ca, &acceptor, &list(&[&old.config])).await;
    assert!(
        matches!(result, Err(EchError::Fatal(_))),
        "{:?}",
        result.map(|_| ())
    );
    assert!(!leaked(&written));
}

/// 服务器根本不支持 ECH：被当成普通握手，客户端拿不到新配置，失败，不退回普通 TLS。
#[tokio::test]
async fn server_without_ech() {
    let key = ech_key(1, PUBLIC);
    let (ca, acceptor) = server(&[INNER, PUBLIC], &[]);
    let (result, written, _) = attempt(&ca, &acceptor, &list(&[&key.config])).await;
    assert!(
        matches!(result, Err(EchError::Fatal(_))),
        "{:?}",
        result.map(|_| ())
    );
    assert!(!leaked(&written));
}

/// 配置格式对、但没有一个能用（KEM 不支持）：一个字节都不发，不退回带明文 SNI 的普通握手。
#[tokio::test]
async fn unusable_config_sends_nothing() {
    let key = ech_key(1, PUBLIC);
    let mut config = key.config.clone();
    // ECHConfig：version(2) length(2) config_id(1) kem_id(2) ...，把 KEM 改成不认识的
    config[5] = 0x99;
    config[6] = 0x99;
    let (ca, acceptor) = server(&[INNER, PUBLIC], &[(&key, true)]);
    let (result, written, _) = attempt(&ca, &acceptor, &list(&[&config])).await;
    assert!(
        matches!(result, Err(EchError::Fatal(_))),
        "{:?}",
        result.map(|_| ())
    );
    assert!(written.is_empty(), "发出了 {} 字节", written.len());
}

#[test]
fn config_list_shape() {
    let key = ech_key(1, PUBLIC);
    check_ech_config_list(&list(&[&key.config])).unwrap();
    check_ech_config_list(&list(&[&key.config, &key.config])).unwrap();
    assert!(check_ech_config_list(&[]).is_err());
    assert!(check_ech_config_list(&[0, 0]).is_err());
    let mut bad = list(&[&key.config]);
    bad.pop();
    assert!(check_ech_config_list(&bad).is_err());
}
