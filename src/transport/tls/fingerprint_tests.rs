use std::sync::{Arc, Mutex};

use super::*;

const SAMPLE: &[u8] = include_bytes!("../testdata/chrome158-wss.bin");

fn grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// 归一化：GREASE 都换成 0x0a0a。
fn norm(v: u16) -> u16 {
    if grease(v) { 0x0a0a } else { v }
}

#[derive(Debug, PartialEq, Eq, Default)]
struct Hello {
    session_id_len: usize,
    ciphers: Vec<u16>,
    /// 扩展的类型，按出现顺序（GREASE 归一化）。
    order: Vec<u16>,
    groups: Vec<u16>,
    key_shares: Vec<(u16, usize)>,
    sigalgs: Vec<u16>,
    alpn: Vec<u8>,
    versions: Vec<u16>,
    compression: Vec<u8>,
    psk_modes: Vec<u8>,
    ec_point_formats: Vec<u8>,
    status_request: Vec<u8>,
    trust_anchors: Vec<u8>,
    /// ECH（或 ECH GREASE）扩展的长度。
    ech_len: Option<usize>,
}

fn u16_list(v: &[u8], skip: usize) -> Vec<u16> {
    v[skip..]
        .chunks(2)
        .map(|c| norm(u16::from_be_bytes([c[0], c[1]])))
        .collect()
}

fn parse(record: &[u8]) -> Hello {
    assert_eq!(record[0], 0x16, "TLS 握手记录");
    let h = &record[5..];
    assert_eq!(h[0], 1, "ClientHello");
    let mut p = 4 + 2 + 32;
    let mut out = Hello {
        session_id_len: usize::from(h[p]),
        ..Default::default()
    };
    p += 1 + out.session_id_len;
    let n = usize::from(u16::from_be_bytes([h[p], h[p + 1]]));
    out.ciphers = u16_list(&h[p + 2..p + 2 + n], 0);
    p += 2 + n;
    p += 1 + usize::from(h[p]);
    let end = p + 2 + usize::from(u16::from_be_bytes([h[p], h[p + 1]]));
    p += 2;
    while p < end {
        let t = u16::from_be_bytes([h[p], h[p + 1]]);
        let l = usize::from(u16::from_be_bytes([h[p + 2], h[p + 3]]));
        let v = &h[p + 4..p + 4 + l];
        p += 4 + l;
        out.order.push(norm(t));
        match t {
            10 => out.groups = u16_list(v, 2),
            13 => out.sigalgs = u16_list(v, 2),
            16 => out.alpn = v.to_vec(),
            43 => out.versions = u16_list(v, 1),
            27 => out.compression = v.to_vec(),
            45 => out.psk_modes = v.to_vec(),
            11 => out.ec_point_formats = v.to_vec(),
            5 => out.status_request = v.to_vec(),
            0xca34 => out.trust_anchors = v.to_vec(),
            0xfe0d => out.ech_len = Some(l),
            51 => {
                let mut q = 2;
                while q < v.len() {
                    let g = u16::from_be_bytes([v[q], v[q + 1]]);
                    let kl = usize::from(u16::from_be_bytes([v[q + 2], v[q + 3]]));
                    out.key_shares.push((norm(g), kl));
                    q += 4 + kl;
                }
            }
            _ => {}
        }
    }
    out
}

/// 抓我们发出的第一个 TLS 记录（ClientHello）。
async fn capture() -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let got = Arc::new(Mutex::new(Vec::new()));
    let record = got.clone();
    let reader = tokio::spawn(async move {
        let mut head = [0u8; 5];
        server.read_exact(&mut head).await.unwrap();
        let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
        let mut body = vec![0u8; len];
        server.read_exact(&mut body).await.unwrap();
        let mut r = record.lock().unwrap();
        r.extend_from_slice(&head);
        r.extend_from_slice(&body);
        // 关掉，客户端的握手失败就结束了
    });
    // wss 的设置：ALPN 只有 http/1.1
    let connector = Connector::new(
        Trust::Builtin,
        "probe.test",
        &[],
        Require::Http1,
        Fingerprint::Chrome,
    )
    .unwrap();
    let _ = connector.connect(client).await;
    reader.await.unwrap();
    std::mem::take(&mut *got.lock().unwrap())
}

#[tokio::test]
async fn chrome_matches_sample() {
    let chrome = parse(SAMPLE);
    let ours = parse(&capture().await);
    // 逐项比：出错时能看出是哪一项
    assert_eq!(
        ours.session_id_len, chrome.session_id_len,
        "legacy session id"
    );
    assert_eq!(ours.ciphers, chrome.ciphers, "密码套件");
    assert_eq!(ours.groups, chrome.groups, "supported_groups");
    assert_eq!(ours.key_shares, chrome.key_shares, "key_share");
    assert_eq!(ours.sigalgs, chrome.sigalgs, "签名算法");
    assert_eq!(ours.alpn, chrome.alpn, "ALPN");
    assert_eq!(ours.versions, chrome.versions, "supported_versions");
    assert_eq!(ours.compression, chrome.compression, "证书压缩");
    assert_eq!(ours.psk_modes, chrome.psk_modes, "psk_key_exchange_modes");
    assert_eq!(
        ours.ec_point_formats, chrome.ec_point_formats,
        "ec_point_formats"
    );
    assert_eq!(ours.status_request, chrome.status_request, "status_request");
    assert_eq!(ours.trust_anchors, chrome.trust_anchors, "trust anchor ids");
    // ECH GREASE 的长度 BoringSSL 每次随机：载荷 32 × (4..=7) 字节 + 16 字节标签，前面 42 字节的头
    let grease_lens = [186, 218, 250, 282].map(Some);
    assert!(
        grease_lens.contains(&chrome.ech_len),
        "{:?}",
        chrome.ech_len
    );
    assert!(grease_lens.contains(&ours.ech_len), "{:?}", ours.ech_len);
    // 扩展：集合一样；GREASE 一头一尾各一个
    let set = |h: &Hello| {
        let mut v = h.order.clone();
        v.sort();
        v
    };
    assert_eq!(
        set(&ours),
        set(&chrome),
        "扩展的集合\n我们: {:?}\nChrome: {:?}",
        ours.order,
        chrome.order
    );
    for h in [&ours, &chrome] {
        assert_eq!(h.order.first(), Some(&0x0a0a));
        assert_eq!(h.order.last(), Some(&0x0a0a));
        assert_eq!(h.order.iter().filter(|t| **t == 0x0a0a).count(), 2);
    }
}

/// 扩展的顺序每次随机（Chrome 106 起），GREASE 还在一头一尾。
#[tokio::test]
async fn chrome_permutes_extensions() {
    let first = parse(&capture().await).order;
    let mut differs = false;
    for _ in 0..5 {
        let next = parse(&capture().await).order;
        assert_eq!(next.first(), Some(&0x0a0a));
        differs |= next != first;
    }
    assert!(differs, "顺序没变过");
}

/// chrome 的设置能和服务器握手；服务器用 brotli 压缩证书时，解压的路径也走到了。
#[tokio::test]
async fn chrome_handshake_with_compressed_certificate() {
    use boring::pkey::PKey;
    use boring::ssl::{CertificateCompressionAlgorithm, CertificateCompressor, SslAcceptor};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COMPRESSED: AtomicUsize = AtomicUsize::new(0);
    struct Compress;
    impl CertificateCompressor for Compress {
        const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
        const CAN_COMPRESS: bool = true;
        const CAN_DECOMPRESS: bool = false;
        fn compress<W: std::io::Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
            COMPRESSED.fetch_add(1, Ordering::SeqCst);
            let mut w = brotli::CompressorWriter::new(output, 4096, 5, 22);
            std::io::Write::write_all(&mut w, input)?;
            Ok(())
        }
    }

    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut leaf = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
    leaf.distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf.signed_by(&key, &ca).unwrap();
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    b.set_certificate(&X509::from_pem(leaf.pem().as_bytes()).unwrap())
        .unwrap();
    b.set_private_key(&PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap())
        .unwrap();
    b.add_certificate_compression_algorithm(Compress).unwrap();
    let acceptor = b.build();

    let (client, srv) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _s = tokio_boring::accept(&acceptor, srv).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    });
    let connector = Connector::new(
        Trust::Pem(ca.pem()),
        "a.test",
        &[],
        Require::Http1,
        Fingerprint::Chrome,
    )
    .unwrap();
    let stream = connector.connect(client).await.unwrap();
    assert!(COMPRESSED.load(Ordering::SeqCst) > 0, "服务器压缩了证书");
    // 协商出了后量子的密钥交换
    let group = unsafe {
        boring_sys::SSL_get_group_id(foreign_types::ForeignTypeRef::as_ptr(stream.ssl()))
    };
    assert_eq!(group, boring_sys::SSL_GROUP_X25519_MLKEM768 as u16);
}

/// brotli 解压：正常的流能解；不完整、后面多了字节、非标准的 large-window、要的工作内存超过上限都失败。
#[test]
fn brotli_decompress_limits() {
    use std::io::Write as _;
    let compress = |data: &[u8], lgwin: u32, large: bool| {
        let params = brotli::enc::BrotliEncoderParams {
            lgwin: lgwin as i32,
            large_window: large,
            quality: 5,
            ..Default::default()
        };
        let mut out = Vec::new();
        brotli::BrotliCompress(&mut &data[..], &mut out, &params).unwrap();
        out
    };
    let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    let ok = compress(&data, 22, false);
    let mut out = Vec::new();
    super::chrome::decompress(&ok, &mut out, super::chrome::DECOMPRESS_BUDGET).unwrap();
    assert_eq!(out, data);
    assert!(super::chrome::decompress(&ok[..ok.len() - 3], &mut Vec::new(), 1 << 20).is_err());
    let mut extra = ok.clone();
    extra.push(0);
    assert!(super::chrome::decompress(&extra, &mut Vec::new(), 1 << 20).is_err());
    // large-window（窗口 2^26）：不是 RFC 7932 的格式，不认
    let large = compress(&data, 26, true);
    assert!(super::chrome::decompress(&large, &mut Vec::new(), 64 << 20).is_err());
    // 大窗口、数据大到要整个窗口：工作内存超过上限就失败
    let big: Vec<u8> = (0..3_000_000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
        .collect();
    let wide = compress(&big, 24, false);
    let e = super::chrome::decompress(&wide, &mut Vec::new(), 1 << 20).unwrap_err();
    assert!(e.to_string().contains("上限"), "{e}");
    let mut out = Vec::new();
    super::chrome::decompress(&wide, &mut out, 64 << 20).unwrap();
    assert_eq!(out.len(), big.len(), "预算够时能解");
    let _ = std::io::sink().write(&[]);
}

/// chrome 的签名算法里有 ML-DSA：服务器用 ML-DSA-65 的证书（传统 CA 签发）签 TLS 1.3 的握手，能验过；
/// `none` 不发 ML-DSA，服务器只能用它的话握手失败。
#[tokio::test]
async fn chrome_verifies_ml_dsa() {
    use boring::pkey::PKey;
    use boring::ssl::SslAcceptor;
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
    let mut leaf = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
    leaf.distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf.signed_by(&key, &ca).unwrap();
    let server = || {
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
        b.set_certificate(&X509::from_der(leaf.der()).unwrap())
            .unwrap();
        b.set_private_key(&PKey::private_key_from_der(&key.serialize_der()).unwrap())
            .unwrap();
        b.build()
    };
    for (fingerprint, ok) in [(Fingerprint::Chrome, true), (Fingerprint::Default, false)] {
        let acceptor = server();
        let (client, srv) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _s = tokio_boring::accept(&acceptor, srv).await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });
        let connector = Connector::new(
            Trust::Pem(ca.pem()),
            "a.test",
            &[],
            Require::Http1,
            fingerprint,
        )
        .unwrap();
        let result = connector.connect(client).await;
        assert_eq!(
            result.is_ok(),
            ok,
            "{fingerprint:?}: {:?}",
            result.as_ref().err()
        );
        if let Ok(stream) = result {
            // SAFETY: 有效的 SSL*，只读
            let sigalg = unsafe {
                boring_sys::SSL_get_peer_signature_algorithm(foreign_types::ForeignTypeRef::as_ptr(
                    stream.ssl(),
                ))
            };
            assert_eq!(sigalg, 0x0905, "ML-DSA-65");
        }
    }
}

/// 没指定指纹时不是 Chrome 的样子（不发 GREASE），确认对比真的在比东西。
#[tokio::test]
async fn none_is_not_chrome() {
    use tokio::io::AsyncReadExt;
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let reader = tokio::spawn(async move {
        let mut head = [0u8; 5];
        server.read_exact(&mut head).await.unwrap();
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        server.read_exact(&mut body).await.unwrap();
        [head.to_vec(), body].concat()
    });
    let connector = Connector::new(
        Trust::Builtin,
        "probe.test",
        &[],
        Require::Http1,
        Fingerprint::Default,
    )
    .unwrap();
    let _ = connector.connect(client).await;
    let ours = parse(&reader.await.unwrap());
    assert!(!ours.order.contains(&0x0a0a));
    assert_ne!(ours.ciphers, parse(SAMPLE).ciphers);
}
