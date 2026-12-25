use super::*;

/// 底层：记下每次写了什么；`open` 为 false 时写不动（Pending）。
#[derive(Default)]
struct Recorder {
    writes: Vec<Vec<u8>>,
    open: bool,
}

impl AsyncRead for Recorder {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Recorder {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !this.open {
            return Poll::Pending;
        }
        this.writes.push(data.to_vec());
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// 底层每次只收一部分、之后马上又写不动（短写）：缓冲长度只跟着待发的字节走，不随累计流量变长。
#[test]
fn coalesce_bounded_under_short_writes() {
    struct Short {
        turn: bool,
    }
    impl AsyncWrite for Short {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.turn = !self.turn;
            if self.turn {
                Poll::Ready(Ok(data.len().min(512)))
            } else {
                Poll::Pending
            }
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let mut cx = TaskContext::from_waker(std::task::Waker::noop());
    let mut c = Coalesce::new(Short { turn: false });
    let mut peak = 0;
    for _ in 0..1000 {
        let _ = Pin::new(&mut c).poll_write(&mut cx, &[1; 1024]);
        let _ = c.poll_drain(&mut cx);
        peak = peak.max(c.buf.len());
    }
    assert!(peak <= COALESCE_LIMIT + 1024, "缓冲长到了 {peak}");
}

/// 写端出错后，只读的调用方在读不到东西时拿到这个错误，而不是一直等。
#[test]
fn coalesce_reports_write_error() {
    struct Broken;
    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let mut cx = TaskContext::from_waker(std::task::Waker::noop());
    let mut c = Coalesce::new(Broken);
    assert!(matches!(
        Pin::new(&mut c).poll_write(&mut cx, b"req"),
        Poll::Ready(Ok(3))
    ));
    assert!(matches!(c.poll_drain(&mut cx), Poll::Ready(Err(_))));
    assert_eq!(c.error().map(|e| e.kind()), Some(io::ErrorKind::BrokenPipe));
    assert!(matches!(
        Pin::new(&mut c).poll_write(&mut cx, b"x"),
        Poll::Ready(Err(_))
    ));
}

/// 一次 SSL_write 的几次写（BoringSSL 一条记录一次）攒在一起，drain 时一次写给底层；
/// 底层写不动、又攒满了时 Pending。
#[test]
fn coalesce_merges_writes() {
    let mut cx = TaskContext::from_waker(std::task::Waker::noop());
    let mut c = Coalesce::new(Recorder {
        open: true,
        ..Default::default()
    });
    c.expect_batch(5);
    for part in [&b"ab"[..], b"cd", b"e"] {
        assert!(matches!(
            Pin::new(&mut c).poll_write(&mut cx, part),
            Poll::Ready(Ok(_))
        ));
    }
    assert!(c.inner.writes.is_empty(), "还没 drain 就不写底层");
    assert!(c.poll_drain(&mut cx).is_ready());
    assert_eq!(c.inner.writes, vec![b"abcde".to_vec()]);

    c.inner.open = false;
    let big = vec![7u8; COALESCE_LIMIT];
    assert!(matches!(
        Pin::new(&mut c).poll_write(&mut cx, &big),
        Poll::Ready(Ok(_))
    ));
    assert!(
        Pin::new(&mut c).poll_write(&mut cx, b"x").is_pending(),
        "攒满了、发不出去"
    );
    assert!(Pin::new(&mut c).poll_flush(&mut cx).is_pending());
    c.inner.open = true;
    assert!(matches!(
        Pin::new(&mut c).poll_write(&mut cx, b"x"),
        Poll::Ready(Ok(1))
    ));
    assert!(Pin::new(&mut c).poll_flush(&mut cx).is_ready());
    let total: usize = c.inner.writes.iter().map(Vec::len).sum();
    assert_eq!(total, 5 + COALESCE_LIMIT + 1);
    assert!(
        c.buf.capacity() <= KEEP_COALESCE_CAPACITY,
        "大的缓冲发完就还掉"
    );
}

/// 一批记录（TLS 1.3 的四条满记录）在追加第一条时就一次分配够：之后追加不再扩、不搬家。
#[test]
fn coalesce_allocates_batch_once() {
    let mut cx = TaskContext::from_waker(std::task::Waker::noop());
    let mut c = Coalesce::new(Recorder::default());
    c.expect_batch(4 * RECORD_PLAINTEXT);
    let record = vec![1u8; RECORD_PLAINTEXT + 22];
    let mut seen = Vec::new();
    for _ in 0..4 {
        assert!(matches!(
            Pin::new(&mut c).poll_write(&mut cx, &record),
            Poll::Ready(Ok(_))
        ));
        seen.push((c.buf.capacity(), c.buf.as_ptr()));
    }
    assert!(seen.iter().all(|&x| x == seen[0]), "追加时扩了缓冲");
    assert_eq!(seen[0].0, COALESCE_LIMIT);
}

/// socket 只收了一部分：没发的原地留着，后面放得下就接着追加；放不下就等它发完（Pending），不往前挪。
/// 底层收到的字节按顺序、不丢不重。
#[test]
fn coalesce_waits_instead_of_moving() {
    /// 每次 `budget` 允许多少就收多少，没有了就写不动。
    #[derive(Default)]
    struct Budgeted {
        budget: usize,
        got: Vec<u8>,
    }
    impl AsyncWrite for Budgeted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = data.len().min(self.budget);
            if n == 0 {
                return Poll::Pending;
            }
            self.budget -= n;
            self.got.extend_from_slice(&data[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let mut cx = TaskContext::from_waker(std::task::Waker::noop());
    let mut c = Coalesce::new(Budgeted::default());
    let mut sent = Vec::new();
    // 接受了就记下，返回接受了没有
    let mut write = |c: &mut Coalesce<Budgeted>, byte: u8, len: usize| {
        let data = vec![byte; len];
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let accepted = matches!(
            Pin::new(&mut *c).poll_write(&mut cx, &data),
            Poll::Ready(Ok(n)) if n == len
        );
        if accepted {
            sent.extend(data);
        }
        accepted
    };
    // 没发的第一个字节在哪、还有多少
    let pending = |c: &Coalesce<Budgeted>| (c.buf.as_ptr() as usize + c.pos, c.buf.len() - c.pos);
    c.expect_batch(4 * RECORD_PLAINTEXT);
    assert!(write(&mut c, 1, 3000));
    c.inner.budget = 1000;
    assert!(c.poll_drain(&mut cx).is_pending());
    let (at, _) = pending(&c);
    assert!(write(&mut c, 2, 3000));
    assert_eq!(pending(&c), (at, 5000), "放得下就接着追加，没发的不动");
    // 待发的没超过上限，可后面放不下了：等没发的发完，不前移
    assert!(!write(&mut c, 3, COALESCE_LIMIT - 5000));
    assert_eq!(pending(&c), (at, 5000));
    c.inner.budget = usize::MAX;
    assert!(write(&mut c, 3, COALESCE_LIMIT - 5000));
    assert_eq!(c.pos, 0, "发完了，新的一批从头放");
    assert!(c.poll_drain(&mut cx).is_ready());
    assert!(c.inner.got == sent, "发出去的字节乱了");
}

/// 像写满的 socket：每次"可写"时 `budget` 加一点，写到用完就 Pending。数一数写出去多少。
struct Throttle<S> {
    inner: S,
    budget: usize,
    sent: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Throttle<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Throttle<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = data.len().min(self.budget);
        if n == 0 {
            return Poll::Pending;
        }
        let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &data[..n]))?;
        self.budget -= n;
        self.sent += n;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// socket 写满时的上传，照转发的用法驱动真的 TLS 连接：每次可写时 socket 只收 `step` 字节，转发一次写一块
/// （桌面 64 KiB、移动端 16 KiB），写到 Pending 为止。每次写（包括只会 Pending 的重试）都不前移、不搬动还没
/// 发出去的数据；合并缓冲不超过上限；对方收到的字节不丢不重。
#[tokio::test]
async fn coalesce_congested_upload_moves_nothing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const TOTAL: usize = 2 << 20;
    let data: Vec<u8> = (0..TOTAL).map(|i| (i * 7 + i / 251) as u8).collect();
    for chunk in [64 * 1024, 16 * 1024] {
        for step in [1460, 4096, 16 * 1024, 64 * 1024] {
            let (ca, server) = issue(&["a.test"], "a.test");
            let (client, srv) = tokio::io::duplex(TOTAL + (1 << 20));
            let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
            let reader = tokio::spawn(async move {
                let mut s = acceptor.accept(srv).await.unwrap();
                let mut got = Vec::new();
                s.read_to_end(&mut got).await.unwrap();
                got
            });
            let connector = Connector::new(
                Trust::Pem(ca),
                "a.test",
                &[],
                Require::Any,
                Fingerprint::Default,
            )
            .unwrap();
            let throttle = Throttle {
                inner: client,
                budget: usize::MAX,
                sent: 0,
            };
            let mut tls = connector.connect(throttle).await.unwrap();
            tls.0.get_mut().inner.budget = 0;
            // 没发的第一个字节在哪、还有多少，底层一共收了多少
            let pending = |tls: &TlsStream<Throttle<tokio::io::DuplexStream>>| {
                let c = tls.0.get_ref();
                (
                    c.buf.as_ptr() as usize + c.pos,
                    c.buf.len() - c.pos,
                    c.inner.sent,
                )
            };
            let mut cx = TaskContext::from_waker(std::task::Waker::noop());
            let (mut off, mut moved, mut peak) = (0, 0, 0);
            while off < TOTAL {
                // 回到调度器：复原协作式预算（duplex 用光预算就 Pending），也让对方读走
                tokio::task::yield_now().await;
                tls.0.get_mut().inner.budget += step;
                while off < TOTAL {
                    let (at, left, sent) = pending(&tls);
                    let end = (off + chunk).min(TOTAL);
                    let wrote = Pin::new(&mut tls).poll_write(&mut cx, &data[off..end]);
                    // 这次写之前没发的，发出去 `out` 字节后剩下的应该原地不动
                    let (now, _, sent_now) = pending(&tls);
                    let out = sent_now - sent;
                    if left > out && now != at + out {
                        moved += left - out;
                    }
                    peak = peak.max(tls.0.get_ref().buf.capacity());
                    match wrote {
                        Poll::Ready(Ok(n)) => off += n,
                        Poll::Ready(Err(e)) => panic!("{e}"),
                        Poll::Pending => break,
                    }
                }
            }
            assert_eq!(
                moved, 0,
                "块 {chunk}、每次 {step}：没发的被挪了 {moved} 字节"
            );
            assert!(
                peak <= COALESCE_LIMIT,
                "块 {chunk}、每次 {step}：缓冲长到了 {peak}"
            );
            tls.0.get_mut().inner.budget = usize::MAX;
            tls.shutdown().await.unwrap();
            assert!(reader.await.unwrap() == data, "对方收到的字节乱了");
        }
    }
}

/// 排除的根正好是 webpki-roots 里带 name_constraints 的那些。
#[test]
fn constrained_roots_match() {
    let constrained_subjects: Vec<&[u8]> = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .filter(|a| a.name_constraints.is_some())
        .map(|a| a.subject.as_ref())
        .collect();
    let mut excluded = 0;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        let cert = X509::from_der(der).unwrap();
        // webpki 的 subject 是 Name 的内容（不含外层 SEQUENCE 的标签和长度）
        let name = cert.subject_name().to_der().unwrap();
        let is_constrained = constrained_subjects.contains(&strip_sequence(&name));
        assert_eq!(
            constrained(der),
            is_constrained,
            "{:?}",
            cert.subject_name()
        );
        excluded += usize::from(is_constrained);
    }
    assert_eq!(excluded, constrained_subjects.len());
    assert_eq!(excluded, CONSTRAINED_SHA256.len(), "列表里有对不上的项");
    // 两个库的根是同一份：按（subject，公钥）整个集合比
    let anchors: std::collections::BTreeSet<(Vec<u8>, Vec<u8>)> = webpki_roots::TLS_SERVER_ROOTS
        .iter()
        .map(|a| (a.subject.to_vec(), a.subject_public_key_info.to_vec()))
        .collect();
    let certs: std::collections::BTreeSet<(Vec<u8>, Vec<u8>)> =
        webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|der| {
                let cert = X509::from_der(der).unwrap();
                let subject = cert.subject_name().to_der().unwrap();
                let spki = cert.public_key().unwrap().public_key_to_der().unwrap();
                (
                    strip_sequence(&subject).to_vec(),
                    strip_sequence(&spki).to_vec(),
                )
            })
            .collect();
    assert_eq!(
        anchors, certs,
        "webpki-roots 和 webpki-root-certs 的根对不上"
    );
    let _ = builtin_roots();
}

fn strip_sequence(der: &[u8]) -> &[u8] {
    assert_eq!(der[0], 0x30);
    match der[1] {
        n if n < 0x80 => &der[2..],
        0x81 => &der[3..],
        0x82 => &der[4..],
        _ => panic!("太长"),
    }
}

/// 一个 CA 和它签的服务器证书。`sans` 里能解析成 IP 的是 IP SAN，`cn` 是主体的 CN。
fn issue(sans: &[&str], cn: &str) -> (String, rustls::ServerConfig) {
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
    leaf.distinguished_name.push(rcgen::DnType::CommonName, cn);
    let leaf = leaf.signed_by(&key, &ca).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    (ca.pem(), config)
}

/// 用 `name` 连一个拿着 `server` 证书的服务端，看能不能握手成功。
async fn handshake_ok(ca: &str, server: rustls::ServerConfig, name: &str) -> bool {
    let (client, srv) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
    tokio::spawn(async move {
        let _ = acceptor.accept(srv).await;
    });
    let connector = Connector::new(
        Trust::Pem(ca.into()),
        name,
        &[],
        Require::Any,
        Fingerprint::Default,
    )
    .unwrap();
    connector.connect(client).await.is_ok()
}

/// 只认 SAN：只有 CN、SAN 不对、把 IP 写进了 DNS SAN 都不行。
#[tokio::test]
async fn san_only() {
    let (ca, server) = issue(&["a.test"], "a.test");
    assert!(handshake_ok(&ca, server, "a.test").await);
    let (ca, server) = issue(&["*.a.test"], "x");
    assert!(handshake_ok(&ca, server, "b.a.test").await);
    let (ca, server) = issue(&["127.0.0.1"], "x");
    assert!(handshake_ok(&ca, server, "127.0.0.1").await, "IP SAN");

    // 证书没有 SAN，只有 CN：不退回去比 CN
    let (ca, server) = issue(&[], "a.test");
    assert!(!handshake_ok(&ca, server, "a.test").await, "只有 CN");
    let (ca, server) = issue(&["b.test"], "a.test");
    assert!(
        !handshake_ok(&ca, server, "a.test").await,
        "SAN 不对，CN 对"
    );
    let (ca, server) = issue(&["*.a.test"], "x");
    assert!(
        !handshake_ok(&ca, server, "a.test").await,
        "通配符不匹配裸域名"
    );
    // IP 只写在 CN 里，不算
    let (ca, server) = issue(&["a.test"], "127.0.0.1");
    assert!(
        !handshake_ok(&ca, server, "127.0.0.1").await,
        "IP 只在 CN 里"
    );
    // 别的 CA 签的
    let (_, server) = issue(&["a.test"], "a.test");
    let (other_ca, _) = issue(&["a.test"], "a.test");
    assert!(!handshake_ok(&other_ca, server, "a.test").await, "CA 不对");
}

/// 自签的服务器证书：（证书 DER、公钥 SPKI DER、服务端设置）。
fn self_signed(name: &str) -> (Vec<u8>, Vec<u8>, rustls::ServerConfig) {
    use rcgen::PublicKeyData;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    (cert.der().to_vec(), key.subject_public_key_info(), config)
}

async fn connect_pinned(pins: Pins, server: rustls::ServerConfig, name: &str) -> io::Result<()> {
    let (client, srv) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
    tokio::spawn(async move {
        let _ = acceptor.accept(srv).await;
    });
    let connector = Connector::new(
        Trust::Pins(pins),
        name,
        &[],
        Require::Any,
        Fingerprint::Default,
    )
    .unwrap();
    connector.connect(client).await.map(drop)
}

fn sha256(der: &[u8]) -> [u8; 32] {
    boring::hash::hash(boring::hash::MessageDigest::sha256(), der)
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap()
}

/// 只按指纹认（tls.md 6.2）：命中任一个就行，名字不看；对不上时握手失败，错误里有原因。
#[tokio::test]
async fn pinned() {
    let (cert, spki, server) = self_signed("a.test");
    let other = [0x11; 32];
    // 名字对不上也认：只看指纹
    connect_pinned(
        Pins::Certificate(vec![other, sha256(&cert)]),
        server.clone(),
        "b.test",
    )
    .await
    .unwrap();
    connect_pinned(
        Pins::PublicKey(vec![sha256(&spki)]),
        server.clone(),
        "127.0.0.1",
    )
    .await
    .unwrap();
    let e = connect_pinned(Pins::Certificate(vec![other]), server.clone(), "a.test")
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("certificate-sha256"), "{e}");
    // 整张证书的指纹不能当公钥的用
    let e = connect_pinned(Pins::PublicKey(vec![sha256(&cert)]), server, "a.test")
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("public-key-sha256"), "{e}");
}

/// 公钥指纹算的是证书里原样的 SubjectPublicKeyInfo：压缩形式的 EC 点不能被重新编码成非压缩的。
#[test]
fn spki_is_taken_verbatim() {
    let cert = X509::from_pem(include_bytes!("../testdata/compressed-ec.pem")).unwrap();
    let der = cert.to_der().unwrap();
    // 用 openssl asn1parse 看过：SubjectPublicKeyInfo 在 136，头 2 字节、内容 57 字节（压缩点 33 字节）
    let verbatim = &der[136..136 + 2 + 57];
    assert_eq!(spki_der(&cert).unwrap(), verbatim);
    let reencoded = cert.public_key().unwrap().public_key_to_der().unwrap();
    assert_ne!(reencoded, verbatim, "重新编码会变成非压缩的点");
}

#[test]
fn pin_parse_is_strict() {
    let hex = "ab".repeat(32);
    assert_eq!(Pins::parse(&hex).unwrap(), [0xab; 32]);
    assert_eq!(Pins::parse(&vec!["AB"; 32].join(":")).unwrap(), [0xab; 32]);
    // 分隔符只能在字节之间、只能一个
    for bad in [
        format!(":{hex}"),
        format!("{hex}:"),
        format!("a:b{}", &hex[2..]),
        vec!["ab"; 32].join("::"),
        "+f".repeat(32),
        "ab".repeat(31),
        "ab".repeat(33),
        "zz".repeat(32),
    ] {
        assert!(Pins::parse(&bad).is_err(), "{bad}");
    }
}

/// 纯 TLS 关了写方向之后还能读（半关闭，trojan.md 3.1）。
#[tokio::test]
async fn read_after_shutdown() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (ca, server) = issue(&["a.test"], "a.test");
    let (client, srv) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
    tokio::spawn(async move {
        let mut s = acceptor.accept(srv).await.unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.unwrap();
        s.write_all(&got).await.unwrap();
        s.shutdown().await.unwrap();
    });
    let connector = Connector::new(
        Trust::Pem(ca),
        "a.test",
        &[],
        Require::Any,
        Fingerprint::Default,
    )
    .unwrap();
    let mut s = connector.connect(client).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"ping");
}

/// 对方发完数据直接断开、没有 close_notify：先读到数据，再读到 UnexpectedEof（不是正常结束）。
#[tokio::test]
async fn eof_without_close_notify() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (ca, server) = issue(&["a.test"], "a.test");
    let (client, srv) = tokio::io::duplex(64 * 1024);
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
    tokio::spawn(async move {
        let mut s = acceptor.accept(srv).await.unwrap();
        s.write_all(b"partial").await.unwrap();
        s.flush().await.unwrap();
        // 不 shutdown，直接把底层断掉
        drop(s);
    });
    let connector = Connector::new(
        Trust::Pem(ca),
        "a.test",
        &[],
        Require::Any,
        Fingerprint::Default,
    )
    .unwrap();
    let mut s = connector.connect(client).await.unwrap();
    let mut buf = [0u8; 7];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"partial");
    let e = s.read(&mut [0u8; 16]).await.unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    assert!(NoCloseNotify::is(&e));
}

/// 用 boring 自己签证书：可以选签名的哈希（SHA-1）和 CA 层级。
mod chain {
    use boring::asn1::Asn1Time;
    use boring::bn::BigNum;
    use boring::ec::{EcGroup, EcKey};
    use boring::hash::MessageDigest;
    use boring::nid::Nid;
    use boring::pkey::{PKey, Private};
    use boring::ssl::SslAcceptor;
    use boring::x509::extension::{BasicConstraints, SubjectAlternativeName};
    use boring::x509::{X509, X509NameBuilder};

    use super::*;

    pub fn rsa_key() -> PKey<Private> {
        PKey::from_rsa(boring::rsa::Rsa::generate(2048).unwrap()).unwrap()
    }

    pub fn key() -> PKey<Private> {
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
    }

    /// `issuer` 为 None 时自签。`ca`：是不是 CA。`san`：叶子证书的域名。
    pub fn cert(
        cn: &str,
        key: &PKey<Private>,
        issuer: Option<(&X509, &PKey<Private>)>,
        ca: bool,
        san: Option<&str>,
        digest: MessageDigest,
    ) -> X509 {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(
            &BigNum::from_u32(rand_serial())
                .unwrap()
                .to_asn1_integer()
                .unwrap(),
        )
        .unwrap();
        b.set_subject_name(&name).unwrap();
        match issuer {
            Some((issuer, _)) => b.set_issuer_name(issuer.subject_name()).unwrap(),
            None => b.set_issuer_name(&name).unwrap(),
        }
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
            .unwrap();
        if ca {
            b.append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
        }
        if let Some(san) = san {
            let ext = SubjectAlternativeName::new()
                .dns(san)
                .build(&b.x509v3_context(issuer.map(|i| &**i.0), None))
                .unwrap();
            b.append_extension(&ext).unwrap();
        }
        let signer = issuer.map_or(key, |i| i.1);
        b.sign(signer, digest).unwrap();
        b.build()
    }

    fn rand_serial() -> u32 {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).unwrap();
        u32::from_le_bytes(b) >> 1
    }

    /// 服务端发 `leaf` 和 `extra` 这几张中间证书。`sigalgs`：服务端握手签名用什么。
    pub fn server(
        leaf: &X509,
        key: &PKey<Private>,
        extra: &[&X509],
        sigalgs: Option<&str>,
    ) -> SslAcceptor {
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        b.set_certificate(leaf).unwrap();
        for c in extra {
            b.add_extra_chain_cert((*c).clone()).unwrap();
        }
        b.set_private_key(key).unwrap();
        if let Some(sigalgs) = sigalgs {
            b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            b.set_sigalgs_list(sigalgs).unwrap();
        }
        b.build()
    }

    pub async fn ok(acceptor: SslAcceptor, trust: &[&X509], name: &str) -> bool {
        let (client, srv) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = tokio_boring::accept(&acceptor, srv).await;
        });
        let pem: String = trust
            .iter()
            .map(|c| String::from_utf8(c.to_pem().unwrap()).unwrap())
            .collect();
        let connector = Connector::new(
            Trust::Pem(pem),
            name,
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .unwrap();
        connector.connect(client).await.is_ok()
    }
}

/// `certificate` 给的是中间 CA：链到它就够了；同名、不同密钥的另一个 CA 不行。
#[tokio::test]
async fn intermediate_as_anchor() {
    use boring::hash::MessageDigest;
    let (root_key, inter_key, leaf_key) = (chain::key(), chain::key(), chain::key());
    let root = chain::cert("root", &root_key, None, true, None, MessageDigest::sha256());
    let inter = chain::cert(
        "inter",
        &inter_key,
        Some((&root, &root_key)),
        true,
        None,
        MessageDigest::sha256(),
    );
    let leaf = chain::cert(
        "leaf",
        &leaf_key,
        Some((&inter, &inter_key)),
        false,
        Some("a.test"),
        MessageDigest::sha256(),
    );
    let server = || chain::server(&leaf, &leaf_key, &[&inter], None);
    assert!(
        chain::ok(server(), &[&inter], "a.test").await,
        "只信任中间 CA"
    );
    assert!(chain::ok(server(), &[&root], "a.test").await, "信任根");
    let fake_key = chain::key();
    let fake = chain::cert(
        "inter",
        &fake_key,
        None,
        true,
        None,
        MessageDigest::sha256(),
    );
    assert!(
        !chain::ok(server(), &[&fake], "a.test").await,
        "同名不同密钥的 CA"
    );
}

/// SHA-1 签的证书（非信任锚）不认；根证书自己用 SHA-1 自签没关系。握手签名只给 SHA-1 也不认。
#[tokio::test]
async fn sha1_rejected() {
    use boring::hash::MessageDigest;
    let (root_key, leaf_key) = (chain::key(), chain::key());
    let root = chain::cert("root", &root_key, None, true, None, MessageDigest::sha1());
    let good = chain::cert(
        "leaf",
        &leaf_key,
        Some((&root, &root_key)),
        false,
        Some("a.test"),
        MessageDigest::sha256(),
    );
    let bad = chain::cert(
        "leaf",
        &leaf_key,
        Some((&root, &root_key)),
        false,
        Some("a.test"),
        MessageDigest::sha1(),
    );
    assert!(
        chain::ok(
            chain::server(&good, &leaf_key, &[], None),
            &[&root],
            "a.test"
        )
        .await
    );
    assert!(
        !chain::ok(
            chain::server(&bad, &leaf_key, &[], None),
            &[&root],
            "a.test"
        )
        .await,
        "SHA-1 签的叶子"
    );
    // 握手签名：BoringSSL 默认接受 RSA+SHA1（不接受 ECDSA+SHA1），所以用 RSA 的证书测
    let rsa_key = chain::rsa_key();
    let rsa_leaf = chain::cert(
        "leaf",
        &rsa_key,
        Some((&root, &root_key)),
        false,
        Some("a.test"),
        MessageDigest::sha256(),
    );
    assert!(
        chain::ok(
            chain::server(&rsa_leaf, &rsa_key, &[], Some("RSA+SHA256")),
            &[&root],
            "a.test"
        )
        .await,
        "RSA+SHA256 可以"
    );
    assert!(
        !chain::ok(
            chain::server(&rsa_leaf, &rsa_key, &[], Some("RSA+SHA1")),
            &[&root],
            "a.test"
        )
        .await,
        "TLS 1.2 握手签名只有 SHA-1"
    );
}

/// 1024 位 RSA 的叶子证书不认（2048 位的可以），哪怕 CA 是可信的。
#[tokio::test]
async fn weak_rsa_rejected() {
    use boring::hash::MessageDigest;
    let root_key = chain::key();
    let root = chain::cert("root", &root_key, None, true, None, MessageDigest::sha256());
    for (bits, ok) in [(1024, false), (2048, true)] {
        let key = boring::pkey::PKey::from_rsa(boring::rsa::Rsa::generate(bits).unwrap()).unwrap();
        let leaf = chain::cert(
            "leaf",
            &key,
            Some((&root, &root_key)),
            false,
            Some("a.test"),
            MessageDigest::sha256(),
        );
        assert_eq!(
            chain::ok(chain::server(&leaf, &key, &[], None), &[&root], "a.test").await,
            ok,
            "{bits} 位"
        );
    }
}

/// `certificate` 里放别人签的服务器证书（不是 CA、不是自签）：加载时报错。自签的可以。
#[test]
fn certificate_must_be_ca_or_self_signed() {
    use boring::hash::MessageDigest;
    let pem = |c: &X509| String::from_utf8(c.to_pem().unwrap()).unwrap();
    let (root_key, leaf_key) = (chain::key(), chain::key());
    let root = chain::cert("root", &root_key, None, true, None, MessageDigest::sha256());
    let leaf = chain::cert(
        "leaf",
        &leaf_key,
        Some((&root, &root_key)),
        false,
        Some("a.test"),
        MessageDigest::sha256(),
    );
    let own = chain::cert(
        "own",
        &leaf_key,
        None,
        false,
        Some("a.test"),
        MessageDigest::sha256(),
    );
    assert!(
        Connector::new(
            Trust::Pem(pem(&root)),
            "a.test",
            &[],
            Require::Any,
            Fingerprint::Default
        )
        .is_ok()
    );
    assert!(
        Connector::new(
            Trust::Pem(pem(&own)),
            "a.test",
            &[],
            Require::Any,
            Fingerprint::Default
        )
        .is_ok(),
        "自签的叶子"
    );
    let e = Connector::new(
        Trust::Pem(pem(&leaf)),
        "a.test",
        &[],
        Require::Any,
        Fingerprint::Default,
    )
    .err()
    .unwrap();
    assert!(format!("{e:#}").contains("CA"), "{e:#}");
}

/// 自签的叶子证书（自签节点的常见写法）放进 certificate 就能连，但只认这一张：
/// 名字不对不行；用它的密钥签出来的另一张叶子不行（它不是 CA）。
#[tokio::test]
async fn self_signed_leaf() {
    use boring::hash::MessageDigest;
    let key = chain::key();
    let own = chain::cert(
        "own",
        &key,
        None,
        false,
        Some("a.test"),
        MessageDigest::sha256(),
    );
    assert!(chain::ok(chain::server(&own, &key, &[], None), &[&own], "a.test").await);
    assert!(
        !chain::ok(chain::server(&own, &key, &[], None), &[&own], "b.test").await,
        "名字不对"
    );
    // 带 keyUsage=digitalSignature（没有 keyCertSign）的自签叶子：BoringSSL 认不出它是自签的，照样要能连
    let ku_key = chain::key();
    let ku = {
        let mut name = boring::x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(boring::nid::Nid::COMMONNAME, "ku")
            .unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        let serial = boring::bn::BigNum::from_u32(7).unwrap();
        b.set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&ku_key).unwrap();
        b.set_not_before(&boring::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&boring::asn1::Asn1Time::days_from_now(2).unwrap())
            .unwrap();
        let ext = boring::x509::extension::KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .unwrap();
        b.append_extension(&ext).unwrap();
        let san = boring::x509::extension::SubjectAlternativeName::new()
            .dns("a.test")
            .build(&b.x509v3_context(None, None))
            .unwrap();
        b.append_extension(&san).unwrap();
        b.sign(&ku_key, boring::hash::MessageDigest::sha256())
            .unwrap();
        b.build()
    };
    assert!(
        chain::ok(chain::server(&ku, &ku_key, &[], None), &[&ku], "a.test").await,
        "带 keyUsage 的自签叶子"
    );
    let other_key = chain::key();
    let signed = chain::cert(
        "other",
        &other_key,
        Some((&own, &key)),
        false,
        Some("a.test"),
        MessageDigest::sha256(),
    );
    assert!(
        !chain::ok(
            chain::server(&signed, &other_key, &[&own], None),
            &[&own],
            "a.test"
        )
        .await,
        "自签叶子签出来的证书"
    );
}

/// Ed25519 的服务器证书能用（BoringSSL 默认的握手签名列表里没有它）。
#[tokio::test]
async fn ed25519_certificate() {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut leaf = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
    leaf.distinguished_name
        .push(rcgen::DnType::CommonName, "leaf");
    let leaf = leaf.signed_by(&key, &ca).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
    )
    .unwrap();
    assert!(handshake_ok(&ca.pem(), server, "a.test").await);
}

#[test]
fn names() {
    assert!(matches!(Name::parse("1.2.3.4").unwrap(), Name::Ip(_)));
    assert!(matches!(Name::parse("::1").unwrap(), Name::Ip(_)));
    assert!(
        matches!(Name::parse("A.Example.com").unwrap(), Name::Domain(d) if d == "a.example.com")
    );
    // 末尾的点可以写（第一版能用），SNI 里去掉
    assert!(
        matches!(Name::parse("proxy.example.").unwrap(), Name::Domain(d) if d == "proxy.example")
    );
    let long = "a".repeat(64);
    for bad in ["", "a..b", "a b", "[::1]", "-edge.example", long.as_str()] {
        assert!(Name::parse(bad).is_err(), "{bad}");
    }
}
