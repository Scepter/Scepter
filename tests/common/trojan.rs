//! 测试用的 trojan 服务端：TLS（rcgen 现签的证书）+ 可选的 WebSocket（tungstenite，和内核的实现无关）+ trojan。
//! trojan 字节在这里独立解析，不用内核的编码，免得两边错到一起还能通过。

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

pub const PASSWORD: &str = "test-password";

/// 证书签给这些名字。
pub const CERT_NAMES: [&str; 2] = ["trojan.test", "127.0.0.1"];

/// 一条连接的请求是什么样的。
#[derive(Clone, Debug, Default)]
pub struct Seen {
    pub sni: Option<String>,
    pub alpn: Option<Vec<u8>>,
    /// ws 的路径和请求头（名字小写）。
    pub path: Option<String>,
    pub headers: Vec<(String, String)>,
    pub cmd: u8,
    /// 请求头里的目标，socks5 地址格式的原始字节。
    pub target: Vec<u8>,
    /// ws 的 Upgrade 请求里带的 early data 有多少字节。
    pub early: usize,
    /// 这条连接接受了 ECH（只有 [`start_ech`] 的服务端会填）。
    pub ech: bool,
}

pub struct TrojanServer {
    pub addr: SocketAddr,
    /// 信任它的 CA（PEM）。
    pub ca: String,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    /// UDP 帧发往的地址，按收到的顺序（所有连接）。
    pub frames: Arc<Mutex<Vec<SocketAddr>>>,
    /// 接受过几条 TCP 连接。
    pub accepts: Arc<std::sync::atomic::AtomicUsize>,
    /// ECH 服务端（[`start_ech`]）给客户端用的 ECHConfigList（base64）。
    pub ech_config: String,
    /// 每条结束了的 TLS 连接：（接受了 ECH 吗，从 TLS 里读到了多少应用数据）。
    pub conns: Arc<Mutex<Vec<(bool, usize)>>>,
}

/// 服务器先说话：CONNECT 的目标端口是它时，不连目标，直接发这句话然后 echo。
pub const BANNER_PORT: u16 = 1;
pub const BANNER: &[u8] = b"SSH-2.0-test\r\n";

pub async fn start(ws: bool) -> TrojanServer {
    start_with(ws, true).await
}

/// 不套 TLS 的 trojan 服务端（明文 trojan，或者明文 ws 上的 trojan）。
pub async fn start_plain(ws: bool) -> TrojanServer {
    start_with(ws, false).await
}

/// 测试用的 TLS 服务端设置：rcgen 现签的证书（名字见 [`CERT_NAMES`]），ALPN 支持 http/1.1 和 h2。
/// 返回接受器和信任它的 CA（PEM）。
pub fn tls_acceptor() -> (tokio_rustls::TlsAcceptor, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    // CA 和叶子证书的名字要不同：一样的话，OpenSSL 系（BoringSSL）会把叶子证书当成自签的
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "scepter test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf_params =
        rcgen::CertificateParams::new(CERT_NAMES.map(String::from).to_vec()).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, CERT_NAMES[0]);
    let leaf = leaf_params.signed_by(&leaf_key, &ca).unwrap();

    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(leaf.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec(), b"h2".to_vec()];
    (tokio_rustls::TlsAcceptor::from(Arc::new(config)), ca.pem())
}

async fn start_with(ws: bool, tls: bool) -> TrojanServer {
    let (acceptor, ca) = tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    let frames = Arc::new(Mutex::new(Vec::new()));
    let frames_record = frames.clone();
    let accepts: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
    let counted = accepts.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            counted.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let acceptor = acceptor.clone();
            let record = record.clone();
            let frames = frames_record.clone();
            tokio::spawn(async move {
                if !tls {
                    let seen = Seen::default();
                    if ws {
                        let (stream, info) = ws_accept(tcp).await;
                        let seen = Seen {
                            path: Some(info.0),
                            headers: info.1,
                            early: info.2,
                            ..seen
                        };
                        serve(stream, seen, record, frames).await;
                    } else {
                        serve(tcp, seen, record, frames).await;
                    }
                    return;
                }
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let (_, conn) = tls.get_ref();
                let mut seen = Seen {
                    sni: conn.server_name().map(String::from),
                    alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
                    ..Default::default()
                };
                if ws {
                    let (stream, info) = ws_accept(tls).await;
                    seen.path = Some(info.0);
                    seen.headers = info.1;
                    seen.early = info.2;
                    serve(stream, seen, record, frames).await;
                } else {
                    serve(tls, seen, record, frames).await;
                }
            });
        }
    });
    TrojanServer {
        addr,
        ca,
        seen,
        frames,
        accepts,
        ech_config: String::new(),
        conns: Arc::default(),
    }
}

/// ECH 的外层名字（public_name）。内层是 [`CERT_NAMES`] 的第一个。
pub const ECH_PUBLIC_NAME: &str = "public.test";

/// 支持 ECH 的服务端（BoringSSL）。`stale` 时给客户端的是一把服务器不认的旧密钥：
/// 服务器拒绝，回给客户端它现在的配置，客户端要重拨一次（docs/design/tls.md 3.3）。
pub async fn start_ech(stale: bool) -> TrojanServer {
    start_ech_with(stale, false).await
}

/// 同 [`start_ech`]。`rotate`：有两套密钥，连接轮流用——客户端拿第一套给的新配置重拨时，
/// 碰上的是第二套，又被拒绝。
pub async fn start_ech_with(stale: bool, rotate: bool) -> TrojanServer {
    use base64::Engine;
    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslEchKeys, SslMethod};
    use boring::x509::X509;

    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "scepter test CA");
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut names = CERT_NAMES.map(String::from).to_vec();
    names.push(ECH_PUBLIC_NAME.into());
    let mut leaf_params = rcgen::CertificateParams::new(names).unwrap();
    leaf_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, CERT_NAMES[0]);
    let leaf = leaf_params.signed_by(&leaf_key, &ca).unwrap();

    let current = ech_key(1);
    let old = ech_key(2);
    let other = ech_key(3);
    let acceptor_with = |key: &(Vec<u8>, Vec<u8>)| {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder
            .set_certificate(&X509::from_pem(leaf.pem().as_bytes()).unwrap())
            .unwrap();
        builder
            .set_private_key(
                &PKey::private_key_from_pem(leaf_key.serialize_pem().as_bytes()).unwrap(),
            )
            .unwrap();
        let mut keys = SslEchKeys::builder().unwrap();
        keys.add_key(
            true,
            &key.0,
            boring::hpke::HpkeKey::dhkem_p256_sha256(&key.1).unwrap(),
        )
        .unwrap();
        builder.set_ech_keys(&keys.build()).unwrap();
        builder.build()
    };
    let acceptors = if rotate {
        vec![acceptor_with(&current), acceptor_with(&other)]
    } else {
        vec![acceptor_with(&current)]
    };
    let given = if stale { &old.0 } else { &current.0 };
    let mut list = (given.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(given);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let frames = Arc::new(Mutex::new(Vec::new()));
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let conns = Arc::new(Mutex::new(Vec::new()));
    let (record, frames_record, count, conns_record) =
        (seen.clone(), frames.clone(), accepts.clone(), conns.clone());
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let n = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let acceptor = acceptors[n % acceptors.len()].clone();
            let (record, frames, conns) =
                (record.clone(), frames_record.clone(), conns_record.clone());
            tokio::spawn(async move {
                let Ok(tls) = tokio_boring::accept(&acceptor, tcp).await else {
                    conns.lock().unwrap().push((false, 0));
                    return;
                };
                // 没接受 ECH 的连接（客户端拿着旧密钥那次）不该发来任何 trojan 字节；
                // 服务端照常往下读，读到了就会记进 seen，测试据此检查
                let seen = Seen {
                    sni: tls
                        .ssl()
                        .servername(boring::ssl::NameType::HOST_NAME)
                        .map(String::from),
                    alpn: tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec),
                    ech: tls.ssl().ech_accepted(),
                    ..Default::default()
                };
                let ech = seen.ech;
                let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let counted = Counted {
                    inner: tls,
                    read: read.clone(),
                };
                serve(counted, seen, record, frames).await;
                conns
                    .lock()
                    .unwrap()
                    .push((ech, read.load(std::sync::atomic::Ordering::SeqCst)));
            });
        }
    });
    TrojanServer {
        addr,
        ca: ca.pem(),
        seen,
        frames,
        accepts,
        ech_config: base64::engine::general_purpose::STANDARD.encode(list),
        conns,
    }
}

/// 记下从里面读到了多少字节。
struct Counted<S> {
    inner: S,
    read: Arc<std::sync::atomic::AtomicUsize>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len() - before;
        self.read.fetch_add(n, std::sync::atomic::Ordering::SeqCst);
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 一个 ECH 密钥：（单个 ECHConfig，HPKE 私钥）。
fn ech_key(id: u8) -> (Vec<u8>, Vec<u8>) {
    use boring_sys as ffi;
    let name = std::ffi::CString::new(ECH_PUBLIC_NAME).unwrap();
    // SAFETY: BoringSSL 的公开接口，按文档用；分配的内存都释放了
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
        (config, private)
    }
}

/// ws 握手，然后把消息接到一条本地管道上，当成字节流用。
#[allow(clippy::result_large_err)] // tungstenite 的回调签名
#[allow(clippy::type_complexity)]
pub async fn ws_accept<S>(
    stream: S,
) -> (
    tokio::io::DuplexStream,
    (String, Vec<(String, String)>, usize),
)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let info = Arc::new(Mutex::new((String::new(), Vec::new())));
    let save = info.clone();
    // early data（常见约定）：Sec-WebSocket-Protocol 里是 base64url 的数据，原样回显这个头
    let early = Arc::new(Mutex::new(Vec::new()));
    let early_save = early.clone();
    let ws =
        tokio_tungstenite::accept_hdr_async(stream, move |req: &Request, mut resp: Response| {
            let mut info = save.lock().unwrap();
            info.0 = req.uri().to_string();
            info.1 = req
                .headers()
                .iter()
                .map(|(n, v)| (n.as_str().to_string(), v.to_str().unwrap().to_string()))
                .collect();
            if let Some(value) = req.headers().get("sec-websocket-protocol") {
                use base64::Engine;
                *early_save.lock().unwrap() = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(value.as_bytes())
                    .unwrap();
                resp.headers_mut()
                    .insert("sec-websocket-protocol", value.clone());
            }
            Ok(resp)
        })
        .await
        .unwrap();
    let early = std::mem::take(&mut *early.lock().unwrap());
    let early_len = early.len();
    let (mine, theirs) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let (mut sink, mut source) = ws.split();
        let (mut read, mut write) = tokio::io::split(theirs);
        let up = async {
            // early data 先交出去，就像它是第一段数据
            if !early.is_empty() && write.write_all(&early).await.is_err() {
                return;
            }
            while let Some(Ok(msg)) = source.next().await {
                match msg {
                    Message::Binary(data) => {
                        if write.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            let _ = write.shutdown().await;
        };
        let down = async {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match read.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if sink.send(Message::binary(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = sink.close().await;
        };
        tokio::join!(up, down);
    });
    let (path, headers) = info.lock().unwrap().clone();
    (mine, (path, headers, early_len))
}

fn expected_key() -> Vec<u8> {
    Sha224::digest(PASSWORD.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
        .into_bytes()
}

/// 读一个 socks5 格式的地址，返回原始字节和解析出的 IP 地址（域名一律当成 127.0.0.1）。
async fn read_addr<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<(Vec<u8>, SocketAddr)> {
    let atyp = r.read_u8().await?;
    let mut raw = vec![atyp];
    let ip: std::net::IpAddr = match atyp {
        1 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
            b.into()
        }
        4 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            raw.extend_from_slice(&b);
            b.into()
        }
        3 => {
            let len = r.read_u8().await?;
            let mut b = vec![0u8; len.into()];
            r.read_exact(&mut b).await?;
            raw.push(len);
            raw.extend_from_slice(&b);
            [127, 0, 0, 1].into()
        }
        _ => return Err(std::io::ErrorKind::InvalidData.into()),
    };
    let port = r.read_u16().await?;
    raw.extend_from_slice(&port.to_be_bytes());
    Ok((raw, SocketAddr::new(ip, port)))
}

async fn serve<S>(
    mut stream: S,
    mut seen: Seen,
    record: Arc<Mutex<Vec<Seen>>>,
    frames: Arc<Mutex<Vec<SocketAddr>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut key = [0u8; 56];
    if stream.read_exact(&mut key).await.is_err() || key[..] != expected_key()[..] {
        // 密码不对：像回落的网站一样回一句话然后关掉
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return;
    }
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await.unwrap();
    assert_eq!(&crlf, b"\r\n");
    seen.cmd = stream.read_u8().await.unwrap();
    let (raw, target) = read_addr(&mut stream).await.unwrap();
    seen.target = raw;
    stream.read_exact(&mut crlf).await.unwrap();
    assert_eq!(&crlf, b"\r\n");
    let cmd = seen.cmd;
    record.lock().unwrap().push(seen);
    match cmd {
        1 if target.port() == BANNER_PORT => {
            stream.write_all(BANNER).await.unwrap();
            stream.flush().await.unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                }
            }
        }
        1 => {
            let Ok(mut remote) = TcpStream::connect(target).await else {
                return;
            };
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut remote).await;
        }
        3 => udp(stream, frames).await,
        _ => panic!("未知的 trojan 命令 {cmd}"),
    }
}

/// UDP ASSOCIATE：每个帧发往帧里的地址，任何地址发来的包都写回去。
async fn udp<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    frames: Arc<Mutex<Vec<SocketAddr>>>,
) {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (mut read, mut write) = tokio::io::split(stream);
    let recv = socket.clone();
    let down = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, from)) = recv.recv_from(&mut buf).await else {
                break;
            };
            let SocketAddr::V4(v4) = from else { continue };
            let mut frame = vec![1];
            frame.extend_from_slice(&v4.ip().octets());
            frame.extend_from_slice(&v4.port().to_be_bytes());
            frame.extend_from_slice(&(n as u16).to_be_bytes());
            frame.extend_from_slice(b"\r\n");
            frame.extend_from_slice(&buf[..n]);
            if write.write_all(&frame).await.is_err() || write.flush().await.is_err() {
                break;
            }
        }
    });
    loop {
        let Ok((_, to)) = read_addr(&mut read).await else {
            break;
        };
        frames.lock().unwrap().push(to);
        let Ok(len) = read.read_u16().await else {
            break;
        };
        let mut crlf = [0u8; 2];
        if read.read_exact(&mut crlf).await.is_err() {
            break;
        }
        assert_eq!(&crlf, b"\r\n");
        let mut data = vec![0u8; len.into()];
        if read.read_exact(&mut data).await.is_err() {
            break;
        }
        let _ = socket.send_to(&data, to).await;
    }
    down.abort();
}

/// grpc 服务端（h2 的服务端，消息在这里独立编解码）怎么表现。
#[derive(Clone, Copy, Default)]
pub struct Grpc {
    pub tls: bool,
    /// SETTINGS_MAX_CONCURRENT_STREAMS。
    pub max_streams: Option<u32>,
    /// 每条连接接受了这么多个流以后发 GOAWAY（已有的流照常）。
    pub goaway_after: Option<usize>,
}

pub const GRPC_PATH: &str = "/GunService/Tun";

/// 起一个 trojan + grpc 服务端。路径不对的回 404。
pub async fn start_grpc(options: Grpc) -> TrojanServer {
    let (acceptor, ca) = tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = TrojanServer {
        addr,
        ca,
        seen: Arc::default(),
        frames: Arc::default(),
        accepts: Arc::default(),
        ech_config: String::new(),
        conns: Arc::default(),
    };
    let (seen, frames, accepts) = (
        server.seen.clone(),
        server.frames.clone(),
        server.accepts.clone(),
    );
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            accepts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let (acceptor, seen, frames) = (acceptor.clone(), seen.clone(), frames.clone());
            tokio::spawn(async move {
                if !options.tls {
                    grpc_conn(tcp, Seen::default(), options, seen, frames).await;
                    return;
                }
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let conn = tls.get_ref().1;
                let info = Seen {
                    sni: conn.server_name().map(String::from),
                    alpn: conn.alpn_protocol().map(<[u8]>::to_vec),
                    ..Default::default()
                };
                grpc_conn(tls, info, options, seen, frames).await;
            });
        }
    });
    server
}

async fn grpc_conn<S>(
    stream: S,
    info: Seen,
    options: Grpc,
    record: Arc<Mutex<Vec<Seen>>>,
    frames: Arc<Mutex<Vec<SocketAddr>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    if let Some(max) = options.max_streams {
        builder.max_concurrent_streams(max);
    }
    let Ok(mut conn) = builder.handshake::<_, bytes::Bytes>(stream).await else {
        return;
    };
    let mut count = 0;
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        count += 1;
        if options.goaway_after == Some(count) {
            conn.graceful_shutdown();
        }
        let ok = request.method() == "POST"
            && request.uri().path() == GRPC_PATH
            && request.headers()["content-type"] == "application/grpc"
            && request.headers()["te"] == "trailers";
        if !ok {
            let response = http::Response::builder().status(404).body(()).unwrap();
            let _ = respond.send_response(response, true);
            continue;
        }
        let mut info = info.clone();
        info.path = Some(request.uri().path().to_owned());
        info.headers = request
            .headers()
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_str().unwrap().to_owned()))
            .chain([(
                "host".to_owned(),
                request.uri().authority().unwrap().to_string(),
            )])
            .collect();
        let (record, frames) = (record.clone(), frames.clone());
        let (mine, theirs) = tokio::io::duplex(256 * 1024);
        tokio::spawn(serve(mine, info, record, frames));
        tokio::spawn(grpc_bridge(request.into_body(), respond, theirs));
    }
}

/// 一个 `Tun` 流和一条管道互相转发。应答头等到有数据要发时才发（很多服务端是这样）。
async fn grpc_bridge(
    mut body: h2::RecvStream,
    mut respond: h2::server::SendResponse<bytes::Bytes>,
    pipe: tokio::io::DuplexStream,
) {
    let (mut read, mut write) = tokio::io::split(pipe);
    let up = async {
        let mut buf = Vec::new();
        while let Some(Ok(data)) = body.data().await {
            let _ = body.flow_control().release_capacity(data.len());
            buf.extend_from_slice(&data);
            while buf.len() >= 5 {
                assert_eq!(buf[0], 0, "没有压缩");
                let len = u32::from_be_bytes(buf[1..5].try_into().unwrap()) as usize;
                if buf.len() < 5 + len {
                    break;
                }
                let message: Vec<u8> = buf.drain(..5 + len).skip(5).collect();
                assert_eq!(message[0], 0x0a, "字段 1，长度分隔");
                let (mut size, mut at) = (0usize, 1);
                loop {
                    size |= usize::from(message[at] & 0x7f) << (7 * (at - 1));
                    at += 1;
                    if message[at - 1] & 0x80 == 0 {
                        break;
                    }
                }
                assert_eq!(message.len() - at, size);
                if write.write_all(&message[at..]).await.is_err() {
                    return;
                }
            }
        }
        let _ = write.shutdown().await;
    };
    let down = async {
        let mut data = vec![0u8; 40_000];
        let mut send = None;
        loop {
            let n = read.read(&mut data).await.unwrap_or(0);
            if send.is_none() {
                let response = http::Response::builder()
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                match respond.send_response(response, false) {
                    Ok(s) => send = Some(s),
                    Err(_) => return,
                }
            }
            let send = send.as_mut().unwrap();
            if n == 0 {
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", "0".parse().unwrap());
                let _ = send.send_trailers(trailers);
                return;
            }
            let mut varint = Vec::new();
            let mut rest = n;
            while rest > 0x7f {
                varint.push(rest as u8 | 0x80);
                rest >>= 7;
            }
            varint.push(rest as u8);
            let mut message = vec![0];
            message.extend_from_slice(&((1 + varint.len() + n) as u32).to_be_bytes());
            message.push(0x0a);
            message.extend_from_slice(&varint);
            message.extend_from_slice(&data[..n]);
            // 等有窗口了再发，不无限攒
            let mut message = bytes::Bytes::from(message);
            while !message.is_empty() {
                send.reserve_capacity(message.len());
                let Some(Ok(n)) = std::future::poll_fn(|cx| send.poll_capacity(cx)).await else {
                    return;
                };
                let part = message.split_to(n.min(message.len()));
                if send.send_data(part, false).is_err() {
                    return;
                }
            }
        }
    };
    tokio::join!(up, down);
}
