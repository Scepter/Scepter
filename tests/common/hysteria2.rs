//! 测试用的 hysteria2 服务端：quinn + rustls（和内核的 BoringSSL 后端是两套实现），rcgen 现签的证书。
//! HTTP/3 认证、TCP 请求、UDP 消息都在这里独立解析和编码，不用内核的代码，免得两边错到一起还能通过。
//!
//! 混淆和端口跳跃用前面的 [`Relay`]：解开混淆、把几个端口都转给同一个服务端（像服务器上的 DNAT）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::{TcpStream, UdpSocket};

pub const PASSWORD: &str = "hy2-password";
pub const CERT_NAME: &str = "hy2.test";

/// 服务端的行为。
#[derive(Clone)]
pub struct Options {
    pub password: String,
    /// 回答里的 Hysteria-UDP。
    pub udp: bool,
    /// 回答里的 Hysteria-CC-RX（`auto` 或数字）。
    pub rx: String,
    /// 收到第几个 TCP 请求（从 1 数，记下目标以后）时关掉整条连接，不连目标也不回答。
    pub close_on_request: Option<usize>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            password: PASSWORD.into(),
            udp: true,
            rx: "0".into(),
            close_on_request: None,
        }
    }
}

pub struct Hy2Server {
    pub addr: SocketAddr,
    /// 信任它的证书（自签，PEM）和它的 DER（算指纹用），以及证书里的公钥（SubjectPublicKeyInfo 的 DER）。
    pub cert_pem: String,
    pub cert_der: Vec<u8>,
    pub spki_der: Vec<u8>,
    /// 握手没完成就被对方关掉的连接：对方给的 QUIC 错误码（`CRYPTO_ERROR` 是 0x100 + TLS alert）。
    pub handshake_closes: Arc<Mutex<Vec<u64>>>,
    /// 认证请求：（密码，Hysteria-CC-RX）。
    pub auths: Arc<Mutex<Vec<(String, String)>>>,
    /// 接受过几条 QUIC 连接、其中几条已经关了。
    pub connections: Arc<AtomicUsize>,
    pub closed: Arc<AtomicUsize>,
    /// TCP 请求里的目标，按收到的顺序。
    pub targets: Arc<Mutex<Vec<String>>>,
    /// 收到的 UDP 消息：（会话 ID，目标，分片数）。
    pub datagrams: Arc<Mutex<Vec<(u32, String, u8)>>>,
}

pub async fn start(options: Options) -> Hy2Server {
    use rcgen::PublicKeyData;
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![CERT_NAME.to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    tls.max_early_data_size = 0;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let server = Hy2Server {
        addr: endpoint.local_addr().unwrap(),
        cert_pem: cert.pem(),
        cert_der: cert.der().to_vec(),
        spki_der: key.subject_public_key_info(),
        handshake_closes: Arc::default(),
        auths: Arc::default(),
        connections: Arc::default(),
        closed: Arc::default(),
        targets: Arc::default(),
        datagrams: Arc::default(),
    };
    let state = State {
        options,
        auths: server.auths.clone(),
        targets: server.targets.clone(),
        datagrams: server.datagrams.clone(),
    };
    let connections = server.connections.clone();
    let closed = server.closed.clone();
    let handshake_closes = server.handshake_closes.clone();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            connections.fetch_add(1, Ordering::Relaxed);
            let state = state.clone();
            let closed = closed.clone();
            let handshake_closes = handshake_closes.clone();
            tokio::spawn(async move {
                let conn = match incoming.await {
                    Ok(conn) => Ok(conn),
                    Err(quinn::ConnectionError::ConnectionClosed(close)) => {
                        handshake_closes
                            .lock()
                            .unwrap()
                            .push(u64::from(close.error_code));
                        Err(())
                    }
                    Err(_) => Err(()),
                };
                if let Ok(conn) = conn {
                    let watch = conn.clone();
                    tokio::spawn(async move {
                        watch.closed().await;
                        closed.fetch_add(1, Ordering::Relaxed);
                    });
                    state.serve(conn).await;
                }
            });
        }
    });
    server
}

#[derive(Clone)]
struct State {
    options: Options,
    auths: Arc<Mutex<Vec<(String, String)>>>,
    targets: Arc<Mutex<Vec<String>>>,
    datagrams: Arc<Mutex<Vec<(u32, String, u8)>>>,
}

impl State {
    async fn serve(self, conn: quinn::Connection) {
        // 控制流：发 SETTINGS（空的），这条连接服务期间一直开着
        let mut control = conn.open_uni().await.ok();
        if let Some(control) = &mut control {
            let _ = control.write_all(&[0x00, 0x04, 0x00]).await;
        }
        // 客户端的单向流（控制流）读了丢掉
        let c = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut s) = c.accept_uni().await {
                tokio::spawn(
                    async move { while let Ok(Some(_)) = s.read_chunk(4096, true).await {} },
                );
            }
        });
        // 第一个双向流是认证
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            return;
        };
        let request = recv.read_to_end(1 << 16).await.unwrap();
        let fields = parse_headers_frame(&request);
        let get = |n: &str| {
            fields
                .iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        assert_eq!(get(":method"), "POST");
        assert_eq!(get(":authority"), "hysteria");
        assert_eq!(get(":path"), "/auth");
        assert!(get("hysteria-padding").len() >= 256);
        let auth = get("hysteria-auth");
        self.auths
            .lock()
            .unwrap()
            .push((auth.clone(), get("hysteria-cc-rx")));
        if auth != self.options.password {
            // 认证失败：装成普通网站
            let block = response_block(&[(":status", "404")]);
            let _ = send.write_all(&frame(0x01, &block)).await;
            let _ = send.finish();
            let _ = conn.closed().await;
            return;
        }
        let udp = if self.options.udp { "true" } else { "false" };
        let block = response_block(&[
            (":status", "233"),
            ("hysteria-udp", udp),
            ("hysteria-cc-rx", &self.options.rx),
            ("hysteria-padding", "xyz"),
        ]);
        send.write_all(&frame(0x01, &block)).await.unwrap();
        let _ = send.finish();

        if self.options.udp {
            tokio::spawn(self.clone().relay_udp(conn.clone()));
        }
        while let Ok((send, recv)) = conn.accept_bi().await {
            tokio::spawn(self.clone().relay_tcp(send, recv, conn.clone()));
        }
    }

    async fn relay_tcp(
        self,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        conn: quinn::Connection,
    ) {
        let kind = read_varint(&mut recv).await;
        assert_eq!(kind, 0x401);
        let len = read_varint(&mut recv).await;
        let mut addr = vec![0; len as usize];
        recv.read_exact(&mut addr).await.unwrap();
        let addr = String::from_utf8(addr).unwrap();
        let pad = read_varint(&mut recv).await;
        let mut padding = vec![0; pad as usize];
        recv.read_exact(&mut padding).await.unwrap();
        let count = {
            let mut targets = self.targets.lock().unwrap();
            targets.push(addr.clone());
            targets.len()
        };
        if self.options.close_on_request == Some(count) {
            conn.close(quinn::VarInt::from_u32(0x100), b"");
            return;
        }
        let target = match TcpStream::connect(&addr).await {
            Ok(t) => t,
            Err(e) => {
                let msg = e.to_string();
                let mut resp = vec![1];
                put_varint(&mut resp, msg.len() as u64);
                resp.extend_from_slice(msg.as_bytes());
                put_varint(&mut resp, 0);
                let _ = send.write_all(&resp).await;
                let _ = send.finish();
                return;
            }
        };
        // 成功的回答和 padding，后面紧跟目标的数据
        let mut resp = vec![0, 0];
        put_varint(&mut resp, 5);
        resp.extend_from_slice(b"ppppp");
        send.write_all(&resp).await.unwrap();
        // 和协议的参考实现的服务端一样：任一方向结束就关掉两个方向（客户端发了 FIN，没发完的回复就丢了）
        let (mut tr, mut tw) = target.into_split();
        let up = tokio::io::copy(&mut recv, &mut tw);
        let down = tokio::io::copy(&mut tr, &mut send);
        tokio::select! {
            _ = up => {}
            _ = down => {}
        }
        let _ = send.finish();
    }

    async fn relay_udp(self, conn: quinn::Connection) {
        let sockets: Arc<Mutex<HashMap<u32, Arc<UdpSocket>>>> = Arc::default();
        let mut parts: HashMap<(u32, u16), Vec<Option<Vec<u8>>>> = HashMap::new();
        while let Ok(datagram) = conn.read_datagram().await {
            let session = u32::from_be_bytes(datagram[..4].try_into().unwrap());
            let packet = u16::from_be_bytes(datagram[4..6].try_into().unwrap());
            let (frag, frags) = (datagram[6], datagram[7]);
            let (len, n) = get_varint(&datagram[8..]);
            let start = 8 + n;
            let addr = String::from_utf8(datagram[start..start + len as usize].to_vec()).unwrap();
            let data = &datagram[start + len as usize..];
            self.datagrams
                .lock()
                .unwrap()
                .push((session, addr.clone(), frags));
            let data = if frags == 1 {
                data.to_vec()
            } else {
                let slots = parts
                    .entry((session, packet))
                    .or_insert_with(|| vec![None; frags as usize]);
                slots[frag as usize] = Some(data.to_vec());
                if slots.iter().any(Option::is_none) {
                    continue;
                }
                parts
                    .remove(&(session, packet))
                    .unwrap()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .collect()
            };
            let socket = {
                let sockets = sockets.lock().unwrap();
                sockets.get(&session).cloned()
            };
            let socket = match socket {
                Some(s) => s,
                None => {
                    let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    sockets.lock().unwrap().insert(session, s.clone());
                    tokio::spawn(udp_back(conn.clone(), session, s.clone()));
                    s
                }
            };
            let target: SocketAddr = addr.parse().unwrap();
            let _ = socket.send_to(&data, target).await;
        }
    }
}

/// 一个会话的回包：放不下一个 datagram 就分片。
async fn udp_back(conn: quinn::Connection, session: u32, socket: Arc<UdpSocket>) {
    let mut buf = vec![0u8; 65535];
    let mut packet = 1u16;
    loop {
        let (n, from) = tokio::select! {
            r = socket.recv_from(&mut buf) => match r {
                Ok(r) => r,
                Err(_) => return,
            },
            _ = conn.closed() => return,
        };
        let addr = from.to_string();
        let head = |packet: u16, frag: u8, frags: u8| {
            let mut h = session.to_be_bytes().to_vec();
            h.extend_from_slice(&packet.to_be_bytes());
            h.push(frag);
            h.push(frags);
            put_varint(&mut h, addr.len() as u64);
            h.extend_from_slice(addr.as_bytes());
            h
        };
        let max = conn.max_datagram_size().unwrap();
        let head_len = head(0, 0, 1).len();
        if head_len + n <= max {
            let mut d = head(0, 0, 1);
            d.extend_from_slice(&buf[..n]);
            let _ = conn.send_datagram(Bytes::from(d));
            continue;
        }
        let per = max - head_len;
        let frags = n.div_ceil(per);
        packet = packet.wrapping_add(1).max(1);
        for i in 0..frags {
            let mut d = head(packet, i as u8, frags as u8);
            d.extend_from_slice(&buf[i * per..((i + 1) * per).min(n)]);
            let _ = conn.send_datagram(Bytes::from(d));
        }
    }
}

// ---- 编解码（独立于内核的实现） ----

fn put_varint(buf: &mut Vec<u8>, v: u64) {
    if v < 64 {
        buf.push(v as u8);
    } else if v < 16384 {
        buf.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes());
    } else {
        buf.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes());
    }
}

fn get_varint(buf: &[u8]) -> (u64, usize) {
    let len = 1usize << (buf[0] >> 6);
    let mut v = u64::from(buf[0] & 0x3f);
    for b in &buf[1..len] {
        v = (v << 8) | u64::from(*b);
    }
    (v, len)
}

async fn read_varint(recv: &mut quinn::RecvStream) -> u64 {
    let mut first = [0u8; 1];
    recv.read_exact(&mut first).await.unwrap();
    let len = 1usize << (first[0] >> 6);
    let mut rest = vec![0u8; len - 1];
    recv.read_exact(&mut rest).await.unwrap();
    let mut all = first.to_vec();
    all.extend(rest);
    get_varint(&all).0
}

fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::new();
    put_varint(&mut f, kind);
    put_varint(&mut f, payload.len() as u64);
    f.extend_from_slice(payload);
    f
}

/// QPACK 前缀整数。
fn put_int(buf: &mut Vec<u8>, first: u8, bits: u8, v: usize) {
    let max = (1usize << bits) - 1;
    if v < max {
        buf.push(first | v as u8);
        return;
    }
    buf.push(first | max as u8);
    let mut rest = v - max;
    while rest >= 128 {
        buf.push((rest % 128) as u8 | 0x80);
        rest /= 128;
    }
    buf.push(rest as u8);
}

fn get_int(buf: &[u8], bits: u8) -> (usize, usize) {
    let max = (1usize << bits) - 1;
    let mut v = usize::from(buf[0]) & max;
    if v < max {
        return (v, 1);
    }
    let mut shift = 0;
    let mut i = 1;
    loop {
        v += usize::from(buf[i] & 0x7f) << shift;
        shift += 7;
        i += 1;
        if buf[i - 1] & 0x80 == 0 {
            return (v, i);
        }
    }
}

/// 应答的头部块：`:status` 引用静态表 24 的名字，其余字面量（不压缩）。
fn response_block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut b = vec![0, 0];
    for (name, value) in fields {
        if *name == ":status" {
            put_int(&mut b, 0x50, 4, 24);
        } else {
            put_int(&mut b, 0x20, 3, name.len());
            b.extend_from_slice(name.as_bytes());
        }
        put_int(&mut b, 0, 7, value.len());
        b.extend_from_slice(value.as_bytes());
    }
    b
}

/// 客户端只用这几个静态表条目和不压缩的字面量。
const STATIC: &[(usize, &str, &str)] = &[
    (0, ":authority", ""),
    (1, ":path", "/"),
    (20, ":method", "POST"),
    (23, ":scheme", "https"),
];

fn parse_headers_frame(request: &[u8]) -> Vec<(String, String)> {
    let (kind, n) = get_varint(request);
    assert_eq!(kind, 0x01, "第一个帧是 HEADERS");
    let (len, m) = get_varint(&request[n..]);
    let block = &request[n + m..n + m + len as usize];
    assert_eq!(&block[..2], &[0, 0], "不用动态表");
    let mut at = 2;
    let mut fields = Vec::new();
    let lookup = |i: usize| {
        STATIC
            .iter()
            .find(|e| e.0 == i)
            .expect("用了没准备的静态表条目")
    };
    let string = |buf: &[u8]| {
        assert_eq!(buf[0] & 0x80, 0, "客户端不用 Huffman");
        let (len, n) = get_int(buf, 7);
        (
            String::from_utf8(buf[n..n + len].to_vec()).unwrap(),
            n + len,
        )
    };
    while at < block.len() {
        let b = block[at];
        if b & 0xc0 == 0xc0 {
            let (i, n) = get_int(&block[at..], 6);
            let e = lookup(i);
            fields.push((e.1.to_owned(), e.2.to_owned()));
            at += n;
        } else if b & 0xf0 == 0x50 {
            let (i, n) = get_int(&block[at..], 4);
            let (value, m) = string(&block[at + n..]);
            fields.push((lookup(i).1.to_owned(), value));
            at += n + m;
        } else if b & 0xe8 == 0x20 {
            let (len, n) = get_int(&block[at..], 3);
            let name = String::from_utf8(block[at + n..at + n + len].to_vec()).unwrap();
            let (value, m) = string(&block[at + n + len..]);
            fields.push((name, value));
            at += n + len + m;
        } else {
            panic!("没想到的 QPACK 字段 {b:#x}");
        }
    }
    fields
}

// ---- 混淆、端口跳跃的中转 ----

/// 前置中转：在几个端口上收客户端的包（可以混淆），转给服务端；服务端的回包原路送回（再混淆）。
/// 每个客户端来源一个到服务端的 socket，客户端换了端口，服务端看到的就是换了地址（同 DNAT）。
pub struct Relay {
    pub ports: Vec<u16>,
    /// 每个端口收到过几个包。
    pub hits: Arc<Mutex<HashMap<u16, usize>>>,
}

pub async fn relay(upstream: SocketAddr, ports: usize, obfs: Option<&str>) -> Relay {
    let hits: Arc<Mutex<HashMap<u16, usize>>> = Arc::default();
    let mut list = Vec::new();
    let key = obfs.map(|k| k.as_bytes().to_vec());
    for _ in 0..ports {
        let listen = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let port = listen.local_addr().unwrap().port();
        list.push(port);
        let hits = hits.clone();
        let key = key.clone();
        tokio::spawn(async move {
            let upstreams: Mutex<HashMap<SocketAddr, Arc<UdpSocket>>> = Mutex::default();
            let mut buf = vec![0u8; 65535];
            loop {
                let (n, from) = listen.recv_from(&mut buf).await.unwrap();
                *hits.lock().unwrap().entry(port).or_default() += 1;
                let data = match &key {
                    Some(k) => salamander(k, &buf[..n], false),
                    None => buf[..n].to_vec(),
                };
                let existing = upstreams.lock().unwrap().get(&from).cloned();
                let up = match existing {
                    Some(s) => s,
                    None => {
                        let s = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        s.connect(upstream).await.unwrap();
                        upstreams.lock().unwrap().insert(from, s.clone());
                        let (s2, listen, key) = (s.clone(), listen.clone(), key.clone());
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 65535];
                            while let Ok(n) = s2.recv(&mut buf).await {
                                let data = match &key {
                                    Some(k) => salamander(k, &buf[..n], true),
                                    None => buf[..n].to_vec(),
                                };
                                let _ = listen.send_to(&data, from).await;
                            }
                        });
                        s
                    }
                };
                let _ = up.send(&data).await;
            }
        });
    }
    Relay { ports: list, hits }
}

/// Salamander（独立实现，用 BLAKE2b 的参考实现算掩码）：`seal` 时加盐，否则去盐解开。
fn salamander(key: &[u8], data: &[u8], seal: bool) -> Vec<u8> {
    let (salt, body) = if seal {
        let salt: [u8; 8] = std::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ data.len() as u8);
        (salt.to_vec(), data)
    } else {
        (data[..8].to_vec(), &data[8..])
    };
    let mut input = key.to_vec();
    input.extend_from_slice(&salt);
    let mask = blake2b_256(&input);
    let mut out = if seal { salt } else { Vec::new() };
    out.extend(body.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
    out
}

/// BLAKE2b-256（RFC 7693），不带密钥。
fn blake2b_256(input: &[u8]) -> [u8; 32] {
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ 32;
    let compress = |h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool| {
        let m: [u64; 16] = std::array::from_fn(|i| {
            u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap())
        });
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        let g = |v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        };
        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };
    let mut t = 0u128;
    let mut chunks = input.chunks(128).peekable();
    if input.is_empty() {
        compress(&mut h, &[0; 128], 0, true);
    }
    while let Some(chunk) = chunks.next() {
        let mut block = [0u8; 128];
        block[..chunk.len()].copy_from_slice(chunk);
        t += chunk.len() as u128;
        compress(&mut h, &block, t, chunks.peek().is_none());
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().take(4).enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[test]
fn blake2b_vector() {
    let hex: String = blake2b_256(b"abc")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        hex,
        "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
    );
}
