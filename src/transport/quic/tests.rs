//! 驱动和流的测试：
//! - 对着本机的 quinn 服务端（rustls，和客户端的 BoringSSL 后端是两套实现）测流控、部分写、开流名额、GOAWAY、
//!   FIN/RESET/STOP 的时序、取消、关闭后的释放；
//! - 不起驱动、测试自己扮演驱动，多线程反复制造"检查队列和登记 waker 之间有人放进数据"这类时序，测有没有丢唤醒。

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use bytes::Bytes;
use quinn_proto::{ClientConfig, EndpointConfig, StreamId, TransportConfig, VarInt};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use super::crypto;
use super::driver::{
    Action, Config, Connection, DRAIN_LIMIT, DatagramError, Handler, OpenError, Task,
};
use super::socket::{Outer, Sockets};
use super::stream::{self, Limits, RecvEnd, Stream, StreamError};
use crate::transport::tls::{Connector, Trust};

const NAME: &str = "quic.test";
const WAIT: Duration = Duration::from_secs(10);

/// 本机的 quinn 服务端。
struct Server {
    endpoint: quinn::Endpoint,
    addr: SocketAddr,
    cert: String,
}

fn server(transport: quinn::TransportConfig) -> Server {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec![NAME.to_owned()]).unwrap();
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
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    Server {
        addr: endpoint.local_addr().unwrap(),
        endpoint,
        cert: cert.pem(),
    }
}

impl Server {
    async fn accept(&self) -> quinn::Connection {
        let incoming = tokio::time::timeout(WAIT, self.endpoint.accept())
            .await
            .expect("没有连接进来")
            .unwrap();
        incoming.await.unwrap()
    }
}

/// 记下对方单向流和 datagram 的 handler。单向流里出现 `GOAWAY` 就报 GOAWAY。
#[derive(Clone, Default)]
struct Recorder {
    uni: Arc<Mutex<Vec<u8>>>,
    goaway: Arc<AtomicBool>,
    closed: Arc<AtomicBool>,
}

impl Handler for Recorder {
    fn uni(&mut self, _id: StreamId, data: &[u8], _end: bool) -> Action {
        let mut uni = self.uni.lock().unwrap();
        uni.extend_from_slice(data);
        let goaway =
            uni.windows(6).any(|w| w == b"GOAWAY") && !self.goaway.swap(true, Ordering::SeqCst);
        Action {
            goaway,
            close: None,
        }
    }

    fn datagrams(&mut self, batch: &mut Vec<Bytes>) {
        batch.clear();
    }

    fn deadline(&self) -> Option<std::time::Instant> {
        None
    }

    fn on_timeout(&mut self, _now: std::time::Instant) {}

    fn closed(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

async fn client(
    server: &Server,
    limits: Limits,
    transport: TransportConfig,
) -> (Connection, Task, Recorder) {
    client_to(server.addr, &server.cert, limits, transport).await
}

async fn client_to(
    addr: SocketAddr,
    cert: &str,
    limits: Limits,
    mut transport: TransportConfig,
) -> (Connection, Task, Recorder) {
    // 没有证书时（不会回话的对方）不校验
    let trust = match cert {
        "" => Trust::Insecure,
        pem => Trust::Pem(pem.to_owned()),
    };
    let connector = Connector::quic(trust, NAME, &["h3"]).unwrap();
    let mut client = ClientConfig::new(Arc::new(crypto::ClientConfig::new(Arc::new(connector))));
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(8));
    client.transport_config(Arc::new(transport));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket.connect(addr).await.unwrap();
    let recorder = Recorder::default();
    let config = Config {
        endpoint: EndpointConfig::new(Arc::new(crypto::HmacKey::random())),
        client,
        server_name: NAME.to_owned(),
        sockets: Sockets::new(Outer::Udp(socket), addr, None, Arc::default()),
        limits,
        hop: None,
    };
    let (conn, task) = Connection::connect(config, Box::new(recorder.clone())).unwrap();
    (conn, task, recorder)
}

async fn connected(
    server: &Server,
    limits: Limits,
    transport: TransportConfig,
) -> (Connection, Task, Recorder) {
    let (conn, task, recorder) = client(server, limits, transport).await;
    tokio::time::timeout(WAIT, conn.handshake())
        .await
        .expect("握手超时")
        .expect("握手失败");
    (conn, task, recorder)
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

async fn read_all(stream: &mut Stream) -> Result<Vec<u8>, StreamError> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.read_chunk(usize::MAX).await? {
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// 大量数据两个方向来回，多线程运行时（驱动和应用在不同线程上）：数据不错、不丢、不重。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn echo_both_directions() {
    let server = server(quinn::TransportConfig::default());
    let accept = async {
        let conn = server.accept().await;
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        tokio::io::copy(&mut recv, &mut send).await.unwrap();
        send.finish().unwrap();
        conn
    };
    let data = pattern(3 << 20, 1);
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn
            .open_bi(Bytes::from_static(b"head"), false)
            .await
            .unwrap();
        let mut sent = b"head".to_vec();
        sent.extend_from_slice(&data);
        let (mut r, mut w) = tokio::io::split(&mut stream);
        let write = async {
            w.write_all(&data).await.unwrap();
            w.shutdown().await.unwrap();
        };
        let read = async {
            let mut got = Vec::new();
            r.read_to_end(&mut got).await.unwrap();
            got
        };
        let ((), got) = tokio::join!(write, read);
        assert!(
            got == sent,
            "回来的数据不对（{} 对 {} 字节）",
            got.len(),
            sent.len()
        );
        conn
    };
    let (_server_conn, _conn) = tokio::time::timeout(WAIT * 3, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
}

/// 对方的窗口很小：quinn-proto 每次只收下一部分（`write_chunks` 写进半个块），之后等 MAX_DATA 再接着交。
/// 对方收到的数据和写的一样，不重不漏。
#[tokio::test]
async fn partial_writes_keep_order() {
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(quinn::VarInt::from_u32(1500))
        .receive_window(quinn::VarInt::from_u32(4000));
    let server = server(transport);
    let data = pattern(300_000, 7);
    let accept = async {
        let conn = server.accept().await;
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 700];
        loop {
            match recv.read(&mut buf).await.unwrap() {
                Some(n) => got.extend_from_slice(&buf[..n]),
                None => break,
            }
            // 读得慢：窗口一点点打开
            tokio::task::yield_now().await;
        }
        (conn, got)
    };
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn.open_bi(Bytes::new(), false).await.unwrap();
        // 写的块和窗口错开（7 KiB 一块）
        for chunk in data.chunks(7 * 1024) {
            stream.write_all(chunk).await.unwrap();
        }
        stream.shutdown().await.unwrap();
        (conn, stream)
    };
    let ((_c, got), _keep) = tokio::time::timeout(WAIT * 3, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
    assert!(
        got == data,
        "对方收到 {} 字节，写了 {}",
        got.len(),
        data.len()
    );
}

/// 服务端在 `count` 条流上各发 `size` 字节。
async fn serve_downloads(server: &Server, count: usize, size: usize) -> quinn::Connection {
    let conn = server.accept().await;
    for i in 0..count {
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut first = [0u8; 1];
        recv.read_exact(&mut first).await.unwrap();
        let data = pattern(size, i as u8);
        tokio::spawn(async move {
            let _ = send.write_all(&data).await;
            let _ = send.finish();
        });
    }
    conn
}

/// 一条流不读，另一条流一直下载：不读的那条只预读到上限（剩下的靠流控挡在对方），读的那条不受影响。
/// 很多条不读的流把合计的预读额度用完了，读的流照样能读（读的一方在等时保底搬一小块）。
#[tokio::test]
async fn unread_stream_bounded_others_progress() {
    let server = server(quinn::TransportConfig::default());
    let limits = Limits {
        recv: 16 * 1024,
        send: 32 * 1024,
        prefetch: 48 * 1024,
    };
    let size = 2 << 20;
    let mut transport = TransportConfig::default();
    transport
        .receive_window(quinn::VarInt::from_u32(16 << 20))
        .stream_receive_window(quinn::VarInt::from_u32(256 << 10));
    let accept = serve_downloads(&server, 5, size);
    let run = async {
        let (conn, _task, _) = connected(&server, limits, transport).await;
        // 四条不读的
        let mut idle = Vec::new();
        for i in 0..4u8 {
            idle.push(conn.open_bi(Bytes::from(vec![i]), false).await.unwrap());
        }
        let mut busy = conn.open_bi(Bytes::from_static(&[4]), false).await.unwrap();
        // 等不读的流把预读额度占满
        tokio::time::sleep(Duration::from_millis(300)).await;
        let got = read_all(&mut busy).await.unwrap();
        assert!(got == pattern(size, 4), "读的流数据不对");
        // 不读的流各自不超过每条流的上限；合计不超过合计的上限加上读的那条
        for s in &idle {
            let queued = stream_rx_cost(s);
            assert!(queued <= limits.recv, "不读的流预读了 {queued}");
        }
        assert!(
            conn.prefetched() <= limits.prefetch + limits.recv,
            "{}",
            conn.prefetched()
        );
        drop(idle);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(conn.prefetched(), 0, "流放掉以后预读的额度没还回来");
        conn
    };
    let (_s, _c) = tokio::time::timeout(WAIT * 3, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
}

/// 转发的读法：读到数据后再试着读一次，队列空了就登记等待，然后去写下游（下游慢时很久不再读）。
/// 这样的流看起来都"在等"，但合计的预读照样有上限：额度用完以后每条只保底搬一小块
/// （以前在等的流不受合计的限制，每条都搬到自己的上限）。
#[tokio::test]
async fn prefetch_cap_holds_with_probe_reads() {
    const STREAMS: usize = 8;
    let server = server(quinn::TransportConfig::default());
    let limits = Limits {
        recv: 16 * 1024,
        send: 32 * 1024,
        prefetch: 48 * 1024,
    };
    let accept = serve_downloads(&server, STREAMS, 1 << 20);
    let run = async {
        let (conn, _task, _) = connected(&server, limits, TransportConfig::default()).await;
        let mut streams = Vec::new();
        for i in 0..STREAMS {
            streams.push(
                conn.open_bi(Bytes::from(vec![i as u8]), false)
                    .await
                    .unwrap(),
            );
        }
        // 等各条流的数据到了（大部分还在 quinn-proto 里），然后每条流读到要等为止（登记了等待），之后不再读
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut cx = Context::from_waker(Waker::noop());
        for s in &mut streams {
            while let Poll::Ready(r) = s.poll_read_chunk(&mut cx, usize::MAX) {
                r.unwrap().expect("流没有结束");
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let bound = limits.prefetch + STREAMS * limits.grant();
        assert!(
            conn.prefetched() <= bound,
            "预读了 {}，上限 {bound}",
            conn.prefetched()
        );
        (conn, streams)
    };
    let (_s, _c) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
}

/// 不读的流的接收队列实际占多少内存：每块背后的缓冲（看不出来的按整块收包缓冲算）加上它在队列里的位置。
fn queued_memory(stream: &Stream) -> (usize, usize, usize) {
    let chunks = stream::test_shared(stream).take_rx_buffers();
    let bytes = chunks.iter().map(|(len, _)| len).sum();
    let memory = chunks
        .iter()
        .map(|(_, cap)| cap.unwrap_or(super::socket::RECV_BUFFER) + size_of::<Bytes>())
        .sum();
    (chunks.len(), bytes, memory)
}

/// 对方一个字节一个包地发、应用不读：接收队列实际占的内存不超过每条流的上限的两倍。
/// 以前每块只记字节数（每块 1 字节），每块却拿着整块收包缓冲：16 KiB 的上限能钉住 24 MiB。
#[tokio::test]
async fn trickled_bytes_stay_within_budget() {
    let server = server(quinn::TransportConfig::default());
    let limits = Limits {
        recv: 4096,
        send: 8192,
        prefetch: 16384,
    };
    let accept = async {
        let conn = server.accept().await;
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut first = [0u8; 1];
        recv.read_exact(&mut first).await.unwrap();
        for i in 0..2 * limits.recv {
            send.write_all(&[i as u8]).await.unwrap();
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
        }
        // 等都到了客户端
        tokio::time::sleep(Duration::from_millis(200)).await;
        (conn, send)
    };
    let run = async {
        let (conn, _task, _) = connected(&server, limits, TransportConfig::default()).await;
        let stream = conn.open_bi(Bytes::from_static(b"x"), false).await.unwrap();
        (conn, stream)
    };
    let (_s, (_c, stream)) = tokio::time::timeout(WAIT * 3, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
    let (chunks, bytes, memory) = queued_memory(&stream);
    assert!(bytes > 0);
    assert!(
        memory <= 2 * limits.recv,
        "{chunks} 块、{bytes} 字节，实际占了约 {memory} 字节"
    );
}

/// 不读的流的数据和别的流的数据挤在同一个包里到（对方的流一起发）：读的那条读走了自己的，
/// 不读的那条每块只有一个字节，也不能拿着整个包的缓冲。
#[tokio::test]
async fn short_chunks_do_not_pin_packets() {
    let server = server(quinn::TransportConfig::default());
    let limits = Limits {
        recv: 4096,
        send: 8192,
        prefetch: 1 << 20,
    };
    let accept = async {
        let conn = server.accept().await;
        let mut streams = Vec::new();
        for _ in 0..2 {
            let (send, mut recv) = conn.accept_bi().await.unwrap();
            let mut which = [0u8; 1];
            recv.read_exact(&mut which).await.unwrap();
            streams.push((which[0], send));
        }
        streams.sort_by_key(|(which, _)| *which);
        let [(_, mut idle), (_, mut busy)] = <[_; 2]>::try_from(streams).ok().unwrap();
        for i in 0..2 * limits.recv {
            idle.write_all(&[i as u8]).await.unwrap();
            busy.write_all(&[0; 1300]).await.unwrap();
            tokio::task::yield_now().await;
        }
        busy.finish().unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        (conn, idle, busy)
    };
    let run = async {
        let (conn, _task, _) = connected(&server, limits, TransportConfig::default()).await;
        let idle = conn.open_bi(Bytes::from_static(&[0]), false).await.unwrap();
        let mut busy = conn.open_bi(Bytes::from_static(&[1]), false).await.unwrap();
        let got = read_all(&mut busy).await.unwrap();
        assert_eq!(got.len(), 2 * limits.recv * 1300);
        (conn, idle)
    };
    let (_s, (_c, idle)) = tokio::time::timeout(WAIT * 3, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
    let (chunks, bytes, memory) = queued_memory(&idle);
    assert!(bytes > 0);
    assert!(
        memory <= 2 * limits.recv,
        "{chunks} 块、{bytes} 字节，实际占了约 {memory} 字节"
    );
}

fn stream_rx_cost(stream: &Stream) -> usize {
    stream::test_shared(stream).rx_cost()
}

/// 流名额用完时开流要等；等的时候取消了就不会开；名额还回来以后等着的能开。
#[tokio::test]
async fn open_waits_for_stream_credit() {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
    let server = server(transport);
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = accepted.clone();
    let endpoint = server.endpoint.clone();
    let accept = async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let got = recv.read_to_end(1024).await.unwrap();
                send.write_all(&got).await.unwrap();
                send.finish().unwrap();
            });
        }
    };
    tokio::spawn(accept);
    let (conn, _task, _) =
        connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
    // 第一条流不结束：一直占着名额
    let mut first = conn
        .open_bi(Bytes::from_static(b"one"), false)
        .await
        .unwrap();
    // 名额用完了：开不了
    let waiting = tokio::time::timeout(
        Duration::from_millis(200),
        conn.open_bi(Bytes::from_static(b"two"), true),
    )
    .await;
    assert!(waiting.is_err(), "名额用完了还开成了");
    // 取消了的不会再开；再开一个等着
    let third = tokio::spawn({
        let conn = conn.clone();
        async move {
            let mut s = conn
                .open_bi(Bytes::from_static(b"three"), true)
                .await
                .unwrap();
            read_all(&mut s).await.unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!third.is_finished());
    // 第一条流两个方向都结束，对方还回名额
    first.shutdown().await.unwrap();
    assert_eq!(read_all(&mut first).await.unwrap(), b"one");
    drop(first);
    let got = tokio::time::timeout(WAIT, third)
        .await
        .expect("名额还回来以后没开成")
        .unwrap();
    assert_eq!(got, b"three");
    assert_eq!(accepted.load(Ordering::SeqCst), 2, "取消了的流也开了");
}

/// 等名额时对方发了 GOAWAY：开流失败（请求没发），之后的也不开。
#[tokio::test]
async fn goaway_fails_waiting_open() {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(0));
    let server = server(transport);
    let (conn, _task, recorder) = {
        let accept = server.accept();
        let client = connected(&server, Limits::new(4 << 20), TransportConfig::default());
        let (server_conn, client) = tokio::join!(accept, client);
        let waiting = tokio::spawn({
            let conn = client.0.clone();
            async move {
                conn.open_bi(Bytes::from_static(b"req"), false)
                    .await
                    .map(drop)
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());
        let mut control = server_conn.open_uni().await.unwrap();
        control.write_all(b"GOAWAY").await.unwrap();
        let result = tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap();
        assert!(matches!(result, Err(OpenError::Goaway)), "{result:?}");
        // 留着服务端的连接到测试结束
        std::mem::forget(server_conn);
        client
    };
    assert!(recorder.goaway.load(Ordering::SeqCst));
    assert!(conn.goaway());
    let later = conn.open_bi(Bytes::new(), false).await;
    assert!(matches!(later, Err(OpenError::Goaway)));
}

/// 对方发了一部分数据后 RESET：读的一方读到的是发出的数据的前缀，然后是 RESET 的错误码。
#[tokio::test]
async fn reset_after_partial_data() {
    let server = server(quinn::TransportConfig::default());
    let data = pattern(10_000, 3);
    let accept = async {
        let conn = server.accept().await;
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut first = [0u8; 1];
        recv.read_exact(&mut first).await.unwrap();
        send.write_all(&data).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        send.reset(quinn::VarInt::from_u32(7)).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        conn
    };
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn.open_bi(Bytes::from_static(b"x"), false).await.unwrap();
        let mut got = Vec::new();
        let error = loop {
            match stream.read_chunk(usize::MAX).await {
                Ok(Some(chunk)) => got.extend_from_slice(&chunk),
                Ok(None) => panic!("RESET 的流读到了 FIN"),
                Err(e) => break e,
            }
        };
        (conn, got, error)
    };
    let (_s, (_c, got, error)) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
    assert!(data.starts_with(&got), "读到的不是发出的数据的前缀");
    assert!(
        matches!(error, StreamError::Reset(code) if code == VarInt::from_u32(7)),
        "{error:?}"
    );
}

/// 发送队列满着（对方的窗口很小）时对方 STOP_SENDING：等着写的一方被叫醒、报错，之后写也报错；
/// 按 RFC 9000 3.5 回了 RESET_STREAM（quinn-proto 自己不回，驱动回）。
#[tokio::test]
async fn peer_stop_wakes_blocked_writer() {
    let mut transport = quinn::TransportConfig::default();
    transport
        .stream_receive_window(quinn::VarInt::from_u32(2000))
        .receive_window(quinn::VarInt::from_u32(4000));
    let server = server(transport);
    let accept = async {
        let conn = server.accept().await;
        let (_send, mut recv) = conn.accept_bi().await.unwrap();
        let mut first = [0u8; 1];
        recv.read_exact(&mut first).await.unwrap();
        // 等客户端的发送队列满了再停
        tokio::time::sleep(Duration::from_millis(200)).await;
        recv.stop(quinn::VarInt::from_u32(9)).unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            conn.stats().frame_rx.reset_stream >= 1,
            "对方 STOP_SENDING 之后没收到 RESET_STREAM"
        );
        conn
    };
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn.open_bi(Bytes::from_static(b"x"), false).await.unwrap();
        let data = vec![0u8; 1 << 20];
        let result = stream.write_all(&data).await;
        let after = stream.write_all(b"more").await;
        (conn, result, after)
    };
    let (_s, (_c, result, after)) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("写的一方没被叫醒");
    let e = result.expect_err("对方停了还写成了");
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}");
    assert!(after.is_err());
}

/// 对方只给一个流名额：它 STOP_SENDING 第一条流（自己那半已经 FIN）以后，名额要能收回来，第二条流照样开得成。
/// 驱动不回 RESET_STREAM 的话，对方那条流的接收方向一直不知道最终长度，名额永远收不回来。
#[tokio::test]
async fn peer_stop_returns_stream_credit() {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
    let server = server(transport);
    let endpoint = server.endpoint.clone();
    tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let mut first = [0u8; 1];
            recv.read_exact(&mut first).await.unwrap();
            recv.stop(quinn::VarInt::from_u32(9)).unwrap();
            send.finish().unwrap();
        }
    });
    let (conn, _task, _) =
        connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
    let mut first = conn.open_bi(Bytes::from_static(b"x"), false).await.unwrap();
    let chunk = vec![0u8; 16 * 1024];
    let written = tokio::time::timeout(WAIT, async {
        loop {
            if let Err(e) = first.write_all(&chunk).await {
                break e;
            }
        }
    })
    .await
    .expect("对方停了还一直写得进去");
    assert_eq!(
        written.kind(),
        std::io::ErrorKind::ConnectionReset,
        "{written}"
    );
    assert_eq!(read_all(&mut first).await.unwrap(), b"");
    drop(first);
    let second = tokio::time::timeout(
        Duration::from_secs(3),
        conn.open_bi(Bytes::from_static(b"y"), false),
    )
    .await
    .expect("名额没有还回来")
    .unwrap();
    drop(second);
}

/// 数据和 FIN 一起到：读完数据再读到结尾。
#[tokio::test]
async fn fin_with_data() {
    let server = server(quinn::TransportConfig::default());
    let accept = async {
        let conn = server.accept().await;
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut first = [0u8; 1];
        recv.read_exact(&mut first).await.unwrap();
        send.write_all(b"abc").await.unwrap();
        send.finish().unwrap();
        conn
    };
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn.open_bi(Bytes::from_static(b"x"), true).await.unwrap();
        let got = read_all(&mut stream).await.unwrap();
        (conn, got)
    };
    let (_s, (_c, got)) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
    assert_eq!(got, b"abc");
}

/// 握手中取消（对方一直不回）：句柄都放掉以后连接关掉，等着的马上失败。正常关要排空约三个 PTO（RFC 9000 10.2）：
/// 还没有 RTT 样本时一个 PTO 约 1 秒，驱动跑到约 3 秒才退出，不在 [`DRAIN_LIMIT`] 就停（那是实例停止、换网用的）。
#[tokio::test(start_paused = true)]
async fn cancel_during_handshake() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let (conn, task, recorder) =
        client_to(addr, "", Limits::new(4 << 20), TransportConfig::default()).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(200), conn.handshake())
            .await
            .is_err()
    );
    drop(conn);
    tokio::time::sleep(DRAIN_LIMIT + Duration::from_millis(500)).await;
    assert!(recorder.closed.load(Ordering::SeqCst));
    assert!(!task.is_finished(), "正常关在 DRAIN_LIMIT 就不排空了");
    tokio::time::timeout(Duration::from_secs(5), task.join())
        .await
        .expect("驱动没有退出")
        .unwrap();
}

/// 实例停止、换网时（`close_soon`）：还开着的连接马上关掉，已经在正常关、要排空好几秒的连接也一样，
/// 都最多再跑 [`DRAIN_LIMIT`] 就退出，不被断了网（或者 RTT 很大）的连接拖住。
#[tokio::test(start_paused = true)]
async fn close_soon_bounds_draining() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let limits = Limits::new(4 << 20);
    // 正在正常关：握手中放掉了句柄，要排空约 3 秒
    let (conn, draining, _) = client_to(addr, "", limits, TransportConfig::default()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(conn);
    // 还开着的（还在握手）
    let (open, task, recorder) = client_to(addr, "", limits, TransportConfig::default()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!draining.is_finished() && !task.is_finished());
    let started = tokio::time::Instant::now();
    draining.close_soon(VarInt::from_u32(0));
    task.close_soon(VarInt::from_u32(0));
    assert!(open.handshake().await.is_err(), "开着的连接没有马上关");
    let both = async {
        draining.join().await.unwrap();
        task.join().await.unwrap();
    };
    tokio::time::timeout(DRAIN_LIMIT * 2, both)
        .await
        .expect("驱动没有退出");
    assert!(
        started.elapsed() <= DRAIN_LIMIT + Duration::from_millis(100),
        "{:?}",
        started.elapsed()
    );
    assert!(recorder.closed.load(Ordering::SeqCst));
}

/// 等服务器回答时取消（流放掉）：对方看到流结束（FIN）、不再收（STOP_SENDING），驱动忘掉这条流。
#[tokio::test]
async fn cancel_while_waiting_reply() {
    let server = server(quinn::TransportConfig::default());
    let (stopped_tx, stopped_rx) = tokio::sync::oneshot::channel();
    let accept = async {
        let conn = server.accept().await;
        let (send, mut recv) = conn.accept_bi().await.unwrap();
        let got = recv.read_to_end(1024).await.unwrap();
        let code = send.stopped().await.unwrap();
        let _ = stopped_tx.send((got, code));
        conn
    };
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn
            .open_bi(Bytes::from_static(b"req"), false)
            .await
            .unwrap();
        let waited =
            tokio::time::timeout(Duration::from_millis(100), stream.read_chunk(usize::MAX)).await;
        assert!(waited.is_err());
        drop(stream);
        let seen = tokio::time::timeout(WAIT, stopped_rx)
            .await
            .expect("对方没看到流结束")
            .unwrap();
        (conn, seen)
    };
    let (_s, (_c, (got, code))) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
    assert_eq!(got, b"req");
    assert_eq!(code, Some(quinn::VarInt::from_u32(0)));
}

/// 关连接：读的一方先读完已经到了的数据再报错，写的一方报错，开流失败；驱动在上限内退出；
/// 流都放掉以后预读额度全还回来。
#[tokio::test]
async fn close_fails_everything_and_releases() {
    let server = server(quinn::TransportConfig::default());
    let accept = async {
        let conn = server.accept().await;
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut first = [0u8; 1];
        recv.read_exact(&mut first).await.unwrap();
        send.write_all(b"arrived").await.unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        conn
    };
    let run = async {
        let (conn, task, recorder) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn.open_bi(Bytes::from_static(b"x"), false).await.unwrap();
        // 等数据到了
        tokio::time::sleep(Duration::from_millis(100)).await;
        conn.close(VarInt::from_u32(0));
        let mut got = Vec::new();
        let error = loop {
            match stream.read_chunk(usize::MAX).await {
                Ok(Some(chunk)) => got.extend_from_slice(&chunk),
                Ok(None) => panic!("关了的连接读到了 FIN"),
                Err(e) => break e,
            }
        };
        assert_eq!(got, b"arrived");
        assert!(matches!(error, StreamError::ConnectionLost(_)), "{error:?}");
        assert!(stream.write_all(b"y").await.is_err());
        assert!(matches!(
            conn.open_bi(Bytes::new(), false).await,
            Err(OpenError::Lost(_))
        ));
        assert!(conn.close_reason().is_some());
        tokio::time::timeout(DRAIN_LIMIT + Duration::from_secs(1), task.join())
            .await
            .expect("驱动没有退出")
            .unwrap();
        assert!(recorder.closed.load(Ordering::SeqCst));
        drop(stream);
        assert_eq!(conn.prefetched(), 0);
        conn
    };
    let (_s, _c) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
}

/// 连接断了以后发 datagram：报连接断了（[`DatagramError::Lost`]），datagram 的上限还是断之前的。
/// 以前上限变成"不能发"，UDP 会话把它当成对方不收 datagram（UDP 的映射据此以为是地址族不对、换了地址）。
#[tokio::test]
async fn datagram_after_close_reports_lost() {
    let server = server(quinn::TransportConfig::default());
    let accept = server.accept();
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        tokio::time::timeout(WAIT, async {
            while conn.max_datagram_size().is_none() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("握手完了还不能发 datagram");
        conn.send_datagram(Bytes::from_static(b"before")).unwrap();
        conn.close(VarInt::from_u32(0));
        let mut status = conn.status();
        tokio::time::timeout(WAIT, status.wait_for(|s| s.error.is_some()))
            .await
            .expect("连接没有关")
            .unwrap();
        assert!(conn.max_datagram_size().is_some());
        let result = conn.send_datagram(Bytes::from_static(b"after"));
        assert!(matches!(result, Err(DatagramError::Lost(_))), "{result:?}");
        conn
    };
    let (_s, _c) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
}

/// 请求交没交给 quinn-proto（判断能不能换连接重试）：对方的连接窗口是 0 时开了流也交不出去，
/// 这时连接断了，流报连接断了、而且没有提交过；正常的连接上开流就提交了。
#[tokio::test]
async fn submitted_only_when_handed() {
    let mut transport = quinn::TransportConfig::default();
    transport.receive_window(quinn::VarInt::from_u32(0));
    let server = server(transport);
    let accept = async {
        let conn = server.accept().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        conn.close(quinn::VarInt::from_u32(1), b"bye");
        conn
    };
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn
            .open_bi(Bytes::from_static(b"request"), false)
            .await
            .unwrap();
        let error = read_all(&mut stream)
            .await
            .expect_err("连接断了还读到了结尾");
        (conn, stream, error)
    };
    let (_s, (_c, stream, error)) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
    assert!(matches!(error, StreamError::ConnectionLost(_)), "{error:?}");
    assert!(!stream.submitted(), "窗口是 0 时请求不可能交出去");

    let server = self::server(quinn::TransportConfig::default());
    let accept = server.accept();
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let stream = conn
            .open_bi(Bytes::from_static(b"request"), false)
            .await
            .unwrap();
        (conn, stream)
    };
    let (_s, (_c, stream)) = tokio::join!(accept, run);
    assert!(stream.submitted());
}

/// 下载中对方几次更新密钥：数据照样完整。
#[tokio::test]
async fn key_update_mid_transfer() {
    let server = server(quinn::TransportConfig::default());
    let size = 4 << 20;
    let accept = async {
        let conn = server.accept().await;
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let mut first = [0u8; 1];
        recv.read_exact(&mut first).await.unwrap();
        let data = pattern(size, 5);
        for (i, chunk) in data.chunks(256 * 1024).enumerate() {
            if i % 4 == 1 {
                conn.force_key_update();
            }
            send.write_all(chunk).await.unwrap();
        }
        send.finish().unwrap();
        conn
    };
    let run = async {
        let (conn, _task, _) =
            connected(&server, Limits::new(4 << 20), TransportConfig::default()).await;
        let mut stream = conn.open_bi(Bytes::from_static(b"x"), true).await.unwrap();
        let got = read_all(&mut stream).await.unwrap();
        (conn, got)
    };
    let (_s, (_c, got)) = tokio::time::timeout(WAIT, async { tokio::join!(accept, run) })
        .await
        .expect("超时");
    assert!(got == pattern(size, 5), "更新密钥后数据不对");
}

/// GOAWAY 和新的流名额一起到：GOAWAY 优先，等着的开流失败（请求没发），不在这条连接上开。
#[tokio::test]
async fn goaway_wins_over_new_credit() {
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(1));
    let server = server(transport);
    let accepted = Arc::new(AtomicUsize::new(0));
    let (conn, _task, _) = {
        let accept = server.accept();
        let client = connected(&server, Limits::new(4 << 20), TransportConfig::default());
        let (server_conn, client) = tokio::join!(accept, client);
        let first = client
            .0
            .open_bi(Bytes::from_static(b"one"), false)
            .await
            .unwrap();
        tokio::spawn({
            let server_conn = server_conn.clone();
            let accepted = accepted.clone();
            async move {
                // 拿着流不放：放掉就是结束，名额会还回来
                let mut held = Vec::new();
                while let Ok(stream) = server_conn.accept_bi().await {
                    accepted.fetch_add(1, Ordering::SeqCst);
                    held.push(stream);
                }
            }
        });
        let waiting = tokio::spawn({
            let conn = client.0.clone();
            async move {
                conn.open_bi(Bytes::from_static(b"two"), false)
                    .await
                    .map(drop)
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());
        // 先写 GOAWAY 再给名额：两个一起发出去
        let mut control = server_conn.open_uni().await.unwrap();
        control.write_all(b"GOAWAY").await.unwrap();
        server_conn.set_max_concurrent_bi_streams(quinn::VarInt::from_u32(4));
        let result = tokio::time::timeout(WAIT, waiting).await.unwrap().unwrap();
        assert!(matches!(result, Err(OpenError::Goaway)), "{result:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "GOAWAY 以后还开了流");
        drop(first);
        std::mem::forget(server_conn);
        client
    };
    assert!(conn.goaway());
}

/// 请求被流控挡着、一个字节都没交出去时对方发了 GOAWAY：驱动放弃这条流（报 GOAWAY，调用方可以换连接），
/// 之后也不会再把它发出去。
#[tokio::test]
async fn goaway_abandons_unsent_request() {
    let mut transport = quinn::TransportConfig::default();
    transport.receive_window(quinn::VarInt::from_u32(0));
    let server = server(transport);
    let accept = server.accept();
    let client = connected(&server, Limits::new(4 << 20), TransportConfig::default());
    let (server_conn, (conn, _task, _)) = tokio::join!(accept, client);
    let mut stream = conn
        .open_bi(Bytes::from_static(b"request"), false)
        .await
        .unwrap();
    assert!(!stream.submitted());
    let mut control = server_conn.open_uni().await.unwrap();
    control.write_all(b"GOAWAY").await.unwrap();
    let error = tokio::time::timeout(WAIT, read_all(&mut stream))
        .await
        .expect("没有放弃")
        .expect_err("放弃的流读到了结尾");
    assert!(matches!(error, StreamError::Goaway), "{error:?}");
    assert!(!stream.submitted());
    assert!(stream.write_all(b"more").await.is_err());
}

/// GOAWAY 和连接的流控信用一起到（请求一直被流控挡着）：GOAWAY 优先，请求放弃（报 GOAWAY，调用方换连接），
/// 不趁着同时到的信用交出去。
#[tokio::test]
async fn goaway_wins_over_new_flow_credit() {
    let mut transport = quinn::TransportConfig::default();
    transport.receive_window(quinn::VarInt::from_u32(0));
    let server = server(transport);
    let accept = server.accept();
    let client = connected(&server, Limits::new(4 << 20), TransportConfig::default());
    let (server_conn, (conn, _task, _)) = tokio::join!(accept, client);
    let mut stream = conn
        .open_bi(Bytes::from_static(b"request"), false)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!stream.submitted());
    // 先写 GOAWAY 再给信用：两个一起发出去
    let mut control = server_conn.open_uni().await.unwrap();
    control.write_all(b"GOAWAY").await.unwrap();
    server_conn.set_receive_window(quinn::VarInt::from_u32(1 << 20));
    let error = tokio::time::timeout(Duration::from_secs(3), read_all(&mut stream))
        .await
        .expect("没有放弃")
        .expect_err("放弃的流读到了结尾");
    assert!(matches!(error, StreamError::Goaway), "{error:?}");
    assert!(!stream.submitted());
}

/// GOAWAY 时本地开的单向流（HTTP/3 的控制流）一个字节都还没交出去：它不是请求，不放弃，
/// 驱动照常（以前对它调停止接收，quinn-proto 断言失败、驱动任务 panic、整条连接没了）。同时被挡着的请求照样放弃。
#[tokio::test]
async fn goaway_keeps_unsent_control_stream() {
    let mut transport = quinn::TransportConfig::default();
    transport.receive_window(quinn::VarInt::from_u32(0));
    let server = server(transport);
    let accept = server.accept();
    let client = connected(&server, Limits::new(4 << 20), TransportConfig::default());
    let (server_conn, (conn, task, _)) = tokio::join!(accept, client);
    let mut control = conn.open_uni(Bytes::from_static(b"control")).await.unwrap();
    let mut request = conn
        .open_bi(Bytes::from_static(b"request"), false)
        .await
        .unwrap();
    assert!(!control.submitted() && !request.submitted());
    let mut goaway = server_conn.open_uni().await.unwrap();
    goaway.write_all(b"GOAWAY").await.unwrap();
    let error = tokio::time::timeout(WAIT, read_all(&mut request))
        .await
        .expect("请求没有放弃")
        .expect_err("放弃的流读到了结尾");
    assert!(matches!(error, StreamError::Goaway), "{error:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!task.is_finished(), "驱动任务结束了");
    assert!(conn.close_reason().is_none());
    // 控制流还能写（还在等对方给信用）
    control.write_all(b"more").await.unwrap();
    assert!(!control.submitted());
}

/// 跳端口开不了新外层（每次都失败）：接着用现在的，连接照常。
#[tokio::test]
async fn failed_hops_keep_current_socket() {
    let server = server(quinn::TransportConfig::default());
    let attempts = Arc::new(AtomicUsize::new(0));
    let accept = async {
        let conn = server.accept().await;
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let got = recv.read_to_end(1 << 20).await.unwrap();
                send.write_all(&got).await.unwrap();
                send.finish().unwrap();
            });
        }
    };
    let run = async {
        let connector = Connector::quic(Trust::Pem(server.cert.clone()), NAME, &["h3"]).unwrap();
        let mut client =
            ClientConfig::new(Arc::new(crypto::ClientConfig::new(Arc::new(connector))));
        let mut transport = TransportConfig::default();
        transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
        client.transport_config(Arc::new(transport));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(server.addr).await.unwrap();
        let counter = attempts.clone();
        let config = Config {
            endpoint: EndpointConfig::new(Arc::new(crypto::HmacKey::random())),
            client,
            server_name: NAME.to_owned(),
            sockets: Sockets::new(Outer::Udp(socket), server.addr, None, Arc::default()),
            limits: Limits::new(4 << 20),
            hop: Some(super::driver::Hop {
                ports: vec![server.addr.port(), 1],
                interval: Duration::from_millis(50),
                ip: server.addr.ip(),
                open: Box::new(move |_| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Err(std::io::Error::other("开不了")) })
                }),
            }),
        };
        let (conn, _task) = Connection::connect(config, Box::new(Recorder::default())).unwrap();
        conn.handshake().await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut stream = conn
            .open_bi(Bytes::from_static(b"still here"), true)
            .await
            .unwrap();
        let got = read_all(&mut stream).await.unwrap();
        assert_eq!(got, b"still here");
        conn
    };
    let conn = tokio::time::timeout(WAIT, async {
        tokio::select! {
            conn = run => conn,
            _ = accept => unreachable!(),
        }
    })
    .await
    .expect("超时");
    assert!(attempts.load(Ordering::SeqCst) >= 2, "没有试着跳端口");
    assert!(conn.close_reason().is_none());
}

/// 几条流同时上传、连接的发送窗口是瓶颈（应用写得比发得快）：每次腾出的一点空间轮流给被挡住的流，
/// 一条传完时别的也传了差不多一样多（以前空间总是给最后被挡住的那条，别的几乎不动）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_share_the_send_window() {
    const STREAMS: usize = 3;
    const SIZE: usize = 8 << 20;
    let server = server(quinn::TransportConfig::default());
    let received: Arc<[AtomicUsize; STREAMS]> = Arc::default();
    let endpoint = server.endpoint.clone();
    let counts = received.clone();
    tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        while let Ok((_send, mut recv)) = conn.accept_bi().await {
            let counts = counts.clone();
            tokio::spawn(async move {
                let mut which = [0u8; 1];
                recv.read_exact(&mut which).await.unwrap();
                let count = &counts[usize::from(which[0])];
                while let Ok(Some(chunk)) = recv.read_chunk(usize::MAX, true).await {
                    count.fetch_add(chunk.bytes.len(), Ordering::SeqCst);
                }
            });
        }
    });
    let mut transport = TransportConfig::default();
    transport.send_window(64 * 1024);
    let (conn, _task, _) = connected(&server, Limits::new(16 << 20), transport).await;
    for i in 0..STREAMS {
        let conn = conn.clone();
        tokio::spawn(async move {
            let mut stream = conn
                .open_bi(Bytes::from(vec![i as u8]), false)
                .await
                .unwrap();
            let chunk = vec![i as u8; 64 * 1024];
            for _ in 0..SIZE / chunk.len() {
                stream.write_all(&chunk).await.unwrap();
            }
            stream.shutdown().await.unwrap();
            // 留着流（drop 会停止接收），等测试结束
            std::future::pending::<()>().await;
        });
    }
    let snapshot = tokio::time::timeout(WAIT * 3, async {
        loop {
            let counts: Vec<usize> = received.iter().map(|c| c.load(Ordering::SeqCst)).collect();
            if counts.iter().any(|&n| n >= SIZE) {
                break counts;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("上传超时");
    assert!(
        snapshot.iter().all(|&n| n >= SIZE / 4),
        "一条传完时各条收到的字节：{snapshot:?}"
    );
}

/// 多线程运行时上很多条流同时来回，队列和预读额度都很小（读写双方反复等驱动、驱动反复等应用）：
/// 每条流的数据都完整，没有哪条流停住。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_streams_tight_limits() {
    let server = server(quinn::TransportConfig::default());
    let endpoint = server.endpoint.clone();
    tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut recv, &mut send).await;
                let _ = send.finish();
            });
        }
    });
    let limits = Limits {
        recv: 16 * 1024,
        send: 32 * 1024,
        prefetch: 64 * 1024,
    };
    let (conn, _task, _) = connected(&server, limits, TransportConfig::default()).await;
    let mut tasks = Vec::new();
    for i in 0..24u8 {
        let conn = conn.clone();
        tasks.push(tokio::spawn(async move {
            let data = pattern(200_000 + usize::from(i) * 7919, i);
            let mut stream = conn.open_bi(Bytes::new(), false).await.unwrap();
            let (mut r, mut w) = tokio::io::split(&mut stream);
            let write = async {
                // 大小不一的写
                for chunk in data.chunks(1000 + usize::from(i) * 997) {
                    w.write_all(chunk).await.unwrap();
                }
                w.shutdown().await.unwrap();
            };
            let read = async {
                let mut got = Vec::new();
                r.read_to_end(&mut got).await.unwrap();
                got
            };
            let ((), got) = tokio::join!(write, read);
            assert!(got == data, "流 {i} 的数据不对");
        }));
    }
    tokio::time::timeout(WAIT * 3, async {
        for t in tasks {
            t.await.unwrap();
        }
    })
    .await
    .expect("有流停住了");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(conn.prefetched(), 0);
}

// ---- 不起驱动，测试自己扮演驱动 ----

/// 计被叫醒几次、能唤醒停着的线程的 waker。
struct ThreadWaker {
    thread: std::thread::Thread,
    wakes: AtomicUsize,
}

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        self.thread.unpark();
    }
}

fn thread_waker() -> (Arc<ThreadWaker>, Waker) {
    let w = Arc::new(ThreadWaker {
        thread: std::thread::current(),
        wakes: AtomicUsize::new(0),
    });
    (w.clone(), Waker::from(w))
}

fn detached_stream(conn: &Connection, id: u64) -> (Arc<stream::Shared>, Stream) {
    let shared = stream::Shared::new(
        StreamId::from(VarInt::from_u64(id).unwrap()),
        Bytes::new(),
        false,
        true,
    );
    let s = Stream::new(shared.clone(), conn.clone());
    (shared, s)
}

/// 在线程里跑，超时就算挂住了（丢了唤醒）。
fn run_with_watchdog<T: Send + 'static>(name: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("{name}：挂住了（丢了唤醒？）"))
}

/// 读的一方查队列、登记 waker 的同时，驱动在另一个线程里一块块放数据：每一块都读到，不会停在等待里。
#[test]
fn reader_never_misses_a_push() {
    run_with_watchdog("读", || {
        let conn = Connection::detached(Limits::new(4 << 20));
        let (shared, mut stream) = detached_stream(&conn, 0);
        const N: usize = 20_000;
        let producer = std::thread::spawn({
            let conn = conn.clone();
            move || {
                let mut wakers = Vec::new();
                let mut chunks = Vec::new();
                for i in 0..N {
                    chunks.push(Bytes::from(vec![(i % 251) as u8]));
                    conn.prefetch_add(1 + stream::CHUNK_COST);
                    let end = (i == N - 1).then_some(RecvEnd::Fin);
                    shared.rx_push(&mut chunks, 1 + stream::CHUNK_COST, false, end, &mut wakers);
                    for w in wakers.drain(..) {
                        w.wake();
                    }
                    if i % 64 == 0 {
                        std::thread::yield_now();
                    }
                }
            }
        });
        let (_counter, waker) = thread_waker();
        let mut cx = Context::from_waker(&waker);
        let mut got = 0;
        loop {
            match stream.poll_read_chunk(&mut cx, usize::MAX) {
                Poll::Ready(Ok(Some(chunk))) => {
                    assert_eq!(chunk[0], (got % 251) as u8);
                    got += 1;
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Ready(Err(e)) => panic!("{e}"),
                Poll::Pending => std::thread::park(),
            }
        }
        producer.join().unwrap();
        assert_eq!(got, N);
        assert_eq!(conn.prefetched(), 0);
    });
}

/// 写的一方查空间、登记 waker 的同时，驱动在另一个线程里取走数据：写的不会停在等待里；
/// 应用每次有事都把流放进待办名单（同一条最多一次），驱动清标志和取走是一步，不会漏掉中间写的。
#[test]
fn writer_never_misses_a_drain() {
    run_with_watchdog("写", || {
        let limits = Limits {
            recv: 4096,
            send: 4096,
            prefetch: 16 * 4096,
        };
        let conn = Connection::detached(limits);
        let (_shared, mut stream) = detached_stream(&conn, 0);
        const TOTAL: usize = 4 << 20;
        let done = Arc::new(AtomicBool::new(false));
        let driver = std::thread::spawn({
            let conn = conn.clone();
            let done = done.clone();
            move || {
                let mut out = Vec::with_capacity(TOTAL);
                let mut chunks = Vec::new();
                let mut wakers = Vec::new();
                while out.len() < TOTAL {
                    let notified = conn.take_notified();
                    if notified.is_empty() {
                        assert!(
                            !done.load(Ordering::SeqCst) || out.len() == TOTAL,
                            "写完了，名单里却没有这条流"
                        );
                        std::thread::yield_now();
                        continue;
                    }
                    for s in notified {
                        let _ = s.take_work(&mut chunks);
                        let n: usize = chunks.iter().map(Bytes::len).sum();
                        for c in chunks.drain(..) {
                            out.extend_from_slice(&c);
                        }
                        s.tx_done(&mut chunks, n, false, None, limits.send, &mut wakers);
                        for w in wakers.drain(..) {
                            w.wake();
                        }
                    }
                }
                out
            }
        });
        let (_counter, waker) = thread_waker();
        let mut cx = Context::from_waker(&waker);
        let data = pattern(TOTAL, 9);
        let mut at = 0;
        while at < TOTAL {
            let end = (at + 1000).min(TOTAL);
            match stream.poll_write(&mut cx, &data[at..end]) {
                Poll::Ready(Ok(n)) => at += n,
                Poll::Ready(Err(e)) => panic!("{e}"),
                Poll::Pending => std::thread::park(),
            }
        }
        // 等全部交出去（flush 的语义）
        loop {
            match stream.poll_flush(&mut cx) {
                Poll::Ready(r) => break r.unwrap(),
                Poll::Pending => std::thread::park(),
            }
        }
        done.store(true, Ordering::SeqCst);
        let out = driver.join().unwrap();
        assert!(out == data, "驱动收到的数据不对");
    });
}

/// 驱动说"还有没搬的"之后又搬空了（其实没有了）：在等的读的一方也要被叫醒（关了写方向的 TCP 流在等它判断结尾）。
#[test]
fn reader_woken_when_unread_clears() {
    let conn = Connection::detached(Limits::new(4 << 20));
    let (shared, mut stream) = detached_stream(&conn, 0);
    let mut wakers = Vec::new();
    shared.rx_push(&mut Vec::new(), 0, true, None, &mut wakers);
    let (counter, waker) = thread_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(stream.poll_read_chunk(&mut cx, 10).is_pending());
    assert!(stream.has_unread());
    // 读的一方在等、还有没搬的：要通知驱动
    assert_eq!(conn.take_notified().len(), 1);
    shared.rx_push(&mut Vec::new(), 0, false, None, &mut wakers);
    for w in wakers.drain(..) {
        w.wake();
    }
    assert_eq!(counter.wakes.load(Ordering::SeqCst), 1);
    assert!(!stream.has_unread());
}

/// 驱动看过"读的一方没在等"（队列里还有数据）、因为合计的额度用完了决定这次不搬，到记下"还有没搬的"之前，
/// 读的一方读空了队列、登记了等待：那一刻它看不到还有没搬的，不会叫驱动。驱动记下的时候要么叫醒它，
/// 要么这条流已经在待办名单里，不然这条流一直停着（对方发完了就不会再有事件）。
#[test]
fn reader_registering_during_limited_move() {
    let limits = Limits {
        recv: 16 * 1024,
        send: 32 * 1024,
        prefetch: 16 * 1024,
    };
    let conn = Connection::detached(limits);
    let (shared, mut stream) = detached_stream(&conn, 0);
    let mut wakers = Vec::new();
    let cost = 100 + stream::CHUNK_COST;
    conn.prefetch_add(cost);
    shared.rx_push(
        &mut vec![Bytes::from(vec![1; 100])],
        cost,
        false,
        None,
        &mut wakers,
    );
    // 别的流把合计的额度占满了
    conn.prefetch_add(limits.prefetch);
    let (room, waiting) = shared.rx_begin(limits.recv).unwrap();
    assert!(!waiting && room > 0);
    // 驱动决定不搬之后：读的一方读空队列、再读时登记等待
    let (counter, waker) = thread_waker();
    let mut cx = Context::from_waker(&waker);
    let Poll::Ready(Ok(Some(chunk))) = stream.poll_read_chunk(&mut cx, usize::MAX) else {
        panic!("队列里的数据没读到");
    };
    assert_eq!(chunk.len(), 100);
    assert!(stream.poll_read_chunk(&mut cx, usize::MAX).is_pending());
    // 驱动记下：一个字节都没搬，quinn-proto 里还有
    shared.rx_push(&mut Vec::new(), 0, true, None, &mut wakers);
    for w in wakers.drain(..) {
        w.wake();
    }
    assert!(
        counter.wakes.load(Ordering::SeqCst) > 0 || !conn.take_notified().is_empty(),
        "读的一方在等、还有没搬的，却既没叫醒它也没让驱动接着搬"
    );
}

/// 多线程反复制造上面的时序：对方一问一答地发（读的一方读完一段，下一段才到 quinn-proto），
/// 驱动在数据到达时和被读的一方叫来时搬，读的一方没在等时有时一点都不搬（像合计的额度用完了）；
/// 一段到了以后只有读的一方叫它才会再搬。读的一方读到全部数据和结尾，不会停在等待里。
#[test]
fn limited_moves_never_strand_the_reader() {
    run_with_watchdog("读", || {
        let limits = Limits {
            recv: 4096,
            send: 4096,
            prefetch: 4096,
        };
        let conn = Connection::detached(limits);
        let (shared, mut stream) = detached_stream(&conn, 0);
        const TOTAL: usize = 1 << 20;
        let data = Arc::new(pattern(TOTAL, 5));
        let driver = std::thread::spawn({
            let conn = conn.clone();
            let data = data.clone();
            move || {
                let mut rng = 0x2545_f491_4f6c_dd1d_u64;
                let mut random = move |n: u64| {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    rng % n
                };
                // 搬到了哪里、到了 quinn-proto 的到了哪里
                let (mut moved, mut arrived) = (0, 0);
                let mut chunks = Vec::new();
                let mut wakers = Vec::new();
                loop {
                    // 等读的一方叫（要更多），或者它读完了这一段（对方就发下一段）
                    loop {
                        let notified = conn.take_notified();
                        if !notified.is_empty() {
                            for s in notified {
                                let _ = s.take_work(&mut Vec::new());
                            }
                            break;
                        }
                        if moved == arrived && conn.prefetched() == 0 {
                            arrived = (arrived + 1 + random(3000) as usize).min(TOTAL);
                            break;
                        }
                        std::thread::yield_now();
                    }
                    let Some((room, waiting)) = shared.rx_begin(limits.recv) else {
                        break;
                    };
                    // 在 quinn-proto 里取数据的时间：拉长"决定搬多少"和"记下结果"之间的窗口
                    std::thread::yield_now();
                    let allowed = if waiting || random(2) == 0 { room } else { 0 };
                    let n = allowed
                        .saturating_sub(stream::CHUNK_COST)
                        .min(arrived - moved);
                    let mut cost = 0;
                    if n > 0 {
                        cost = n + stream::CHUNK_COST;
                        conn.prefetch_add(cost);
                        chunks.push(Bytes::copy_from_slice(&data[moved..moved + n]));
                        moved += n;
                    }
                    let end = (moved == TOTAL).then_some(RecvEnd::Fin);
                    shared.rx_push(&mut chunks, cost, arrived > moved, end, &mut wakers);
                    for w in wakers.drain(..) {
                        w.wake();
                    }
                    if moved == TOTAL {
                        break;
                    }
                }
            }
        });
        let (_counter, waker) = thread_waker();
        let mut cx = Context::from_waker(&waker);
        let mut got = Vec::with_capacity(TOTAL);
        loop {
            match stream.poll_read_chunk(&mut cx, usize::MAX) {
                Poll::Ready(Ok(Some(chunk))) => {
                    got.extend_from_slice(&chunk);
                    // 读完一块常常要先做点别的才再读：驱动有机会在它登记等待之前决定搬多少
                    if chunk.len() % 2 == 0 {
                        std::thread::yield_now();
                    }
                }
                Poll::Ready(Ok(None)) => break,
                Poll::Ready(Err(e)) => panic!("{e}"),
                Poll::Pending => std::thread::park(),
            }
        }
        driver.join().unwrap();
        assert!(got == *data, "读到的数据不对");
        assert_eq!(conn.prefetched(), 0);
    });
}

/// 应用交来的 datagram 太多（驱动没来得及取）：满了丢新的，返回 `Full`。
#[test]
fn datagram_queue_full() {
    let conn = Connection::detached(Limits::new(4 << 20));
    let mut sent = 0;
    loop {
        match conn.send_datagram(Bytes::from(vec![0u8; 1200])) {
            Ok(()) => sent += 1200,
            Err(DatagramError::Full) => break,
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!((200_000..=256 * 1024).contains(&sent), "{sent}");
    assert_eq!(conn.counters().hy2_datagram_queue_rejects.get(), 1);
    assert_eq!(conn.counters().hy2_datagram_evictions.get(), 0);
}

/// 驱动先交一个过大的报文，再交三个正常的，协议发送缓冲只放得下最后一个。
#[tokio::test]
async fn datagram_evictions() {
    let server = server(quinn::TransportConfig::default());
    let mut transport = TransportConfig::default();
    transport.datagram_send_buffer_size(256);
    let (remote, (conn, _task, _)) = tokio::join!(
        server.accept(),
        connected(&server, Limits::new(4 << 20), transport)
    );
    conn.send_datagram(Bytes::from(vec![0; 300])).unwrap();
    for i in 0..3 {
        conn.send_datagram(Bytes::from(vec![i; 200])).unwrap();
    }
    let got = tokio::time::timeout(WAIT, remote.read_datagram())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got[..], [2; 200]);
    assert_eq!(conn.counters().hy2_datagrams_submitted.get(), 4);
    assert_eq!(conn.counters().hy2_datagram_send_failures.get(), 1);
    assert_eq!(conn.counters().hy2_datagram_evictions.get(), 2);
    assert_eq!(conn.counters().hy2_datagram_queue_rejects.get(), 0);
}

/// 关了写方向（finish）以后不能再写；放掉的流会把 FIN 和停止接收交给驱动。
#[test]
fn drop_requests_finish_and_stop() {
    let conn = Connection::detached(Limits::new(4 << 20));
    let (shared, mut stream) = detached_stream(&conn, 0);
    let (_c, waker) = thread_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(matches!(
        stream.poll_write(&mut cx, b"abc"),
        Poll::Ready(Ok(3))
    ));
    drop(stream);
    assert_eq!(conn.take_notified().len(), 1);
    let mut chunks = Vec::new();
    let work = shared.take_work(&mut chunks);
    assert_eq!(chunks.len(), 1, "drop 之前写的数据照样要交出去");
    assert!(work.fin && work.dropped);
    assert_eq!(work.stop, Some(VarInt::from_u32(0)));
}
