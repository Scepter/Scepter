use super::*;
use boring::pkey::PKey;
use boring::ssl::{SslAcceptor, SslMethod};
use boring::x509::X509;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_boring::SslStream;

use crate::transport::tls::{Connector, Fingerprint, Require, Trust};

const UUID: Uuid = [7; UUID_LEN];
const REQUEST: &[u8] = b"REQUEST";
/// 应答头：版本、两个字节的附加信息。
const REPLY: &[u8] = &[0, 2, 9, 9];

/// 客户端的 TLS 和对端。对端用 BoringSSL：它不预读，切换后能直接读写下面的管道。
async fn tls(
    capacity: usize,
    max: SslVersion,
) -> (TlsStream<DuplexStream>, SslStream<DuplexStream>) {
    let cert = rcgen::generate_simple_self_signed(vec!["v.test".to_owned()]).unwrap();
    let mut server = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    server
        .set_certificate(&X509::from_pem(cert.cert.pem().as_bytes()).unwrap())
        .unwrap();
    let key = PKey::private_key_from_pem(cert.signing_key.serialize_pem().as_bytes()).unwrap();
    server.set_private_key(&key).unwrap();
    server.set_max_proto_version(Some(max)).unwrap();
    let server = server.build();
    let client = Connector::new(
        Trust::Insecure,
        "v.test",
        &[],
        Require::Any,
        Fingerprint::Default,
    )
    .unwrap();
    let (mine, theirs) = tokio::io::duplex(capacity);
    let (client, server) =
        tokio::join!(client.connect(mine), tokio_boring::accept(&server, theirs));
    (client.unwrap(), server.unwrap())
}

/// 建好的客户端（首段已经发了）和收完请求头、UUID 的对端。
async fn pair(capacity: usize) -> (Vision<DuplexStream>, SslStream<DuplexStream>) {
    let (client, mut server) = tls(capacity, SslVersion::TLS1_3).await;
    let mut client = Vision::new(Reply::new(client), UUID, REQUEST.to_vec(), None).unwrap();
    let first = async {
        let mut head = [0; REQUEST.len() + UUID_LEN];
        server.read_exact(&mut head).await.unwrap();
        assert_eq!(head, [REQUEST, &UUID].concat()[..]);
        block(&mut server).await
    };
    let (flushed, (command, content, padding)) = tokio::join!(client.flush(), first);
    flushed.unwrap();
    assert_eq!((command, content.len()), (0, 0));
    assert!(
        (900..1400).contains(&padding),
        "首段要盖住请求头: {padding}"
    );
    (client, server)
}

/// 对端读一个块：命令、内容、填充长度。
async fn block(server: &mut SslStream<DuplexStream>) -> (u8, Vec<u8>, usize) {
    let command = server.read_u8().await.unwrap();
    let content = server.read_u16().await.unwrap();
    let padding = usize::from(server.read_u16().await.unwrap());
    let mut body = vec![0; usize::from(content)];
    server.read_exact(&mut body).await.unwrap();
    server.read_exact(&mut vec![0; padding]).await.unwrap();
    (command, body, padding)
}

/// 对端发的块。
fn framed(command: u8, content: &[u8], padding: usize) -> Vec<u8> {
    let mut out = vec![command];
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(padding as u16).to_be_bytes());
    out.extend_from_slice(content);
    out.resize(out.len() + padding, 0xaa);
    out
}

fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 3, 3];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn client_hello() -> Vec<u8> {
    record(22, &[&[1][..], &[0; 300]].concat())
}

fn server_hello(tls13: bool) -> Vec<u8> {
    let mut body = vec![2, 0, 0, 0, 3, 3];
    body.extend([5; 32]);
    body.push(32);
    body.extend([6; 32]);
    body.extend([0x13, 0x01, 0]);
    let mut extensions = vec![0, 51, 0, 4, 1, 2, 3, 4];
    if tls13 {
        extensions.extend([0, 43, 0, 2, 3, 4]);
    }
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    record(22, &body)
}

/// 收块直到不是"继续"，返回内容和最后的命令。
async fn padded(server: &mut SslStream<DuplexStream>) -> (Vec<u8>, u8) {
    let mut all = Vec::new();
    loop {
        let (command, content, _) = block(server).await;
        all.extend(content);
        if command != CONTINUE {
            return (all, command);
        }
    }
}

/// 对端先回 ServerHello，客户端读到以后再发 `up`（按 `step` 切开写）。返回对端收到的两部分：
/// 填充的内容（连同 ClientHello）、之后的，和切换的命令。
async fn uplink(tls13: bool, up: &[u8], step: usize) -> (Vec<u8>, Vec<u8>, u8) {
    let (mut client, mut server) = pair(1 << 20).await;
    client.write_all(&client_hello()).await.unwrap();
    let hello = server_hello(tls13);
    let down = [REPLY, &UUID, &framed(CONTINUE, &hello, 30)].concat();
    server.write_all(&down).await.unwrap();
    let mut got = vec![0; hello.len()];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, hello);
    let write = async {
        for part in up.chunks(step) {
            client.write_all(part).await.unwrap();
        }
        client.shutdown().await.unwrap();
    };
    let read = async {
        let (content, command) = padded(&mut server).await;
        let mut rest = Vec::new();
        if command == DIRECT {
            // 直通：下面的管道上就是原样的数据，之后是 EOF，没有 close_notify
            server.get_mut().read_to_end(&mut rest).await.unwrap();
        } else {
            server.read_to_end(&mut rest).await.unwrap();
        }
        (content, rest, command)
    };
    tokio::join!(write, read).1
}

/// 内层是 TLS 1.3：不管应用怎么切着写，都正好在第一条应用数据记录结束的地方切到直通；
/// 1.2 在同一个位置停止填充，但留在外层 TLS 里。
#[tokio::test]
async fn uplink_switches_at_record_boundary() {
    let before = [record(20, &[1]), record(23, &[8; 9000])].concat();
    let after = [record(23, &[9; 700]), record(23, &[1; 20_000])].concat();
    let up = [&before[..], &after].concat();
    for step in [3, 777, before.len(), before.len() + 3, up.len()] {
        for (tls13, command) in [(true, DIRECT), (false, END)] {
            let (padded, rest, got) = uplink(tls13, &up, step).await;
            assert_eq!(got, command, "step {step}");
            assert!(padded == [client_hello(), before.clone()].concat());
            assert!(rest == after, "step {step}");
        }
    }
}

/// 内层不是 TLS：看完几段就不再填充，内容不变。
#[tokio::test]
async fn plain_uplink_stops_padding() {
    let (mut client, mut server) = pair(1 << 20).await;
    let parts: Vec<Vec<u8>> = (0..12u8).map(|i| vec![i; 100]).collect();
    for part in &parts {
        client.write_all(part).await.unwrap();
    }
    client.shutdown().await.unwrap();
    let (mut all, command) = padded(&mut server).await;
    assert_eq!((command, all.len()), (END, 800));
    server.read_to_end(&mut all).await.unwrap();
    assert_eq!(all, parts.concat());
}

/// 下行：块可以跨记录，直通的数据可以和切换的那条记录一起到、甚至有一部分还在那条记录里；
/// 直通之后的 EOF 是正常的 EOF。
#[tokio::test]
async fn downlink() {
    for size in [1, 5, 4096] {
        for (command, tail) in [(DIRECT, &b"in-tls"[..]), (DIRECT, b""), (END, b"in-tls")] {
            let (mut client, mut server) = pair(1 << 20).await;
            let down = [
                REPLY,
                &UUID,
                &framed(CONTINUE, b"", 0),
                &framed(CONTINUE, b"one", 600),
                &framed(CONTINUE, b"", 40),
                &framed(command, &[3; 5000], 7),
                tail,
            ]
            .concat();
            let (first, second) = down.split_at(REPLY.len() + 9);
            server.write_all(first).await.unwrap();
            server.write_all(second).await.unwrap();
            if command == DIRECT {
                server.get_mut().write_all(b"raw").await.unwrap();
                server.get_mut().shutdown().await.unwrap();
            } else {
                server.write_all(b"raw").await.unwrap();
                server.shutdown().await.unwrap();
            }
            let mut all = Vec::new();
            let mut buf = vec![0; size];
            loop {
                match client.read(&mut buf).await.unwrap() {
                    0 => break,
                    n => all.extend_from_slice(&buf[..n]),
                }
            }
            assert!(all == [b"one", &[3; 5000][..], tail, b"raw"].concat());
        }
    }
}

/// UDP 通道：第一个帧在首块里，填充到此为止；之后的内容再像 TLS 1.3 也一直留在外层 TLS 里。
#[tokio::test]
async fn udp_never_switches() {
    let (client, mut server) = tls(1 << 20, SslVersion::TLS1_3).await;
    let mut client =
        Vision::new(Reply::new(client), UUID, REQUEST.to_vec(), Some(b"open")).unwrap();
    client.flush().await.unwrap();
    let mut head = [0; REQUEST.len() + UUID_LEN];
    server.read_exact(&mut head).await.unwrap();
    let (command, content, padding) = block(&mut server).await;
    assert_eq!((command, &content[..]), (END, &b"open"[..]));
    assert!(padding >= 800);
    client.write_all(&client_hello()).await.unwrap();
    let hello = server_hello(true);
    let down = [REPLY, &UUID, &framed(CONTINUE, &hello, 0)].concat();
    server.write_all(&down).await.unwrap();
    client.read_exact(&mut vec![0; hello.len()]).await.unwrap();
    let app = record(23, &[1; 50]).repeat(3);
    client.write_all(&app).await.unwrap();
    client.shutdown().await.unwrap();
    let mut all = Vec::new();
    server.read_to_end(&mut all).await.unwrap();
    assert!(all == [client_hello(), app].concat());
}

/// 只有一个方向直通时，另一个方向照常走 TLS。
#[tokio::test]
async fn directions_switch_separately() {
    let (mut client, mut server) = pair(1 << 20).await;
    let down = [REPLY, &UUID, &framed(DIRECT, b"a", 0)].concat();
    server.write_all(&down).await.unwrap();
    server.get_mut().write_all(b"b").await.unwrap();
    let mut got = [0; 2];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ab");
    client.write_all(b"up").await.unwrap();
    client.flush().await.unwrap();
    let (command, content, _) = block(&mut server).await;
    assert_eq!((command, &content[..]), (CONTINUE, &b"up"[..]));
}

/// 写方向直通以后，读方向的 TLS 收到坏记录：BoringSSL 写的 alert 不混进直通的数据。
#[tokio::test]
async fn no_alert_after_switch() {
    let (mut client, mut server) = pair(1 << 20).await;
    client.write_all(&client_hello()).await.unwrap();
    let hello = server_hello(true);
    let down = [REPLY, &UUID, &framed(CONTINUE, &hello, 0)].concat();
    server.write_all(&down).await.unwrap();
    client.read_exact(&mut vec![0; hello.len()]).await.unwrap();
    let app = record(23, &[1; 50]);
    client.write_all(&app.repeat(2)).await.unwrap();
    server
        .get_mut()
        .write_all(&record(23, &[0; 40]))
        .await
        .unwrap();
    client.read_u8().await.unwrap_err();
    client.shutdown().await.unwrap();
    assert_eq!(padded(&mut server).await.1, DIRECT);
    let mut rest = Vec::new();
    server.get_mut().read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, app);
}

/// 管道很窄、对端读得慢：切换前后的字节不丢、不重、不乱序（排队的密文先发完才发直通的）。
#[tokio::test]
async fn backpressure() {
    let (mut client, mut server) = pair(300).await;
    let hello = server_hello(true);
    let mut before = client_hello();
    let up = [record(23, &[8; 16_000]), record(23, &[9; 16_000])].concat();
    let after = up[16_005..].to_vec();
    before.extend_from_slice(&up[..16_005]);
    let client = async move {
        client.write_all(&client_hello()).await.unwrap();
        let mut got = vec![0; hello.len()];
        client.read_exact(&mut got).await.unwrap();
        client.write_all(&up).await.unwrap();
        client.shutdown().await.unwrap();
    };
    let server = async move {
        let down = [REPLY, &UUID, &framed(CONTINUE, &server_hello(true), 0)].concat();
        server.write_all(&down).await.unwrap();
        server.flush().await.unwrap();
        let (content, command) = padded(&mut server).await;
        let mut rest = Vec::new();
        server.get_mut().read_to_end(&mut rest).await.unwrap();
        (content, command, rest)
    };
    let (_, (content, command, rest)) = tokio::join!(client, server);
    assert_eq!(command, DIRECT);
    assert!(content == before && rest == after);
}

/// 对方不填充、块不认识、块没收完就断了，都是错误；一个字节都没回、在块之间关掉是 EOF。
#[tokio::test]
async fn bad_downlink() {
    use io::ErrorKind::{InvalidData, UnexpectedEof};
    let good = [REPLY, &UUID, &framed(CONTINUE, b"abc", 9)].concat();
    let mut unknown = good.clone();
    unknown[REPLY.len() + UUID_LEN] = 3;
    let cases = [
        (&[][..], None),
        (&good, None),
        (REPLY, None),
        (&REPLY[..1], Some(UnexpectedEof)),
        (&REPLY[..3], Some(UnexpectedEof)),
        (&good[..10], Some(UnexpectedEof)),
        (&good[..REPLY.len() + UUID_LEN + 6], Some(UnexpectedEof)),
        (&good[..good.len() - 1], Some(UnexpectedEof)),
        (&[REPLY, &[1; 40]].concat(), Some(InvalidData)),
        (&[1; 40], Some(InvalidData)),
        (&unknown, Some(InvalidData)),
    ];
    for (down, expected) in cases {
        let (mut client, mut server) = pair(1 << 20).await;
        if !down.is_empty() {
            server.write_all(down).await.unwrap();
        }
        server.shutdown().await.unwrap();
        let result = client.read_to_end(&mut Vec::new()).await;
        assert_eq!(result.err().map(|e| e.kind()), expected, "{down:?}");
    }
}

/// 外层不是 TLS 1.3 时不用。
#[tokio::test]
async fn outer_tls12_is_refused() {
    let (client, _server) = tls(1 << 16, SslVersion::TLS1_2).await;
    let e = Vision::new(Reply::new(client), UUID, Vec::new(), None).err();
    assert_eq!(e.unwrap().kind(), io::ErrorKind::Unsupported);
}
