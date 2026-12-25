//! `ssid` 规则：宿主报告 Wi-Fi 的名字，规则的结果跟着变；只有变了才关掉已有的连接。
#![cfg(desktop)]

mod common;

use std::io::ErrorKind;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use common::{TIMEOUT, free_port, start};
use scepter::Instance;

/// 连上来就先发一个字节 `name`，之后原样发回。
async fn named(name: u8) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = stream.write_all(&[name]).await;
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// `Home`、`Office` 去 `h`，`Office` 另有一条只管 UDP 的规则，其余去 `x`。
async fn instance(port: u16) -> Instance {
    let (home, other) = (named(b'h').await, named(b'x').await);
    start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules:
    - {{ match: {{ ssid: [Home, Office] }}, action: {{ type: route, outbound: direct, override: '{home}' }} }}
    - {{ match: {{}}, action: {{ type: route, outbound: direct, override: '{other}' }} }}
  final: direct"
    ))
    .await
}

/// 连一条，返回它和对面是谁。
async fn connect(port: u16) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut name = [0];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut name))
        .await
        .unwrap()
        .unwrap();
    (stream, name[0])
}

async fn assert_alive(stream: &mut TcpStream) {
    stream.write_all(b"ping").await.unwrap();
    let mut got = [0; 4];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"ping");
}

async fn assert_reset(stream: &mut TcpStream) {
    let end = tokio::time::timeout(TIMEOUT, stream.read(&mut [0])).await;
    assert_eq!(end.unwrap().unwrap_err().kind(), ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn follows_wifi() {
    let port = free_port().await;
    let instance = instance(port).await;
    let control = instance.control();
    assert!(control.uses_ssid());

    let (mut before, name) = connect(port).await;
    assert_eq!(name, b'x', "还不知道名字时不命中");
    // 规则没提到的名字：结果没变，连接不断
    control.set_ssid(Some("Cafe"));
    assert_alive(&mut before).await;

    control.set_ssid(Some("Home"));
    assert_reset(&mut before).await;
    let (mut home, name) = connect(port).await;
    assert_eq!(name, b'h');
    // 同名（mesh 漫游）、同一条规则里的另一个名字：不断
    control.set_ssid(Some("Home"));
    control.set_ssid(Some("Office"));
    assert_alive(&mut home).await;

    control.set_ssid(None);
    assert_reset(&mut home).await;
    assert_eq!(connect(port).await.1, b'x');
}

/// 换了网，名字作废，等新报来的；只是没网，名字留着。
#[tokio::test]
async fn path_change_forgets_name() {
    let port = free_port().await;
    let instance = instance(port).await;
    let control = instance.control();
    // 环回网卡一定有地址，当作默认网卡
    let loopback = getifaddrs::getifaddrs()
        .unwrap()
        .find(|i| i.flags.contains(getifaddrs::InterfaceFlags::LOOPBACK))
        .and_then(|i| i.index)
        .unwrap();
    control.path_updated(loopback);
    control.set_ssid(Some("Home"));
    let (mut home, name) = connect(port).await;
    assert_eq!(name, b'h');

    control.path_updated(0);
    control.path_updated(loopback);
    assert_alive(&mut home).await;
    assert_eq!(connect(port).await.1, b'h');

    // 换到别的网卡
    control.path_updated(u32::MAX);
    assert_reset(&mut home).await;
    let (mut away, name) = connect(port).await;
    assert_eq!(name, b'x');
    // 晚一点报来还是同一个名字：结果又变了，这期间建的连接要重来
    tokio::time::sleep(Duration::from_millis(50)).await;
    control.set_ssid(Some("Home"));
    assert_reset(&mut away).await;
    assert_eq!(connect(port).await.1, b'h');
}

/// 等首包的时候换了网：前一段是按原来的 Wi-Fi 判的，连接直接结束，不再拨出去。
#[tokio::test]
async fn change_while_sniffing() {
    let port = free_port().await;
    let far = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let instance = start(&format!(
        "dns: {{ servers: [{{ tag: d, address: 'udp://127.0.0.1:1' }}], final: d }}
inbounds: [{{ tag: in, type: direct, listen: '127.0.0.1:{port}' }}]
outbounds: [{{ tag: direct, type: direct }}]
route:
  rules:
    - {{ match: {{}}, action: {{ type: sniff, protocol: [http], timeout: 2s }} }}
    - {{ match: {{ ssid: Home }}, action: {{ type: reject }} }}
    - {{ match: {{}}, action: {{ type: route, outbound: direct, override: '{}' }} }}
  final: direct",
        far.local_addr().unwrap()
    ))
    .await;
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stream.write_all(b"GET /").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    instance.control().set_ssid(Some("Home"));
    assert_reset(&mut stream).await;
    let dialed = tokio::time::timeout(Duration::from_millis(100), far.accept()).await;
    assert!(dialed.is_err(), "不该拨出去");
}
