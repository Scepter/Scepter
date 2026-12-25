//! 集成测试共用的小服务器和工具。每个测试文件只用到其中一部分。
#![allow(dead_code)]

pub mod hysteria2;
pub mod trojan;
pub mod vless;

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use scepter::{Config, Instance, Prepared};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub const TIMEOUT: Duration = Duration::from_secs(5);
pub const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

pub async fn start(text: &str) -> Instance {
    let prepared = Prepared::new(Config::parse(text).unwrap()).await.unwrap();
    Instance::start(prepared).await.unwrap()
}

/// 一个 TCP、UDP 都空着的本地端口，交给被测的入站自己去监听。
///
/// 不用"绑 0 端口再放掉"：并行的测试随时在拿系统分配的临时端口，放掉之后、入站监听之前可能被抢走。
/// 这里从临时端口范围（Linux 从 32768 起，macOS 从 49152 起）之外按顺序发，每个进程从不同的位置开始。
pub async fn free_port() -> u16 {
    use std::sync::atomic::{AtomicU32, Ordering};
    const FIRST: u32 = 20000;
    const COUNT: u32 = 12000;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let start = std::process::id().wrapping_mul(97);
    for _ in 0..COUNT {
        let n = start.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = (FIRST + n % COUNT) as u16;
        let tcp = TcpListener::bind(("127.0.0.1", port)).await;
        let udp = UdpSocket::bind(("127.0.0.1", port)).await;
        match (tcp, udp) {
            (Ok(_), Ok(_)) => return port,
            (Err(e), _) | (_, Err(e)) if e.kind() != std::io::ErrorKind::AddrInUse => {
                panic!("试端口 {port}: {e}")
            }
            _ => {}
        }
    }
    panic!("没有空闲的端口")
}

/// 起一个 UDP 服务器，每收到一个包，用 `respond(数据, 发送方)` 的结果回复。
pub async fn server(respond: fn(&[u8], SocketAddr) -> Vec<u8>) -> SocketAddr {
    server_on(LOCAL, respond).await.unwrap()
}

/// 起一个 DNS 服务器，同一个端口上 UDP 和 TCP（2 字节长度 + 报文）都用 `respond` 回答。
/// TCP 来的查询，内核问 `udp://` 上游也用 TCP（docs/design/dns-transport.md 3.2）。
pub async fn dns_server(respond: fn(&[u8], SocketAddr) -> Vec<u8>) -> SocketAddr {
    let listener = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = UdpSocket::bind(addr).await.unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            socket
                .send_to(&respond(&buf[..n], from), from)
                .await
                .unwrap();
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut stream, from) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                while let Ok(len) = stream.read_u16().await {
                    let mut query = vec![0u8; len.into()];
                    if stream.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    let response = respond(&query, from);
                    let mut framed = (response.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&response);
                    if stream.write_all(&framed).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// 在 `ip` 上起一个 [`server`]。这个 IP 不能用时（比如 macOS 默认没有 127.0.0.2）返回 None。
pub async fn server_on(
    ip: Ipv4Addr,
    respond: fn(&[u8], SocketAddr) -> Vec<u8>,
) -> Option<SocketAddr> {
    let socket = UdpSocket::bind((ip, 0)).await.ok()?;
    big_send_buffer(&socket);
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            socket
                .send_to(&respond(&buf[..n], from), from)
                .await
                .unwrap();
        }
    });
    Some(addr)
}

/// 测试自己的 UDP socket 也要能发大包：Apple 上默认的发送缓冲只有 9216 字节，更大的包发不出去。
pub fn big_send_buffer(socket: &UdpSocket) {
    socket2::SockRef::from(socket)
        .set_send_buffer_size(65535)
        .unwrap();
}

/// 原样发回。
pub fn echo(data: &[u8], _: SocketAddr) -> Vec<u8> {
    data.to_vec()
}

/// 假 DNS：A 记录一律回答 127.0.0.1，其他类型回答"没有记录"。
/// 只留头和问题（查询带的 OPT 等附加记录去掉），记录类型从问题里读。
pub fn fake_dns(query: &[u8], _: SocketAddr) -> Vec<u8> {
    let mut end = 12;
    while query[end] != 0 {
        end += 1 + usize::from(query[end]);
    }
    end += 5;
    let mut response = query[..end].to_vec();
    response[2] |= 0x80; // 这是应答
    response[10..12].fill(0);
    let qtype = u16::from_be_bytes([query[end - 4], query[end - 3]]);
    if qtype == 1 {
        response[7] = 1; // 1 条回答
        // 名字指回问题里的域名，A，IN，TTL 60，4 字节
        response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
    }
    response
}

/// 查询 example.com 的 A 记录，ID 是 0x1234。
pub fn dns_query() -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

/// 回复它看到的发送方地址，像 STUN 那样。
pub fn whoami(_: &[u8], from: SocketAddr) -> Vec<u8> {
    from.to_string().into_bytes()
}

/// socks5 地址：ATYP + 地址 + 端口。
pub fn ip_addr(addr: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(addr) = addr else {
        unreachable!()
    };
    let mut out = vec![1];
    out.extend_from_slice(&addr.ip().octets());
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

pub fn domain_addr(domain: &str, port: u16) -> Vec<u8> {
    let mut out = vec![3, domain.len() as u8];
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    out
}

/// 一个最简单的 socks5 UDP 客户端。
pub struct Client {
    /// 控制连接，关联期间要一直开着。
    _control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
}

impl Client {
    pub async fn associate(proxy: u16) -> Client {
        let mut control = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut resp = [0u8; 2];
        control.read_exact(&mut resp).await.unwrap();
        assert_eq!(resp, [5, 0]);
        // UDP ASSOCIATE，客户端地址填 0.0.0.0:0
        control
            .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut reply = [0u8; 10];
        control.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[..4], [5, 0, 0, 1], "关联失败或中继地址不是 IPv4");
        let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
        let port = u16::from_be_bytes([reply[8], reply[9]]);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        big_send_buffer(&socket);
        Client {
            _control: control,
            socket,
            relay: (ip, port).into(),
        }
    }

    /// 发一个包给 `dst`（socks5 地址）。
    pub async fn send(&self, dst: &[u8], data: &[u8]) {
        let mut packet = vec![0, 0, 0];
        packet.extend_from_slice(dst);
        packet.extend_from_slice(data);
        self.socket.send_to(&packet, self.relay).await.unwrap();
    }

    /// 等一个回包，返回它的发送方（socks5 地址）和数据。超时返回 None。
    pub async fn try_recv(&self, timeout: Duration) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut buf = vec![0u8; 65535];
        let (n, from) = tokio::time::timeout(timeout, self.socket.recv_from(&mut buf))
            .await
            .ok()?
            .unwrap();
        assert_eq!(from, self.relay, "回包要从中继发来");
        assert_eq!(buf[..3], [0, 0, 0]);
        let addr_len = match buf[3] {
            1 => 1 + 4 + 2,
            3 => 1 + 1 + buf[4] as usize + 2,
            atyp => panic!("回包的地址类型 {atyp}"),
        };
        Some((buf[3..3 + addr_len].to_vec(), buf[3 + addr_len..n].to_vec()))
    }

    pub async fn recv(&self) -> (Vec<u8>, Vec<u8>) {
        self.try_recv(TIMEOUT).await.expect("等回包超时")
    }

    /// 发一个包，等回包。
    pub async fn exchange(&self, dst: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        self.send(dst, data).await;
        self.recv().await
    }
}

/// 接受连接，先回 `name`，之后原样发回。
pub async fn name_server(name: u8) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                stream.write_all(&[name]).await.unwrap();
                let (mut r, mut w) = stream.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

/// 经过 socks5 代理 `proxy` 连到 127.0.0.1:7，返回连接和对面报的名字。
pub async fn connect_named(proxy: u16) -> (TcpStream, u8) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy)).await.unwrap();
    stream.write_all(&[5, 1, 0]).await.unwrap();
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp, [5, 0]);
    stream
        .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 7])
        .await
        .unwrap();
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0, "CONNECT 失败");
    let mut name = [0u8; 1];
    tokio::time::timeout(TIMEOUT, stream.read_exact(&mut name))
        .await
        .expect("等名字超时")
        .unwrap();
    (stream, name[0])
}
