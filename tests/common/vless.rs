//! 测试用的 vless 服务端（没有 flow）：TLS、ws 用 trojan 服务端的，vless 字节在这里独立解析。

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::trojan::{BANNER, BANNER_PORT, tls_acceptor, ws_accept};

pub const UUID: &str = "11223344-5566-7788-99aa-bbccddeeff00";

pub struct VlessServer {
    pub addr: SocketAddr,
    /// 信任它的 CA（PEM）。
    pub ca: String,
    /// 每个请求：命令，UDP 时后面跟着 New 帧和每个 Keep 帧的目标。
    pub seen: Arc<Mutex<Vec<(u8, SocketAddr)>>>,
}

pub async fn start(ws: bool, tls: bool) -> VlessServer {
    let (acceptor, ca) = tls_acceptor();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let (acceptor, record) = (acceptor.clone(), record.clone());
            tokio::spawn(async move {
                match (tls, ws) {
                    (false, false) => serve(tcp, record).await,
                    (false, true) => serve(ws_accept(tcp).await.0, record).await,
                    (true, _) => {
                        let Ok(tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        if ws {
                            serve(ws_accept(tls).await.0, record).await
                        } else {
                            serve(tls, record).await
                        }
                    }
                }
            });
        }
    });
    VlessServer { addr, ca, seen }
}

/// 端口在前的地址，域名一律当成 127.0.0.1。
async fn read_addr<R: AsyncRead + Unpin>(r: &mut R) -> std::io::Result<SocketAddr> {
    let port = r.read_u16().await?;
    let ip: std::net::IpAddr = match r.read_u8().await? {
        1 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            b.into()
        }
        2 => {
            let mut b = vec![0u8; r.read_u8().await?.into()];
            r.read_exact(&mut b).await?;
            [127, 0, 0, 1].into()
        }
        3 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            b.into()
        }
        atyp => panic!("地址类型 {atyp}"),
    };
    Ok((ip, port).into())
}

async fn serve<S>(mut stream: S, record: Arc<Mutex<Vec<(u8, SocketAddr)>>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut head = [0u8; 18];
    if stream.read_exact(&mut head).await.is_err() {
        return;
    }
    let uuid = u128::from_str_radix(&UUID.replace('-', ""), 16).unwrap();
    if head[1..17] != uuid.to_be_bytes() {
        // 用户不对：什么都不回，直接关
        return;
    }
    assert_eq!((head[0], head[17]), (0, 0), "版本、附加信息长度");
    let cmd = stream.read_u8().await.unwrap();
    match cmd {
        1 => {
            let target = read_addr(&mut stream).await.unwrap();
            record.lock().unwrap().push((cmd, target));
            if target.port() == BANNER_PORT {
                stream.write_all(&[0, 0]).await.unwrap();
                stream.write_all(BANNER).await.unwrap();
                stream.flush().await.unwrap();
                let _ = stream.read_u8().await;
                return;
            }
            let Ok(mut remote) = TcpStream::connect(target).await else {
                return;
            };
            // 应答头等目标有数据了才发，和数据一起（带附加信息，客户端要跳过）
            let (mut up_r, mut down_w) = tokio::io::split(stream);
            let (mut r, mut w) = remote.split();
            let up = async {
                let _ = tokio::io::copy(&mut up_r, &mut w).await;
                let _ = w.shutdown().await;
            };
            let down = async {
                let mut buf = vec![0u8; 16 * 1024];
                let mut head = vec![0, 3, 1, 2, 3];
                while let Ok(n @ 1..) = r.read(&mut buf).await {
                    head.extend_from_slice(&buf[..n]);
                    if down_w.write_all(&head).await.is_err() || down_w.flush().await.is_err() {
                        break;
                    }
                    head.clear();
                }
                let _ = down_w.shutdown().await;
            };
            tokio::join!(up, down);
        }
        3 => udp(stream, record).await,
        _ => panic!("未知的 vless 命令 {cmd}"),
    }
}

async fn udp<S>(stream: S, record: Arc<Mutex<Vec<(u8, SocketAddr)>>>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let (mut read, mut write) = tokio::io::split(stream);
    let recv = socket.clone();
    let down = tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        let mut head = vec![0, 0];
        while let Ok((n, SocketAddr::V4(from))) = recv.recv_from(&mut buf).await {
            // 每个包前面放一个带数据的保活帧，客户端要跳过
            head.extend_from_slice(&[0, 4, 0, 0, 4, 1, 0, 3, 9, 9, 9]);
            head.extend_from_slice(&[0, 12, 0, 0, 2, 1, 2]);
            head.extend_from_slice(&from.port().to_be_bytes());
            head.push(1);
            head.extend_from_slice(&from.ip().octets());
            head.extend_from_slice(&(n as u16).to_be_bytes());
            head.extend_from_slice(&buf[..n]);
            if write.write_all(&head).await.is_err() || write.flush().await.is_err() {
                break;
            }
            head.clear();
        }
    });
    let mut expected = [1, 0]; // 第一个帧是 New，不带数据；之后是带数据的 Keep
    while let Ok(meta) = read.read_u16().await {
        let mut head = [0u8; 5];
        read.read_exact(&mut head).await.unwrap();
        assert_eq!(head, [0, 0, expected[0], expected[1], 2]);
        let to = read_addr(&mut read).await.unwrap();
        assert_eq!(meta, 12, "测试只用 IPv4");
        record.lock().unwrap().push((3, to));
        if expected == [2, 1] {
            let mut data = vec![0u8; read.read_u16().await.unwrap().into()];
            read.read_exact(&mut data).await.unwrap();
            let _ = socket.send_to(&data, to).await;
        }
        expected = [2, 1];
    }
    down.abort();
}
