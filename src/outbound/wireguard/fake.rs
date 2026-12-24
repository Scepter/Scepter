//! 测试用的 WireGuard 对端：用 boringtun 从另一头解密、加密，收发内层 IP 包。

use boringtun::noise::TunnResult;

use super::*;

/// 两边的密钥（固定的，测试用）。
pub const OURS: [u8; 32] = [1; 32];
pub const THEIRS: [u8; 32] = [2; 32];

pub fn public_b64(private: [u8; 32]) -> String {
    let public = PublicKey::from(&StaticSecret::from(private));
    base64::engine::general_purpose::STANDARD.encode(public.as_bytes())
}

pub fn private_b64(private: [u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(private)
}

pub struct Peer {
    pub socket: UdpSocket,
    tunn: Tunn,
    /// 最后一次收到包的来源（scepter 的外层地址）。
    scepter: Option<SocketAddr>,
}

impl Peer {
    pub async fn new() -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tunn = Tunn::new(
            StaticSecret::from(THEIRS),
            PublicKey::from(&StaticSecret::from(OURS)),
            None,
            None,
            7,
            None,
        );
        Peer {
            socket,
            tunn,
            scepter: None,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.socket.local_addr().unwrap()
    }

    /// 等下一个内层包（握手自己处理）。
    pub async fn recv(&mut self) -> Vec<u8> {
        let mut datagram = vec![0u8; 65535];
        let mut out = vec![0u8; 65535];
        loop {
            let (n, from) = self.socket.recv_from(&mut datagram).await.unwrap();
            self.scepter = Some(from);
            let mut first = true;
            loop {
                let input: &[u8] = if first { &datagram[..n] } else { &[] };
                first = false;
                match self.tunn.decapsulate(Some(from.ip()), input, &mut out) {
                    TunnResult::WriteToNetwork(packet) => {
                        self.socket.send_to(packet, from).await.unwrap();
                    }
                    TunnResult::WriteToTunnelV4(packet, _)
                    | TunnResult::WriteToTunnelV6(packet, _) => return packet.to_vec(),
                    _ => break,
                }
            }
        }
    }

    /// 主动连 scepter（它在 `addr` 监听）：之后 [`send`](Self::send) 的包先触发握手。
    pub fn connect_to(&mut self, addr: SocketAddr) {
        self.scepter = Some(addr);
    }

    /// 改掉认证标签的最后一位，外层包头和会话编号仍然有效。
    pub async fn send_corrupted(&mut self, packet: &[u8]) {
        let mut out = vec![0; packet.len() + 148];
        let TunnResult::WriteToNetwork(data) = self.tunn.encapsulate(packet, &mut out) else {
            panic!("还没握手");
        };
        *data.last_mut().unwrap() ^= 1;
        self.socket
            .send_to(data, self.scepter.unwrap())
            .await
            .unwrap();
    }

    /// 发一个内层包给 scepter（之前要收到过它的包）。
    pub async fn send(&mut self, packet: &[u8]) {
        // 握手发起包 148 字节：小包触发握手时缓冲也要放得下
        let mut out = vec![0u8; packet.len().max(148) + 64];
        if let TunnResult::WriteToNetwork(data) = self.tunn.encapsulate(packet, &mut out) {
            self.socket
                .send_to(data, self.scepter.expect("先收到过包"))
                .await
                .unwrap();
        }
    }
}

/// 端点的配置：本端 10.77.0.2 / fd77::2，对端承载 10.77.0.0/24、fd77::/64。
pub fn endpoint(peer: SocketAddr) -> String {
    format!(
        "endpoints:
  - tag: wg
    type: wireguard
    address: [10.77.0.2/32, 'fd77::2/128']
    private-key: '{}'
    peers:
      - server: '{peer}'
        public-key: '{}'
        allowed-ips: [10.77.0.0/24, 'fd77::/64']
",
        private_b64(OURS),
        public_b64(THEIRS)
    )
}
