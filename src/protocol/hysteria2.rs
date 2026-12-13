//! Hysteria 2 协议的编解码（不碰网络），见 docs/design/hysteria2.md。
//!
//! 跑在 QUIC 上：先用一个 HTTP/3 请求认证（[`super::h3`]），之后
//! - TCP：每条连接一个双向流，客户端先写 TCPRequest，服务器回 TCPResponse，然后透传；
//! - UDP：QUIC datagram，每个是一个 UDPMessage（或它的一个分片）。
//!
//! 所有多字节整数是大端，变长整数是 QUIC 的 varint（RFC 9000 16 节）。

use std::io;

use crate::session::Address;

/// TCPRequest 的帧类型（varint）。
pub const TCP_REQUEST: u64 = 0x401;

/// 认证请求的 `:authority`、`:path`，成功的状态码。
pub const AUTH_HOST: &str = "hysteria";
pub const AUTH_PATH: &str = "/auth";
pub const AUTH_OK: u16 = 233;

/// 地址、消息、padding 的长度上限：对方写得再长也不收（和协议的参考实现一样，防止占内存）。
pub const MAX_ADDRESS: usize = 2048;
pub const MAX_MESSAGE: usize = 2048;
pub const MAX_PADDING: usize = 4096;

/// padding 的字符和各处的长度范围（左闭右开），只是为了打乱长度，对方忽略内容。
const PADDING_CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
pub const AUTH_PADDING: (usize, usize) = (256, 2048);
pub const TCP_PADDING: (usize, usize) = (64, 512);

/// 一个随机长度、随机内容的 padding 串。
pub fn padding((min, max): (usize, usize)) -> Vec<u8> {
    let mut seed = [0u8; 8];
    let _ = getrandom::fill(&mut seed);
    let mut x = u64::from_le_bytes(seed) | 1;
    let mut next = || {
        // xorshift64：只是为了长度和内容看起来随机，不需要密码学强度
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let len = min + (next() % (max - min) as u64) as usize;
    (0..len)
        .map(|_| PADDING_CHARS[(next() % PADDING_CHARS.len() as u64) as usize])
        .collect()
}

// ---- varint ----

/// varint 能表示的最大值（62 位）。
pub const VARINT_MAX: u64 = (1 << 62) - 1;

/// 编码 `v` 要几个字节。
pub fn varint_len(v: u64) -> usize {
    match v {
        0..=63 => 1,
        64..=16383 => 2,
        16384..=1_073_741_823 => 4,
        _ => 8,
    }
}

/// 把 `v` 追加到 `buf` 后面。`v` 超过 [`VARINT_MAX`] 是调用方的错。
pub fn put_varint(buf: &mut Vec<u8>, v: u64) {
    debug_assert!(v <= VARINT_MAX);
    match varint_len(v) {
        1 => buf.push(v as u8),
        2 => buf.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        4 => buf.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => buf.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// 从 `buf` 开头读一个 varint，返回值和占了几个字节。不完整时返回 None。
pub fn get_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1 << (first >> 6);
    let bytes = buf.get(..len)?;
    let mut v = u64::from(first & 0x3f);
    for b in &bytes[1..] {
        v = (v << 8) | u64::from(*b);
    }
    Some((v, len))
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// ---- TCP ----

/// TCPRequest：`0x401` 地址长度 地址（host:port） padding长度 padding。
pub fn write_tcp_request(buf: &mut Vec<u8>, dst: &Address) {
    let addr = dst.to_string();
    let padding = padding(TCP_PADDING);
    put_varint(buf, TCP_REQUEST);
    put_varint(buf, addr.len() as u64);
    buf.extend_from_slice(addr.as_bytes());
    put_varint(buf, padding.len() as u64);
    buf.extend_from_slice(&padding);
}

/// 解析 TCPResponse 的结果。
#[derive(Debug, PartialEq, Eq)]
pub enum TcpResponse {
    /// 还不完整，至少还要这么多字节（之后再试）。
    Incomplete,
    /// 完整的应答：服务器连上了没有、它给的说明，应答一共占几个字节（之后就是目标的数据）。
    Done {
        ok: bool,
        message: String,
        len: usize,
    },
}

/// TCPResponse：状态(1，0 成功) 消息长度 消息 padding长度 padding。
pub fn parse_tcp_response(buf: &[u8]) -> io::Result<TcpResponse> {
    let Some(&status) = buf.first() else {
        return Ok(TcpResponse::Incomplete);
    };
    let mut at = 1;
    let Some((msg_len, n)) = get_varint(&buf[at..]) else {
        return Ok(TcpResponse::Incomplete);
    };
    at += n;
    if msg_len > MAX_MESSAGE as u64 {
        return Err(invalid("hysteria2 应答的消息太长"));
    }
    let msg_len = msg_len as usize;
    let Some(message) = buf.get(at..at + msg_len) else {
        return Ok(TcpResponse::Incomplete);
    };
    at += msg_len;
    let Some((pad_len, n)) = get_varint(&buf[at..]) else {
        return Ok(TcpResponse::Incomplete);
    };
    at += n;
    if pad_len > MAX_PADDING as u64 {
        return Err(invalid("hysteria2 应答的 padding 太长"));
    }
    let end = at + pad_len as usize;
    if buf.len() < end {
        return Ok(TcpResponse::Incomplete);
    }
    Ok(TcpResponse::Done {
        ok: status == 0,
        message: String::from_utf8_lossy(message).into_owned(),
        len: end,
    })
}

/// TCPResponse 最长多少字节：状态 + 两个 varint + 消息 + padding。
pub const MAX_TCP_RESPONSE: usize = 1 + 8 + MAX_MESSAGE + 8 + MAX_PADDING;

// ---- UDP ----

/// UDPMessage 的头：会话 ID(4) 包 ID(2) 分片序号(1) 分片数(1) 地址长度(varint) 地址。之后到 datagram 末尾都是数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpHead<'a> {
    pub session: u32,
    pub packet: u16,
    pub frag: u8,
    pub frags: u8,
    pub addr: &'a [u8],
}

/// 固定部分的长度（不含地址长度的 varint 和地址）。
const UDP_FIXED: usize = 4 + 2 + 1 + 1;

impl UdpHead<'_> {
    pub fn len(&self) -> usize {
        UDP_FIXED + varint_len(self.addr.len() as u64) + self.addr.len()
    }

    pub fn write(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.session.to_be_bytes());
        buf.extend_from_slice(&self.packet.to_be_bytes());
        buf.push(self.frag);
        buf.push(self.frags);
        put_varint(buf, self.addr.len() as u64);
        buf.extend_from_slice(self.addr);
    }
}

/// 把写好的单包头改成分片头，地址和会话不动。
pub fn set_fragment(header: &mut [u8], packet: u16, frag: u8, frags: u8) {
    header[4..6].copy_from_slice(&packet.to_be_bytes());
    header[6] = frag;
    header[7] = frags;
}

/// 解析一个 datagram：返回头和数据从哪里开始。坏包返回 None（调用方丢掉）。
pub fn parse_udp(datagram: &[u8]) -> Option<(UdpHead<'_>, usize)> {
    let fixed = datagram.get(..UDP_FIXED)?;
    let session = u32::from_be_bytes(fixed[..4].try_into().unwrap());
    let packet = u16::from_be_bytes(fixed[4..6].try_into().unwrap());
    let (frag, frags) = (fixed[6], fixed[7]);
    let (addr_len, n) = get_varint(&datagram[UDP_FIXED..])?;
    if addr_len == 0 || addr_len > MAX_ADDRESS as u64 {
        return None;
    }
    let start = UDP_FIXED + n;
    let end = start + addr_len as usize;
    let addr = datagram.get(start..end)?;
    // 不分片的包（分片数 1）不看分片序号（协议说它没有意义）
    if frags == 0 || (frags > 1 && frag >= frags) {
        return None;
    }
    Some((
        UdpHead {
            session,
            packet,
            frag,
            frags,
            addr,
        },
        end,
    ))
}

/// 一个包重组时最多占多少字节：分片数 × 单个 datagram 的上限。
const MAX_REASSEMBLED: usize = 65535;

/// 一个会话的重组：一次只拼一个包（包 ID 变了就丢掉没拼完的），和协议的参考实现一样。
/// 分片乱序、重复都能处理；丢了一片整个包就丢了（下一个包 ID 来时清掉）。
#[derive(Default)]
pub struct Defrag {
    packet: u16,
    /// 每一片的数据，没到的是 None。空表示现在没在拼。
    parts: Vec<Option<Vec<u8>>>,
    have: usize,
    size: usize,
}

impl Defrag {
    /// 喂一个分片（`frags > 1`）。拼完时返回整个包的数据。超过 [`MAX_REASSEMBLED`] 的包丢掉。
    pub fn feed(&mut self, head: &UdpHead<'_>, data: &[u8]) -> Option<Vec<u8>> {
        if head.packet != self.packet || usize::from(head.frags) != self.parts.len() {
            self.packet = head.packet;
            self.parts.clear();
            self.parts.resize_with(usize::from(head.frags), || None);
            self.have = 0;
            self.size = 0;
        }
        let slot = &mut self.parts[usize::from(head.frag)];
        if slot.is_some() {
            return None;
        }
        if self.size + data.len() > MAX_REASSEMBLED {
            self.clear();
            return None;
        }
        self.have += 1;
        self.size += data.len();
        if self.have < usize::from(head.frags) {
            *slot = Some(data.to_vec());
            return None;
        }
        // 只剩刚到的这一片没存，直接拼进结果，乱序到达也一样。
        let mut out = Vec::with_capacity(self.size);
        for part in &self.parts {
            out.extend_from_slice(part.as_deref().unwrap_or(data));
        }
        self.clear();
        Some(out)
    }

    /// `head` 是不是正在拼的这个包（包 ID 和分片数都一样）。
    pub fn same_packet(&self, head: &UdpHead<'_>) -> bool {
        !self.parts.is_empty()
            && head.packet == self.packet
            && usize::from(head.frags) == self.parts.len()
    }

    /// 正在拼一个包。
    pub fn active(&self) -> bool {
        !self.parts.is_empty()
    }

    /// 这一片已经收到过。
    pub fn has(&self, head: &UdpHead<'_>) -> bool {
        self.same_packet(head) && self.parts[usize::from(head.frag)].is_some()
    }

    /// 现在拼到一半的包占着多少字节。
    #[cfg(test)]
    pub fn pending(&self) -> usize {
        self.size
    }

    pub fn clear(&mut self) {
        // 复用常见的两三片的槽位。偶尔来一个大包，不一直留着整张表。
        self.parts.clear();
        if self.parts.capacity() > 4 {
            self.parts = Vec::new();
        }
        self.have = 0;
        self.size = 0;
    }
}

/// 把数据按每片最多 `max_datagram` 字节（含头）切开。头放不下（地址太长）返回 None，分片超过 255 片也是。
/// 返回每一片数据的范围。
pub fn split(
    head_len: usize,
    data_len: usize,
    max_datagram: usize,
) -> Option<Vec<std::ops::Range<usize>>> {
    let per = max_datagram.checked_sub(head_len).filter(|&n| n > 0)?;
    let count = data_len.div_ceil(per).max(1);
    if count > usize::from(u8::MAX) {
        return None;
    }
    Some(
        (0..count)
            .map(|i| i * per..((i + 1) * per).min(data_len))
            .collect(),
    )
}

// ---- Salamander ----

/// Salamander 混淆：每个 QUIC 包前面加 8 字节随机盐，内容异或 BLAKE2b-256(密码 + 盐) 的循环。
pub struct Salamander {
    /// BLAKE2b-256 吃进密码之后的状态。每个包复制一份再吃进盐：不用每个包重算密码那部分，也不用分配。
    keyed: boring_sys::BLAKE2B_CTX,
}

pub const SALT_LEN: usize = 8;

/// 混淆密码最短几个字节（参考实现的下限）。
pub const SALAMANDER_MIN_KEY: usize = 4;

impl Salamander {
    pub fn new(password: &[u8]) -> Self {
        let mut keyed = std::mem::MaybeUninit::<boring_sys::BLAKE2B_CTX>::uninit();
        // SAFETY: Init 写满整个状态，Update 按给的长度读 password
        let keyed = unsafe {
            boring_sys::BLAKE2B256_Init(keyed.as_mut_ptr());
            boring_sys::BLAKE2B256_Update(
                keyed.as_mut_ptr(),
                password.as_ptr().cast(),
                password.len(),
            );
            keyed.assume_init()
        };
        Salamander { keyed }
    }

    fn mask(&self, salt: &[u8]) -> [u8; 32] {
        let mut ctx = self.keyed;
        let mut out = [0u8; 32];
        // SAFETY: ctx 是吃过密码的有效状态，salt 按长度读，输出正好 32 字节
        unsafe {
            boring_sys::BLAKE2B256_Update(&mut ctx, salt.as_ptr().cast(), salt.len());
            boring_sys::BLAKE2B256_Final(out.as_mut_ptr(), &mut ctx);
        }
        out
    }

    /// 混淆：`out` = 盐 + 异或后的 `packet`。
    pub fn seal(&self, packet: &[u8], out: &mut Vec<u8>) {
        let mut salt = [0u8; SALT_LEN];
        // BoringSSL 的用户态随机数（每个线程一个 DRBG），不像系统随机数那样每个包一次系统调用。
        // 它取不到熵时直接终止进程，不会返回失败
        boring::rand::rand_bytes(&mut salt).expect("BoringSSL 的 RAND_bytes 不返回失败");
        let mask = self.mask(&salt);
        out.clear();
        out.reserve(SALT_LEN + packet.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(packet);
        xor_cycle(&mut out[SALT_LEN..], &mask);
    }

    /// 解混淆，原地进行：返回解出的包在 `buf` 里的范围（去掉盐）。太短的包返回 None。
    pub fn open(&self, buf: &mut [u8]) -> Option<std::ops::Range<usize>> {
        if buf.len() <= SALT_LEN {
            return None;
        }
        let mask = self.mask(&buf[..SALT_LEN]);
        xor_cycle(&mut buf[SALT_LEN..], &mask);
        Some(SALT_LEN..buf.len())
    }
}

/// `data` 异或循环的 `mask`：按 32 字节一块做，编译器能用上向量指令（逐字节的 zip + cycle 用不上）。
fn xor_cycle(data: &mut [u8], mask: &[u8; 32]) {
    let (chunks, rest) = data.as_chunks_mut::<32>();
    for chunk in chunks {
        for (b, m) in chunk.iter_mut().zip(mask) {
            *b ^= m;
        }
    }
    for (b, m) in rest.iter_mut().zip(mask) {
        *b ^= m;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for v in [
            0,
            63,
            64,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            VARINT_MAX,
        ] {
            let mut buf = Vec::new();
            put_varint(&mut buf, v);
            assert_eq!(buf.len(), varint_len(v));
            assert_eq!(get_varint(&buf), Some((v, buf.len())));
            assert_eq!(get_varint(&buf[..buf.len() - 1]), None);
        }
        // RFC 9000 A.1 的例子
        assert_eq!(get_varint(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494878333, 4)));
        assert_eq!(get_varint(&[0x7b, 0xbd]), Some((15293, 2)));
        let mut buf = Vec::new();
        put_varint(&mut buf, TCP_REQUEST);
        assert_eq!(buf, [0x44, 0x01]);
    }

    #[test]
    fn tcp_request() {
        let mut buf = Vec::new();
        write_tcp_request(&mut buf, &Address::parse("[::1]:443").unwrap());
        assert_eq!(&buf[..2], &[0x44, 0x01]);
        assert_eq!(buf[2], 9);
        assert_eq!(&buf[3..12], b"[::1]:443");
        let (pad, n) = get_varint(&buf[12..]).unwrap();
        assert!((64..512).contains(&pad));
        assert_eq!(buf.len(), 12 + n + pad as usize);
        assert!(buf[12 + n..].iter().all(u8::is_ascii_alphanumeric));
    }

    #[test]
    fn tcp_response() {
        let mut resp = vec![1, 4];
        resp.extend_from_slice(b"nope");
        resp.push(3);
        resp.extend_from_slice(b"xyz");
        resp.extend_from_slice(b"data");
        for cut in 0..10 {
            assert_eq!(
                parse_tcp_response(&resp[..cut]).unwrap(),
                TcpResponse::Incomplete
            );
        }
        assert_eq!(
            parse_tcp_response(&resp).unwrap(),
            TcpResponse::Done {
                ok: false,
                message: "nope".into(),
                len: 10
            }
        );
        assert_eq!(
            parse_tcp_response(&[0, 0, 0]).unwrap(),
            TcpResponse::Done {
                ok: true,
                message: String::new(),
                len: 3
            }
        );
        // 消息、padding 太长
        let mut long = vec![0];
        put_varint(&mut long, MAX_MESSAGE as u64 + 1);
        assert!(parse_tcp_response(&long).is_err());
        let mut long = vec![0, 0];
        put_varint(&mut long, MAX_PADDING as u64 + 1);
        assert!(parse_tcp_response(&long).is_err());
    }

    #[test]
    fn udp_message() {
        let head = UdpHead {
            session: 7,
            packet: 0x1234,
            frag: 1,
            frags: 3,
            addr: b"example.com:53",
        };
        let mut buf = Vec::new();
        head.write(&mut buf);
        assert_eq!(buf.len(), head.len());
        buf.extend_from_slice(b"payload");
        let (parsed, at) = parse_udp(&buf).unwrap();
        assert_eq!(parsed, head);
        assert_eq!(&buf[at..], b"payload");
        // 坏包：截断、分片序号越界、地址长度 0
        assert!(parse_udp(&buf[..head.len() - 1]).is_none());
        let mut bad = buf.clone();
        bad[6] = 3;
        assert!(parse_udp(&bad).is_none());
        // 不分片时分片序号随便
        let mut single = buf.clone();
        single[6] = 9;
        single[7] = 1;
        assert!(parse_udp(&single).is_some());
        let mut bad = buf.clone();
        bad[7] = 0;
        assert!(parse_udp(&bad).is_none());
        let mut bad = buf[..8].to_vec();
        bad.push(0);
        assert!(parse_udp(&bad).is_none());
    }

    fn head(packet: u16, frag: u8, frags: u8) -> UdpHead<'static> {
        UdpHead {
            session: 1,
            packet,
            frag,
            frags,
            addr: b"1.1.1.1:53",
        }
    }

    #[test]
    fn defrag() {
        let mut d = Defrag::default();
        // 乱序、重复
        assert_eq!(d.feed(&head(5, 2, 3), b"cc"), None);
        assert_eq!(d.feed(&head(5, 0, 3), b"aa"), None);
        assert_eq!(d.feed(&head(5, 0, 3), b"xx"), None);
        assert_eq!(d.feed(&head(5, 1, 3), b"bb"), Some(b"aabbcc".to_vec()));
        assert_eq!(d.pending(), 0);
        // 新的包 ID 丢掉没拼完的
        assert_eq!(d.feed(&head(6, 0, 2), b"aa"), None);
        assert_eq!(d.feed(&head(7, 1, 2), b"bb"), None);
        assert_eq!(d.feed(&head(6, 1, 2), b"zz"), None);
        assert_eq!(d.feed(&head(6, 0, 2), b"yy"), Some(b"yyzz".to_vec()));
        // 太大的丢掉
        let big = vec![0; 40000];
        assert_eq!(d.feed(&head(8, 0, 2), &big), None);
        assert_eq!(d.feed(&head(8, 1, 2), &big), None);
        assert_eq!(d.pending(), 0);
    }

    #[test]
    fn split_sizes() {
        assert_eq!(split(10, 0, 100).unwrap(), vec![0..0]);
        assert_eq!(split(10, 90, 100).unwrap(), vec![0..90]);
        assert_eq!(split(10, 91, 100).unwrap(), vec![0..90, 90..91]);
        assert!(split(100, 1, 100).is_none());
        assert!(split(10, 90 * 256, 100).is_none());
        assert_eq!(split(10, 90 * 255, 100).unwrap().len(), 255);
    }

    #[test]
    fn salamander() {
        let s = Salamander::new(b"secret");
        let packet: Vec<u8> = (0..100).collect();
        let mut out = Vec::new();
        s.seal(&packet, &mut out);
        assert_eq!(out.len(), packet.len() + SALT_LEN);
        assert_ne!(&out[SALT_LEN..], &packet[..]);
        let range = s.open(&mut out).unwrap();
        assert_eq!(&out[range], &packet[..]);
        // 和参考实现一致：掩码是 BLAKE2b-256(密码 + 盐)
        let salt = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut sealed = salt.to_vec();
        sealed.extend_from_slice(&[0u8; 40]);
        let range = s.open(&mut sealed).unwrap();
        let mask = s.mask(&salt);
        assert_eq!(&sealed[range.clone()][..32], &mask);
        assert_eq!(&sealed[range][32..], &mask[..8]);
        assert!(s.open(&mut [0u8; SALT_LEN]).is_none());
        // BLAKE2b-256("abc")（RFC 7693 附录 A 用的输入）
        let mask = Salamander::new(b"ab").mask(b"c");
        let hex: String = mask.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    /// 先吃密码、再复制状态吃盐，和一次算整串一样：密码跨过 BLAKE2b 的 128 字节块边界时也一样。
    /// 按块异或和逐字节异或结果相同。
    #[test]
    fn salamander_keyed_state_and_xor() {
        for key_len in [4, 63, 127, 128, 129, 300] {
            let key: Vec<u8> = (0..key_len).map(|i| (i * 7 + 3) as u8).collect();
            let salt = [9u8, 8, 7, 6, 5, 4, 3, 2];
            let mut whole = key.clone();
            whole.extend_from_slice(&salt);
            let mut expected = [0u8; 32];
            // SAFETY: 输入长度如实传入，输出 32 字节
            unsafe { boring_sys::BLAKE2B256(whole.as_ptr(), whole.len(), expected.as_mut_ptr()) };
            assert_eq!(
                Salamander::new(&key).mask(&salt),
                expected,
                "密码 {key_len} 字节"
            );
        }
        let mask: [u8; 32] = std::array::from_fn(|i| (i * 13 + 1) as u8);
        for len in [0, 1, 31, 32, 33, 64, 100, 1452] {
            let data: Vec<u8> = (0..len).map(|i| (i * 31) as u8).collect();
            let mut fast = data.clone();
            xor_cycle(&mut fast, &mask);
            let slow: Vec<u8> = data
                .iter()
                .zip(mask.iter().cycle())
                .map(|(b, m)| b ^ m)
                .collect();
            assert_eq!(fast, slow, "长度 {len}");
        }
    }

    #[test]
    fn padding_shape() {
        for _ in 0..100 {
            let p = padding(AUTH_PADDING);
            assert!((256..2048).contains(&p.len()));
            assert!(p.iter().all(u8::is_ascii_alphanumeric));
        }
    }
}
