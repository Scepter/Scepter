//! QUIC Initial 里 ClientHello 的 SNI（RFC 9000 17.2.2、RFC 9001 第 5 节、RFC 9369）。
//!
//! Initial 包是加密的，但密钥只由客户端选的目标连接 ID 推出来，谁都能解：HKDF-SHA256 推出密钥，
//! 去掉头部保护（AES-128-ECB），解密（AES-128-GCM），取出 CRYPTO 帧，按偏移拼成 ClientHello。
//!
//! 一个 flow 的包一个个喂进来（[`Quic::feed`]）：ClientHello 大了（带 ML-KEM 的 Chrome）会分在几个 Initial 包里，
//! Chrome 还会把 CRYPTO 帧打乱顺序、拆碎，所以要按偏移重组。一个数据报里可能粘着几个 QUIC 包，都看。

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boring::symm::{Cipher, Crypter, Mode};

use super::{Found, Parsed, Protocol, Sniffed, tls};

const V1: u32 = 0x0000_0001;
const V2: u32 = 0x6b33_43cf;
/// 初始密钥的盐（RFC 9001 5.2、RFC 9369 3.3.1）。
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];
/// ClientHello 最多拼这么长。现在的浏览器带上 ML-KEM 也就两三 KiB，和 TCP 的读取上限差不多。
const MAX_CRYPTO: usize = 16 * 1024;
/// 收到的 CRYPTO 数据最多分成几段（还没连起来的空洞）。
const MAX_RANGES: usize = 32;
const TAG: usize = 16;
const SAMPLE: usize = 16;

/// 一个 flow 的 QUIC 嗅探状态。
#[derive(Default)]
pub struct Quic {
    /// 第一个解开的 Initial 的密钥（版本、目标连接 ID）：之后只收这个握手的包。
    /// 同一对地址上可能有别的 QUIC 连接，它们的 CRYPTO 不能拼进来。
    keys: Option<Keys>,
    /// 解开过包没有：没有时 `keys` 只是试过的，换个目标连接 ID 可以再试。
    locked: bool,
    /// 按偏移放的 CRYPTO 数据，长度是收到的最大结尾。
    crypto: Vec<u8>,
    /// `crypto` 里收到了的区间（开始，结尾），按开始排好、互不相连。
    ranges: Vec<(usize, usize)>,
}

/// 一个目标连接 ID 的客户端 Initial 密钥。客户端在收到服务器回应之前，所有 Initial 都用同一个目标连接 ID。
struct Keys {
    dcid: Vec<u8>,
    version: u32,
    aead: AeadCtx,
    iv: [u8; 12],
    hp: Crypter,
}

impl Quic {
    /// 喂一个客户端发出的数据报。嗅出了、或者确定不是 QUIC（或者拼不出 ClientHello），之后就不用再喂了。
    pub fn feed(&mut self, datagram: &[u8]) -> Sniffed {
        let mut at = 0;
        while let Some(packet) = Packet::parse(&datagram[at..]) {
            let bytes = &datagram[at..at + packet.end];
            at += packet.end;
            if !packet.initial {
                continue;
            }
            let Some(plain) = self.open(&packet, bytes) else {
                continue;
            };
            // 解开了的包里帧不对（只有客户端自己能做到）、CRYPTO 超出上限或者和收过的对不上：不猜了
            if self.frames(&plain).is_none() {
                return Sniffed::No;
            }
        }
        if !self.locked {
            return Sniffed::No;
        }
        let prefix = self
            .ranges
            .first()
            .map_or(0, |&(start, end)| if start == 0 { end } else { 0 });
        let Some(&[kind, a, b, c]) = self.crypto.get(..4).filter(|_| prefix >= 4) else {
            return Sniffed::More;
        };
        let total = 4 + (usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c));
        if kind != 1 || total > MAX_CRYPTO {
            return Sniffed::No;
        }
        if prefix < total {
            return Sniffed::More;
        }
        match tls::client_hello(&self.crypto[..total]) {
            Parsed::Host(domain) => Sniffed::Found(Found {
                protocol: Protocol::Quic,
                domain,
            }),
            _ => Sniffed::No,
        }
    }

    /// 去掉头部保护、解密一个 Initial 包，返回明文（帧）。解不开（不是 QUIC、被篡改）、
    /// 不是锁定的那个握手的，返回 None。
    fn open(&mut self, packet: &Packet, bytes: &[u8]) -> Option<Vec<u8>> {
        let pn = packet.pn_offset;
        // 先做不花钱的检查：放得下样本和认证标签
        if bytes.len() < pn + 4 + SAMPLE || bytes.len() < pn + 1 + TAG {
            return None;
        }
        let dcid = packet.dcid(bytes);
        let same = self
            .keys
            .as_ref()
            .is_some_and(|k| k.dcid == dcid && k.version == packet.version);
        if !same {
            if self.locked {
                return None;
            }
            self.keys = Some(Keys::new(dcid, packet.version)?);
        }
        let keys = self.keys.as_mut()?;
        // 样本从包号字段开头往后 4 字节取（RFC 9001 5.4.2）
        let sample = &bytes[pn + 4..pn + 4 + SAMPLE];
        let mut mask = [0u8; SAMPLE * 2];
        keys.hp.update(sample, &mut mask).ok()?;
        let first = bytes[0] ^ (mask[0] & 0x0f);
        let pn_len = usize::from(first & 0x03) + 1;
        let payload = pn + pn_len;
        if bytes.len() < payload + TAG {
            return None;
        }
        let mut header = bytes[..payload].to_vec();
        header[0] = first;
        let mut number = 0u64;
        for i in 0..pn_len {
            header[pn + i] ^= mask[1 + i];
            number = number << 8 | u64::from(header[pn + i]);
        }
        // 收到服务器的确认之前，客户端发的包号都是完整编码的（RFC 9000 17.1），截断的包号就是完整的
        let mut nonce = keys.iv;
        for (n, b) in nonce[4..].iter_mut().zip(number.to_be_bytes()) {
            *n ^= b;
        }
        let (ciphertext, tag) = bytes[payload..].split_at(bytes.len() - payload - TAG);
        let mut plain = ciphertext.to_vec();
        keys.aead
            .open_in_place_mut(&nonce, &mut plain, tag, &header)
            .ok()?;
        self.locked = true;
        Some(plain)
    }

    /// 处理一个 Initial 包里的帧，收下 CRYPTO 数据。Initial 里只能有 PADDING、PING、ACK、CRYPTO、
    /// CONNECTION_CLOSE（RFC 9000 12.4），别的、截断的都算不对，返回 None。
    fn frames(&mut self, mut plain: &[u8]) -> Option<()> {
        while let Some((&kind, rest)) = plain.split_first() {
            plain = rest;
            match kind {
                0x00 | 0x01 => {}
                0x02 | 0x03 => skip_ack(&mut plain, kind == 0x03)?,
                0x06 => {
                    let (offset, data) = crypto_frame(&mut plain)?;
                    self.insert(offset, data)?;
                }
                0x1c => skip_close(&mut plain)?,
                _ => return None,
            }
        }
        Some(())
    }

    /// 收下一段 CRYPTO 数据。重传、重叠的部分要和收过的一样；超出上限、空洞太多返回 None。
    fn insert(&mut self, offset: u64, data: &[u8]) -> Option<()> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(data.len()).filter(|&e| e <= MAX_CRYPTO)?;
        if data.is_empty() {
            return Some(());
        }
        // 和收过的重叠的部分要一样
        for &(s, e) in &self.ranges {
            let (from, to) = (s.max(start), e.min(end));
            if from < to && self.crypto[from..to] != data[from - start..to - start] {
                return None;
            }
        }
        if self.crypto.len() < end {
            self.crypto.resize(end, 0);
        }
        self.crypto[start..end].copy_from_slice(data);
        // 并进区间表：和它重叠、相接的合成一段
        let mut merged = (start, end);
        self.ranges.retain(|&(s, e)| {
            let touches = s <= merged.1 && merged.0 <= e;
            if touches {
                merged = (merged.0.min(s), merged.1.max(e));
            }
            !touches
        });
        let at = self.ranges.partition_point(|&(s, _)| s < merged.0);
        self.ranges.insert(at, merged);
        (self.ranges.len() <= MAX_RANGES).then_some(())
    }
}

impl Keys {
    fn new(dcid: &[u8], version: u32) -> Option<Keys> {
        let (salt, labels): (&[u8], [&[u8]; 3]) = match version {
            V1 => (&SALT_V1, [b"quic key", b"quic iv", b"quic hp"]),
            V2 => (&SALT_V2, [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"]),
            _ => return None,
        };
        let hkdf = HkdfSuite::new(MessageDigest::sha256());
        let initial = hkdf.extract(salt, dcid).ok()?;
        let mut secret = [0u8; 32];
        expand_label(&hkdf, &initial, b"client in", &mut secret)?;
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        let mut hp = [0u8; 16];
        expand_label(&hkdf, &secret, labels[0], &mut key)?;
        expand_label(&hkdf, &secret, labels[1], &mut iv)?;
        expand_label(&hkdf, &secret, labels[2], &mut hp)?;
        let mut hp = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, &hp, None).ok()?;
        hp.pad(false);
        Some(Keys {
            dcid: dcid.to_vec(),
            version,
            aead: AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &key).ok()?,
            iv,
            hp,
        })
    }
}

/// HKDF-Expand-Label（RFC 8446 7.1），上下文为空。
fn expand_label(hkdf: &HkdfSuite, secret: &[u8], label: &[u8], out: &mut [u8]) -> Option<()> {
    let mut info = Vec::with_capacity(4 + 6 + label.len());
    info.extend((out.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend(b"tls13 ");
    info.extend(label);
    info.push(0);
    hkdf.expand(secret, &info, out).ok()
}

/// 数据报里一个长包头的 QUIC 包（RFC 9000 17.2）。
struct Packet {
    version: u32,
    initial: bool,
    /// 目标连接 ID 在包里的位置。
    dcid: (usize, usize),
    /// 包号字段的偏移。
    pn_offset: usize,
    /// 包的长度（到 Length 字段说的结尾）。
    end: usize,
}

impl Packet {
    /// 解析数据报开头的一个包。短包头（之后都是加密的应用数据）、版本协商、Retry、写法不对的都返回 None。
    fn parse(bytes: &[u8]) -> Option<Packet> {
        let first = *bytes.first()?;
        // 长包头（固定位不看：可能被 GREASE，RFC 9287）
        if first & 0x80 == 0 {
            return None;
        }
        let version = u32::from_be_bytes(bytes.get(1..5)?.try_into().ok()?);
        let kind = (first >> 4) & 0x03;
        // 包类型的编号 v2 换了（RFC 9369 3.2）：Initial、0-RTT、Handshake、Retry
        let (initial, retry) = match version {
            V1 => (kind == 0, kind == 3),
            V2 => (kind == 1, kind == 0),
            _ => return None,
        };
        if retry {
            return None;
        }
        let mut at = 5;
        let dcid_len = usize::from(*bytes.get(at)?);
        if dcid_len > 20 {
            return None;
        }
        let dcid = (at + 1, at + 1 + dcid_len);
        at = dcid.1;
        let scid_len = usize::from(*bytes.get(at)?);
        if scid_len > 20 {
            return None;
        }
        at += 1 + scid_len;
        if initial {
            let mut r = bytes.get(at..)?;
            let token = usize::try_from(varint(&mut r)?).ok()?;
            at = bytes.len() - r.get(token..)?.len();
        }
        let mut r = bytes.get(at..)?;
        let length = usize::try_from(varint(&mut r)?).ok()?;
        let pn_offset = bytes.len() - r.len();
        let end = pn_offset.checked_add(length)?;
        if end > bytes.len() {
            return None;
        }
        Some(Packet {
            version,
            initial,
            dcid,
            pn_offset,
            end,
        })
    }

    fn dcid<'a>(&self, bytes: &'a [u8]) -> &'a [u8] {
        &bytes[self.dcid.0..self.dcid.1]
    }
}

/// 变长整数（RFC 9000 16）。
fn varint(r: &mut &[u8]) -> Option<u64> {
    let first = *r.first()?;
    let len = 1 << (first >> 6);
    let bytes = r.get(..len)?;
    let mut value = u64::from(first & 0x3f);
    for &b in &bytes[1..] {
        value = value << 8 | u64::from(b);
    }
    *r = &r[len..];
    Some(value)
}

fn crypto_frame<'a>(r: &mut &'a [u8]) -> Option<(u64, &'a [u8])> {
    let offset = varint(r)?;
    let len = usize::try_from(varint(r)?).ok()?;
    let (data, rest) = r.split_at_checked(len)?;
    *r = rest;
    Some((offset, data))
}

fn skip_ack(r: &mut &[u8], ecn: bool) -> Option<()> {
    varint(r)?; // Largest Acknowledged
    varint(r)?; // ACK Delay
    let ranges = varint(r)?;
    varint(r)?; // First ACK Range
    for _ in 0..ranges {
        varint(r)?; // Gap
        varint(r)?; // ACK Range Length
    }
    if ecn {
        for _ in 0..3 {
            varint(r)?;
        }
    }
    Some(())
}

fn skip_close(r: &mut &[u8]) -> Option<()> {
    varint(r)?; // Error Code
    varint(r)?; // Frame Type
    let len = usize::try_from(varint(r)?).ok()?;
    *r = r.get(len..)?;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn found(domain: &str) -> Sniffed {
        Sniffed::Found(Found {
            protocol: Protocol::Quic,
            domain: domain.into(),
        })
    }

    /// RFC 9001 附录 A.2 的客户端 Initial（SNI 是 example.com）。
    fn rfc9001() -> Vec<u8> {
        unhex(include_str!("testdata/rfc9001-client-initial.hex"))
    }

    /// 附录 A.1 的密钥。
    #[test]
    fn rfc9001_keys() {
        let dcid = unhex("8394c8f03e515708");
        let hkdf = HkdfSuite::new(MessageDigest::sha256());
        let initial = hkdf.extract(&SALT_V1, &dcid).unwrap();
        let mut secret = [0u8; 32];
        expand_label(&hkdf, &initial, b"client in", &mut secret).unwrap();
        assert_eq!(
            secret.to_vec(),
            unhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
        );
        let mut key = [0u8; 16];
        expand_label(&hkdf, &secret, b"quic key", &mut key).unwrap();
        assert_eq!(key.to_vec(), unhex("1f369613dd76d5467730efcbe3b1a22d"));
        let mut hp = [0u8; 16];
        expand_label(&hkdf, &secret, b"quic hp", &mut hp).unwrap();
        assert_eq!(hp.to_vec(), unhex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn rfc9001_client_initial() {
        let packet = rfc9001();
        assert_eq!(Quic::default().feed(&packet), found("example.com"));
        // 改一个字节就解不开了
        let mut bad = packet.clone();
        bad[100] ^= 1;
        assert_eq!(Quic::default().feed(&bad), Sniffed::No);
        // 截断的包
        assert_eq!(Quic::default().feed(&packet[..600]), Sniffed::No);
    }

    /// 真实的 Chrome（158）发的头三个数据报（每个 1250 字节，客户端连 probe.test）：ClientHello 带 ML-KEM，
    /// 分在不止一个包里。捕获方法见 testdata 同名的说明。
    #[test]
    fn chrome_initials() {
        let data = include_bytes!("testdata/chrome158-quic-initials.bin");
        let mut q = Quic::default();
        let mut results = Vec::new();
        for datagram in data.chunks(1250) {
            let r = q.feed(datagram);
            let done = r != Sniffed::More;
            results.push(r);
            if done {
                break;
            }
        }
        assert_eq!(results.last(), Some(&found("probe.test")), "{results:?}");
        assert!(results.len() > 1, "ClientHello 应该不止一个包");
    }

    #[test]
    fn not_quic() {
        for data in [&b""[..], b"\x00\x01", &[0x40; 64], &[0xc0, 0, 0, 0, 2, 0]] {
            assert_eq!(Quic::default().feed(data), Sniffed::No);
        }
    }

    /// 自己加密的 Initial：`frames` 是明文的帧（不够长时补 PADDING）。
    fn seal(dcid: &[u8], version: u32, pn: u8, frames: &[u8]) -> Vec<u8> {
        let keys = Keys::new(dcid, version).unwrap();
        let mut plain = frames.to_vec();
        plain.resize(plain.len().max(1162), 0);
        let type_bits = if version == V2 { 0x10 } else { 0x00 };
        // 长包头 + Initial + 包号 1 字节
        let mut header = vec![0xc0 | type_bits];
        header.extend(version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend(dcid);
        header.push(0); // scid
        header.push(0); // token
        let length = 1 + plain.len() + TAG;
        header.extend((0x4000 | length as u16).to_be_bytes());
        let pn_offset = header.len();
        header.push(pn);
        let mut nonce = keys.iv;
        nonce[11] ^= pn;
        let mut tag = [0u8; TAG];
        let mut aead = keys.aead;
        aead.seal_in_place_mut(&nonce, &mut plain, &mut tag, &header)
            .unwrap();
        let mut packet = header;
        packet.extend(plain);
        packet.extend(tag);
        let mut mask = [0u8; SAMPLE * 2];
        let mut hp = keys.hp;
        hp.update(&packet[pn_offset + 4..pn_offset + 4 + SAMPLE], &mut mask)
            .unwrap();
        packet[0] ^= mask[0] & 0x0f;
        packet[pn_offset] ^= mask[1];
        packet
    }

    fn crypto(offset: usize, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x06];
        frame.extend((0x8000_0000u32 | offset as u32).to_be_bytes());
        frame.extend((0x4000 | data.len() as u16).to_be_bytes());
        frame.extend(data);
        frame
    }

    /// ClientHello 分在两个包里，CRYPTO 帧乱序、拆碎、重叠（Chrome 的做法），前面还有 PING、ACK。
    #[test]
    fn reassembles_split_hello() {
        let mut ext = tls::tests::sni_extension("split.quic.test");
        // 大的填充扩展，让 ClientHello 超过一个包
        ext.extend([0x00, 0x15, 0x07, 0xd0]);
        ext.extend([0u8; 2000]);
        let hello = tls::tests::hello(&ext);
        let dcid = [0x5a; 8];
        let (a, b) = hello.split_at(1000);
        // 第一个包：后半段的一部分、前半段（拆成两块，倒着放），夹着 PING 和 ACK
        let mut first = vec![0x01];
        first.extend(crypto(1000, &b[..500]));
        first.extend([0x02, 0, 0, 0, 0]);
        first.extend(crypto(400, &a[400..]));
        first.extend(crypto(0, &a[..500]));
        let mut q = Quic::default();
        assert_eq!(q.feed(&seal(&dcid, V1, 0, &first)), Sniffed::More);
        // 第二个包：剩下的，和已经收过的一段重叠
        let second = crypto(1200, &hello[1200..]);
        assert_eq!(
            q.feed(&seal(&dcid, V1, 1, &second)),
            found("split.quic.test")
        );
    }

    #[test]
    fn version_2() {
        let hello = tls::tests::hello(&tls::tests::sni_extension("v2.quic.test"));
        let packet = seal(&[1, 2, 3, 4], V2, 0, &crypto(0, &hello));
        assert_eq!(Quic::default().feed(&packet), found("v2.quic.test"));
    }

    /// 一个数据报里粘着两个 Initial：都看。
    #[test]
    fn coalesced_packets() {
        let hello = tls::tests::hello(&tls::tests::sni_extension("both.quic.test"));
        let dcid = [9; 12];
        let (a, b) = hello.split_at(20);
        let mut datagram = seal(&dcid, V1, 0, &crypto(0, a));
        datagram.extend(seal(&dcid, V1, 1, &crypto(20, b)));
        assert_eq!(Quic::default().feed(&datagram), found("both.quic.test"));
    }

    #[test]
    fn crypto_limits() {
        let mut q = Quic::default();
        assert!(q.insert(MAX_CRYPTO as u64, b"x").is_none(), "超出上限");
        // 重复、重叠的片段不占新的区间
        for _ in 0..100 {
            assert!(q.insert(10, b"abc").is_some());
        }
        assert!(q.insert(11, b"bcd").is_some());
        assert_eq!(q.ranges, [(10, 14)]);
        // 重叠的部分对不上
        assert!(q.insert(12, b"x").is_none());
        // 空洞太多
        let mut q = Quic::default();
        for i in 0..MAX_RANGES {
            assert!(q.insert(2 * i as u64, b"x").is_some());
        }
        assert!(q.insert(1000, b"x").is_none());
        // 填上空洞就合成一段
        let mut q = Quic::default();
        assert!(q.insert(4, b"ef").is_some());
        assert!(q.insert(0, b"ab").is_some());
        assert!(q.insert(2, b"cd").is_some());
        assert_eq!(
            (q.ranges.as_slice(), &q.crypto[..]),
            (&[(0, 6)][..], &b"abcdef"[..])
        );
    }

    /// 解开第一个包之后只收这个握手（目标连接 ID）的包：同一对地址上别的 QUIC 连接的 CRYPTO 不拼进来。
    #[test]
    fn locks_to_first_connection() {
        let hello = tls::tests::hello(&tls::tests::sni_extension("one.quic.test"));
        let other = tls::tests::hello(&tls::tests::sni_extension("two.quic.test"));
        let mut q = Quic::default();
        assert_eq!(
            q.feed(&seal(&[1; 8], V1, 0, &crypto(0, &hello[..30]))),
            Sniffed::More
        );
        // 别的连接的后半段：不收
        assert_eq!(
            q.feed(&seal(&[2; 8], V1, 0, &crypto(30, &other[30..]))),
            Sniffed::More
        );
        assert_eq!(
            q.feed(&seal(&[1; 8], V1, 1, &crypto(30, &hello[30..]))),
            found("one.quic.test")
        );
    }

    /// RFC 9369 附录 A.1 的 v2 密钥（和 v1 同一个目标连接 ID），数值取自 quic-go 的测试。
    #[test]
    fn rfc9369_keys() {
        let dcid = unhex("8394c8f03e515708");
        let hkdf = HkdfSuite::new(MessageDigest::sha256());
        let initial = hkdf.extract(&SALT_V2, &dcid).unwrap();
        let mut secret = [0u8; 32];
        expand_label(&hkdf, &initial, b"client in", &mut secret).unwrap();
        assert_eq!(
            secret.to_vec(),
            unhex("14ec9d6eb9fd7af83bf5a668bc17a7e283766aade7ecd0891f70f9ff7f4bf47b")
        );
        let mut key = [0u8; 16];
        expand_label(&hkdf, &secret, b"quicv2 key", &mut key).unwrap();
        assert_eq!(key.to_vec(), unhex("8b1a0bc121284290a29e0971b5cd045d"));
        let mut iv = [0u8; 12];
        expand_label(&hkdf, &secret, b"quicv2 iv", &mut iv).unwrap();
        assert_eq!(iv.to_vec(), unhex("91f73e2351d8fa91660e909f"));
    }
}
