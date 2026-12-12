//! QUIC Initial 里 ClientHello 的 SNI（RFC 9000 17.2.2、RFC 9001 第 5 节、RFC 9369）。
//!
//! Initial 包是加密的，但密钥只由客户端选的目标连接 ID 推出来，谁都能解：HKDF-SHA256 推出密钥，
//! 去掉头部保护（AES-128-ECB），解密（AES-128-GCM），取出 CRYPTO 帧，按偏移拼成 ClientHello。
//!
//! 一个 flow 的包一个个喂进来（[`Quic::feed`]）：ClientHello 大了（带 ML-KEM 的 Chrome）会分在几个 Initial 包里，
//! Chrome 还会把 CRYPTO 帧打乱顺序、拆碎，所以要按偏移重组。一个数据报里可能粘着几个 QUIC 包，都看。

use std::borrow::Cow;

use boring::aead::{AeadCtx, Algorithm};
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boring::symm::{Cipher, Crypter, Mode};

use super::{Found, Parsed, Protocol, Sniffed, tls};
use crate::dial::{Budget, Permit};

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
/// ClientHello 最多拼这么长（CRYPTO 帧的结尾不能超过它）。现在的浏览器带上 ML-KEM 也就两三 KiB，和 TCP 的读取上限差不多。
const MAX_CRYPTO: usize = 16 * 1024;
/// 收到的 CRYPTO 数据最多分成几块不相连的（块之间是空洞）：段表满了、整理完（[`Crypto::compact`]）还多于它就不嗅了。
const MAX_RUNS: usize = 32;
/// 段表最多几段（[`Crypto`]）。按顺序到的数据接在上一段后面，不多占段；乱序、倒序到的每帧各占一段。
/// Chrome 把每个包里的 CRYPTO 拆成十来个帧、打乱顺序发，两三个包下来十来段（`chrome_initials` 的样本是 10 段）。
/// 满了先按流里的顺序整理，相接的合成一段，所以上限数的是空洞，不是帧数：拆成上百个帧倒着发的照样嗅得出。
/// 是 [`MAX_RUNS`] 的两倍：整理完最多剩一半，下次整理之前至少又收下 [`MAX_RUNS`] 段，拷贝的总量不随帧数平方增长。
const MAX_PIECES: usize = 2 * MAX_RUNS;
/// 第一次收下 CRYPTO 数据时至少留这么大，之后按需翻倍：小帧一个个来时不用每次都重新分配。
const MIN_CRYPTO_CAPACITY: usize = 64;
const TAG: usize = 16;
const SAMPLE: usize = 16;

/// 一个 flow 的 QUIC 嗅探状态。
pub struct Quic {
    /// 第一个解开的 Initial 的密钥（版本、目标连接 ID）：之后只收这个握手的包。
    /// 同一对地址上可能有别的 QUIC 连接，它们的 CRYPTO 不能拼进来。
    keys: Option<Keys>,
    /// 解开过包没有：没有时 `keys` 只是试过的，换个目标连接 ID 可以再试。
    locked: bool,
    crypto: Crypto,
}

/// 收到的 CRYPTO 数据（客户端的 ClientHello）。只存收到的字节：按到达的顺序接在 `data` 后面，另记每段在流里的位置
/// （段表满了时按流里的顺序整理一遍，[`compact`](Self::compact)）。
/// 内存和实际收到的字节数成正比，一个偏移很大的小帧不会让 flow 按偏移占满上限；重传、重叠的部分只核对、不重复存。
/// `data` 的容量从 `limits.udp-buffer` 里扣（先扣再分配），和攒着的包一样受全局预算约束：嗅探中的 flow 可以很多
/// （每个映射 16 个，映射有上千个），解得开的 Initial 又谁都能造（密钥只由客户端选的目标连接 ID 推出）。
struct Crypto {
    data: Vec<u8>,
    /// 按流里的开始排好、互不重叠，最多 [`MAX_PIECES`] 段。
    pieces: Vec<Piece>,
    budget: Budget,
    /// `data` 的容量（`charged` 字节）占着的预算，丢掉时还回去。
    permit: Option<Permit>,
    charged: usize,
}

/// 收到的一段：流里的 `[start, end)` 存在 `data` 的 `at` 起。偏移都不超过 [`MAX_CRYPTO`]，用 `u16` 存。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Piece {
    start: u16,
    end: u16,
    at: u16,
}

const _: () = assert!(MAX_CRYPTO <= u16::MAX as usize);

impl Piece {
    fn start(self) -> usize {
        usize::from(self.start)
    }

    fn end(self) -> usize {
        usize::from(self.end)
    }

    fn at(self) -> usize {
        usize::from(self.at)
    }

    fn len(self) -> usize {
        self.end() - self.start()
    }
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
    /// 收下的 CRYPTO 数据从 `budget`（`limits.udp-buffer`）里扣，扣不到就不嗅了（[`Sniffed::No`]）。
    pub fn new(budget: Budget) -> Self {
        Quic {
            keys: None,
            locked: false,
            crypto: Crypto {
                data: Vec::new(),
                pieces: Vec::new(),
                budget,
                permit: None,
                charged: 0,
            },
        }
    }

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
        let prefix = self.crypto.contiguous();
        if prefix < 4 {
            return Sniffed::More;
        }
        let &[kind, a, b, c] = &self.crypto.prefix(4)[..] else {
            unreachable!("取了 4 字节")
        };
        let total = 4 + (usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c));
        if kind != 1 || total > MAX_CRYPTO {
            return Sniffed::No;
        }
        if prefix < total {
            return Sniffed::More;
        }
        match tls::client_hello(&self.crypto.prefix(total)) {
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
                    self.crypto.insert(offset, data)?;
                }
                0x1c => skip_close(&mut plain)?,
                _ => return None,
            }
        }
        Some(())
    }
}

impl Crypto {
    /// 收下一段 CRYPTO 数据：和收过的重叠的部分要一样，只存没收过的部分。超出上限、不相连的块太多、预算不够返回 None。
    /// 中途返回 None 时可能已经收下了一部分：整个嗅探就此放弃，不要紧。
    fn insert(&mut self, offset: u64, data: &[u8]) -> Option<()> {
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(data.len()).filter(|&e| e <= MAX_CRYPTO)?;
        // 从第一段结尾在 `start` 之后的起，按流里的顺序走一遍：收过的核对，没收过的空当存下来
        let mut i = self.pieces.partition_point(|p| p.end() <= start);
        let mut cursor = start;
        while cursor < end {
            match self.pieces.get(i).copied() {
                Some(p) if p.start() <= cursor => {
                    let to = p.end().min(end);
                    let stored =
                        &self.data[p.at() + (cursor - p.start())..p.at() + (to - p.start())];
                    if stored != &data[cursor - start..to - start] {
                        return None;
                    }
                    cursor = to;
                    i += 1;
                }
                next => {
                    let to = next.map_or(end, |p| p.start().min(end));
                    i = self.add(i, cursor, &data[cursor - start..to - start])?;
                    cursor = to;
                }
            }
        }
        Some(())
    }

    /// 存一段没收过的数据（流里从 `start` 起，插在第 `i` 段的位置），返回它后面那一段的下标。
    fn add(&mut self, mut i: usize, start: usize, bytes: &[u8]) -> Option<usize> {
        self.reserve(bytes.len())?;
        if !self.extends(i, start) && self.pieces.len() >= MAX_PIECES {
            self.compact();
            if self.pieces.len() > MAX_RUNS {
                return None;
            }
            // 相接的合成了一段，下标变了。新数据所在的这一截流里什么都没存，它还是排在结尾不超过 `start` 的那些段后面
            i = self.pieces.partition_point(|p| p.end() <= start);
        }
        let end = start + bytes.len();
        // 接着上一段存的（按顺序到的数据）：并进它，不多占一段
        if self.extends(i, start) {
            self.pieces[i - 1].end = end as u16;
        } else {
            // 偏移不超过 MAX_CRYPTO（调用方查过结尾）；`data` 里不重复存，也不超过它
            let piece = Piece {
                start: start as u16,
                end: end as u16,
                at: self.data.len() as u16,
            };
            self.pieces.insert(i, piece);
            i += 1;
        }
        self.data.extend_from_slice(bytes);
        Some(i)
    }

    /// 流里从 `start` 起的新数据能不能并进第 `i` 段前面那一段：它在流里正好到 `start`，存的也正好在 `data` 的末尾。
    fn extends(&self, i: usize, start: usize) -> bool {
        i.checked_sub(1)
            .map(|j| self.pieces[j])
            .is_some_and(|p| p.end() == start && p.at() + p.len() == self.data.len())
    }

    /// 段表满了时腾地方：按流里的顺序把 `data` 重排一遍，相接的段合成一段，整理完的段数就是不相连的块数。
    /// 倒着到的数据（每段都在已经收下的那段前面）按到达顺序存时每帧各占一段，整理完是一段。
    /// 新的 `data` 容量不变（就是扣过预算的那些），旧的随即放掉。
    fn compact(&mut self) {
        let mut data = Vec::with_capacity(self.charged);
        let mut kept = 0;
        for j in 0..self.pieces.len() {
            let p = self.pieces[j];
            let at = data.len() as u16;
            data.extend_from_slice(&self.data[p.at()..p.at() + p.len()]);
            if kept > 0 && self.pieces[kept - 1].end == p.start {
                self.pieces[kept - 1].end = p.end;
            } else {
                self.pieces[kept] = Piece { at, ..p };
                kept += 1;
            }
        }
        self.pieces.truncate(kept);
        self.data = data;
    }

    /// 让 `data` 再放得下 `more` 字节：先从预算里扣出新增的容量再分配。翻倍增长（均摊不重复拷贝，最多多占一倍），
    /// 不超过 [`MAX_CRYPTO`]（不重复存，收到的字节放不满它）。
    fn reserve(&mut self, more: usize) -> Option<()> {
        let need = self.data.len() + more;
        if need <= self.charged {
            return Some(());
        }
        let capacity = need
            .max(self.charged * 2)
            .clamp(MIN_CRYPTO_CAPACITY, MAX_CRYPTO);
        let permit = self.budget.try_acquire(capacity - self.charged)?;
        match &mut self.permit {
            Some(held) => held.merge(permit),
            None => self.permit = Some(permit),
        }
        self.charged = capacity;
        self.data.reserve_exact(capacity - self.data.len());
        Some(())
    }

    /// 从 0 起连续收到了多少字节。
    fn contiguous(&self) -> usize {
        let mut end = 0;
        for p in &self.pieces {
            if p.start() != end {
                break;
            }
            end = p.end();
        }
        end
    }

    /// 流里从 0 起的 `len` 字节，`len` 不超过 [`contiguous`](Self::contiguous)。第一段就够长时直接借用，否则按顺序拼一份。
    fn prefix(&self, len: usize) -> Cow<'_, [u8]> {
        let first = self.pieces[0];
        if first.end() >= len {
            return Cow::Borrowed(&self.data[first.at()..first.at() + len]);
        }
        let mut out = Vec::with_capacity(len);
        for p in &self.pieces {
            let take = (p.end() - p.start()).min(len - out.len());
            out.extend_from_slice(&self.data[p.at()..p.at() + take]);
            if out.len() == len {
                break;
            }
        }
        Cow::Owned(out)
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
    use std::sync::Arc;

    use super::*;
    use crate::dial::ByteBudget;

    /// `bytes` 字节的预算，和它的计数（看还剩多少）。
    fn budget(bytes: usize) -> (Arc<ByteBudget>, Budget) {
        let bytes = Arc::new(ByteBudget::new(bytes));
        (bytes.clone(), Budget::new(bytes, || {}))
    }

    fn quic() -> Quic {
        Quic::new(budget(1 << 20).1)
    }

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
        assert_eq!(quic().feed(&packet), found("example.com"));
        // 改一个字节就解不开了
        let mut bad = packet.clone();
        bad[100] ^= 1;
        assert_eq!(quic().feed(&bad), Sniffed::No);
        // 截断的包
        assert_eq!(quic().feed(&packet[..600]), Sniffed::No);
    }

    /// 真实的 Chrome（158）发的头三个数据报（每个 1250 字节，客户端连 probe.test）：ClientHello 带 ML-KEM，
    /// 分在不止一个包里。捕获方法见 testdata 同名的说明。
    #[test]
    fn chrome_initials() {
        let data = include_bytes!("testdata/chrome158-quic-initials.bin");
        let mut q = quic();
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
            assert_eq!(quic().feed(data), Sniffed::No);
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
        let mut q = quic();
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
        assert_eq!(quic().feed(&packet), found("v2.quic.test"));
    }

    /// 一个数据报里粘着两个 Initial：都看。
    #[test]
    fn coalesced_packets() {
        let hello = tls::tests::hello(&tls::tests::sni_extension("both.quic.test"));
        let dcid = [9; 12];
        let (a, b) = hello.split_at(20);
        let mut datagram = seal(&dcid, V1, 0, &crypto(0, a));
        datagram.extend(seal(&dcid, V1, 1, &crypto(20, b)));
        assert_eq!(quic().feed(&datagram), found("both.quic.test"));
    }

    fn piece(start: u16, end: u16, at: u16) -> Piece {
        Piece { start, end, at }
    }

    #[test]
    fn crypto_limits() {
        let mut q = quic();
        let c = &mut q.crypto;
        assert!(c.insert(MAX_CRYPTO as u64, b"x").is_none(), "超出上限");
        assert!(c.insert(MAX_CRYPTO as u64 - 1, b"").is_some());
        // 重复、重叠的片段只核对，不重复存
        for _ in 0..100 {
            assert!(c.insert(10, b"abc").is_some());
        }
        assert!(c.insert(11, b"bcd").is_some());
        assert_eq!(
            (&c.pieces[..], &c.data[..]),
            (&[piece(10, 14, 0)][..], &b"abcd"[..])
        );
        // 重叠的部分对不上
        assert!(c.insert(12, b"x").is_none());
        // 不相连的块太多：段表满了先整理（相接的合成一段），整理完还超过 MAX_RUNS 块才放弃。
        // 倒着分两次到的一块占两段，`runs` 块正好占满段表
        for runs in [MAX_RUNS, MAX_RUNS + 1] {
            let mut q = quic();
            let c = &mut q.crypto;
            for k in 0..runs {
                let at = 10 * k as u64;
                if k < MAX_PIECES - runs {
                    assert!(c.insert(at + 2, b"cd").is_some());
                    assert!(c.insert(at, b"ab").is_some());
                } else {
                    assert!(c.insert(at, b"abcd").is_some());
                }
            }
            assert_eq!(c.pieces.len(), MAX_PIECES);
            assert_eq!(c.insert(1000, b"x").is_some(), runs <= MAX_RUNS, "{runs}");
            if runs <= MAX_RUNS {
                // 按流里的顺序重排过：每块存在一起，后来的接在最后
                assert_eq!(c.pieces.len(), runs + 1);
                assert_eq!(c.data, [&b"abcd".repeat(runs)[..], b"x"].concat());
                assert_eq!(c.pieces[1], piece(10, 14, 4));
            }
        }
        // 乱序、拆碎、跨过几段的重叠：只存空当，按顺序拼出来
        let mut q = quic();
        let c = &mut q.crypto;
        assert!(c.insert(4, b"ef").is_some());
        assert!(c.insert(0, b"ab").is_some());
        assert!(c.insert(1, b"bcdefg").is_some());
        assert_eq!(c.data, b"efabcdg");
        assert_eq!(c.contiguous(), 7);
        assert_eq!(&c.prefix(7)[..], b"abcdefg");
        assert!(matches!(c.prefix(2), Cow::Borrowed(b"ab")));
        // 按顺序到的接在上一段后面，不多占段
        let mut q = quic();
        for i in 0..1000u64 {
            assert!(q.crypto.insert(i, &[i as u8]).is_some());
        }
        assert_eq!(q.crypto.pieces, [piece(0, 1000, 0)]);
    }

    /// 内存（和占的预算）跟着实际收到的字节数走，不按偏移：结尾贴着上限的一个小帧不会让 flow 占满上限。
    /// 预算按容量先扣再分配，丢掉时全部还回去；扣不到就放弃这次嗅探。
    #[test]
    fn crypto_memory_follows_received_bytes() {
        let (bytes, b) = budget(1 << 20);
        let mut q = Quic::new(b);
        assert!(
            q.crypto
                .insert(MAX_CRYPTO as u64 - 300, &[7; 300])
                .is_some()
        );
        assert_eq!(q.crypto.data.len(), 300);
        assert!(
            q.crypto.data.capacity() < 1024,
            "{}",
            q.crypto.data.capacity()
        );
        let charged = (1 << 20) - bytes.available();
        assert_eq!(charged, q.crypto.charged);
        assert!(
            charged >= q.crypto.data.capacity() && charged < 1024,
            "{charged}"
        );
        // 收满上限也只占上限这么多
        for at in (0..MAX_CRYPTO - 300).step_by(1000) {
            let len = 1000.min(MAX_CRYPTO - 300 - at);
            assert!(q.crypto.insert(at as u64, &vec![7; len]).is_some());
        }
        assert_eq!(q.crypto.contiguous(), MAX_CRYPTO);
        assert_eq!((1 << 20) - bytes.available(), MAX_CRYPTO);
        drop(q);
        assert_eq!(bytes.available(), 1 << 20);

        // 预算不够：这一段收不下，喂进来的包当作不是（不再等）
        let (bytes, b) = budget(100);
        let mut q = Quic::new(b);
        assert!(q.crypto.insert(0, &[1; 64]).is_some());
        assert!(q.crypto.insert(64, &[1; 100]).is_none());
        let hello = tls::tests::hello(&tls::tests::sni_extension("poor.quic.test"));
        let (_, b) = budget(64);
        assert_eq!(
            Quic::new(b).feed(&seal(&[3; 8], V1, 0, &crypto(0, &hello))),
            Sniffed::No
        );
        drop(q);
        assert_eq!(bytes.available(), 100);
    }

    /// 任意拆碎、打乱、重传（重叠）的 ClientHello 都拼得出来，和原文一样（伪随机）。
    /// 一半的轮次切得很碎、倒着来，重传插在中间：段表会满好几次，要整理。
    #[test]
    fn reassembles_any_fragmentation() {
        let mut ext = tls::tests::sni_extension("frag.quic.test");
        ext.extend([0x00, 0x15, 0x0b, 0xb8]);
        ext.extend([0x5au8; 3000]);
        let hello = tls::tests::hello(&ext);
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for round in 0..200 {
            let reversed = round % 2 == 1;
            // 切成 1–40 段（倒着来的 1–400 段），再随机挑一些重传（起点、长度都随机，和原来的切法无关）
            let most = if reversed { 400 } else { 40 };
            let mut cuts: Vec<usize> = (0..next(most)).map(|_| next(hello.len())).collect();
            cuts.extend([0, hello.len()]);
            cuts.sort_unstable();
            cuts.dedup();
            let mut frags: Vec<(usize, usize)> = cuts.windows(2).map(|w| (w[0], w[1])).collect();
            if reversed {
                frags.reverse();
            }
            for _ in 0..next(10) {
                let start = next(hello.len());
                let frag = (start, start + 1 + next(hello.len() - start));
                let at = next(frags.len() + 1);
                frags.insert(at, frag);
            }
            if !reversed {
                for i in (1..frags.len()).rev() {
                    frags.swap(i, next(i + 1));
                }
            }
            let mut q = quic();
            for &(start, end) in &frags {
                assert!(q.crypto.insert(start as u64, &hello[start..end]).is_some());
            }
            assert_eq!(q.crypto.contiguous(), hello.len());
            assert_eq!(q.crypto.data.len(), hello.len(), "不重复存");
            assert_eq!(&q.crypto.prefix(hello.len())[..], &hello[..]);
        }
    }

    /// 倒着到的很多帧（比如为了躲检测，把 ClientHello 拆成上百个帧倒着发）：每帧都在已经收下的那段前面，
    /// 按到达顺序存时各占一段。段表满了就按流里的顺序整理，相接的合成一段，照样嗅得出：上限数的是空洞，不是帧数。
    #[test]
    fn reversed_many_frames() {
        let mut ext = tls::tests::sni_extension("reversed.quic.test");
        ext.extend([0x00, 0x15, 0x05, 0xdc]);
        ext.extend([0u8; 1500]);
        let hello = tls::tests::hello(&ext);
        let frames: Vec<Vec<u8>> = (0..hello.len())
            .step_by(8)
            .rev()
            .map(|at| crypto(at, &hello[at..hello.len().min(at + 8)]))
            .collect();
        assert!(frames.len() > 2 * MAX_PIECES, "{}", frames.len());
        let packets: Vec<Vec<u8>> = frames
            .chunks(60)
            .enumerate()
            .map(|(pn, chunk)| seal(&[0x7e; 8], V1, pn as u8, &chunk.concat()))
            .collect();
        let mut q = quic();
        let (last, rest) = packets.split_last().unwrap();
        for packet in rest {
            assert_eq!(q.feed(packet), Sniffed::More);
        }
        assert_eq!(q.feed(last), found("reversed.quic.test"));

        // 一个字节一个字节倒着来：段表一直不超过上限，拼出来和原文一样
        let text: Vec<u8> = (0..3000u32).map(|i| (i * 7) as u8).collect();
        let mut q = quic();
        for at in (0..text.len()).rev() {
            assert!(q.crypto.insert(at as u64, &text[at..=at]).is_some(), "{at}");
            assert!(q.crypto.pieces.len() <= MAX_PIECES);
        }
        assert_eq!(q.crypto.data.len(), text.len());
        assert_eq!(&q.crypto.prefix(text.len())[..], &text[..]);
    }

    /// 解开第一个包之后只收这个握手（目标连接 ID）的包：同一对地址上别的 QUIC 连接的 CRYPTO 不拼进来。
    #[test]
    fn locks_to_first_connection() {
        let hello = tls::tests::hello(&tls::tests::sni_extension("one.quic.test"));
        let other = tls::tests::hello(&tls::tests::sni_extension("two.quic.test"));
        let mut q = quic();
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

    /// RFC 9369 附录 A.1 的 v2 密钥（和 v1 同一个目标连接 ID）。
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
