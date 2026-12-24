use std::sync::Arc;

use super::*;
use crate::budget::ByteBudget;

fn budget(bytes: usize) -> Budget {
    Arc::new(ByteBudget::new(bytes))
}

fn quic() -> Quic {
    Quic::new(budget(1 << 20))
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
    unhex(include_str!("../testdata/rfc9001-client-initial.hex"))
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
    let data = include_bytes!("../testdata/chrome158-quic-initials.bin");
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
    let bytes = budget(1 << 20);
    let mut q = Quic::new(bytes.clone());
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
    let bytes = budget(100);
    let mut q = Quic::new(bytes.clone());
    assert!(q.crypto.insert(0, &[1; 64]).is_some());
    assert!(q.crypto.insert(64, &[1; 100]).is_none());
    let hello = tls::tests::hello(&tls::tests::sni_extension("poor.quic.test"));
    assert_eq!(
        Quic::new(budget(64)).feed(&seal(&[3; 8], V1, 0, &crypto(0, &hello))),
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
