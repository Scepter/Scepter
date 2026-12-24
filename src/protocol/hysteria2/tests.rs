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
