use super::*;

/// 一段数据的反码和（加上 `seed`）。校验和对的话，连同校验和字段一起算是 0xffff。
fn ones_sum(data: &[u8], seed: u32) -> u16 {
    let mut sum = seed;
    for chunk in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], *chunk.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// 客户端发出的 UDP 包，解析好。
fn sent(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> (Vec<u8>, Packet) {
    let packet = udp(src, dst, payload).unwrap();
    let parsed = parse(&packet).unwrap();
    (packet, parsed)
}

/// IPv4 端口不可达：type 3 code 3，两个校验和都对，引用原包的前面（IP 头 + UDP 头 + 载荷），总长不超过 576。
#[test]
fn unreachable_v4() {
    let client: SocketAddr = "172.19.0.1:5000".parse().unwrap();
    let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
    for size in [0, 10, 2000] {
        let payload: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let (original, p) = sent(client, target, &payload);
        let icmp = unreachable(
            Unreachable::Port,
            target.ip(),
            client.ip(),
            p.udp_header(&original),
            p.payload(&original),
        )
        .unwrap();
        assert!(icmp.len() <= 576);
        assert_eq!(icmp[0] >> 4, 4);
        assert_eq!(icmp[9], 1, "协议是 ICMP");
        assert_eq!(&icmp[12..16], &[192, 0, 2, 1], "源地址是客户端原来的目标");
        assert_eq!(&icmp[16..20], &[172, 19, 0, 1]);
        assert_eq!(ones_sum(&icmp[..20], 0), 0xffff, "IP 头校验和");
        let message = &icmp[20..];
        assert_eq!((message[0], message[1]), (3, 3));
        assert_eq!(ones_sum(message, 0), 0xffff, "ICMP 校验和");
        let quoted = &message[8..];
        assert_eq!(quoted, &original[..quoted.len()], "照实引用原包");
        assert_eq!(quoted.len(), original.len().min(576 - 28));
    }
}

/// IPv6 端口不可达：type 1 code 4，校验和（含伪头）对，总长不超过 1280。
#[test]
fn unreachable_v6() {
    let client: SocketAddr = "[fdfe:dcba:9876::1]:5000".parse().unwrap();
    let target: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    for size in [0, 3000] {
        let payload = vec![7u8; size];
        let (original, p) = sent(client, target, &payload);
        let icmp = unreachable(
            Unreachable::Port,
            target.ip(),
            client.ip(),
            p.udp_header(&original),
            p.payload(&original),
        )
        .unwrap();
        assert!(icmp.len() <= 1280);
        assert_eq!(icmp[6], 58, "下一个头是 ICMPv6");
        let sliced = etherparse::SlicedPacket::from_ip(&icmp).unwrap();
        let Some(etherparse::TransportSlice::Icmpv6(message)) = sliced.transport else {
            panic!("不是 ICMPv6");
        };
        let ip = |a: SocketAddr| match a.ip() {
            IpAddr::V6(ip) => ip.octets(),
            IpAddr::V4(_) => unreachable!(),
        };
        assert!(message.is_checksum_valid(ip(target), ip(client)));
        assert_eq!((message.type_u8(), message.code_u8()), (1, 4));
        let quoted = message.payload();
        assert_eq!(quoted, &original[..quoted.len()]);
        assert_eq!(quoted.len(), original.len().min(1280 - 48));
    }
}

/// Echo Request 解析出 ID、序号、数据（校验和错的、不是 Request 的不认）；Echo Reply、主机不可达构包。
#[test]
fn echo_packets() {
    let build = |v6: bool, data: &[u8]| {
        let mut packet = Vec::new();
        if v6 {
            PacketBuilder::ipv6([0xfd; 16], [0x20; 16], 64)
                .icmpv6_echo_request(7, 9)
                .write(&mut packet, data)
                .unwrap();
        } else {
            PacketBuilder::ipv4([172, 19, 0, 1], [192, 0, 2, 1], 64)
                .icmpv4_echo_request(7, 9)
                .write(&mut packet, data)
                .unwrap();
        }
        packet
    };
    for v6 in [false, true] {
        let mut packet = build(v6, b"ping");
        let p = parse(&packet).unwrap();
        assert_eq!(p.proto, Proto::Echo { id: 7, seq: 9 });
        assert_eq!((p.src.port(), p.dst.port()), (0, 0));
        assert_eq!(p.payload(&packet), b"ping");
        assert_eq!(p.echo_header(&packet).len(), if v6 { 48 } else { 28 });
        // 校验和错了不认
        let last = packet.len() - 1;
        packet[last] ^= 1;
        assert!(parse(&packet).is_none());

        let reply = echo_reply(p.dst.ip(), p.src.ip(), 7, 9, b"ping").unwrap();
        let sliced = etherparse::SlicedPacket::from_ip(&reply).unwrap();
        let echo = etherparse::IcmpEchoHeader { id: 7, seq: 9 };
        match sliced.transport.unwrap() {
            etherparse::TransportSlice::Icmpv4(icmp) => {
                assert_eq!(icmp.icmp_type(), etherparse::Icmpv4Type::EchoReply(echo));
                assert_eq!(ones_sum(icmp.slice(), 0), 0xffff);
            }
            etherparse::TransportSlice::Icmpv6(icmp) => {
                assert_eq!(icmp.icmp_type(), etherparse::Icmpv6Type::EchoReply(echo));
                assert!(icmp.is_checksum_valid([0x20; 16], [0xfd; 16]));
            }
            _ => panic!("不是 ICMP"),
        }
    }
    // Echo Reply、错误报文不当成新请求
    let mut reply = Vec::new();
    PacketBuilder::ipv4([1, 1, 1, 1], [2, 2, 2, 2], 64)
        .icmpv4_echo_reply(1, 1)
        .write(&mut reply, &[])
        .unwrap();
    assert!(parse(&reply).is_none());
    // 主机不可达：IPv4 type 3 code 1，IPv6 type 1 code 3
    let quote = [0x45u8; 28];
    let v4 = unreachable(
        Unreachable::Host,
        "192.0.2.1".parse().unwrap(),
        "172.19.0.1".parse().unwrap(),
        &quote,
        &[],
    )
    .unwrap();
    assert_eq!((v4[20], v4[21]), (3, 1));
    let v6 = unreachable(
        Unreachable::Host,
        "2001:db8::1".parse().unwrap(),
        "fd00::1".parse().unwrap(),
        &[0x60; 48],
        &[],
    )
    .unwrap();
    assert_eq!((v6[40], v6[41]), (1, 3));
}

/// MSS 压小后校验和还对：MSS 选项在对齐、不对齐（前面有奇数个 NOP）的位置都行。
/// 路径 MTU 错误：解析、引用改写后 IPv4 头和 TCP 校验和都对。
#[test]
fn path_mtu_quote_rewrite() {
    let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
    let (local, remote) = (sa("10.77.0.2:40000"), sa("1.2.3.4:443"));
    let mut original = Vec::new();
    PacketBuilder::ipv4([10, 77, 0, 2], [1, 2, 3, 4], 64)
        .tcp(40000, 443, 9, 1000)
        .ack(1)
        .write(&mut original, &[5u8; 100])
        .unwrap();
    let error = too_big_quoting("10.77.0.9".parse().unwrap(), local.ip(), &original, 100).unwrap();
    let (mtu, range) = path_mtu_error(&error).unwrap();
    assert_eq!(mtu, 100);
    let quoted = quoted_tcp(&error[range.clone()]).unwrap();
    assert_eq!(
        (quoted.src, quoted.dst, quoted.len),
        (local, remote, original.len())
    );
    let mut quote = error[range].to_vec();
    quoted.rewrite(&mut quote, sa("192.168.1.5:5555"), sa("198.18.0.7:443"));
    assert!(checksums_ok(&quote), "整个原包都在引用里：校验和要对");
    let p = parse(&quote).unwrap();
    assert_eq!(
        (p.src, p.dst),
        (sa("192.168.1.5:5555"), sa("198.18.0.7:443"))
    );
    // 截到只剩 IP 头 + 8 字节也能认
    assert!(quoted_tcp(&original[..28]).is_some());
    assert!(quoted_tcp(&original[..27]).is_none());
    // 校验和坏了的不认
    let mut bad = error.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(path_mtu_error(&bad).is_none());
}

#[test]
fn clamp_mss_checksum() {
    use etherparse::TcpOptionElement::{MaximumSegmentSize, Noop};
    for options in [
        vec![MaximumSegmentSize(1460)],
        vec![Noop, MaximumSegmentSize(1460)],
    ] {
        let mut packet = Vec::new();
        PacketBuilder::ipv4([172, 19, 0, 1], [10, 0, 0, 1], 64)
            .tcp(5000, 80, 1, 65535)
            .syn()
            .options(&options)
            .unwrap()
            .write(&mut packet, &[])
            .unwrap();
        let p = parse(&packet).unwrap();
        p.clamp_mss(&mut packet, 1380);
        assert!(checksums_ok(&packet), "{options:?}");
        let headers = etherparse::PacketHeaders::from_ip_slice(&packet).unwrap();
        let Some(etherparse::TransportHeader::Tcp(tcp)) = headers.transport else {
            panic!()
        };
        assert!(
            tcp.options_iterator()
                .any(|o| o == Ok(MaximumSegmentSize(1380)))
        );
    }
}

/// 超过路径 MTU：IPv4 回 Fragmentation Needed（带 MTU），IPv6 回 Packet Too Big。
#[test]
fn too_big_icmp() {
    let v4 = udp(
        "172.19.0.1:5000".parse().unwrap(),
        "10.0.0.1:53".parse().unwrap(),
        &[0; 1500],
    )
    .unwrap();
    let icmp = too_big(&v4, 1420).unwrap();
    assert_eq!((icmp[20], icmp[21]), (3, 4));
    assert_eq!(&icmp[26..28], &1420u16.to_be_bytes());
    assert!(icmp.len() <= 576);
    let v6 = udp(
        "[fd00::1]:5000".parse().unwrap(),
        "[2001:db8::1]:53".parse().unwrap(),
        &[0; 1500],
    )
    .unwrap();
    let icmp = too_big(&v6, 1420).unwrap();
    assert_eq!(icmp[40], 2, "Packet Too Big");
    assert!(icmp.len() <= 1280);
}

/// 不该回应的不回：组播、广播、未指定地址，两边不是同一种 IP。
#[test]
fn unreachable_only_unicast() {
    let quote = [0u8; 28];
    let client: IpAddr = "172.19.0.1".parse().unwrap();
    for target in ["224.0.0.251", "255.255.255.255", "0.0.0.0", "2001:db8::1"] {
        assert!(
            unreachable(
                Unreachable::Port,
                target.parse().unwrap(),
                client,
                &quote,
                &[]
            )
            .is_none(),
            "{target}"
        );
    }
    assert!(
        unreachable(
            Unreachable::Port,
            "192.0.2.1".parse().unwrap(),
            "0.0.0.0".parse().unwrap(),
            &quote,
            &[]
        )
        .is_none()
    );
    let v6: IpAddr = "fdfe::1".parse().unwrap();
    assert!(
        unreachable(
            Unreachable::Port,
            "ff02::fb".parse().unwrap(),
            v6,
            &quote,
            &[]
        )
        .is_none()
    );
}

fn tcp_packet(src: SocketAddr, dst: SocketAddr, syn: bool, ack: bool) -> Vec<u8> {
    let builder = match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            PacketBuilder::ipv4(s.ip().octets(), d.ip().octets(), 64)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            PacketBuilder::ipv6(s.ip().octets(), d.ip().octets(), 64)
        }
        _ => unreachable!(),
    };
    let mut builder = builder.tcp(src.port(), dst.port(), 1000, 65535);
    if syn {
        builder = builder.syn();
    }
    if ack {
        builder = builder.ack(1);
    }
    let mut packet = Vec::new();
    builder.write(&mut packet, b"data").unwrap();
    packet
}

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
fn rewrite_keeps_checksums_valid() {
    for (src, dst, new_src, new_dst) in [
        (
            "172.19.0.1:5000",
            "1.2.3.4:443",
            "172.19.0.2:10000",
            "172.19.0.1:6000",
        ),
        (
            "[fdfe::1]:5000",
            "[2001:db8::1]:443",
            "[fdfe::2]:10000",
            "[fdfe::1]:6000",
        ),
    ] {
        let mut packet = tcp_packet(addr(src), addr(dst), true, false);
        let p = parse(&packet).unwrap();
        assert_eq!((p.proto, p.src, p.dst), (Proto::Tcp, addr(src), addr(dst)));
        assert!(p.is_pure_syn(&packet));
        p.rewrite_tcp(&mut packet, addr(new_src), addr(new_dst));
        assert!(checksums_ok(&packet));
        let p = parse(&packet).unwrap();
        assert_eq!((p.src, p.dst), (addr(new_src), addr(new_dst)));
    }
}

/// 新连接的 SYN 只认纯 SYN：带 ACK 或 RST 的都不是（带 RST 的不能拿去分转换端口）。
#[test]
fn only_pure_syn() {
    let packet = tcp_packet(addr("1.1.1.1:1"), addr("2.2.2.2:2"), true, true);
    assert!(!parse(&packet).unwrap().is_pure_syn(&packet));
    let mut packet = tcp_packet(addr("1.1.1.1:1"), addr("2.2.2.2:2"), true, false);
    let p = parse(&packet).unwrap();
    packet[p.l4 + 13] |= TCP_RST;
    assert!(!p.is_pure_syn(&packet));
    assert!(p.is_rst(&packet));
}

#[test]
fn build_udp() {
    let (src, dst) = (addr("1.2.3.4:53"), addr("172.19.0.1:5000"));
    // 空内容也是合法的 UDP 包
    for payload in [&b""[..], b"hello"] {
        let packet = udp(src, dst, payload).unwrap();
        assert!(checksums_ok(&packet));
        let p = parse(&packet).unwrap();
        assert_eq!((p.proto, p.src, p.dst), (Proto::Udp, src, dst));
        assert_eq!(p.payload(&packet), payload);
    }
    assert!(udp(addr("[::1]:53"), dst, b"x").is_none());
}

#[test]
fn reject_unsupported() {
    let mut packet = udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), b"hello").unwrap();
    // 分片
    packet[6] |= 0x20;
    assert!(parse(&packet).is_none());
    packet[6] &= !0x20;
    // UDP 长度是 0、比包还长
    for udp_len in [0u16, 100] {
        let mut bad = packet.clone();
        bad[24..26].copy_from_slice(&udp_len.to_be_bytes());
        assert!(parse(&bad).is_none());
    }
    // 截断
    assert!(parse(&packet[..packet.len() - 1]).is_none());
    // 尾部有填充：按 IP 头里的长度算
    let mut padded = packet.clone();
    padded.extend_from_slice(&[0; 4]);
    assert_eq!(parse(&padded).unwrap().len, packet.len());
}

#[test]
fn udp_checksum() {
    let v4 = udp(addr("1.2.3.4:53"), addr("5.6.7.8:53"), b"hello").unwrap();
    let v6 = udp(addr("[::2]:53"), addr("[::3]:53"), b"hello").unwrap();
    // 内容被改坏
    for (packet, at) in [(&v4, 28), (&v6, 48)] {
        let mut bad = packet.clone();
        bad[at] ^= 1;
        assert!(parse(&bad).is_none());
    }
    // 校验和写 0：IPv4 表示没算，照收；IPv6 不允许
    let mut zero = v4.clone();
    zero[26..28].fill(0);
    assert!(parse(&zero).is_some());
    let mut zero = v6.clone();
    zero[46..48].fill(0);
    assert!(parse(&zero).is_none());
}

/// 在 IPv6 包的固定头后面插一个扩展头。
fn with_extension(packet: &[u8], kind: u8, mut header: Vec<u8>) -> Vec<u8> {
    header[0] = packet[6];
    let mut out = packet[..40].to_vec();
    out[6] = kind;
    let len = u16_at(packet, 4) + header.len() as u16;
    out[4..6].copy_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(&packet[40..]);
    out
}

#[test]
fn ipv6_extension_headers() {
    let (src, dst) = (addr("[fdfe::1]:5000"), addr("[2001:db8::1]:53"));
    let packet = udp(src, dst, b"hello").unwrap();
    // 逐跳选项（一个 PadN 选项）后面再跟一个目的选项
    let pad = vec![0, 0, 1, 4, 0, 0, 0, 0];
    let inner = with_extension(&packet, DEST_OPTS, pad.clone());
    let both = with_extension(&inner, HOP_BY_HOP, pad.clone());
    let p = parse(&both).unwrap();
    assert_eq!((p.proto, p.src, p.dst), (Proto::Udp, src, dst));
    assert_eq!(p.payload(&both), b"hello");
    // 走完了的路由头可以跳过，还有中转地址的不行
    let routing = |left| with_extension(&packet, ROUTING, vec![0, 0, 4, left, 0, 0, 0, 0]);
    assert!(parse(&routing(0)).is_some());
    assert!(parse(&routing(1)).is_none());
    // AH、分片头不认；扩展头的长度超出包
    assert!(parse(&with_extension(&packet, 51, pad.clone())).is_none());
    assert!(parse(&with_extension(&packet, FRAGMENT, pad.clone())).is_none());
    let mut long = with_extension(&packet, DEST_OPTS, pad.clone());
    long[41] = 200;
    assert!(parse(&long).is_none());
    // 要求不认识就丢包的选项（Jumbo Payload，类型 0xc2）
    let jumbo = with_extension(&packet, HOP_BY_HOP, vec![0, 0, 0xc2, 4, 0, 0, 0, 0]);
    assert!(parse(&jumbo).is_none());
    // 扩展头太多
    let mut many = packet.clone();
    for _ in 0..=MAX_EXTENSIONS {
        many = with_extension(&many, DEST_OPTS, pad.clone());
    }
    assert!(parse(&many).is_none());
}
