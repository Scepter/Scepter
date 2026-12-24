use super::*;

#[test]
fn encode() {
    let q = encode_query(0x1234, "a.bc", RecordType::A).unwrap();
    let expected = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, // 头部
        1, b'a', 2, b'b', b'c', 0, // 域名
        0, 1, 0, 1, // 类型 A、类别 IN
    ];
    assert_eq!(q, expected);
    assert!(encode_query(1, "a..b", RecordType::A).is_err());
}

/// 在 `a.bc` 的 A 查询上改出一个应答。
fn response(answers: u8, authorities: u8) -> Vec<u8> {
    let mut resp = encode_query(0x1234, "a.bc", RecordType::A).unwrap();
    resp[2] = 0x81; // 应答 + RD
    resp[3] = 0x80; // RA
    resp[7] = answers;
    resp[9] = authorities;
    resp
}

#[test]
fn decode() {
    let mut resp = response(4, 0);
    // 第一条：CNAME a.bc → x.bc，TTL 10。名字用压缩指针指向问题里的域名（偏移 12），
    // 数据里的 x.bc 写成 `1 x` 加指向问题里 `bc` 的指针（偏移 14）。数据从偏移 34 开始
    resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 4, 1, b'x', 0xc0, 14]);
    // 第二条：x.bc 的 A 1.2.3.4，TTL 30
    resp.extend_from_slice(&[0xc0, 34, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
    // 不在链上的名字（bc）和链已经离开的名字（a.bc）的记录不认
    resp.extend_from_slice(&[0xc0, 14, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 6, 6, 6, 6]);
    resp.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 6, 6, 6, 6]);

    let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
    assert_eq!(answer.ips, vec![IpAddr::from([1, 2, 3, 4])]);
    // 取整条链里最小的 TTL（CNAME 的 10）
    assert_eq!(answer.ttl, Some(10));

    // 问的不是这个域名 / 类型
    assert!(decode_response(&resp, "x.bc", RecordType::A).is_err());
    assert!(decode_response(&resp, "a.bc", RecordType::Aaaa).is_err());
    // 截断的报文
    assert!(decode_response(&resp[..resp.len() - 2], "a.bc", RecordType::A).is_err());

    // TC 标志
    resp[2] |= 0x02;
    assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());
}

#[test]
fn forward() {
    let query = encode_query(0x1234, "A.bc", RecordType::A).unwrap();
    let question = decode_query(&query).unwrap();
    assert_eq!((question.domain().as_str(), question.qtype), ("a.bc", 1));
    // 应答不能当查询
    assert!(decode_query(&response(0, 0)).is_err());

    let mut resp = response(0, 0);
    assert!(check_response(&resp, &question).is_ok());
    assert!(check_response(&query, &question).is_err());
    // 问题不同的应答
    let other = decode_query(&encode_query(1, "a.bc", RecordType::Aaaa).unwrap()).unwrap();
    assert!(check_response(&resp, &other).is_err());

    set_id(&mut resp, 0xabcd);
    assert_eq!(id(&resp), Some(0xabcd));
}

/// 本地构造的应答能按普通应答读回来，问题部分原样（保留大小写）。
#[test]
fn local() {
    let mut query = encode_query(0x1234, "a.bc", RecordType::Aaaa).unwrap();
    // 问题里的名字写成大写，再带上 CD 标志
    query[13] = b'A';
    query[3] |= 0x10;
    let ip: IpAddr = "fc00::5".parse().unwrap();
    let answer = local_answer(&query, Rcode::NoError, &[ip], 30).unwrap();
    assert_eq!(id(&answer), Some(0x1234));
    assert_eq!(&answer[12..query.len()], &query[12..], "问题原样复制");
    assert_eq!(
        u16::from_be_bytes([answer[2], answer[3]]),
        0x8190,
        "QR RD RA CD"
    );
    let got = decode_response(&answer, "a.bc", RecordType::Aaaa).unwrap();
    assert_eq!((got.ips, got.ttl), (vec![ip], Some(30)));

    let empty = local_answer(&query, Rcode::NoError, &[], 30).unwrap();
    let got = decode_response(&empty, "a.bc", RecordType::Aaaa).unwrap();
    assert!(got.ips.is_empty());
    assert_eq!(got.ttl, None, "没有 SOA，客户端不缓存这个空结果");
}

/// 查询带 OPT 时应答也带；坏的 OPT、别的版本、别的操作码回错误码，不带回答。
#[test]
fn local_edns() {
    let ip: IpAddr = "198.18.0.1".parse().unwrap();
    let with_opt = |version: u8, count: usize| {
        let mut q = encode_query(7, "a.bc", RecordType::A).unwrap();
        q[11] = count as u8;
        for _ in 0..count {
            q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, version, 0x80, 0, 0, 0]);
        }
        q
    };
    let rcode = |a: &[u8]| a[3] & 0x0f;
    let counts = |a: &[u8]| (a[7], a[11]);

    let a = local_answer(&with_opt(0, 1), Rcode::NoError, &[ip], 30).unwrap();
    assert_eq!((rcode(&a), counts(&a)), (0, (1, 1)));
    // OPT 在最后：根名字、类型 41、1232、扩展错误码 0、版本 0、DO
    assert_eq!(
        &a[a.len() - 11..],
        &[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]
    );
    assert_eq!(
        decode_response(&a, "a.bc", RecordType::A).unwrap().ips,
        vec![ip]
    );

    let a = local_answer(&with_opt(1, 1), Rcode::NoError, &[ip], 30).unwrap();
    assert_eq!(
        (rcode(&a), counts(&a)),
        (0, (0, 1)),
        "BADVERS 的低 4 位是 0"
    );
    assert_eq!(a[a.len() - 6], 1, "高 8 位在 OPT 里");

    let a = local_answer(&with_opt(0, 2), Rcode::NoError, &[ip], 30).unwrap();
    assert_eq!(
        (rcode(&a), counts(&a)),
        (1, (0, 1)),
        "两个 OPT：FORMERR，照样带 OPT"
    );
    assert!(!inspect(&with_opt(0, 2)).unwrap().acceptable());
    assert!(inspect(&with_opt(0, 1)).unwrap().acceptable());
    // 选项长度不对：FORMERR
    let mut bad = with_opt(0, 1);
    let n = bad.len();
    bad[n - 1] = 4; // 数据长度 4
    bad.extend_from_slice(&[0, 10, 0, 8]); // 选项说有 8 字节，实际没有
    assert!(!inspect(&bad).unwrap().acceptable());
    let a = local_answer(&bad, Rcode::NoError, &[ip], 30).unwrap();
    assert_eq!((rcode(&a), counts(&a)), (1, (0, 1)));
    // OPT 截断：也回 FORMERR，不是返回错误（那样 UDP 上客户端什么都收不到）
    let mut cut = with_opt(0, 1);
    cut.truncate(cut.len() - 3);
    let a = local_answer(&cut, Rcode::NoError, &[ip], 30).unwrap();
    assert_eq!(
        (rcode(&a), counts(&a)),
        (1, (0, 0)),
        "固定部分都没读全，不带 OPT"
    );
    // 只有数据截断（说有 4 字节，实际没有）：FORMERR，带 OPT
    let mut short = with_opt(0, 1);
    let n = short.len();
    short[n - 1] = 4;
    let a = local_answer(&short, Rcode::NoError, &[ip], 30).unwrap();
    assert_eq!((rcode(&a), counts(&a)), (1, (0, 1)));

    let mut notify = encode_query(7, "a.bc", RecordType::A).unwrap();
    notify[2] |= 4 << 3;
    assert!(!is_query(&notify));
    let a = local_answer(&notify, Rcode::NoError, &[ip], 30).unwrap();
    assert_eq!((rcode(&a), counts(&a)), (4, (0, 0)));

    let q = encode_query(7, "a.bc", RecordType::A).unwrap();
    let a = local_answer(&q, Rcode::ServFail, &[], 30).unwrap();
    assert_eq!((rcode(&a), counts(&a)), (2, (0, 0)));
}

#[test]
fn negative_ttl() {
    // 没有 SOA：不缓存
    let resp = response(0, 0);
    let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
    assert!(answer.ips.is_empty());
    assert_eq!(answer.ttl, None);

    // SOA 记录 TTL 300，MINIMUM 60 → 60
    let mut resp = response(0, 1);
    resp.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
    resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]); // MNAME、RNAME
    resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
    let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
    assert_eq!(answer.ttl, Some(60));

    // 前面有一条 TTL 10 的 CNAME a.bc → x.bc，x.bc 没有 A 记录 → 不能超过 10。SOA 是区 bc 的
    let mut resp = response(1, 1);
    resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 4, 1, b'x', 0xc0, 14]);
    resp.extend_from_slice(&[0xc0, 14, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
    resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
    resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
    let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
    assert!(answer.ips.is_empty());
    assert_eq!(answer.ttl, Some(10));
}

#[test]
fn cname_chain() {
    // 先是 x.bc 的 A（名字从偏移 22 开始），后是 CNAME a.bc → x.bc（数据里的 x.bc 指回偏移 22）：顺序不要求
    let mut resp = response(2, 0);
    resp.extend_from_slice(&[1, b'x', 0xc0, 14, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
    resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 22]);
    let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
    assert_eq!(answer.ips, vec![IpAddr::from([1, 2, 3, 4])]);
    assert_eq!(answer.ttl, Some(10));

    // 自己指向自己：成环，不能当成"没有记录"去缓存。报文本身没毛病，不当坏包
    let mut resp = response(1, 0);
    resp.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 10, 0, 2, 0xc0, 12]);
    let e = decode_response(&resp, "a.bc", RecordType::A).err().unwrap();
    assert_eq!(e.kind(), io::ErrorKind::Other);
}

/// 一条 IN 类的记录，名字不压缩。
fn rr(owner: &str, rtype: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Name::encode(owner).unwrap().0;
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn cname(owner: &str, target: &str, ttl: u32) -> Vec<u8> {
    rr(owner, TYPE_CNAME, ttl, &Name::encode(target).unwrap().0)
}

/// `a.bc` 的 A 查询的应答，回答部分是 `answers`，授权部分是 `authorities`。
fn reply_with(answers: &[Vec<u8>], authorities: &[Vec<u8>]) -> Vec<u8> {
    let mut resp = response(answers.len() as u8, authorities.len() as u8);
    for record in answers.iter().chain(authorities) {
        resp.extend_from_slice(record);
    }
    resp
}

/// A/AAAA 和 HTTPS 共用的链规则（见 chain）。
#[test]
fn chain_rules() {
    let a = |ip: [u8; 4], name: &str| rr(name, 1, 60, &ip);
    let decode = |resp: &[u8]| decode_response(resp, "a.bc", RecordType::A);
    let kind = |resp: &[u8]| decode(resp).err().map(|e| e.kind());

    // 同一个名字两个指向不同的 CNAME：用不了，但这是服务器的回答，不是坏包；完全一样的重复当一条，TTL 取小的
    let two = reply_with(
        &[
            cname("a.bc", "x.bc", 30),
            cname("a.bc", "y.bc", 30),
            a([1, 2, 3, 4], "x.bc"),
        ],
        &[],
    );
    assert_eq!(kind(&two), Some(io::ErrorKind::Other));
    let same = reply_with(
        &[
            cname("a.bc", "x.bc", 30),
            cname("a.bc", "x.bc", 10),
            a([1, 2, 3, 4], "x.bc"),
        ],
        &[],
    );
    let answer = decode(&same).unwrap();
    assert_eq!((answer.ips.len(), answer.ttl), (1, Some(10)));

    // 最多 16 跳，再长的同样是用不了的回答
    let hops = |n: usize| {
        let names: Vec<String> = (0..=n)
            .map(|i| {
                if i == 0 {
                    "a.bc".into()
                } else {
                    format!("c{i}.bc")
                }
            })
            .collect();
        let mut records: Vec<_> = names.windows(2).map(|w| cname(&w[0], &w[1], 60)).collect();
        records.push(a([1, 2, 3, 4], &names[n]));
        reply_with(&records, &[])
    };
    assert_eq!(decode(&hops(16)).unwrap().ips.len(), 1);
    assert_eq!(kind(&hops(17)), Some(io::ErrorKind::Other));

    // NXDOMAIN：名字不存在，带着地址也不认
    let mut nx = reply_with(&[a([1, 2, 3, 4], "a.bc")], &[]);
    nx[3] |= 3;
    assert!(decode(&nx).unwrap().ips.is_empty());

    // opcode 不对：坏包
    let mut status = reply_with(&[a([1, 2, 3, 4], "a.bc")], &[]);
    status[2] |= 2 << 3;
    assert_eq!(kind(&status), Some(io::ErrorKind::InvalidData));

    // 有地址时授权部分也要读得下去（SOA 的数据少一个字段）
    let mut soa = Name::encode("bc").unwrap().0;
    soa.extend_from_slice(&[0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4]);
    let broken = reply_with(&[a([1, 2, 3, 4], "a.bc")], &[rr("bc", TYPE_SOA, 60, &soa)]);
    assert_eq!(kind(&broken), Some(io::ErrorKind::InvalidData));

    // HTTPS 走同一条链：记录在别名的末端
    let ech: &[u8] = &[0, 5, 0xfe, 0x0d, 0, 1, 0xaa];
    let mut data = vec![0, 1, 0];
    data.extend_from_slice(&[0, 5, 0, ech.len() as u8]);
    data.extend_from_slice(ech);
    let mut resp = https_response(&[cname("a.bc", "x.bc", 20)], 0);
    resp[7] = 2;
    resp.extend_from_slice(&rr("x.bc", TYPE_HTTPS, 300, &data));
    let got = decode_https(&resp, "a.bc", 443, WS).unwrap();
    assert_eq!((got.candidates, got.ttl), (vec![ech.to_vec()], Some(20)));
}

/// 写成文本时不同的名字不会变成同一个。
#[test]
fn domain_text() {
    let mut query = encode_query(1, "a.bc", RecordType::A).unwrap();
    query[13] = 0xff;
    assert_eq!(decode_query(&query).unwrap().domain(), r"\255.bc");
    query[13] = b'\\';
    assert_eq!(decode_query(&query).unwrap().domain(), r"\092.bc");
}

#[test]
fn bad_names() {
    // 指针指向自己：会绕成环
    let mut resp = response(1, 0);
    resp.extend_from_slice(&[0xc0, 22, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
    assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());
    // 指针往后指
    let mut resp = response(1, 0);
    resp.extend_from_slice(&[0xc0, 40, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
    assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());
    // 超过 255 字节的名字
    let mut resp = response(1, 0);
    for _ in 0..5 {
        resp.push(63);
        resp.extend_from_slice(&[b'a'; 63]);
    }
    resp.push(0);
    resp.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
    assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());
    // 编码时同样检查
    let long = vec!["a".repeat(63); 4].join(".");
    assert!(encode_query(1, &long, RecordType::A).is_err());
}

#[test]
fn bad_soa() {
    // 数据少一个字段：格式不对
    let mut resp = response(0, 1);
    resp.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 1, 44, 0, 20]);
    resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
    resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 60]);
    assert!(decode_response(&resp, "a.bc", RecordType::A).is_err());

    // 别的区（x.a.bc 不是 a.bc 的上级）的 SOA 不认，不缓存
    let mut resp = response(0, 1);
    resp.extend_from_slice(&[1, b'x', 0xc0, 12, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
    resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
    resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
    let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
    assert_eq!(answer.ttl, None);

    // 上级区 bc 的 SOA 可以
    let mut resp = response(0, 1);
    resp.extend_from_slice(&[0xc0, 14, 0, 6, 0, 1, 0, 0, 1, 44, 0, 24]);
    resp.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
    resp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
    let answer = decode_response(&resp, "a.bc", RecordType::A).unwrap();
    assert_eq!(answer.ttl, Some(60));
}

/// HTTPS 记录的应答：头部 + 问题（a.bc，类型 65）+ 回答。
fn https_response(answers: &[Vec<u8>], flags: u16) -> Vec<u8> {
    let mut out = vec![0x12, 0x34];
    out.extend_from_slice(&(0x8180 | flags).to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&[1, b'a', 2, b'b', b'c', 0, 0, 65, 0, 1]);
    for a in answers {
        out.extend_from_slice(a);
    }
    out
}

/// 一条 a.bc 的 HTTPS 记录（名字指回问题，偏移 12）。`params` 是（key，值）。
fn https_record(priority: u16, target: &[u8], params: &[(u16, &[u8])], ttl: u32) -> Vec<u8> {
    let mut data = priority.to_be_bytes().to_vec();
    data.extend_from_slice(target);
    for (k, v) in params {
        data.extend_from_slice(&k.to_be_bytes());
        data.extend_from_slice(&(v.len() as u16).to_be_bytes());
        data.extend_from_slice(v);
    }
    let mut out = vec![0xc0, 12, 0, 65, 0, 1];
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

/// ws 节点发的 ALPN。
const WS: &[&[u8]] = &[b"http/1.1"];

#[test]
fn https_ech() {
    let q = encode_https_query(0x1234, "a.bc", Edns::Plain, None).unwrap();
    assert_eq!(&q[q.len() - 11..q.len() - 8], &[0, 0, 41], "带 OPT");
    let ech1: &[u8] = &[0, 5, 0xfe, 0x0d, 0, 1, 0xaa];
    let ech2: &[u8] = &[0, 5, 0xfe, 0x0d, 0, 1, 0xbb];
    // 两条：优先级 2 的和 1 的，按优先级排
    let resp = https_response(
        &[
            https_record(2, &[0], &[(1, b"\x02h2"), (5, ech2)], 300),
            https_record(1, &[0], &[(1, b"\x08http/1.1"), (5, ech1)], 60),
        ],
        0,
    );
    let a = decode_https(&resp, "a.bc", 443, WS).unwrap();
    assert_eq!(a.candidates, vec![ech1.to_vec(), ech2.to_vec()]);
    assert_eq!(a.ttl, Some(60));

    let one = |params: &[(u16, &[u8])], target: &[u8], alpn: &[&[u8]]| {
        let resp = https_response(&[https_record(1, target, params, 30)], 0);
        decode_https(&resp, "a.bc", 443, alpn)
    };
    let usable = |params: &[(u16, &[u8])], target: &[u8]| {
        !one(params, target, WS).unwrap().candidates.is_empty()
    };
    assert!(usable(&[(5, ech1)], &[0]));
    // 目标名写成自己的完整名字也是同一个端点；别的端点不用
    assert!(usable(&[(5, ech1)], &[1, b'a', 2, b'b', b'c', 0]));
    assert!(!usable(&[(5, ech1)], &[1, b'x', 0]));
    // port
    assert!(usable(&[(3, &[1, 0xbb]), (5, ech1)], &[0]));
    assert!(!usable(&[(3, &[0x20, 0xfb]), (5, ech1)], &[0]));
    // mandatory：认识且在的可以；不认识的、不在的不行；格式不对是错误
    assert!(usable(&[(0, &[0, 5]), (5, ech1)], &[0]));
    assert!(!usable(&[(0, &[0, 9]), (5, ech1), (9, b"")], &[0]));
    assert!(
        !usable(&[(0, &[0, 3]), (5, ech1)], &[0]),
        "mandatory 的 port 不在"
    );
    assert!(
        one(&[(0, &[0, 0]), (5, ech1)], &[0], WS).is_err(),
        "mandatory 含自己"
    );
    assert!(
        one(&[(0, &[0, 5, 0, 3]), (3, &[1, 0xbb]), (5, ech1)], &[0], WS).is_err(),
        "mandatory 不升序"
    );
    // ALPN：只有 h2、没有 no-default-alpn 时默认还有 http/1.1
    assert!(usable(&[(1, b"\x02h2"), (5, ech1)], &[0]));
    // 只有 h3（QUIC）：TCP 上用不了，不管节点发不发 ALPN
    let h3_only: &[(u16, &[u8])] = &[(1, b"\x02h3"), (2, b""), (5, ech1)];
    assert!(!usable(h3_only, &[0]));
    assert!(one(h3_only, &[0], &[]).unwrap().candidates.is_empty());
    // 纯 TLS 节点发 h2：记录要在 TCP 上支持 h2
    let h2_node: &[&[u8]] = &[b"h2"];
    assert!(
        one(&[(1, b"\x02h2"), (5, ech1)], &[0], h2_node)
            .unwrap()
            .candidates
            .len()
            == 1
    );
    assert!(
        one(&[(5, ech1)], &[0], h2_node)
            .unwrap()
            .candidates
            .is_empty()
    );
    assert!(
        one(&[(2, b""), (5, ech1)], &[0], WS).is_err(),
        "no-default-alpn 没有 alpn"
    );
    // hint 的长度不对是错误
    assert!(one(&[(4, &[1, 2, 3]), (5, ech1)], &[0], WS).is_err());
    assert!(one(&[(5, ech1), (6, &[0; 15])], &[0], WS).is_err());
    assert!(usable(&[(4, &[1, 2, 3, 4]), (5, ech1)], &[0]));
    // ech 的外形不对：这条不用
    assert!(!usable(&[(5, &[0, 9, 1])], &[0]));
    // 没有 ech：没有候选，按记录的 TTL 缓存
    assert_eq!(
        one(&[(1, b"\x02h2")], &[0], WS).unwrap(),
        EchAnswer {
            candidates: vec![],
            ttl: Some(30)
        }
    );
    // AliasMode：整组都不用，报错
    let alias = https_response(
        &[
            https_record(0, &[1, b'x', 0], &[], 30),
            https_record(1, &[0], &[(5, ech1)], 30),
        ],
        0,
    );
    let e = decode_https(&alias, "a.bc", 443, WS).unwrap_err();
    assert_ne!(e.kind(), io::ErrorKind::InvalidData);
    // 格式不对：key 不升序、重复、长度不对
    assert!(one(&[(5, ech1), (1, b"\x02h2")], &[0], WS).is_err());
    assert!(one(&[(5, ech1), (5, ech1)], &[0], WS).is_err());
    let mut broken = https_record(1, &[0], &[(5, ech1)], 30);
    broken.pop();
    assert!(decode_https(&https_response(&[broken], 0), "a.bc", 443, WS).is_err());
    // 截断：不是 InvalidData（马上报错，不当成坏包等到超时）
    let e = decode_https(&https_response(&[], 0x0200), "a.bc", 443, WS).unwrap_err();
    assert_ne!(e.kind(), io::ErrorKind::InvalidData);
    // NXDOMAIN：就算带了记录也不用
    let nx = https_response(&[https_record(1, &[0], &[(5, ech1)], 30)], 3);
    assert!(
        decode_https(&nx, "a.bc", 443, WS)
            .unwrap()
            .candidates
            .is_empty()
    );
    // 太大的应答
    let mut huge = https_response(&[https_record(1, &[0], &[(5, ech1)], 30)], 0);
    huge.resize(MAX_HTTPS_RESPONSE + 1, 0);
    assert!(
        decode_https(&huge, "a.bc", 443, WS)
            .unwrap_err()
            .to_string()
            .contains("太大")
    );
    // 问的不是这个名字
    assert_eq!(
        decode_https(&resp, "x.bc", 443, WS).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

/// 加一条 OPT（附加部分）：TTL 最高字节是扩展错误码，`data` 是选项。
fn with_opt(mut resp: Vec<u8>, extended: u8, data: &[u8]) -> Vec<u8> {
    resp[11] += 1;
    resp.extend_from_slice(&[0, 0, 41, 4, 0xd0, extended, 0, 0, 0]);
    resp.extend_from_slice(&(data.len() as u16).to_be_bytes());
    resp.extend_from_slice(data);
    resp
}

/// EDNS 的扩展错误码（BADVERS 的低 4 位是 0）不能当成成功；OPT 要唯一、完整。
#[test]
fn https_extended_rcode() {
    let ech: &[u8] = &[0, 5, 0xfe, 0x0d, 0, 1, 0xaa];
    let base = https_response(&[https_record(1, &[0], &[(5, ech)], 30)], 0);
    let e = decode_https(&with_opt(base.clone(), 1, &[]), "a.bc", 443, WS).unwrap_err();
    assert!(e.to_string().contains("EDNS"), "{e}");
    // 一个正常的 OPT（带一个选项）可以
    let ok = with_opt(base.clone(), 0, &[0, 10, 0, 2, 1, 2]);
    assert_eq!(
        decode_https(&ok, "a.bc", 443, WS).unwrap().candidates.len(),
        1
    );
    // 两个 OPT
    let two = with_opt(with_opt(base.clone(), 0, &[]), 1, &[]);
    assert!(decode_https(&two, "a.bc", 443, WS).is_err());
    // OPT 的数据被截断、选项的长度超出
    let mut cut = with_opt(base.clone(), 0, &[0, 10, 0, 2, 1, 2]);
    cut.pop();
    assert!(decode_https(&cut, "a.bc", 443, WS).is_err());
    let bad_option = with_opt(base, 0, &[0, 10, 0, 9, 1, 2]);
    assert!(decode_https(&bad_option, "a.bc", 443, WS).is_err());
}

/// 把查询改成应答：置上 QR，后面接 `rest`（回答等），各部分的个数由调用方改。
fn reply_to(query: &[u8]) -> Vec<u8> {
    let mut r = query.to_vec();
    r[2] |= 0x80;
    r
}

#[test]
fn header_check() {
    let q = encode_query(0x1234, "a.bc", RecordType::A).unwrap();
    assert!(!check_header(&q, &reply_to(&q)).unwrap());
    // 问题不分大小写
    let upper = encode_query(0x1234, "A.BC", RecordType::A).unwrap();
    assert!(check_header(&q, &reply_to(&upper)).is_ok());
    // ID、问题、操作码不对；不是应答
    let mut wrong = reply_to(&q);
    wrong[1] = 0;
    assert_eq!(
        check_header(&q, &wrong).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    let other = reply_to(&encode_query(0x1234, "a.bc", RecordType::Aaaa).unwrap());
    assert!(check_header(&q, &other).is_err());
    let mut opcode = reply_to(&q);
    opcode[2] |= 0x20;
    opcode[2] |= 0x02;
    assert!(check_header(&q, &opcode).is_err(), "错操作码的 TC 不算");
    assert!(check_header(&q, &q).is_err());
    // 截断的应答：问题对了就算，后面的记录可以是半截的
    let mut tc = reply_to(&q);
    tc[2] |= 0x02;
    tc[7] = 3;
    tc.extend_from_slice(&[0xc0, 0x0c, 0, 1]);
    assert!(check_header(&q, &tc).unwrap());
    assert!(truncated_flag(&tc));
    assert!(!truncated_flag(&q));
}

#[test]
fn padding() {
    for domain in [
        "a.bc",
        "a-much-longer-name.example.com",
        &"x.".repeat(60)[..119],
    ] {
        let q = encode_question(1, domain, 1, Edns::Padded, None).unwrap();
        assert_eq!(q.len() % PAD_BLOCK, 0, "{domain}");
        let inspected = inspect(&q).unwrap();
        assert!(inspected.acceptable());
        assert_eq!(inspected.udp_limit(), 1232);
        assert_eq!(decode_query(&q).unwrap().domain(), domain);
    }
    let ecs = ClientSubnet::new("1.2.3.4/24".parse().unwrap());
    let q = encode_question(1, "a.bc", 1, Edns::Padded, Some(&ecs)).unwrap();
    assert_eq!(q.len() % PAD_BLOCK, 0);
    assert!(inspect(&q).unwrap().acceptable());
    // 明文：没有 OPT；有 ECS 时带 OPT，不 padding
    assert_eq!(
        encode_question(1, "a.bc", 1, Edns::None, None).unwrap()[11],
        0
    );
    let q = encode_question(1, "a.bc", 1, Edns::None, Some(&ecs)).unwrap();
    assert_eq!(q[11], 1);
    assert!(q.ends_with(&[0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3]));
}

#[test]
fn client_subnet_encoding() {
    let ecs = |net: &str| ClientSubnet::new(net.parse().unwrap()).0;
    // 前缀以外的位清零，地址只留前缀那么多字节
    assert_eq!(ecs("1.2.3.4/24"), [0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3]);
    assert_eq!(ecs("1.2.255.4/23"), [0, 8, 0, 7, 0, 1, 23, 0, 1, 2, 254]);
    assert_eq!(ecs("0.0.0.0/0"), [0, 8, 0, 4, 0, 1, 0, 0]);
    assert_eq!(
        ecs("2001:db8:aaaa:bbff::/56"),
        [
            0, 8, 0, 11, 0, 2, 56, 0, 0x20, 0x01, 0x0d, 0xb8, 0xaa, 0xaa, 0xbb
        ]
    );
}

/// 加了 OPT 的查询（ECS 之前的部分是 `q`）：根名字、类型、`class`、TTL、数据。
fn with_opt_record(q: &[u8], class: u16, flags: u32, data: &[u8]) -> Vec<u8> {
    let mut out = q.to_vec();
    out[11] += 1;
    out.push(0);
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

const MAX: usize = 65535;

#[test]
fn add_client_subnet() {
    let ecs = ClientSubnet::new("1.2.3.0/24".parse().unwrap());
    let q = encode_query(1, "a.bc", RecordType::A).unwrap();
    // 没有 OPT：加一个，OPT 也是我们加的
    assert_eq!(plan_client_subnet(&q, &ecs, MAX), Some(true));
    let out = with_client_subnet(&q, &ecs, MAX).unwrap();
    assert_eq!(out, with_opt_record(&q, EDNS_UDP_SIZE, 0, &ecs.0));
    assert!(inspect(&out).unwrap().acceptable());
    assert_eq!(client_subnet_of(&out).unwrap(), ecs.value());
    // 有 OPT、没有 ECS：保留别的选项、DO、UDP 大小，加在后面
    let cookie = [0, 10, 0, 4, 9, 9, 9, 9];
    let opt = with_opt_record(&q, 512, 0x8000, &cookie);
    assert_eq!(plan_client_subnet(&opt, &ecs, MAX), Some(false));
    assert_eq!(
        with_client_subnet(&opt, &ecs, MAX).unwrap(),
        with_opt_record(&q, 512, 0x8000, &[&cookie[..], &ecs.0].concat())
    );
    // 客户端自己带了 ECS（包括 /0）：不改
    let own = with_opt_record(&q, 512, 0, &[0, 8, 0, 4, 0, 1, 0, 0]);
    assert_eq!(plan_client_subnet(&own, &ecs, MAX), None);
    assert_eq!(client_subnet_of(&own).unwrap(), [0, 1, 0, 0]);
    // 签过名的（有没有 OPT 都一样）、OPT 后面还有记录的：不改
    let mut tsig = q.clone();
    tsig[11] = 1;
    tsig.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
    assert!(signed(&tsig));
    assert!(!signed(&q));
    assert_eq!(plan_client_subnet(&tsig, &ecs, MAX), None);
    let mut after = opt.clone();
    after[11] = 2;
    after.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(plan_client_subnet(&after, &ecs, MAX), None);
    // OPT 不对：不改，让上游报错
    let bad = with_opt_record(&q, 512, 0, &[0, 10, 0, 9, 1]);
    assert_eq!(plan_client_subnet(&bad, &ecs, MAX), None);
    // 加上以后超过上限：不改（UDP 的上限更小）
    let room = q.len() + 11 + ecs.0.len();
    assert_eq!(plan_client_subnet(&q, &ecs, room), Some(true));
    assert_eq!(plan_client_subnet(&q, &ecs, room - 1), None);
    assert!(with_client_subnet(&q, &ecs, room - 1).is_none());
}

#[test]
fn client_subnet_echo() {
    let ecs = ClientSubnet::new("1.2.3.0/24".parse().unwrap());
    let sent = ecs.value();
    let q = encode_query(1, "a.bc", RecordType::A).unwrap();
    let r = reply_to(&q);
    // 没有 OPT、OPT 里没有 ECS：可以
    check_client_subnet(&r, sent).unwrap();
    check_client_subnet(&with_opt_record(&r, 512, 0, &[]), sent).unwrap();
    // 回显一样（SCOPE 不管）
    let same = [0, 8, 0, 7, 0, 1, 24, 16, 1, 2, 3];
    check_client_subnet(&with_opt_record(&r, 512, 0, &same), sent).unwrap();
    // 别的子网、别的前缀长度
    for other in [
        [0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 4],
        [0, 8, 0, 7, 0, 1, 23, 0, 1, 2, 2],
    ] {
        let e = check_client_subnet(&with_opt_record(&r, 512, 0, &other), sent).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }
    // OPT 不对也是坏包
    let dup = with_opt_record(&with_opt_record(&r, 512, 0, &[]), 512, 0, &[]);
    assert!(check_client_subnet(&dup, sent).is_err());
    // 截断的不看（后面是半条记录）
    let mut tc = reply_to(&q);
    tc[2] |= 0x02;
    tc[7] = 1;
    tc.extend_from_slice(&[0xc0, 0x0c, 0, 1]);
    check_client_subnet(&tc, sent).unwrap();
}

#[test]
fn strip_added_client_subnet() {
    let q = encode_query(1, "a.bc", RecordType::A).unwrap();
    let r = reply_to(&q);
    let cookie = [0, 10, 0, 4, 9, 9, 9, 9];
    let echo = [0, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3];
    let echoed = with_opt_record(&r, 1232, 0, &[&cookie[..], &echo].concat());
    // 客户端有 OPT：只去掉 ECS
    assert_eq!(
        strip_client_subnet(echoed.clone(), false).unwrap(),
        with_opt_record(&r, 1232, 0, &cookie)
    );
    // OPT 也是我们加的：整个去掉
    assert_eq!(strip_client_subnet(echoed.clone(), true).unwrap(), r);
    // 没有 OPT（上游不支持 EDNS）：不用改
    assert_eq!(strip_client_subnet(r.clone(), true).unwrap(), r);
    // 带着扩展错误码时留着 OPT
    let bad_version = with_opt_record(&r, 1232, 1 << 24, &[0, 8, 0, 4, 0, 1, 0, 0]);
    assert_eq!(
        strip_client_subnet(bad_version, true).unwrap(),
        with_opt_record(&r, 1232, 1 << 24, &[])
    );
    // 签过名的、OPT 不是最后一条的：去不掉
    let mut signed = echoed.clone();
    signed[11] += 1;
    signed.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
    assert!(strip_client_subnet(signed, true).is_none());
    let mut after = echoed.clone();
    after[11] += 1;
    after.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert!(strip_client_subnet(after, true).is_none());
    // 上游没回显 ECS、OPT 是客户端自己的：OPT 不在最后也照样交出去
    let mut ignored = with_opt_record(&r, 1232, 0, &cookie);
    ignored[11] += 1;
    ignored.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        strip_client_subnet(ignored.clone(), false).unwrap(),
        ignored
    );
    // 上游没回显 ECS、OPT 是我们加的但去不掉（不在最后、签过名）：没有子网会泄露，多带着 OPT 交出去，不换成 SERVFAIL
    assert_eq!(strip_client_subnet(ignored.clone(), true).unwrap(), ignored);
    let mut signed = with_opt_record(&r, 1232, 0, &[]);
    signed[11] += 1;
    signed.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
    assert_eq!(strip_client_subnet(signed.clone(), true).unwrap(), signed);
}

#[test]
fn forwarded_response_must_parse() {
    let q = encode_query(1, "a.bc", RecordType::A).unwrap();
    let question = decode_query(&q).unwrap();
    let mut r = reply_to(&q);
    r[7] = 1;
    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
    check_response(&r, &question).unwrap();
    // 最后一条记录的长度超出报文
    let mut bad = r.clone();
    let n = bad.len();
    bad[n - 5] = 9;
    let e = check_response(&bad, &question).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    // 截断的可以是半条（交出去前会重建）
    bad[2] |= 0x02;
    check_response(&bad, &question).unwrap();
}

#[test]
fn age_subtracts_ttls() {
    let q = encode_query(1, "a.bc", RecordType::A).unwrap();
    let mut r = reply_to(&q);
    r[7] = 2;
    r[11] = 1;
    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 100, 0, 4, 1, 2, 3, 4]);
    // 最高位为 1 的 TTL 按 0 算
    r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0x80, 0, 0, 0, 0, 4, 1, 2, 3, 5]);
    // OPT 的 TTL 字段是扩展错误码、版本、DO，不动
    r.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0x80, 0, 0, 0]);
    let mut aged = r.clone();
    age(&mut aged, 30).unwrap();
    let answer = decode_response(&aged, "a.bc", RecordType::A).unwrap();
    assert_eq!(answer.ttl, Some(0));
    let end = q.len();
    assert_eq!(&aged[end + 6..end + 10], &70u32.to_be_bytes());
    assert_eq!(&aged[end + 22..end + 26], &0u32.to_be_bytes());
    assert_eq!(&aged[aged.len() - 6..aged.len() - 2], &[0, 0, 0x80, 0]);
    age(&mut aged, u32::MAX).unwrap();
    assert_eq!(&aged[end + 6..end + 10], &0u32.to_be_bytes());
    // 读不下去的报文报错，不改
    let mut cut = r[..r.len() - 3].to_vec();
    assert!(age(&mut cut, 1).is_err());
    // 截断的不改（后面可能是半条记录）
    let mut tc = cut.clone();
    tc[2] |= 0x02;
    let before = tc.clone();
    age(&mut tc, 1).unwrap();
    assert_eq!(tc, before);

    // 否定应答：SOA 的 TTL 300、MINIMUM 30，在缓存里放了 40 秒，剩 0
    let mut neg = reply_to(&q);
    neg[9] = 1;
    neg.extend_from_slice(&[0xc0, 0x0e, 0, 6, 0, 1, 0, 0, 1, 44, 0, 22, 0, 0]);
    neg.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 30]);
    age(&mut neg, 40).unwrap();
    assert_eq!(
        decode_response(&neg, "a.bc", RecordType::A).unwrap().ttl,
        Some(0)
    );
    let mut neg2 = neg.clone();
    let end = q.len();
    neg2[end + 6..end + 10].copy_from_slice(&300u32.to_be_bytes());
    age(&mut neg2, 10).unwrap();
    assert_eq!(
        decode_response(&neg2, "a.bc", RecordType::A).unwrap().ttl,
        Some(20)
    );

    // 直接查 SOA：回答部分的 SOA 是普通记录，TTL 3600 减 10 是 3590，不取 MINIMUM
    let soa_q = encode_question(1, "a.bc", TYPE_SOA, Edns::None, None).unwrap();
    let mut soa = reply_to(&soa_q);
    soa[7] = 1;
    soa.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0x0e, 0x10, 0, 22, 0, 0]);
    soa.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 60]);
    age(&mut soa, 10).unwrap();
    let end = soa_q.len();
    assert_eq!(&soa[end + 6..end + 10], &3590u32.to_be_bytes());
}

#[test]
fn extended_rcode_is_error() {
    let q = encode_question(1, "a.bc", 1, Edns::Plain, None).unwrap();
    let mut r = reply_to(&q);
    assert!(
        decode_response(&r, "a.bc", RecordType::A)
            .unwrap()
            .ips
            .is_empty()
    );
    // BADVERS：扩展错误码 1（高 8 位），头里的 0
    let opt = r.len() - 11;
    r[opt + 5] = 1;
    let Err(e) = decode_response(&r, "a.bc", RecordType::A) else {
        panic!("应该报错")
    };
    assert!(e.to_string().contains("16"), "{e}");
    assert_ne!(e.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn truncated_answer() {
    let mut q = encode_query(0x0909, "A.bc", RecordType::A).unwrap();
    let tc = truncated(&q, &inspect(&q).unwrap(), &[]);
    assert_eq!(&tc[..2], &[9, 9]);
    assert!(truncated_flag(&tc));
    assert_eq!(&tc[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&tc[12..], &q[12..], "问题原样（保留大小写）");
    // 带 OPT 的查询：TC 应答也带 OPT，UDP 上限按 OPT 声明的
    q[11] = 1;
    q.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0]);
    let inspected = inspect(&q).unwrap();
    assert_eq!(inspected.udp_limit(), 4096);
    assert_eq!(truncated(&q, &inspected, &[])[11], 1);
    // 错误码照抄上游的（NXDOMAIN）
    let mut upstream = reply_to(&q);
    upstream[3] |= 3;
    assert_eq!(truncated(&q, &inspected, &upstream)[3] & 0x0f, 3);
    // 声明小于 512 的按 512
    let n = q.len();
    q[n - 8] = 1;
    assert_eq!(inspect(&q).unwrap().udp_limit(), 512);
}
