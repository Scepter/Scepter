use super::*;

async fn read(bytes: &[u8], conditional: bool, max: usize) -> io::Result<Response> {
    let mut s = bytes;
    read_response(&mut s, conditional, max, &BodyBudget::new(usize::MAX)).await
}

fn ok(body: &[u8], etag: Option<&str>) -> Response {
    Response::Ok {
        body: body.to_vec(),
        etag: etag.map(Into::into),
    }
}

#[tokio::test]
async fn bodies() {
    let r = read(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nETag: W/\"s1-ab\"\r\n\r\nhello",
        false,
        16,
    )
    .await
    .unwrap();
    assert_eq!(r, ok(b"hello", Some("W/\"s1-ab\"")));
    // chunked，带扩展、trailer；1xx 先跳过
    let r = read(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=1\r\nhel\r\n2\r\nlo\r\n0\r\nX-T: 1\r\n\r\n",
            false,
            16,
        )
        .await
        .unwrap();
    assert_eq!(r, ok(b"hello", None));
    // 读到 EOF
    let r = read(b"HTTP/1.1 200 OK\r\n\r\nhello", false, 16)
        .await
        .unwrap();
    assert_eq!(r, ok(b"hello", None));
    // 304 只在条件请求时认
    assert_eq!(
        read(b"HTTP/1.1 304 Not Modified\r\n\r\n", true, 16)
            .await
            .unwrap(),
        Response::NotModified
    );
    assert!(
        read(b"HTTP/1.1 304 Not Modified\r\n\r\n", false, 16)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn many_small_chunks_are_not_limited_by_the_head_budget() {
    let mut v = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..5000 {
        v.extend_from_slice(b"1\r\nx\r\n");
    }
    v.extend_from_slice(b"0\r\n\r\n");
    let Response::Ok { body, .. } = read(&v, false, 8192).await.unwrap() else {
        panic!()
    };
    assert_eq!(body.len(), 5000);
}

#[tokio::test]
async fn errors() {
    let err = |r: io::Result<Response>| r.unwrap_err().to_string();
    assert!(
        err(read(b"HTTP/1.1 302 Found\r\nLocation: x\r\n\r\n", false, 16).await).contains("302")
    );
    assert!(err(read(b"HTTP/1.1 101 Switching\r\n\r\n", false, 16).await).contains("101"));
    assert!(
        err(read(b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n", false, 16).await)
            .contains("太大")
    );
    assert!(
        err(read(b"HTTP/1.1 200 OK\r\n\r\n01234567890123456", false, 16).await).contains("太大")
    );
    assert!(
        err(read(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n11\r\n",
            false,
            16
        )
        .await)
        .contains("太大")
    );
    assert!(
        err(read(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nx",
            false,
            16
        )
        .await)
        .contains("identity")
    );
    assert!(
        err(read(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx",
            false,
            16
        )
        .await)
        .contains("不一致")
    );
    assert!(
        err(read(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            false,
            16
        )
        .await)
        .contains("都有")
    );
    // 正文没收完：Content-Length 和 chunked 都要读足
    assert!(
        read(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel",
            false,
            16
        )
        .await
        .is_err()
    );
    assert!(
        read(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
            false,
            16
        )
        .await
        .is_err()
    );
    let long = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
    assert!(err(read(long.as_bytes(), false, 16).await).contains("太长"));
    let mut many = String::from("HTTP/1.1 100 Continue\r\n\r\n").repeat(5);
    many.push_str("HTTP/1.1 200 OK\r\n\r\n");
    assert!(err(read(many.as_bytes(), false, 16).await).contains("1xx"));
}

#[tokio::test]
async fn strict_lengths_and_entity_tags() {
    let e = |r: io::Result<Response>| r.unwrap_err().to_string();
    assert!(
        e(read(b"HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\nx", false, 16).await)
            .contains("Content-Length")
    );
    assert!(
        e(read(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\nx\r\n0\r\n\r\n",
            false,
            16
        )
        .await)
        .contains("chunk")
    );
    assert!(
        e(read(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\n0\r\n\r\n",
            false,
            16
        )
        .await)
        .contains("CRLF")
    );
    for (etag, kept) in [
        ("\"a\"", true),
        ("W/\"a\"", true),
        ("*", false),
        ("\"a\", \"b\"", false),
        ("a", false),
        ("\"a\"b\"", false),
    ] {
        let text = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nETag: {etag}\r\n\r\nx");
        let want = ok(b"x", kept.then_some(etag));
        assert_eq!(
            read(text.as_bytes(), false, 16).await.unwrap(),
            want,
            "{etag}"
        );
    }
    // 坏了的 ETag 不发
    let mut out = Vec::new();
    let mut stream = tokio::io::join(
        &b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx"[..],
        &mut out,
    );
    let req = Request {
        host: "h",
        path: "/",
        if_none_match: Some("\"a\r\nX: y\""),
    };
    let budget = BodyBudget::new(usize::MAX);
    get(&mut stream, &req, 16, &budget).await.unwrap();
    assert!(!String::from_utf8_lossy(&out).contains("If-None-Match"));
    // 没发条件头（ETag 不合法，没带上）时不认 304
    let mut out = Vec::new();
    let mut stream = tokio::io::join(&b"HTTP/1.1 304 Not Modified\r\n\r\n"[..], &mut out);
    let req = Request {
        host: "h",
        path: "/",
        if_none_match: Some("*"),
    };
    assert!(get(&mut stream, &req, 16, &budget).await.is_err());
    // 几份共用的额度：合起来超了就停
    let shared = BodyBudget::new(8);
    let five = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    let mut s = &five[..];
    read_response(&mut s, false, 16, &shared).await.unwrap();
    let mut s = &five[..];
    assert!(
        read_response(&mut s, false, 16, &shared)
            .await
            .unwrap_err()
            .to_string()
            .contains("合计")
    );
    // 失败的那次不占额度；用完还回去后又能下
    let mut s = &five[..];
    assert!(read_response(&mut s, false, 16, &shared).await.is_err());
    shared.release(5);
    let mut s = &five[..];
    read_response(&mut s, false, 16, &shared).await.unwrap();
    // 正文没收完：扣的还回去
    let partial = BodyBudget::new(8);
    let mut s = &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel"[..];
    assert!(read_response(&mut s, false, 16, &partial).await.is_err());
    let mut s = &b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n12345678"[..];
    read_response(&mut s, false, 16, &partial).await.unwrap();
}

#[tokio::test]
async fn long_etags_are_dropped() {
    let text = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nETag: \"{}\"\r\n\r\nx",
        "e".repeat(MAX_ETAG)
    );
    assert_eq!(
        read(text.as_bytes(), false, 16).await.unwrap(),
        ok(b"x", None)
    );
}
