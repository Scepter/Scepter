use tokio::io::duplex;

use super::*;

const WAIT: Duration = Duration::from_secs(5);

async fn read(input: &[u8]) -> Result<Request, ReadError> {
    let (mut client, server) = duplex(1 << 20);
    client.write_all(input).await.unwrap();
    drop(client);
    Conn::new(Box::new(server)).read_request(WAIT, WAIT).await
}

fn status(result: Result<Request, ReadError>) -> u16 {
    match result {
        Err(ReadError::Bad(status, _)) => status,
        other => panic!("要的是拒绝：{other:?}"),
    }
}

/// 路径分段、解码；查询参数；头的名字不分大小写；请求体按 Content-Length。
#[tokio::test]
async fn parses_a_request() {
    let request = read(
        b"PUT /v1/groups/a%2Fb%20c/selection?x=1&y=a+b%26&z HTTP/1.1\r\nHost: localhost\r\n\
              Content-Type: application/json\r\ncontent-length: 4\r\n\r\n{}  ",
    )
    .await
    .unwrap();
    assert_eq!(request.method, Method::Put);
    assert_eq!(request.path, ["v1", "groups", "a/b c", "selection"]);
    assert_eq!(request.param("x"), Some("1"));
    assert_eq!(request.param("y"), Some("a b&"));
    assert_eq!(request.param("z"), Some(""));
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(request.body, b"{}  ");
    assert!(!request.close);
}

/// 一次发来两个请求（管道化）：一个一个读出来，第二个带 Connection: close。
#[tokio::test]
async fn pipelined_requests() {
    let (mut client, server) = duplex(1 << 20);
    client
            .write_all(
                b"POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhiGET /b HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Close\r\n\r\n",
            )
            .await
            .unwrap();
    let mut conn = Conn::new(Box::new(server));
    let first = conn.read_request(WAIT, WAIT).await.unwrap();
    assert_eq!((first.path[0].as_str(), &first.body[..]), ("a", &b"hi"[..]));
    let second = conn.read_request(WAIT, WAIT).await.unwrap();
    assert_eq!(second.path, ["b"]);
    assert!(second.close);
    drop(client);
    assert!(matches!(
        conn.read_request(WAIT, WAIT).await,
        Err(ReadError::Closed)
    ));
}

/// 不合法的、超限的请求各回各的状态。
#[tokio::test]
async fn rejects_bad_requests() {
    let with = |line: &str, headers: &str| format!("{line}\r\nHost: a\r\n{headers}\r\n");
    let get = |target: &str| with(&format!("GET {target} HTTP/1.1"), "");
    let post = |headers: &str| with("POST / HTTP/1.1", headers);
    assert_eq!(
        status(read(b"GET /a HTTP/1.0\r\nHost: a\r\n\r\n").await),
        505
    );
    assert_eq!(status(read(get("a").as_bytes()).await), 400);
    assert_eq!(status(read(get("*").as_bytes()).await), 400);
    assert_eq!(status(read(get("/%zz").as_bytes()).await), 400);
    assert_eq!(status(read(get("/%+f").as_bytes()).await), 400);
    assert_eq!(status(read(get("/%ff").as_bytes()).await), 400);
    assert_eq!(
        status(read(b"G\x00T / HTTP/1.1\r\nHost: a\r\n\r\n").await),
        400
    );
    // Host：没有、两个、写法不对
    assert_eq!(status(read(b"GET / HTTP/1.1\r\n\r\n").await), 400);
    assert_eq!(
        status(read(get("/").replace("Host: a", "Host: a\r\nHost: a").as_bytes()).await),
        400
    );
    for host in ["", "a b", "a/b", "a:port", "a:+80", "[::1", "user@a"] {
        let text = get("/").replace("Host: a", &format!("Host: {host}"));
        assert_eq!(status(read(text.as_bytes()).await), 400, "{host}");
    }
    for host in [
        "localhost",
        "192.168.1.1:9090",
        "[::1]:9090",
        "[::1]",
        "router.lan:",
    ] {
        let text = get("/").replace("Host: a", &format!("Host: {host}"));
        assert!(read(text.as_bytes()).await.is_ok(), "{host}");
    }
    assert_eq!(
        status(read(post("Transfer-Encoding: gzip, chunked\r\n").as_bytes()).await),
        501
    );
    assert_eq!(
        status(read(post("Transfer-Encoding: chunked\r\nContent-Length: 1\r\n").as_bytes()).await),
        400
    );
    assert_eq!(
        status(read(post("Content-Length: 1\r\nContent-Length: 2\r\n").as_bytes()).await),
        400
    );
    assert_eq!(
        status(read(post("Content-Length: +2\r\n").as_bytes()).await),
        400
    );
    assert_eq!(
        status(read(post("Content-Length: 99999999\r\n").as_bytes()).await),
        413
    );
    assert_eq!(
        status(read(post("Content-Length: 99999999999999999999999999\r\n").as_bytes()).await),
        413
    );
    let long = format!(
        "GET / HTTP/1.1\r\nHost: a\r\nX: {}\r\n\r\n",
        "a".repeat(HEAD_LIMIT)
    );
    assert_eq!(status(read(long.as_bytes()).await), 431);
    let many = format!(
        "GET / HTTP/1.1\r\n{}\r\n",
        "X: 1\r\n".repeat(HEADERS_LIMIT + 1)
    );
    assert_eq!(status(read(many.as_bytes()).await), 431);
}

/// absolute-form 的请求目标只用路径；分块的请求体合起来，扩展和 trailer 不要。
#[tokio::test]
async fn absolute_form_and_chunked_body() {
    let request =
        read(b"GET http://router.lan:9090/v1/mode?x=1 HTTP/1.1\r\nHost: router.lan:9090\r\n\r\n")
            .await
            .unwrap();
    assert_eq!(request.path, ["v1", "mode"]);
    assert_eq!(request.param("x"), Some("1"));
    let request = read(b"GET http://router.lan HTTP/1.1\r\nHost: router.lan\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(request.path, [""]);
    // 没有路径、查询里带 `/`：查询还是查询
    let request = read(b"GET http://router.lan?x=/v1/mode HTTP/1.1\r\nHost: router.lan\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(request.path, [""]);
    assert_eq!(request.param("x"), Some("/v1/mode"));

    let (mut client, server) = duplex(1 << 20);
    client
            .write_all(
                b"PUT /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\
                  4;ext=1\r\n{\"a\"\r\nA\r\n:\"0123456\"\r\n1\r\n}\r\n0\r\nX-Trailer: 1\r\n\r\nGET /b HTTP/1.1\r\nHost: a\r\n\r\n",
            )
            .await
            .unwrap();
    let mut conn = Conn::new(Box::new(server));
    let first = conn.read_request(WAIT, WAIT).await.unwrap();
    assert_eq!(first.body, br#"{"a":"0123456"}"#);
    assert_eq!(conn.read_request(WAIT, WAIT).await.unwrap().path, ["b"]);

    let chunked = |body: &str| {
        format!("PUT /a HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n{body}")
    };
    assert_eq!(status(read(chunked("zz\r\n").as_bytes()).await), 400);
    // 块长度那一行太长：整个一次到（后面的字节也在缓冲里）也拒绝
    let long = format!("1;{}\r\na\r\n0\r\n\r\n", "x".repeat(LINE_LIMIT));
    assert_eq!(status(read(chunked(&long).as_bytes()).await), 400);
    assert_eq!(
        status(read(chunked("+1\r\na\r\n0\r\n\r\n").as_bytes()).await),
        400
    );
    assert_eq!(
        status(read(chunked("1\r\nab\r\n0\r\n\r\n").as_bytes()).await),
        400
    );
    assert_eq!(
        status(read(chunked("fffffffffffffffffffff\r\n").as_bytes()).await),
        413
    );
    let big = format!("{:x}\r\n{}\r\n", BODY_LIMIT, "a".repeat(BODY_LIMIT));
    assert_eq!(
        status(read(chunked(&format!("{big}1\r\na\r\n0\r\n\r\n")).as_bytes()).await),
        413
    );
    assert!(
        read(chunked(&format!("{big}0\r\n\r\n")).as_bytes())
            .await
            .is_ok()
    );
}

/// HEAD 的响应只有头，长度照 GET 的写；204 不写长度。
#[tokio::test]
async fn head_and_no_content() {
    let (mut client, server) = duplex(1 << 20);
    client
        .write_all(b"HEAD /a HTTP/1.1\r\nHost: a\r\n\r\nGET /a HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let mut conn = Conn::new(Box::new(server));
    let mut response = Response::empty(200);
    response.body = b"{}".to_vec();
    assert_eq!(
        conn.read_request(WAIT, WAIT).await.unwrap().method,
        Method::Head
    );
    conn.respond(&response, false).await.unwrap();
    conn.read_request(WAIT, WAIT).await.unwrap();
    conn.respond(&Response::empty(204), false).await.unwrap();
    drop(conn);
    let mut out = String::new();
    client.read_to_string(&mut out).await.unwrap();
    assert_eq!(
        out,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"
    );
}

/// 请求没发完对端就关了、迟迟不发完：不回复。
#[tokio::test(start_paused = true)]
async fn incomplete_requests() {
    assert!(matches!(
        read(b"GET / HTTP/1.1\r\nHost").await,
        Err(ReadError::Closed)
    ));
    assert!(matches!(
        read(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab").await,
        Err(ReadError::Closed)
    ));
    let (mut client, server) = duplex(1 << 20);
    client.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
    let mut conn = Conn::new(Box::new(server));
    assert!(matches!(
        conn.read_request(WAIT, WAIT).await,
        Err(ReadError::Closed)
    ));
    drop(client);
}

/// Expect: 100-continue：请求体还没到时先回 100。
#[tokio::test]
async fn expect_continue() {
    let (mut client, server) = duplex(1 << 20);
    let task = tokio::spawn(async move {
        let mut conn = Conn::new(Box::new(server));
        conn.read_request(WAIT, WAIT).await.unwrap()
    });
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\nExpect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
    let mut interim = [0u8; 25];
    client.read_exact(&mut interim).await.unwrap();
    assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
    client.write_all(b"ok").await.unwrap();
    assert_eq!(task.await.unwrap().body, b"ok");
}

/// 响应带 Content-Length；分块输出的格式。
#[tokio::test]
async fn writes_responses() {
    let (mut client, server) = duplex(1 << 20);
    let mut conn = Conn::new(Box::new(server));
    let mut response = Response::empty(404).with("Content-Type", "application/json");
    response.body = b"{}".to_vec();
    conn.respond(&response, true).await.unwrap();
    conn.begin_stream(&[("Content-Type", "text/event-stream".into())])
        .await
        .unwrap();
    conn.chunk(b"data: 0123456789abcdef\n\n").await.unwrap();
    conn.end_stream().await.unwrap();
    drop(conn);
    let mut out = String::new();
    client.read_to_string(&mut out).await.unwrap();
    assert_eq!(
        out,
        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{}\
             HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n\
             18\r\ndata: 0123456789abcdef\n\n\r\n0\r\n\r\n"
    );
}
