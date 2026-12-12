//! WebSocket 客户端（RFC 6455），只做代理传输要用的部分：握手，然后把二进制帧当成字节流收发。
//!
//! 不用 tungstenite：它按消息收发（每个消息一个 `Vec`，默认每连接预分配 128 KiB 读缓冲），还要再包一层
//! 才能当流用；我们只需要"一端写进去的字节，另一端按顺序读出来"，帧边界没有意义。
//!
//! - 写：写进来的数据编成二进制帧（客户端发的帧必须加掩码）放进内部缓冲就返回字节数。帧按满帧切
//!   （见 [`MAX_FRAME_PAYLOAD`]，一帧正好一条 TLS 记录），不满一帧的尾巴先不封口，之后的写把它补满，
//!   flush、shutdown 时才封口：大量传输时不会每次写都多出一个小帧、一条小记录。封好的帧在下一次写之前、
//!   或者 flush 时发出去，发完才接新的：同一条流继续被驱动时，接受过的字节不会重复编码，也不会丢。
//!   所以写完要 flush 才保证发出（转发方读到要等、读出错报错之前都会 flush）。之后底层写失败由下一次
//!   write / flush 报告。
//!   取消或底层出错时线上仍可能留下半个帧，这条流就不能再用了。
//! - 读：二进制帧和它的续帧的载荷按顺序原样交出，不按消息聚合，载荷直接读进调用方的缓冲；
//!   ping 回 pong（发完还 flush 底层，TLS 这类有缓冲的流不 flush 就不会发出去）；收到 close 回一个 close，
//!   之后读是 EOF、写报错。帧之间底层 EOF 也当成 EOF（有的服务器不发 close 直接断），帧中间是错误。
//!   这只管底层交上来的 EOF：底层自己报的错照旧是错，比如 TLS 没收到 close_notify 就断了是 `UnexpectedEof`（tls.rs）。
//! - 关闭写方向（`poll_shutdown`）就是关掉整个连接：WebSocket 没有半关闭。发 close 帧，之后读是 EOF，
//!   再关底层的写方向。只关写方向、等下行的话，要等客户端先关的服务（客户端关了、服务器还开着 keep-alive）
//!   和客户端互相等，这条连接一直占着 TCP 名额。连接 drop 时不发 close 帧，底层直接断开（docs/design/trojan.md 3.1）。
//! - 读和写共用内部状态（读的时候也会推进 pong、close 的发送），所以一条流只能在一个任务里用
//!   （`copy_bidirectional`、UDP 通道的收包任务都是这样），不能拆给两个任务。

use std::fmt;
use std::future::Future;
use std::io;
use std::mem::MaybeUninit;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, Sleep};

/// 握手的响应头最长多少字节。
const MAX_RESPONSE_HEAD: usize = 8 * 1024;
/// 一个帧最多带多少数据。整个帧（2 字节头、2 字节长度、4 字节掩码，加载荷）正好是一条 TLS 记录的上限 16 KiB：
/// TLS 按 16 KiB 切记录，帧再长一点就多出一条小记录，多封一次、多一次写底层。
const MAX_FRAME_PAYLOAD: usize = 16 * 1024 - 8;
/// 数据帧的帧头有多长（载荷 126 字节以上，长度占 2 字节）。没封口的帧先按这么长留位置。
const FRAME_HEAD: usize = 8;
/// 写缓冲最多攒多少载荷（没封口的帧加上这次写的），多的 `poll_write` 不接（返回实际接了多少）。
/// 四个满帧：底层是 TLS 时正好是写合并（tls.rs）一次发出去的四条记录。
const WRITE_BATCH: usize = 4 * MAX_FRAME_PAYLOAD;
/// 控制帧（ping、pong、close）的载荷最长 125 字节（RFC 6455 5.5）。
const MAX_CONTROL_PAYLOAD: usize = 125;
/// 每次从底层读多少字节进读缓冲（帧头、控制帧）。
const READ_CHUNK: usize = 1024;
/// 本地关闭时 close 帧的状态码：1000，正常关闭。
const CLOSE_NORMAL: [u8; 2] = 1000u16.to_be_bytes();
/// flush 发完后写缓冲最多留多少容量：交互式的小写入不用每次分配；大的还掉（空闲的连接、很多 UDP 通道不白占），
/// 下一批一次分配到位，不逐帧翻倍。大量传输时转发方读不到新数据才 flush，期间缓冲一直复用。
const KEEP_WRITE_CAPACITY: usize = 4 * 1024;

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

/// RFC 6455 1.3。
const ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// 握手要用的东西，build 时就确定了。Debug 不打印头的值和查询串（可能有令牌）。
#[derive(Clone)]
pub struct Request {
    /// 请求的路径，含查询参数，以 `/` 开头。
    pub path: String,
    /// `Host` 头。
    pub host: String,
    /// 其他请求头（不含 Host 和 WebSocket 自己的头）。
    pub headers: Vec<(String, String)>,
    /// early data 的设置，None 是不用。
    pub early: Option<EarlyData>,
}

/// ws early data（docs/design/tls.md 第 4 节）：第一段数据的前 `max` 字节放进 Upgrade 请求，
/// 服务器从 GET 里就拿到了，省一个"等 101 再发"的来回。
#[derive(Clone, Debug)]
pub struct EarlyData {
    /// 最多放多少字节（编码前），1 到 4096。
    pub max: usize,
    /// 放在哪个请求头里（常见的约定是 `Sec-WebSocket-Protocol`）；None 是接在路径后面、查询串之前。
    pub header: Option<String>,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("Request")
            .field("path", &crate::config::mask_url(&self.path))
            .field("host", &self.host)
            .field("headers", &names)
            .field("early", &self.early)
            .finish()
    }
}

/// 在 `stream` 上做 WebSocket 握手，成功后返回字节流。
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    request: &Request,
) -> io::Result<WsStream<S>> {
    connect_early(stream, request, &[]).await
}

/// 同 [`connect`]，`early` 非空时作为 early data 放进 Upgrade 请求（见 [`EarlyData`]）。
pub async fn connect_early<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    request: &Request,
    early: &[u8],
) -> io::Result<WsStream<S>> {
    let mut random = Random::default();
    let mut nonce = [0u8; 16];
    random.fill(&mut nonce)?;
    let key = BASE64.encode(nonce);

    // early data：URL 安全的 base64、不补 =。放头里，或者接在路径后面、查询串之前
    let encoded =
        (!early.is_empty()).then(|| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(early));
    let header = request.early.as_ref().and_then(|e| e.header.as_deref());
    let path = match (&encoded, header) {
        (Some(data), None) => match request.path.split_once('?') {
            Some((path, query)) => format!("{path}{data}?{query}"),
            None => format!("{}{data}", request.path),
        },
        _ => request.path.clone(),
    };
    let mut head = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n",
        request.host
    );
    for (name, value) in &request.headers {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    // 用 Sec-WebSocket-Protocol 送的话，服务器可以原样回一次（浏览器要求它回）
    let mut protocol = None;
    if let (Some(data), Some(name)) = (&encoded, header) {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(data);
        head.push_str("\r\n");
        if name.eq_ignore_ascii_case("sec-websocket-protocol") {
            protocol = Some(data.as_str());
        }
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.flush().await?;

    // 读响应头。服务器可能在同一段里紧接着发了帧，多读的部分留给之后的读
    let mut buf = Vec::with_capacity(READ_CHUNK);
    let end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() >= MAX_RESPONSE_HEAD {
            return Err(invalid("WebSocket 握手的响应头太长"));
        }
        let mut chunk = [0u8; READ_CHUNK];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "WebSocket 握手时服务器关闭了连接",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if end > MAX_RESPONSE_HEAD {
        return Err(invalid("WebSocket 握手的响应头太长"));
    }
    check_response(&buf[..end], &key, protocol)?;
    buf.drain(..end);
    buf.shrink_to(READ_CHUNK);
    Ok(WsStream::established(stream, random, buf))
}

/// 检查响应（RFC 6455 4.1）：`HTTP/1.1 101`，`Upgrade: websocket`，`Connection` 里有 `Upgrade`，
/// 只有一个 `Sec-WebSocket-Accept` 且对得上；我们没提扩展，服务器选了不行。
/// `protocol`：我们用 `Sec-WebSocket-Protocol` 送了 early data 时是它的值，服务器可以原样回一次或者不回；
/// 别的情况下服务器回了子协议就不行。
fn check_response(head: &[u8], key: &str, protocol: Option<&str>) -> io::Result<()> {
    let head = std::str::from_utf8(head).map_err(|_| invalid("WebSocket 握手的响应头不是文本"))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let mut parts = status.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    // 错误里只带状态码，不带服务器给的整行
    if version != "HTTP/1.1" {
        return Err(invalid("WebSocket 握手的响应不是 HTTP/1.1"));
    }
    if code != "101" {
        let code: String = code.chars().filter(char::is_ascii_digit).take(3).collect();
        return Err(io::Error::other(format!(
            "WebSocket 握手被拒绝，状态码 {code}"
        )));
    }
    let expected = {
        let mut sha = Sha1::new();
        sha.update(key.as_bytes());
        sha.update(ACCEPT_GUID);
        BASE64.encode(sha.finalize())
    };
    let (mut upgrade, mut connection, mut accepts) = (false, false, Vec::new());
    let mut protocols = Vec::new();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            upgrade |= value.eq_ignore_ascii_case("websocket");
        } else if name.eq_ignore_ascii_case("connection") {
            connection |= value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            accepts.push(value);
        } else if name.eq_ignore_ascii_case("sec-websocket-protocol") {
            protocols.push(value);
        } else if name.eq_ignore_ascii_case("sec-websocket-extensions") {
            return Err(invalid(format!(
                "WebSocket 服务器选了我们没有提出的 {}",
                name.trim()
            )));
        }
    }
    if !upgrade {
        return Err(invalid("WebSocket 握手的响应没有 Upgrade: websocket"));
    }
    if !connection {
        return Err(invalid("WebSocket 握手的响应没有 Connection: Upgrade"));
    }
    if accepts != [expected.as_str()] {
        return Err(invalid("WebSocket 握手的 Sec-WebSocket-Accept 不对"));
    }
    let protocol_ok = match (protocols.as_slice(), protocol) {
        ([], _) => true,
        ([one], Some(sent)) => *one == sent,
        _ => false,
    };
    if !protocol_ok {
        return Err(invalid("WebSocket 服务器回的 Sec-WebSocket-Protocol 不对"));
    }
    Ok(())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// 握手之后的 WebSocket 连接，当成字节流用。
pub struct WsStream<S> {
    inner: S,
    random: Random,
    read: ReadState,
    /// 从底层读上来、还没处理的字节（帧头、控制帧，和握手时多读的数据）。`rpos` 之前的已经处理过。
    rbuf: Vec<u8>,
    rpos: usize,
    /// 正在收一个分片的消息：收到了没有 FIN 的数据帧，下一个数据帧必须是续帧。
    fragmented: bool,
    /// 读方向结束了（收到 close，或者在帧之间底层 EOF），之后读都返回 EOF。
    eof: bool,
    /// 写缓冲：`wbuf[wpos..wend]` 是封好、还没发出去的帧（`wpos` 之前的已经发出）；`wend` 之后是还没封口的
    /// 数据帧（有 `open` 时）：前 [`FRAME_HEAD`] 个字节留给帧头，后面是已经加了掩码的载荷。
    wbuf: Vec<u8>,
    wpos: usize,
    wend: usize,
    /// 没封口的数据帧的掩码，None 是没有这样的帧。
    open: Option<[u8; 4]>,
    /// 写缓冲里有控制帧（pong、close）：发完后还要 flush 底层，否则可能留在 TLS 的缓冲里。
    flush_control: bool,
    /// 要回的 pong 的载荷，写缓冲空了就编进去。只回最新的一个（RFC 6455 5.5.3 允许）。
    pong: Option<Vec<u8>>,
    close: Close,
    /// 接受了数据之后底层写失败，下一次 write / flush 报告，之后一直报告。
    write_error: Option<(io::ErrorKind, String)>,
    /// 本地关闭了（`poll_shutdown`）：已经到了的数据照样交出，读到要等时就是 EOF。
    closing: bool,
}

/// 关闭握手。
enum Close {
    Open,
    /// 要发一个 close（载荷是状态码）：收到了对方的 close 要回，或者本地关闭（`poll_shutdown`）。
    Reply(Vec<u8>),
    /// 发了 close。
    Sent,
}

enum ReadState {
    /// 等下一个帧头。
    Header,
    /// 数据帧的载荷还剩多少字节没交出去。
    Data { remaining: u64 },
}

/// 解析出的帧头。
struct FrameHead {
    fin: bool,
    opcode: u8,
    len: u64,
    /// 帧头占几个字节。
    size: usize,
}

/// 从 `buf` 开头解析服务器发来的帧头，不完整时返回 None。
fn parse_head(buf: &[u8]) -> io::Result<Option<FrameHead>> {
    let [b0, b1, ..] = *buf else {
        return Ok(None);
    };
    if b0 & 0x70 != 0 {
        return Err(invalid("WebSocket 帧用了没有协商的扩展位"));
    }
    // 服务器发的帧不能加掩码（RFC 6455 5.1）
    if b1 & 0x80 != 0 {
        return Err(invalid("WebSocket 服务器发来的帧加了掩码"));
    }
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0f;
    let (len, size) = match b1 & 0x7f {
        126 => match buf.get(2..4) {
            Some(b) => (u64::from(u16::from_be_bytes([b[0], b[1]])), 4),
            None => return Ok(None),
        },
        127 => match buf.get(2..10) {
            Some(b) => (u64::from_be_bytes(b.try_into().expect("8 字节")), 10),
            None => return Ok(None),
        },
        n => (u64::from(n), 2),
    };
    // 长度最高位必须是 0，扩展长度要用最短的写法（RFC 6455 5.2）
    if len >> 63 != 0 || (size == 4 && len < 126) || (size == 10 && len <= u64::from(u16::MAX)) {
        return Err(invalid("WebSocket 帧的长度不合法"));
    }
    if opcode >= 0x8 && (len > MAX_CONTROL_PAYLOAD as u64 || !fin) {
        return Err(invalid("WebSocket 控制帧太长或者被分片"));
    }
    Ok(Some(FrameHead {
        fin,
        opcode,
        len,
        size,
    }))
}

/// 把 `data` 加上掩码（从掩码的第 0 个字节开始）追加到 `buf` 后面：复制和异或一遍做完，直接写进还没用的容量，
/// 不先复制再原地异或（那样数据要多读写一遍，也不先清零）。按 8 字节一组异或：逐字节做每 GB 要 0.24 秒 CPU，
/// 按组做快约 30 倍（编译器能向量化）。
fn extend_masked(buf: &mut Vec<u8>, data: &[u8], mask: [u8; 4]) {
    buf.reserve(data.len());
    let wide = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let spare = &mut buf.spare_capacity_mut()[..data.len()];
    let (dst, dst_rest) = spare.as_chunks_mut::<8>();
    let (src, src_rest) = data.as_chunks::<8>();
    for (d, s) in dst.iter_mut().zip(src) {
        *d = (u64::from_ne_bytes(*s) ^ wide)
            .to_ne_bytes()
            .map(MaybeUninit::new);
    }
    // 整组的长度是 4 的倍数，剩下的仍从掩码的第 0 个字节开始
    for ((d, s), m) in dst_rest.iter_mut().zip(src_rest).zip(mask.iter().cycle()) {
        d.write(s ^ m);
    }
    let len = buf.len() + data.len();
    // SAFETY: 上面两个循环把 spare 的前 data.len() 个字节都写过了
    unsafe { buf.set_len(len) };
}

fn broken(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, what.to_string())
}

impl<S> WsStream<S> {
    /// 握完手的流。`rbuf` 是读响应头时多读的字节。
    fn established(inner: S, random: Random, rbuf: Vec<u8>) -> Self {
        WsStream {
            inner,
            random,
            read: ReadState::Header,
            rbuf,
            rpos: 0,
            fragmented: false,
            eof: false,
            wbuf: Vec::new(),
            wpos: 0,
            wend: 0,
            open: None,
            flush_control: false,
            pong: None,
            close: Close::Open,
            write_error: None,
            closing: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    /// 从底层再读一些进 `rbuf`。返回 false 表示底层 EOF。
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if self.rpos > 0 {
            self.rbuf.drain(..self.rpos);
            self.rpos = 0;
        }
        let start = self.rbuf.len();
        self.rbuf.resize(start + READ_CHUNK, 0);
        let mut read = ReadBuf::new(&mut self.rbuf[start..]);
        let result = Pin::new(&mut self.inner).poll_read(cx, &mut read);
        let n = read.filled().len();
        self.rbuf.truncate(start + n);
        ready!(result)?;
        Poll::Ready(Ok(n > 0))
    }

    /// 把封好的帧发完；发完了再编要回的控制帧接着发，发过控制帧的话最后 flush 底层。没封口的帧不发
    /// （等补满或者 flush），除非要回控制帧：控制帧排在已经接受的数据后面，那时先把它封上。
    /// 出错时记进 `write_error`：不管是写、flush 还是读的时候顺带发（pong、close）出的错，
    /// 之后的写和 flush 都报它，读的时候也不再往底层写。
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_drain_inner(cx);
        if let Poll::Ready(Err(e)) = &result {
            self.write_error = Some((e.kind(), e.to_string()));
        }
        result
    }

    fn poll_drain_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.wpos < self.wend {
                let sealed = &self.wbuf[self.wpos..self.wend];
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, sealed))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.wpos += n;
                continue;
            }
            // 封好的都发完了：腾掉发出去的，剩下没封口的帧（最多一帧）挪到开头
            if self.wpos > 0 {
                self.wbuf.drain(..self.wpos);
                self.wpos = 0;
                self.wend = 0;
            }
            let control = matches!(self.close, Close::Reply(_)) || self.pong.is_some();
            if control && self.open.is_some() {
                self.seal();
                continue;
            }
            // close 优先：回了 close 之后什么都不再发
            if let Close::Reply(payload) = &self.close {
                let payload = payload.clone();
                self.encode_control(OP_CLOSE, &payload)?;
                self.close = Close::Sent;
                self.pong = None;
                self.flush_control = true;
                continue;
            }
            if let Some(payload) = self.pong.take() {
                self.encode_control(OP_PONG, &payload)?;
                self.flush_control = true;
                continue;
            }
            if self.flush_control {
                ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
                self.flush_control = false;
            }
            return Poll::Ready(Ok(()));
        }
    }

    /// 没封口的帧里已经有多少载荷。
    fn open_len(&self) -> usize {
        match self.open {
            Some(_) => self.wbuf.len() - self.wend - FRAME_HEAD,
            None => 0,
        }
    }

    /// 把 `data` 编进数据帧：先补没封口的帧，满一帧就封口，剩下的开新帧接着放；最后不满一帧的留着不封口。
    /// `data` 加上没封口的帧里已有的不超过 [`WRITE_BATCH`]。
    fn append(&mut self, mut data: &[u8]) -> io::Result<()> {
        let frames = (self.open_len() + data.len()).div_ceil(MAX_FRAME_PAYLOAD)
            - usize::from(self.open.is_some());
        // 新帧的掩码先取好：取不到（随机数出错）时缓冲还没动过，这次一个字节都不算接受
        let mut masks = [0u8; 4 * (WRITE_BATCH / MAX_FRAME_PAYLOAD)];
        let masks = &mut masks[..4 * frames];
        self.random.fill(masks)?;
        let mut masks = masks.as_chunks::<4>().0.iter();
        // 一次留够：每个新帧还要帧头
        self.wbuf.reserve(data.len() + frames * FRAME_HEAD);
        while !data.is_empty() {
            let mask = match self.open {
                Some(mask) => mask,
                None => {
                    let mask = *masks.next().expect("按帧数取好了");
                    self.wbuf.extend_from_slice(&[0; FRAME_HEAD]);
                    self.open = Some(mask);
                    mask
                }
            };
            let filled = self.open_len();
            let n = data.len().min(MAX_FRAME_PAYLOAD - filled);
            // 接着加掩码：载荷的第 i 个字节异或掩码的第 i % 4 个
            let mut phased = mask;
            phased.rotate_left(filled % 4);
            extend_masked(&mut self.wbuf, &data[..n], phased);
            data = &data[n..];
            if filled + n == MAX_FRAME_PAYLOAD {
                self.seal();
            }
        }
        Ok(())
    }

    /// 给没封口的帧写上帧头，它就可以发了。载荷不到 126 字节时帧头只有 6 字节（RFC 6455 5.2：长度要用最短的写法），
    /// 载荷往前挪 2 字节。
    fn seal(&mut self) {
        let Some([m0, m1, m2, m3]) = self.open.take() else {
            return;
        };
        let start = self.wend;
        let len = self.wbuf.len() - start - FRAME_HEAD;
        if len < 126 {
            self.wbuf.copy_within(start + FRAME_HEAD.., start + 6);
            self.wbuf.truncate(self.wbuf.len() - 2);
            let head = [0x80 | OP_BINARY, 0x80 | len as u8, m0, m1, m2, m3];
            self.wbuf[start..start + 6].copy_from_slice(&head);
        } else {
            // 一帧最多 MAX_FRAME_PAYLOAD，两个字节的长度放得下
            let [l0, l1] = (len as u16).to_be_bytes();
            let head = [0x80 | OP_BINARY, 0x80 | 126, l0, l1, m0, m1, m2, m3];
            self.wbuf[start..start + FRAME_HEAD].copy_from_slice(&head);
        }
        self.wend = self.wbuf.len();
    }

    /// 编一个控制帧（载荷最多 125 字节）追加到写缓冲。只在没有没封口的帧时调。
    fn encode_control(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        self.random.fill(&mut mask)?;
        self.wbuf.reserve(6 + payload.len());
        self.wbuf
            .extend_from_slice(&[0x80 | opcode, 0x80 | payload.len() as u8]);
        self.wbuf.extend_from_slice(&mask);
        extend_masked(&mut self.wbuf, payload, mask);
        self.wend = self.wbuf.len();
        Ok(())
    }

    fn check_write(&self) -> io::Result<()> {
        if let Some((kind, msg)) = &self.write_error {
            return Err(io::Error::new(*kind, msg.clone()));
        }
        if !matches!(self.close, Close::Open) {
            return Err(broken("WebSocket 已经关闭"));
        }
        Ok(())
    }

    /// 处理一个完整的控制帧。
    fn control(&mut self, opcode: u8, payload: Vec<u8>) -> io::Result<()> {
        match opcode {
            OP_CLOSE => {
                // 载荷要么为空，要么是 2 字节的状态码加 UTF-8 的原因（RFC 6455 5.5.1）；
                // 状态码只能是能出现在线上的那些（7.4）
                if let Some(code) = payload.get(..2) {
                    let code = u16::from_be_bytes([code[0], code[1]]);
                    let allowed = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
                    if !allowed || std::str::from_utf8(&payload[2..]).is_err() {
                        return Err(invalid("WebSocket close 帧的状态码或原因不合法"));
                    }
                } else if payload.len() == 1 {
                    return Err(invalid("WebSocket close 帧的载荷不合法"));
                }
                self.eof = true;
                if matches!(self.close, Close::Open) {
                    // 回同一个状态码，不带原因
                    self.close = Close::Reply(payload.get(..2).unwrap_or_default().to_vec());
                }
            }
            OP_PING => self.pong = Some(payload),
            _ => {}
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.poll_read_inner(cx, out);
        // 本地关闭后：已经到了的照样交出，读到要等了就结束，不等对方（见 poll_shutdown）
        if this.closing && result.is_pending() {
            this.eof = true;
            return Poll::Ready(Ok(()));
        }
        result
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self;
        loop {
            // 顺手发出要回的 pong、close 和封好的帧（没封口的不发，等写或 flush）。发不出去（底层写满）不影响读，
            // 等下次；出错的话写方向坏了（记进 write_error，之后的写也报它），读也没必要继续
            // 写方向已经报过错（write_error），就不再往下写了，只读
            if this.write_error.is_none()
                && (this.pong.is_some()
                    || matches!(this.close, Close::Reply(_))
                    || this.flush_control
                    || this.wpos < this.wend)
                && let Poll::Ready(Err(e)) = this.poll_drain(cx)
            {
                return Poll::Ready(Err(e));
            }
            if this.eof {
                // 收到对方的 close：回的 close 发出去、flush 完才交出 EOF。先交 EOF 的话转发方不再读这个方向，
                // 本地客户端又不写也不关时，就再没人来推进它，回的 close 一直留在缓冲里
                let replying = matches!(this.close, Close::Reply(_))
                    || this.flush_control
                    || this.wpos < this.wend;
                if replying && this.write_error.is_none() {
                    return Poll::Pending;
                }
                return Poll::Ready(Ok(()));
            }
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            match this.read {
                ReadState::Data { remaining: 0 } => this.read = ReadState::Header,
                ReadState::Data { remaining } => {
                    let want = usize::try_from(remaining)
                        .unwrap_or(usize::MAX)
                        .min(out.remaining());
                    let buffered = this.rbuf.len() - this.rpos;
                    let n = if buffered > 0 {
                        // 缓冲里还有：先交出缓冲里的
                        let n = want.min(buffered);
                        out.put_slice(&this.rbuf[this.rpos..this.rpos + n]);
                        this.rpos += n;
                        n
                    } else {
                        // 缓冲空了：直接读进调用方的缓冲，不多拷一次
                        let dst = out.initialize_unfilled_to(want);
                        let mut read = ReadBuf::new(dst);
                        ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
                        let n = read.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "WebSocket 帧没收完连接就断了",
                            )));
                        }
                        out.advance(n);
                        n
                    };
                    this.read = ReadState::Data {
                        remaining: remaining - n as u64,
                    };
                    return Poll::Ready(Ok(()));
                }
                ReadState::Header => {
                    let head = match parse_head(&this.rbuf[this.rpos..])? {
                        // 控制帧不长，整个读进缓冲再处理
                        Some(head)
                            if head.opcode < 0x8
                                || this.rbuf.len() - this.rpos >= head.size + head.len as usize =>
                        {
                            head
                        }
                        _ => {
                            if !ready!(this.poll_fill(cx))? {
                                // 只有正好在帧之间才算正常结束；半个帧头、控制帧、没收完的分片消息都是被截断了
                                if this.rpos < this.rbuf.len() || this.fragmented {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "WebSocket 帧没收完连接就断了",
                                    )));
                                }
                                this.eof = true;
                            }
                            continue;
                        }
                    };
                    match head.opcode {
                        OP_BINARY | OP_CONTINUATION => {
                            if (head.opcode == OP_CONTINUATION) != this.fragmented {
                                return Poll::Ready(Err(invalid("WebSocket 分片的顺序不对")));
                            }
                            this.fragmented = !head.fin;
                            this.rpos += head.size;
                            this.read = ReadState::Data {
                                remaining: head.len,
                            };
                        }
                        OP_TEXT => {
                            return Poll::Ready(Err(invalid(
                                "WebSocket 服务器发来了文本帧（代理数据应该是二进制帧）",
                            )));
                        }
                        OP_CLOSE | OP_PING | OP_PONG => {
                            let start = this.rpos + head.size;
                            let end = start + head.len as usize;
                            let payload = this.rbuf[start..end].to_vec();
                            this.rpos = end;
                            this.control(head.opcode, payload)?;
                        }
                        op => {
                            return Poll::Ready(Err(invalid(format!(
                                "未知的 WebSocket 帧类型 {op}"
                            ))));
                        }
                    }
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.check_write()?;
        // 之前封好的帧先发出去，发完才接新的：写缓冲最多攒一批（背压），接受过的字节不会重复编码
        ready!(this.poll_drain(cx))?;
        // 发的时候可能处理了对方的 close
        this.check_write()?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 没封口的帧加上这次的最多一批。大量传输时一次写正好攒满几个整帧，下一次写之前整批发出去
        // （底层是 TLS 时几条记录一次写出，见 tls.rs 的写合并），不满一帧的尾巴留给后面的写补满
        let n = buf.len().min(WRITE_BATCH - this.open_len());
        this.append(&buf[..n])?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((kind, msg)) = &this.write_error {
            return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
        }
        // 不满一帧的也封口：写过的都要发出去
        this.seal();
        ready!(this.poll_drain(cx))?;
        // 这一批发完了，大的写缓冲还掉（见 KEEP_WRITE_CAPACITY）
        if this.wbuf.capacity() > KEEP_WRITE_CAPACITY {
            this.wbuf = Vec::new();
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    /// 关掉整个连接（见模块注释）：发 close 帧（对方先发了 close 时就是回的那个），发完再关底层的写方向。
    /// 不等对方回 close：之后读交出已经到了的数据，读到要等时就是 EOF。
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.close, Close::Open) {
            this.close = Close::Reply(CLOSE_NORMAL.to_vec());
        }
        this.closing = true;
        // 写方向已经坏了就不再发 close，直接关底层
        if this.write_error.is_none() {
            ready!(this.poll_drain(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// 开了 early data 时，延迟流最多等多久握完 ws（从建好时算，含 300ms 的等待和 101）。
const EARLY_DEADLINE: Duration = Duration::from_secs(10);
/// 先来读时，等多久第一次写（服务器先说话的协议，客户端一直不写）。
const EARLY_WINDOW: Duration = Duration::from_millis(300);
/// 第一次写最多接多少字节（early 的那部分加上 101 之后接着发的）。
const EARLY_FIRST_WRITE: usize = 16 * 1024;

type Handshake<S> = Pin<Box<dyn Future<Output = io::Result<WsStream<S>>> + Send>>;

/// 开了 early data 时的 ws 连接（docs/design/tls.md 第 4 节）：TLS 已经建好，ws 握手推迟到第一次写，
/// `prefix`（trojan 的请求头）加上第一次写的数据，前 `max` 字节放进 Upgrade 请求，剩下的 101 之后接着发。
///
/// - 先来读：等 300ms，期间来了写就合在一起；到点只带 `prefix` 握手（服务器先说话的协议）。
///   `flush`、`shutdown` 也马上握手。
/// - 接受了 n 个字节就返回 `Ok(n)`，握手失败在之后的读写报。状态都存在这里，取消不丢、不重发；
///   发出带 early data 的 GET 之后不会自动重拨重放。出了错一直报同一个错。
/// - 101 之后先发剩下的：之后的写排在它后面；读不等它（写堵住时，已经到了的下行照样交出去），
///   读的时候顺带推进它和它的 flush（只读的调用方也能把它发出去）。
/// - 整个过程从建好时算 10 秒，每次开始握手、推进握手前都先看时限：过期后读写返回 `TimedOut`，
///   不发过期的 GET，也不接受迟到的 101。握完（或者失败）就把计时器丢掉。
pub struct EarlyStream<S> {
    state: EarlyState<S>,
    request: std::sync::Arc<Request>,
    /// 握手的时限，握完就是 None。
    deadline: Option<Pin<Box<Sleep>>>,
    /// 先来读时等第一次写的窗口（只在 Waiting 时有）。
    window: Option<Pin<Box<Sleep>>>,
}

enum EarlyState<S> {
    Waiting {
        inner: S,
        prefix: Vec<u8>,
    },
    Handshaking {
        handshake: Handshake<S>,
        rest: Vec<u8>,
    },
    /// 握完了；`rest[pos..]` 是 101 之后还要先发的。`flush`：发过 `rest`，还没 flush 过。
    Ready {
        ws: Box<WsStream<S>>,
        rest: Vec<u8>,
        pos: usize,
        flush: bool,
    },
    Failed(io::ErrorKind, String),
    /// 换状态的中间态，不会留下。
    Moving,
}

impl<S> EarlyStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    pub fn new(inner: S, request: std::sync::Arc<Request>, prefix: Vec<u8>) -> Self {
        EarlyStream {
            state: EarlyState::Waiting { inner, prefix },
            request,
            deadline: Some(Box::pin(tokio::time::sleep(EARLY_DEADLINE))),
            window: None,
        }
    }

    /// 开始握手：`prefix ∥ data` 的前 `max` 字节放进 Upgrade，剩下的握完再发。时限已过就失败，什么都不发。
    fn start(&mut self, cx: &mut Context<'_>, data: &[u8]) -> io::Result<()> {
        self.poll_deadline(cx)?;
        let EarlyState::Waiting { inner, mut prefix } =
            std::mem::replace(&mut self.state, EarlyState::Moving)
        else {
            unreachable!("只在 Waiting 时开始");
        };
        let max = self.request.early.as_ref().map_or(0, |e| e.max);
        prefix.extend_from_slice(data);
        let rest = prefix.split_off(max.min(prefix.len()));
        let request = self.request.clone();
        let early = prefix;
        self.state = EarlyState::Handshaking {
            handshake: Box::pin(async move { connect_early(inner, &request, &early).await }),
            rest,
        };
        self.window = None;
        Ok(())
    }

    /// 记下错误，之后的读写都报它。
    fn fail(&mut self, e: &io::Error) -> io::Error {
        self.state = EarlyState::Failed(e.kind(), e.to_string());
        self.drop_timers();
        io::Error::new(e.kind(), e.to_string())
    }

    /// 握完了（或者失败了），计时器不再要：留着的话挂在时间轮里，到点各白唤醒一次连接任务，一直挂到连接结束。
    fn drop_timers(&mut self) {
        self.deadline = None;
        self.window = None;
    }

    /// 时限到了没有（到了就失败）。先按时钟判断（计时器还没被 poll 过也算数），再 poll 一下登记唤醒。
    /// 握完以后没有时限。
    fn poll_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let expired = self.deadline.as_mut().is_some_and(|deadline| {
            Instant::now() >= deadline.deadline() || deadline.as_mut().poll(cx).is_ready()
        });
        if expired {
            let e = io::Error::new(io::ErrorKind::TimedOut, "WS Upgrade（early data）超时");
            return Err(self.fail(&e));
        }
        Ok(())
    }

    /// 推进握手，直到收到 101（之后要先发的不一定发完了）。还在 Waiting 时返回 Pending（由调用方决定什么时候开始）。
    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                EarlyState::Waiting { .. } | EarlyState::Moving => {
                    self.poll_deadline(cx)?;
                    return Poll::Pending;
                }
                EarlyState::Failed(kind, msg) => {
                    return Poll::Ready(Err(io::Error::new(*kind, msg.clone())));
                }
                EarlyState::Ready { .. } => return Poll::Ready(Ok(())),
                EarlyState::Handshaking { .. } => {
                    // 过期了就不再推进：不接受迟到的 101
                    self.poll_deadline(cx)?;
                    let EarlyState::Handshaking { handshake, rest } = &mut self.state else {
                        unreachable!();
                    };
                    match handshake.as_mut().poll(cx) {
                        Poll::Ready(Ok(ws)) => {
                            let rest = std::mem::take(rest);
                            self.state = EarlyState::Ready {
                                ws: Box::new(ws),
                                flush: !rest.is_empty(),
                                rest,
                                pos: 0,
                            };
                            self.drop_timers();
                        }
                        Poll::Ready(Err(e)) => {
                            let e = io::Error::new(e.kind(), format!("WS Upgrade: {e}"));
                            return Poll::Ready(Err(self.fail(&e)));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }

    /// 把 101 之后要先发的交给 ws（不一定 flush 了）。在 [`poll_handshake`](Self::poll_handshake) 返回 Ok 之后调用。
    fn poll_rest(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let EarlyState::Ready { ws, rest, pos, .. } = &mut self.state else {
            unreachable!("poll_handshake 之后");
        };
        let error = loop {
            if *pos >= rest.len() {
                if !rest.is_empty() {
                    *rest = Vec::new();
                    *pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match Pin::new(&mut **ws).poll_write(cx, &rest[*pos..]) {
                Poll::Ready(Ok(0)) => break io::ErrorKind::WriteZero.into(),
                Poll::Ready(Ok(n)) => *pos += n,
                Poll::Ready(Err(e)) => break e,
                Poll::Pending => return Poll::Pending,
            }
        };
        Poll::Ready(Err(self.fail(&error)))
    }

    /// 读之前顺带推进 101 之后要先发的和它的 flush；堵住了不等，出错了记下。
    fn push_rest(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if let Poll::Ready(Err(e)) = self.poll_rest(cx) {
            return Err(e);
        }
        let EarlyState::Ready { ws, rest, flush, .. } = &mut self.state else {
            unreachable!("poll_handshake 之后");
        };
        if *flush && rest.is_empty() {
            match Pin::new(&mut **ws).poll_flush(cx) {
                Poll::Ready(Ok(())) => *flush = false,
                Poll::Ready(Err(e)) => return Err(self.fail(&e)),
                Poll::Pending => {}
            }
        }
        Ok(())
    }

    /// 握完、要先发的也交给 ws 了：之后的写可以接着来。
    fn poll_writable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_handshake(cx))?;
        self.poll_rest(cx)
    }

    fn ws(&mut self) -> &mut WsStream<S> {
        match &mut self.state {
            EarlyState::Ready { ws, .. } => ws,
            _ => unreachable!("poll_handshake 之后"),
        }
    }

    /// flush 或 shutdown 成功了：要先发的也一起 flush 出去了。
    fn flushed(&mut self, result: &Poll<io::Result<()>>) {
        if let (Poll::Ready(Ok(())), EarlyState::Ready { flush, .. }) = (result, &mut self.state) {
            *flush = false;
        }
    }
}

impl<S> AsyncRead for EarlyStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.state, EarlyState::Waiting { .. }) {
            // 先来读：等一会儿第一次写，到点只带请求头握手
            let window = this
                .window
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(EARLY_WINDOW)));
            if window.as_mut().poll(cx).is_pending() {
                this.poll_deadline(cx)?;
                return Poll::Pending;
            }
            this.start(cx, &[])?;
        }
        ready!(this.poll_handshake(cx))?;
        this.push_rest(cx)?;
        Pin::new(this.ws()).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for EarlyStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if matches!(this.state, EarlyState::Waiting { .. }) {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            // 接下这次写：前一部分进 early data，剩下的握完再发。时限已过时一个字节都不接
            let n = buf.len().min(EARLY_FIRST_WRITE);
            this.start(cx, &buf[..n])?;
            // 先推进一下（发出 GET）；出错已经记在状态里，之后的读写报
            if let Poll::Ready(Ok(())) = this.poll_handshake(cx) {
                let _ = this.poll_rest(cx);
            }
            return Poll::Ready(Ok(n));
        }
        ready!(this.poll_writable(cx))?;
        Pin::new(this.ws()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.state, EarlyState::Waiting { .. }) {
            this.start(cx, &[])?;
        }
        ready!(this.poll_writable(cx))?;
        let result = Pin::new(this.ws()).poll_flush(cx);
        this.flushed(&result);
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.state, EarlyState::Waiting { .. }) {
            this.start(cx, &[])?;
        }
        ready!(this.poll_writable(cx))?;
        let result = Pin::new(this.ws()).poll_shutdown(cx);
        this.flushed(&result);
        result
    }
}

/// 握手 nonce 和掩码用的随机数（RFC 6455 5.3、10.3 要求掩码不可预测）。一次取一批，用完再取。
///
/// 取自 BoringSSL 的 `RAND_bytes`：每个线程一个 CTR-DRBG，用系统熵播种、定期重播，平时不进系统调用。
/// 直接取系统随机数的话每 8 帧一次 `getentropy`，ws 上行时它占到 CPU 的几个百分点。
#[derive(Default)]
struct Random {
    pool: [u8; 32],
    used: usize,
}

impl Random {
    fn fill(&mut self, out: &mut [u8]) -> io::Result<()> {
        for byte in out {
            if self.used == 0 || self.used == self.pool.len() {
                boring::rand::rand_bytes(&mut self.pool)
                    .map_err(|e| io::Error::other(format!("取不到随机数: {e}")))?;
                self.used = 0;
            }
            *byte = self.pool[self.used];
            self.used += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader, DuplexStream};

    /// 加（去）掩码，逐字节照 RFC 6455 5.3 的写法，不和实现共用代码。
    fn unmask(data: &[u8], mask: [u8; 4]) -> Vec<u8> {
        data.iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect()
    }

    /// 按组异或和逐字节（RFC 6455 5.3 的写法）结果一样，各种长度（含不满一组的尾巴）都对。
    #[test]
    fn mask_matches_bytewise() {
        let mask = [0x12, 0x34, 0x56, 0x78];
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).map(|i| i.wrapping_mul(37)).collect();
            // 追加在已有的数据后面（不从缓冲开头写）
            let mut fast = vec![9u8; 3];
            extend_masked(&mut fast, &data, mask);
            assert_eq!(fast[..3], [9; 3]);
            assert_eq!(fast[3..], unmask(&data, mask), "长度 {len}");
        }
    }

    /// 底层：记下每次写了什么、flush 了几次；`blocked` 时写不动（Pending）。读一直 Pending。
    #[derive(Default)]
    struct Wire {
        writes: Vec<Vec<u8>>,
        flushes: usize,
        blocked: bool,
    }

    impl AsyncRead for Wire {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Wire {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.blocked {
                return Poll::Pending;
            }
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 底层一次写里的帧：（opcode，载荷）。每次写底层的都是整帧。
    async fn frames_in(write: &[u8]) -> Vec<(u8, Vec<u8>)> {
        let mut rest = write;
        let mut frames = Vec::new();
        while !rest.is_empty() {
            frames.push(read_frame(&mut rest).await);
        }
        frames
    }

    /// 大量传输（一次写 64 KiB、中间不 flush）：帧都是满的（一帧正好一条 TLS 记录），不会每次写多出一个小帧；
    /// 只有 flush 时封口的最后一帧不满。每次写底层最多一批四帧，写缓冲不超过一批。数据原样到达。
    #[tokio::test]
    async fn frames_stay_full_until_flush() {
        let mut ws = WsStream::established(Wire::default(), Random::default(), Vec::new());
        let data: Vec<u8> = (0..10 * 65536u32)
            .map(|i| (i * 7 + i / 251) as u8)
            .collect();
        for chunk in data.chunks(65536) {
            ws.write_all(chunk).await.unwrap();
            assert!(ws.wbuf.len() <= 4 * (FRAME_HEAD + MAX_FRAME_PAYLOAD));
        }
        ws.flush().await.unwrap();
        let mut payload = Vec::new();
        let mut sizes = Vec::new();
        for write in &ws.inner.writes {
            let frames = frames_in(write).await;
            assert!(frames.len() <= 4, "一次写底层 {} 帧", frames.len());
            for (op, p) in frames {
                assert_eq!(op, OP_BINARY);
                sizes.push(p.len());
                payload.extend(p);
            }
        }
        assert!(payload == data, "数据不一致");
        let (last, full) = sizes.split_last().unwrap();
        assert!(full.iter().all(|&n| n == MAX_FRAME_PAYLOAD), "{sizes:?}");
        assert_eq!(*last, data.len() % MAX_FRAME_PAYLOAD);
    }

    /// 不满一帧的先不发，flush 时一起发：几次奇数长度的小写入进同一帧，掩码接得上；
    /// 载荷不到 126 字节时长度用一个字节写（最短的写法）。
    #[tokio::test]
    async fn small_writes_go_out_on_flush() {
        let mut ws = WsStream::established(Wire::default(), Random::default(), Vec::new());
        let mut sent = Vec::new();
        for (i, n) in [1usize, 3, 5, 7, 2].into_iter().enumerate() {
            let part = vec![i as u8 + 1; n];
            ws.write_all(&part).await.unwrap();
            sent.extend(part);
        }
        assert!(ws.inner.writes.is_empty(), "flush 之前不发");
        ws.flush().await.unwrap();
        assert_eq!(ws.inner.writes.len(), 1);
        let wire = &ws.inner.writes[0];
        assert_eq!(usize::from(wire[1] & 0x7f), sent.len());
        assert_eq!(frames_in(wire).await, [(OP_BINARY, sent)]);
        assert!(ws.inner.flushes > 0, "底层也要 flush");
    }

    /// 有没封口的数据时要回 pong：数据先封口发出去，pong 排在它后面。
    #[tokio::test]
    async fn pong_follows_pending_data() {
        let mut ws = WsStream::established(Wire::default(), Random::default(), Vec::new());
        ws.write_all(b"abc").await.unwrap();
        ws.pong = Some(b"p".to_vec());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = [0u8; 4];
        let mut read = ReadBuf::new(&mut buf);
        assert!(Pin::new(&mut ws).poll_read(&mut cx, &mut read).is_pending());
        let wire = ws.inner.writes.concat();
        assert_eq!(
            frames_in(&wire).await,
            [(OP_BINARY, b"abc".to_vec()), (OP_PONG, b"p".to_vec())]
        );
    }

    /// 底层写不动时最多接一批（四个满帧），之后 Pending；flush 发完后大的写缓冲还掉。
    #[tokio::test]
    async fn write_buffer_is_bounded_and_released() {
        let wire = Wire {
            blocked: true,
            ..Default::default()
        };
        let mut ws = WsStream::established(wire, Random::default(), Vec::new());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let data = vec![5u8; 1 << 20];
        let mut accepted = 0;
        while let Poll::Ready(Ok(n)) = Pin::new(&mut ws).poll_write(&mut cx, &data[accepted..]) {
            accepted += n;
        }
        assert_eq!(accepted, WRITE_BATCH);
        assert_eq!(ws.wbuf.len(), 4 * (FRAME_HEAD + MAX_FRAME_PAYLOAD));
        ws.inner.blocked = false;
        ws.flush().await.unwrap();
        let sent: usize = ws.inner.writes.iter().map(Vec::len).sum();
        assert_eq!(sent, 4 * (FRAME_HEAD + MAX_FRAME_PAYLOAD));
        assert!(ws.wbuf.capacity() <= KEEP_WRITE_CAPACITY, "发完不还大缓冲");
    }

    /// 随机数不是常量：连续两批不一样，也不全是 0（随机源坏了最先是这个样子）。跨过一次补池。
    #[test]
    fn random_varies() {
        let mut random = Random::default();
        let (mut a, mut b) = ([0u8; 24], [0u8; 24]);
        random.fill(&mut a).unwrap();
        random.fill(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0; 24]);
        assert_ne!(b, [0; 24]);
    }

    /// 测试用的服务端：读完请求头，回 101，返回请求头和流。
    /// 这里的 accept 值用的是 RFC 的算法，常量另外由 `accept_key_example` 用 RFC 的例子锁住。
    async fn accept(stream: DuplexStream) -> (String, BufReader<DuplexStream>) {
        let mut stream = BufReader::new(stream);
        let mut head = String::new();
        loop {
            let n = stream.read_line(&mut head).await.unwrap();
            assert!(n > 0);
            if head.ends_with("\r\n\r\n") {
                break;
            }
        }
        let key = head
            .lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap()
            .to_string();
        let mut sha = Sha1::new();
        sha.update(key.as_bytes());
        sha.update(ACCEPT_GUID);
        let accept = BASE64.encode(sha.finalize());
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        stream.get_mut().write_all(resp.as_bytes()).await.unwrap();
        (head, stream)
    }

    /// 服务端发的帧（不加掩码）。
    fn frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
        match payload.len() {
            n if n < 126 => out.push(n as u8),
            n if n <= 65535 => {
                out.push(126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        out.extend_from_slice(payload);
        out
    }

    /// 服务端读一个客户端帧，检查加了掩码，返回（opcode，载荷）。
    async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
        let mut head = [0u8; 2];
        r.read_exact(&mut head).await.unwrap();
        assert!(head[1] & 0x80 != 0, "客户端的帧要加掩码");
        let len = match head[1] & 0x7f {
            126 => u64::from(r.read_u16().await.unwrap()),
            127 => r.read_u64().await.unwrap(),
            n => u64::from(n),
        };
        let mut mask = [0u8; 4];
        r.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; len as usize];
        r.read_exact(&mut payload).await.unwrap();
        (head[0] & 0x0f, unmask(&payload, mask))
    }

    fn request() -> Request {
        Request {
            path: "/ws?ed=2048".into(),
            host: "example.com".into(),
            headers: vec![("User-Agent".into(), "x".into())],
            early: None,
        }
    }

    /// RFC 6455 1.3 的例子：期望值是字面量，不和任何实现共用常量。
    #[test]
    fn accept_key_example() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let ok = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\
                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        check_response(ok.as_bytes(), key, None).unwrap();
        for bad in [
            // 没有 Connection: Upgrade
            "HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            // 两个 Accept
            "HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: x\r\n\
             Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            // 选了没提出的扩展
            "HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
             Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
            // 版本不对
            "HTTP/1.0 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
        ] {
            assert!(check_response(bad.as_bytes(), key, None).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn roundtrip() {
        let (client, server) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move {
            let (head, mut s) = accept(server).await;
            assert!(head.starts_with("GET /ws?ed=2048 HTTP/1.1\r\nHost: example.com\r\n"));
            assert!(head.contains("\r\nUser-Agent: x\r\n"));
            // 分片的消息，中间插一个 ping；大帧；空帧
            let mut out = frame(false, OP_BINARY, b"hel");
            out.extend(frame(true, OP_PING, b"p1"));
            out.extend(frame(true, OP_CONTINUATION, b"lo"));
            out.extend(frame(true, OP_BINARY, &vec![7u8; 70000]));
            out.extend(frame(true, OP_BINARY, b""));
            s.get_mut().write_all(&out).await.unwrap();
            // 客户端发来的：pong 和数据
            let mut got = Vec::new();
            let mut pong = false;
            while got.len() < 40000 {
                let (op, payload) = read_frame(&mut s).await;
                match op {
                    OP_PONG => {
                        assert_eq!(payload, b"p1");
                        pong = true;
                    }
                    OP_BINARY => got.extend(payload),
                    op => panic!("意外的帧 {op}"),
                }
            }
            assert!(pong);
            got
        });
        let mut ws = connect(client, &request()).await.unwrap();
        let mut data = vec![0u8; 5 + 70000];
        ws.read_exact(&mut data).await.unwrap();
        assert_eq!(&data[..5], b"hello");
        assert!(data[5..].iter().all(|&b| b == 7));
        // 大的写入分成多个帧
        let payload: Vec<u8> = (0..40000u32).map(|i| i as u8).collect();
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();
        assert_eq!(server.await.unwrap(), payload);
    }

    /// 收到 close：读是 EOF，回一个同样状态码的 close，之后写报错。
    #[tokio::test]
    async fn close_is_answered() {
        let (client, server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            let mut out = frame(true, OP_BINARY, b"bye");
            out.extend(frame(true, OP_CLOSE, &[3, 232, b'x']));
            s.get_mut().write_all(&out).await.unwrap();
            read_frame(&mut s).await
        });
        let mut ws = connect(client, &request()).await.unwrap();
        let mut data = Vec::new();
        ws.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"bye");
        let (op, payload) = server.await.unwrap();
        assert_eq!((op, payload), (OP_CLOSE, vec![3, 232]));
        let e = ws.write_all(b"more").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
    }

    /// 只有 flush 才把数据交给对方的流（像 TLS）：pong 要靠 flush 才发得出去，
    /// 应用一直不写、只在读的时候也要发出去。
    #[tokio::test]
    async fn pong_is_flushed() {
        let (client, server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut()
                .write_all(&frame(true, OP_PING, b"hi"))
                .await
                .unwrap();
            let pong = read_frame(&mut s).await;
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"x"))
                .await
                .unwrap();
            pong
        });
        let mut ws = connect(FlushOnly::new(client), &request()).await.unwrap();
        let mut byte = [0u8; 1];
        tokio::time::timeout(std::time::Duration::from_secs(5), ws.read_exact(&mut byte))
            .await
            .expect("对方在等 pong，没 flush 就卡住了")
            .unwrap();
        assert_eq!(server.await.unwrap(), (OP_PONG, b"hi".to_vec()));
    }

    /// 读的时候回 pong 写失败：读报这个错；之后的写、flush 报同一个错，不再去写坏掉的底层。
    #[tokio::test]
    async fn pong_failure_is_remembered() {
        let (client, server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut()
                .write_all(&frame(true, OP_PING, b"p"))
                .await
                .unwrap();
            // 开着，错误要来自写失败，不是 EOF
            std::future::pending::<()>().await;
        });
        let breakable = Breakable::new(client);
        let failed = breakable.failed.clone();
        let mut ws = connect(breakable, &request()).await.unwrap();
        ws.inner.broken = true;
        let e = ws.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        let tried = failed.load(std::sync::atomic::Ordering::Relaxed);
        assert!(tried > 0);
        assert_eq!(
            ws.write(b"x").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            ws.flush().await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        assert_eq!(
            failed.load(std::sync::atomic::Ordering::Relaxed),
            tried,
            "写方向坏了之后又去写底层"
        );
        server.abort();
    }

    /// `broken` 之后写都失败（数一下失败了几次）。
    struct Breakable {
        inner: DuplexStream,
        broken: bool,
        failed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Breakable {
        fn new(inner: DuplexStream) -> Self {
            Breakable {
                inner,
                broken: false,
                failed: Default::default(),
            }
        }
    }

    impl AsyncRead for Breakable {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Breakable {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.broken {
                self.failed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// 帧中间、分片消息中间断开是错误，不能当成正常结束。
    #[tokio::test]
    async fn truncated() {
        for out in [
            frame(true, OP_BINARY, b"abc")[..3].to_vec(),
            frame(true, OP_BINARY, &[0; 300])[..3].to_vec(),
            frame(true, OP_PING, b"abc")[..3].to_vec(),
            frame(false, OP_BINARY, b"abc"),
        ] {
            let (client, server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let (_, mut s) = accept(server).await;
                s.get_mut().write_all(&out).await.unwrap();
            });
            let mut ws = connect(client, &request()).await.unwrap();
            let mut data = Vec::new();
            let e = ws.read_to_end(&mut data).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    /// 协议错误：文本帧、服务器加掩码、孤立的续帧、分片中间开新消息、close 只有 1 字节。
    #[tokio::test]
    async fn protocol_errors() {
        let mut masked = frame(true, OP_BINARY, b"");
        masked[1] |= 0x80;
        masked.extend_from_slice(&[0; 4]);
        let mut interleaved = frame(false, OP_BINARY, b"a");
        interleaved.extend(frame(true, OP_BINARY, b"b"));
        for out in [
            frame(true, OP_TEXT, b"hello"),
            masked,
            frame(true, OP_CONTINUATION, b"a"),
            interleaved,
            frame(true, OP_CLOSE, &[3]),
        ] {
            let (client, server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let (_, mut s) = accept(server).await;
                s.get_mut().write_all(&out).await.unwrap();
                // 不关：错误要来自帧本身，不是 EOF
                std::future::pending::<()>().await;
            });
            let mut ws = connect(client, &request()).await.unwrap();
            let mut data = Vec::new();
            let e = ws.read_to_end(&mut data).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        }
    }

    /// 本地关闭写方向就是关掉整个连接：先发完已经写的，再发状态码 1000 的 close，底层也关写方向；
    /// 之后已经到了的下行照样交出，读到要等时是 EOF（不等对方），写报错。
    #[tokio::test]
    async fn shutdown_closes() {
        let (client, server) = tokio::io::duplex(4096);
        let (sent, arrived) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            // 关闭前已经到了的下行：关闭后照样交给客户端
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"late"))
                .await
                .unwrap();
            sent.send(()).unwrap();
            let data = read_frame(&mut s).await;
            let close = read_frame(&mut s).await;
            // close 之后底层是 EOF。服务器不回 close，也不关：客户端不等它
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await.unwrap();
            (data, close, rest)
        });
        let mut ws = connect(client, &request()).await.unwrap();
        ws.write_all(b"req").await.unwrap();
        arrived.await.unwrap();
        tokio::task::yield_now().await;
        ws.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), ws.read_to_end(&mut got))
            .await
            .expect("关闭后读要很快结束")
            .unwrap();
        assert_eq!(got, b"late");
        let e = ws.write_all(b"more").await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        let (data, close, rest) = server.await.unwrap();
        assert_eq!(data, (OP_BINARY, b"req".to_vec()));
        assert_eq!(close, (OP_CLOSE, CLOSE_NORMAL.to_vec()));
        assert!(rest.is_empty());
    }

    /// 对方发了 close、回的 close 一时发不出去（底层写满）：先不交出 EOF，发出去以后才交，
    /// 免得转发方不再读这个方向后没人推进它。
    #[tokio::test]
    async fn peer_close_reply_flushed_before_eof() {
        let (client, server) = tokio::io::duplex(1024);
        let (go, can_read) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut()
                .write_all(&frame(true, OP_CLOSE, &[0x03, 0xe8]))
                .await
                .unwrap();
            // 先不读，让客户端的写堵住
            can_read.await.unwrap();
            let data = read_frame(&mut s).await;
            let close = read_frame(&mut s).await;
            (data.1.len(), close)
        });
        let mut ws = connect(client, &request()).await.unwrap();
        // 比底层缓冲大的一帧：发不完，回的 close 排在它后面
        ws.write_all(&[9; 4000]).await.unwrap();
        let mut buf = [0u8; 16];
        let early = tokio::time::timeout(Duration::from_millis(100), ws.read(&mut buf)).await;
        assert!(early.is_err(), "回的 close 还没发出去就交出了 EOF");
        go.send(()).unwrap();
        let n = tokio::time::timeout(Duration::from_secs(5), ws.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
        let (len, close) = server.await.unwrap();
        assert_eq!(len, 4000);
        assert_eq!(close, (OP_CLOSE, vec![0x03, 0xe8]));
    }

    /// 对方先发了 close 时，关闭回的是对方的状态码，不再多发一个 close。
    #[tokio::test]
    async fn shutdown_after_peer_close() {
        let (client, server) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut()
                .write_all(&frame(true, OP_CLOSE, &[0x03, 0xe9]))
                .await
                .unwrap();
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await.unwrap();
            rest
        });
        let mut ws = connect(client, &request()).await.unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(ws.read(&mut buf).await.unwrap(), 0);
        ws.shutdown().await.unwrap();
        let rest = server.await.unwrap();
        // 只有一个回给对方的 close（1001）：2 字节头 + 4 字节掩码 + 2 字节状态码
        assert_eq!(rest.len(), 8);
        let (op, payload) = read_frame(&mut &rest[..]).await;
        assert_eq!((op, payload), (OP_CLOSE, vec![0x03, 0xe9]));
    }

    /// 状态码不能出现在线上的 close、原因不是 UTF-8、长度没用最短写法：协议错误。
    #[tokio::test]
    async fn bad_close_and_length() {
        let mut long_short = vec![0x80 | OP_BINARY, 126, 0, 5];
        long_short.extend_from_slice(b"hello");
        for out in [
            frame(true, OP_CLOSE, &[0x03, 0xed]), // 1005
            frame(true, OP_CLOSE, &[0x03, 0xe8, 0xff]),
            frame(true, OP_CLOSE, &[0x00, 0x01]),
            long_short,
        ] {
            let (client, server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let (_, mut s) = accept(server).await;
                s.get_mut().write_all(&out).await.unwrap();
                std::future::pending::<()>().await;
            });
            let mut ws = connect(client, &request()).await.unwrap();
            let mut data = Vec::new();
            let e = ws.read_to_end(&mut data).await.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        }
    }

    /// Debug 里没有头的值和查询串。
    #[test]
    fn debug_redacts() {
        let request = Request {
            path: "/p?token=s3cret".into(),
            host: "h".into(),
            headers: vec![("Authorization".into(), "Bearer s3cret".into())],
            early: None,
        };
        let text = format!("{request:?}");
        assert!(!text.contains("s3cret"), "{text}");
        assert!(text.contains("Authorization"), "{text}");
    }

    /// early data 的服务端：读 GET，按 `header`（None 是路径）取出 early data，回 101（回显子协议），
    /// 返回（GET 的请求行，early data，之后的流）。`status` 不是 101 时回这个状态码然后关掉。
    async fn early_accept(
        stream: DuplexStream,
        header: Option<&str>,
        status: u16,
    ) -> Option<(String, Vec<u8>, BufReader<DuplexStream>)> {
        let mut stream = BufReader::new(stream);
        let mut head = String::new();
        loop {
            if stream.read_line(&mut head).await.ok()? == 0 {
                return None;
            }
            if head.ends_with("\r\n\r\n") {
                break;
            }
        }
        let line = head.lines().next().unwrap().to_string();
        let find = |name: &str| {
            head.lines().find_map(|l| {
                let (n, v) = l.split_once(": ")?;
                n.eq_ignore_ascii_case(name).then(|| v.to_string())
            })
        };
        let encoded = match header {
            Some(name) => find(name).unwrap_or_default(),
            None => {
                // GET /p<data>?q HTTP/1.1：路径的 /p 是约定好的前缀
                let path = line.split(' ').nth(1).unwrap();
                let path = path.split('?').next().unwrap();
                path.strip_prefix("/p").unwrap().to_string()
            }
        };
        let early = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&encoded)
            .unwrap();
        if status != 101 {
            let resp = format!("HTTP/1.1 {status} Nope\r\nContent-Length: 0\r\n\r\n");
            stream.get_mut().write_all(resp.as_bytes()).await.unwrap();
            return None;
        }
        let key = find("Sec-WebSocket-Key").unwrap();
        let mut sha = Sha1::new();
        sha.update(key.as_bytes());
        sha.update(ACCEPT_GUID);
        let mut resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
            BASE64.encode(sha.finalize())
        );
        if let Some(name) = header {
            resp.push_str(&format!("{name}: {encoded}\r\n"));
        }
        resp.push_str("\r\n");
        stream.get_mut().write_all(resp.as_bytes()).await.unwrap();
        Some((line, early, stream))
    }

    fn early_request(path: &str, max: usize, header: Option<&str>) -> std::sync::Arc<Request> {
        std::sync::Arc::new(Request {
            path: path.into(),
            host: "example.com".into(),
            headers: vec![],
            early: Some(EarlyData {
                max,
                header: header.map(Into::into),
            }),
        })
    }

    /// 读 `n` 字节的二进制帧载荷（可能跨帧）。
    async fn read_payload<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Vec<u8> {
        let mut got = Vec::new();
        while got.len() < n {
            let (op, payload) = read_frame(r).await;
            assert_eq!(op, OP_BINARY);
            got.extend(payload);
        }
        got
    }

    /// 放在头里：请求头 ∥ 第一次写的数据的前 max 字节在 GET 里，剩下的 101 之后按顺序发；N 大于、小于请求头都对。
    #[tokio::test]
    async fn early_in_header() {
        for max in [4096, 10] {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let prefix = b"TROJAN-HEADER-56-BYTES-PRETEND".to_vec();
            let server = tokio::spawn(async move {
                let (_, early, mut s) = early_accept(server, Some("Sec-WebSocket-Protocol"), 101)
                    .await
                    .unwrap();
                let total = 30 + 5;
                let rest = read_payload(&mut s, total - early.len()).await;
                s.get_mut()
                    .write_all(&frame(true, OP_BINARY, b"pong"))
                    .await
                    .unwrap();
                (early, rest)
            });
            let mut ws = EarlyStream::new(
                client,
                early_request("/ws", max, Some("Sec-WebSocket-Protocol")),
                prefix,
            );
            ws.write_all(b"hello").await.unwrap();
            let mut back = [0u8; 4];
            ws.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"pong");
            let (early, rest) = server.await.unwrap();
            let all = [early.clone(), rest].concat();
            assert_eq!(all, b"TROJAN-HEADER-56-BYTES-PRETENDhello");
            assert_eq!(early.len(), max.min(35), "max = {max}");
        }
    }

    /// 放在路径里：接在路径后面、查询串之前。
    #[tokio::test]
    async fn early_in_path() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (line, early, _s) = early_accept(server, None, 101).await.unwrap();
            (line, early)
        });
        let mut ws = EarlyStream::new(client, early_request("/p?x=1", 2048, None), b"H".to_vec());
        ws.write_all(b"i").await.unwrap();
        ws.flush().await.unwrap();
        let (line, early) = server.await.unwrap();
        assert_eq!(early, b"Hi");
        assert!(line.starts_with("GET /pSGk?x=1 "), "{line}");
    }

    /// 服务器先说话：客户端一直不写，300ms 后只带请求头握手，banner 能收到。
    #[tokio::test(start_paused = true)]
    async fn early_server_first() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (_, early, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"SSH-2.0"))
                .await
                .unwrap();
            early
        });
        let start = tokio::time::Instant::now();
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 2048, Some("X-Ed")),
            b"HDR".to_vec(),
        );
        let mut banner = [0u8; 7];
        ws.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0");
        assert_eq!(server.await.unwrap(), b"HDR");
        assert_eq!(start.elapsed(), EARLY_WINDOW);
    }

    /// 101 没来（403）：写已经接受了，之后的读报错，错误里只有状态码。
    #[tokio::test]
    async fn early_rejected() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = early_accept(server, Some("X-Ed"), 403).await;
        });
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 2048, Some("X-Ed")),
            b"H".to_vec(),
        );
        assert_eq!(ws.write(b"data").await.unwrap(), 4);
        let e = ws.read(&mut [0u8; 8]).await.unwrap_err();
        assert!(
            e.to_string().contains("403") && !e.to_string().contains("Nope"),
            "{e}"
        );
        // 失败之后一直失败
        assert!(ws.write(b"x").await.is_err());
    }

    /// 握完手（成功或者失败）以后两个计时器都丢掉，不留在时间轮里到点白唤醒任务。
    #[tokio::test(start_paused = true)]
    async fn early_timers_dropped_after_handshake() {
        // 先来读：挂上等第一次写的窗口，到点握手成功
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (_, _, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"hi"))
                .await
                .unwrap();
            s
        });
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 2048, Some("X-Ed")),
            b"H".to_vec(),
        );
        ws.read_exact(&mut [0u8; 2]).await.unwrap();
        assert!(ws.deadline.is_none() && ws.window.is_none());
        let _s = server.await.unwrap();

        // 握手失败（403）
        let (client, server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _ = early_accept(server, Some("X-Ed"), 403).await;
        });
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 2048, Some("X-Ed")),
            b"H".to_vec(),
        );
        ws.write_all(b"data").await.unwrap();
        assert!(ws.read(&mut [0u8; 8]).await.is_err());
        assert!(ws.deadline.is_none() && ws.window.is_none());
    }

    /// 服务器一直不回 101：10 秒后 TimedOut。
    #[tokio::test(start_paused = true)]
    async fn early_deadline() {
        let (client, _server) = tokio::io::duplex(64 * 1024);
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 2048, Some("X-Ed")),
            b"H".to_vec(),
        );
        ws.write_all(b"data").await.unwrap();
        let e = ws.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }

    /// 过期之后第一次 write / flush / shutdown / read：直接 TimedOut，一个字节都不发（GET 里有 trojan 的 key）。
    #[tokio::test(start_paused = true)]
    async fn early_expired_sends_nothing() {
        for op in 0..4 {
            let (client, mut server) = tokio::io::duplex(64 * 1024);
            let mut ws = EarlyStream::new(
                client,
                early_request("/ws", 2048, Some("X-Ed")),
                b"KEY".to_vec(),
            );
            tokio::time::advance(EARLY_DEADLINE + Duration::from_millis(1)).await;
            let e = match op {
                0 => ws.write(b"data").await.map(drop),
                1 => ws.flush().await,
                2 => ws.shutdown().await,
                _ => ws.read(&mut [0u8; 8]).await.map(drop),
            }
            .unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::TimedOut, "op {op}");
            // 之后也一直是它
            assert_eq!(ws.flush().await.unwrap_err().kind(), io::ErrorKind::TimedOut);
            drop(ws);
            let mut sent = Vec::new();
            server.read_to_end(&mut sent).await.unwrap();
            assert!(sent.is_empty(), "op {op}：发出了 {} 字节", sent.len());
        }
    }

    /// 101 来晚了（已经在缓冲里，但时限过了才去读）：不接受，TimedOut。
    #[tokio::test(start_paused = true)]
    async fn early_late_101_rejected() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (_, _, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"late"))
                .await
                .unwrap();
            s
        });
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 2048, Some("X-Ed")),
            b"H".to_vec(),
        );
        assert_eq!(ws.write(b"data").await.unwrap(), 4);
        let _s = server.await.unwrap();
        tokio::time::advance(EARLY_DEADLINE).await;
        let e = ws.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }

    /// 101 之后要先发的写堵住了（服务器先回数据、暂时不读上行）：已经到了的下行照样能读到。
    #[tokio::test]
    async fn early_rest_does_not_block_read() {
        let (client, server) = tokio::io::duplex(1024);
        let server = tokio::spawn(async move {
            let (_, _, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"banner"))
                .await
                .unwrap();
            // 读到客户端收到 banner 为止才开始读上行
            s
        });
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 10, Some("X-Ed")),
            b"TROJAN-HEADER".to_vec(),
        );
        assert_eq!(ws.write(&[1u8; 20000]).await.unwrap(), EARLY_FIRST_WRITE);
        let mut got = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(5), ws.read_exact(&mut got))
            .await
            .expect("读被要先发的写堵住了")
            .unwrap();
        assert_eq!(&got, b"banner");
        // 上行之后照样完整按序到达
        let mut s = server.await.unwrap();
        let (write, rest) = tokio::join!(
            async {
                ws.write_all(b"after").await.unwrap();
                ws.flush().await.unwrap();
            },
            read_payload(&mut s, 13 + EARLY_FIRST_WRITE - 10 + 5)
        );
        let () = write;
        assert_eq!(&rest[rest.len() - 5..], b"after");
        assert!(rest[3..rest.len() - 5].iter().all(|&b| b == 1));
    }

    /// 只读的调用方（服务器先说话、early data 放不下整个请求头）：101 之后剩下的请求头也要 flush 出去，
    /// 不然底层要 flush 才发的（TLS）一直攒着，两边互相等。
    #[tokio::test(start_paused = true)]
    async fn early_rest_flushed_by_reader() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (_, early, mut s) = early_accept(server, Some("X-Ed"), 101).await.unwrap();
            let rest = read_payload(&mut s, 20 - early.len()).await;
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"SSH-2.0"))
                .await
                .unwrap();
            [early, rest].concat()
        });
        let mut ws = EarlyStream::new(
            FlushOnly::new(client),
            early_request("/ws", 10, Some("X-Ed")),
            b"TROJAN-HEADER-20byte".to_vec(),
        );
        let mut banner = [0u8; 7];
        tokio::time::timeout(Duration::from_secs(5), ws.read_exact(&mut banner))
            .await
            .expect("剩下的请求头没有 flush")
            .unwrap();
        assert_eq!(&banner, b"SSH-2.0");
        assert_eq!(server.await.unwrap(), b"TROJAN-HEADER-20byte");
    }

    /// 101 之后发剩下的出错：之后的读写都报同一个错，不会再试着发。
    #[tokio::test]
    async fn early_rest_error_sticks() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let _ = early_accept(server, Some("X-Ed"), 101).await.unwrap();
        });
        let mut ws = EarlyStream::new(
            client,
            early_request("/ws", 10, Some("X-Ed")),
            b"TROJAN-HEADER".to_vec(),
        );
        assert_eq!(ws.write(&[1u8; 100]).await.unwrap(), 100);
        server.await.unwrap();
        let first = ws.read(&mut [0u8; 8]).await.unwrap_err();
        assert!(matches!(ws.state, EarlyState::Failed(..)), "{first}");
        assert_eq!(ws.write(b"x").await.unwrap_err().kind(), first.kind());
        assert_eq!(ws.flush().await.unwrap_err().kind(), first.kind());
    }

    /// 用 Sec-WebSocket-Protocol 送时，服务器回别的值不行；没送时服务器回了也不行。
    #[test]
    fn early_protocol_echo() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let base = "HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n";
        let with = |p: &str| format!("{base}Sec-WebSocket-Protocol: {p}\r\n\r\n");
        check_response(with("abc").as_bytes(), key, Some("abc")).unwrap();
        check_response(format!("{base}\r\n").as_bytes(), key, Some("abc")).unwrap();
        assert!(check_response(with("xyz").as_bytes(), key, Some("abc")).is_err());
        assert!(check_response(with("abc").as_bytes(), key, None).is_err());
        let twice =
            format!("{base}Sec-WebSocket-Protocol: abc\r\nSec-WebSocket-Protocol: abc\r\n\r\n");
        assert!(check_response(twice.as_bytes(), key, Some("abc")).is_err());
    }

    #[tokio::test]
    async fn rejected() {
        let (client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            let _ = server.read(&mut buf).await;
            server
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let e = connect(client, &request()).await.err().unwrap();
        assert!(
            e.to_string().contains("404") && !e.to_string().contains("Not Found"),
            "{e}"
        );
    }

    /// 响应头后面紧跟着的帧不能丢。
    #[tokio::test]
    async fn data_after_head() {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (_, mut s) = accept(server).await;
            s.get_mut()
                .write_all(&frame(true, OP_BINARY, b"x"))
                .await
                .unwrap();
        });
        let mut ws = connect(client, &request()).await.unwrap();
        let mut data = Vec::new();
        ws.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"x");
    }

    /// 写进来的先攒着，flush 时才交给底层，像 TLS 流一样。
    struct FlushOnly {
        inner: DuplexStream,
        pending: Vec<u8>,
    }

    impl FlushOnly {
        fn new(inner: DuplexStream) -> Self {
            FlushOnly {
                inner,
                pending: Vec::new(),
            }
        }
    }

    impl AsyncRead for FlushOnly {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for FlushOnly {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.pending.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = &mut *self;
            while !this.pending.is_empty() {
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.pending))?;
                this.pending.drain(..n);
            }
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }
}
