//! TLS 客户端（BoringSSL），叠在任意流上：代理节点的外层 TLS、健康检查的 https 都用它。
//!
//! 用 BoringSSL 而不是 rustls：要定制 ClientHello（`client-fingerprint`）和做 ECH，
//! rustls 的 ClientHello 是固定的。见 docs/design/tls.md 第 1 节。
//!
//! 信任（docs/design/tls.md 6.2，四选一）：默认是内置的 Mozilla 根证书（webpki-root-certs），各平台一样，不用系统的；
//! 可以换成配置给的证书（`trusted-certificate`）、只按指纹认（`certificate-sha256` / `public-key-sha256`），或者不校验（`insecure`）。

use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::OnceLock;

use anyhow::{Context, bail};
use boring::ssl::{Ssl, SslContext, SslContextBuilder, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::X509;
use boring::x509::store::{X509Store, X509StoreBuilder};
use boring::x509::verify::X509CheckFlags;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_boring::SslStream;

/// 握完手的 TLS 连接。和 `tokio_boring::SslStream` 一样，只是读到底层 EOF 时：
/// 收到过对方的 close_notify 才是正常结束，否则是 `UnexpectedEof`（连接被截断）。
/// BoringSSL 把没有 close_notify 的 EOF 也当成正常结束，第一版的 rustls 不会；
/// 不区分的话，被截断的下行会被当成完整的。
///
/// 写合并：BoringSSL 每封好一条记录（最大 16 KiB）就写一次底层，一次写 32 KiB 就是两次系统调用。
/// 底层包一层 [`Coalesce`]，一次 `poll_write` 封出的几条记录攒在一起写一次（见它的说明）。
pub struct TlsStream<S>(SslStream<Coalesce<S>>);

impl<S> TlsStream<S> {
    pub fn ssl(&self) -> &boring::ssl::SslRef {
        self.0.ssl()
    }
}

/// 一条 TLS 记录最多带多少明文（BoringSSL 的 `max_send_fragment`）。
const RECORD_PLAINTEXT: usize = 16 * 1024;
/// 一条记录在明文之外最多多出多少：记录头、显式 nonce、校验，TLS 1.3 还有内容类型。实际二三十字节，按上限留。
const RECORD_OVERHEAD: usize = 256;
/// 一次合并写多少字节，超过就先等发出去：四条满的 TLS 记录。
const COALESCE_LIMIT: usize = 4 * (RECORD_PLAINTEXT + RECORD_OVERHEAD);
/// flush 时合并缓冲最多留多少容量（交互式的小写入不用每次分配）。大量传输期间缓冲留着反复用，
/// 转发方读不到新数据、flush 时（空闲）才还掉；下一批按 [`Coalesce::expect_batch`] 一次分配到位，不随记录翻倍。
const KEEP_COALESCE_CAPACITY: usize = 4 * 1024;

/// TLS 下面的写合并层：BIO 的写都先追加进缓冲，[`TlsStream`] 在每次 `poll_write`、`poll_read`、flush、
/// shutdown 时把缓冲发出去（`drain`）。
///
/// 语义上和直接写的区别只在 socket 写满时：数据先留在缓冲里，`poll_write` 照样返回已接受（之前是 Pending）。
/// 留下的数据在下一次写、读、flush 时接着发；读的时候也发，所以"写完请求就只读回复"的调用方
/// 也会在 socket 可写时被唤醒、把请求发出去，不会卡住。握手时 BoringSSL 每轮消息后都会 flush。
///
/// 缓冲一次装一批：空着时按这次 SSL_write 封出的记录一次分配（[`expect_batch`](Coalesce::expect_batch)），
/// 记录追加在后面。只发出去一部分时（socket 写满），没发的原地留着：后面放不下下一条记录（超出容量或者
/// [`COALESCE_LIMIT`]）就先等它发完，不往前挪，也不扩容搬家。写满的 socket 每次可写只收一两 KiB，
/// 要是每次都把几十 KiB 没发的往前挪，搬的字节是发出去的几倍到几十倍；不挪的代价是上一批的尾巴
/// 单独多写一次。待发的从不超过 [`COALESCE_LIMIT`]（一次 BIO 写比它还大时是那一次写）。
pub struct Coalesce<S> {
    inner: S,
    buf: Vec<u8>,
    /// `buf[pos..]` 还没发出去；发完就清空。
    pos: usize,
    /// 这次 SSL_write 封出的记录一共最多多少字节，缓冲空着、要分配时按它留够。只管这一次写：
    /// 握手、关闭（close_notify）时的写没有它，按那一次写的大小分配。
    batch: usize,
    /// 发的时候出过错：之后的读没有进展时报告它（不然只读的调用方可能一直等），写都直接报它。
    error: Option<(io::ErrorKind, String)>,
    /// 写方向已经绕过 TLS（[`TlsStream::bypass_write`]）：TLS 再要写的都丢掉。
    bypassed: bool,
}

impl<S: fmt::Debug> fmt::Debug for Coalesce<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

impl<S: AsyncWrite + Unpin> Coalesce<S> {
    fn new(inner: S) -> Self {
        Coalesce {
            inner,
            buf: Vec::new(),
            pos: 0,
            batch: 0,
            error: None,
            bypassed: false,
        }
    }

    fn error(&self) -> Option<io::Error> {
        self.error
            .as_ref()
            .map(|(kind, msg)| io::Error::new(*kind, msg.clone()))
    }

    /// 把缓冲发完。发完不还缓冲（见 [`KEEP_COALESCE_CAPACITY`]）。
    fn poll_drain(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(e) = self.error() {
            return Poll::Ready(Err(e));
        }
        while self.pos < self.buf.len() {
            let n = match Pin::new(&mut self.inner).poll_write(cx, &self.buf[self.pos..]) {
                Poll::Ready(Ok(0)) => Err(io::Error::from(io::ErrorKind::WriteZero)),
                Poll::Ready(Ok(n)) => Ok(n),
                Poll::Ready(Err(e)) => Err(e),
                Poll::Pending => return Poll::Pending,
            };
            match n {
                Ok(n) => self.pos += n,
                Err(e) => {
                    self.error = Some((e.kind(), e.to_string()));
                    return Poll::Ready(Err(e));
                }
            }
        }
        self.buf.clear();
        self.pos = 0;
        Poll::Ready(Ok(()))
    }

    /// 接下来一次 SSL_write 要写 `plaintext` 字节明文（写完了调一次 0）：记下封出的记录一共最多多大
    /// （最多 [`COALESCE_LIMIT`]），缓冲空着时按它一次分配，不随记录一条条翻倍。只记大小，不动缓冲：
    /// 这次写可能只是 socket 写满时的重试，什么都追加不进来。
    fn expect_batch(&mut self, plaintext: usize) {
        let records = plaintext.div_ceil(RECORD_PLAINTEXT);
        self.batch = (plaintext + records * RECORD_OVERHEAD).min(COALESCE_LIMIT);
    }

    /// 没发的后面还放得下 `n` 字节：不用扩容，待发的也不超过上限。
    fn fits(&self, n: usize) -> bool {
        self.buf.len() + n <= self.buf.capacity() && self.buf.len() - self.pos + n <= COALESCE_LIMIT
    }

    /// 发完以后还掉大的缓冲（空闲时调）。
    fn release(&mut self) {
        if self.pos == self.buf.len() && self.buf.capacity() > KEEP_COALESCE_CAPACITY {
            self.buf = Vec::new();
            self.pos = 0;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Coalesce<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Coalesce<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(e) = this.error() {
            return Poll::Ready(Err(e));
        }
        if this.bypassed {
            return Poll::Ready(Ok(data.len()));
        }
        // 没发的后面放不下：先发完再追加，没发的不挪。发不完就 Pending（BoringSSL 会拿同样的内容重试）
        if this.pos < this.buf.len() && !this.fits(data.len()) {
            ready!(this.poll_drain(cx))?;
        }
        if this.buf.is_empty() {
            // 新的一批：这次 SSL_write 的记录一次留够，追加时不再扩
            let want = this.batch.max(data.len());
            if this.buf.capacity() < want {
                this.buf = Vec::with_capacity(want);
            }
        }
        this.buf.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        this.release();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        this.release();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncWrite + Unpin> TlsStream<S> {
    /// 试着把合并层里的发出去。发不完不算错（留着下次发，已经登记了可写的唤醒）；出错记在合并层里。
    fn try_drain(&mut self, cx: &mut TaskContext<'_>) {
        let _ = self.0.get_mut().poll_drain(cx);
    }
}

/// 绕过 TLS，直接用下面的流：双方在 TLS 里约好之后切换（docs/design/vless.md 第 4 节）。
/// 两个方向各自切换，切了就不能再换回来；`poll_flush` 切换前后都用 [`AsyncWrite`] 的那个。
///
/// 读能这样切，是因为 BoringSSL 每次只从下面读一条记录需要的字节，不预读：
/// 已经解出来的读完以后，下面的流正好停在下一条记录的开头。
impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// 先交出 TLS 里已经解出来的，再直接读下面的流。那里的 EOF 就是 EOF，没有 close_notify。
    pub fn poll_read_raw(
        &mut self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.ssl().pending() > 0 {
            return Pin::new(self).poll_read(cx, buf);
        }
        // 写方向的错误什么时候报，同 poll_read
        self.try_drain(cx);
        let lower = self.0.get_mut();
        match Pin::new(&mut lower.inner).poll_read(cx, buf) {
            Poll::Pending => lower.error().map_or(Poll::Pending, |e| Poll::Ready(Err(e))),
            ready => ready,
        }
    }

    /// 从现在起写方向绕过 TLS：之前写的记录照常发完，之后 TLS 自己要写的都丢掉。读方向还在 TLS 里时，
    /// BoringSSL 读到坏记录会马上写一个 alert，不挡住就混进了直通的数据。
    pub fn bypass_write(&mut self) {
        self.0.get_mut().bypassed = true;
    }

    /// 之前写的记录都交给下面的流以后，直接写它。先要 [`bypass_write`](Self::bypass_write)。
    pub fn poll_write_raw(
        &mut self,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let lower = self.0.get_mut();
        ready!(lower.poll_drain(cx))?;
        Pin::new(&mut lower.inner).poll_write(cx, data)
    }

    /// 只关下面的流，不发 close_notify：对方这时读的已经不是 TLS 了。
    pub fn poll_shutdown_raw(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut()).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // 留在合并层里的先发（见 Coalesce）。发送出错不挡读：对方可能发完回复就关了，回复照样交出去；
        // 读没有进展时才报写的错误，免得只读的调用方一直等
        self.try_drain(cx);
        let before = buf.filled().len();
        if Pin::new(&mut self.0).poll_read(cx, buf)?.is_pending() {
            return match self.0.get_ref().error() {
                Some(e) => Poll::Ready(Err(e)),
                None => Poll::Pending,
            };
        }
        if buf.filled().len() == before
            && buf.remaining() > 0
            && !close_notify_received(self.0.ssl())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS 连接没有 close_notify 就断了",
            )));
        }
        Poll::Ready(Ok(()))
    }
}

/// 收到过对方的 close_notify 没有。
fn close_notify_received(ssl: &boring::ssl::SslRef) -> bool {
    // SAFETY: 有效的 SSL*，只读一个状态位
    let bits = unsafe { boring_sys::SSL_get_shutdown(foreign_types::ForeignTypeRef::as_ptr(ssl)) };
    bits & boring_sys::SSL_RECEIVED_SHUTDOWN as std::ffi::c_int != 0
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 这次封出的记录一共多大：合并层空着时按它一次留够地方
        self.0.get_mut().expect_batch(buf.len());
        let written = Pin::new(&mut self.0).poll_write(cx, buf);
        self.0.get_mut().expect_batch(0);
        let n = ready!(written)?;
        // 这次封出的记录攒在合并层里，一起发。发不完留着；出错的话数据已经接受了，错误记在合并层里，
        // 下一次读写报告
        self.try_drain(cx);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// ClientHello 照着谁的样子发（`tls.client-fingerprint`，docs/design/tls.md 第 2 节）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fingerprint {
    /// BoringSSL 自己的。
    #[default]
    Default,
    /// Chrome（照着 Chrome 158 在 macOS 上的 wss ClientHello，见 `chrome` 模块）。
    Chrome,
}

impl Fingerprint {
    pub fn parse(name: &str) -> anyhow::Result<Self> {
        match name {
            "default" => Ok(Fingerprint::Default),
            "chrome" => Ok(Fingerprint::Chrome),
            other => bail!(
                "不支持的 client-fingerprint `{other}`（现在只有 default 和 chrome；firefox、safari 用的不是 BoringSSL，模仿不像）"
            ),
        }
    }
}

/// Chrome 的 ClientHello。照着 Chrome 158.0.8127.88（macOS）实际发出的抓包配（`testdata/chrome158-wss.bin`），
/// 测试 `chrome_matches_sample` 逐项对比。Chrome 本身就用 BoringSSL，所以扩展的内容、GREASE、
/// 随机排序都由 BoringSSL 生成，这里只配 Chrome 在 `ssl_client_socket_impl.cc` 里设的那些。
mod chrome {
    use std::io::{self, Write};

    use boring::ssl::{
        CertificateCompressionAlgorithm, CertificateCompressor, Ssl, SslContextBuilder,
        SslSignatureAlgorithm as A,
    };
    use foreign_types::ForeignType;

    /// TLS 1.2 的密码套件，Chrome 的顺序（TLS 1.3 的三个 BoringSSL 自己放在最前面）。
    const CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
        ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
        ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:\
        ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:\
        AES128-SHA:AES256-SHA";

    /// supported_groups：后量子混合的 X25519MLKEM768 在前。
    const GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";

    /// key_share 发哪几个组的公钥（Chrome 发前两个）。
    const KEY_SHARES: [u16; 2] = [
        boring_sys::SSL_GROUP_X25519_MLKEM768 as u16,
        boring_sys::SSL_GROUP_X25519 as u16,
    ];

    /// 签名算法，Chrome 的顺序（含 ML-DSA；没有 Ed25519、P-521）。
    const SIGALGS: &[A] = &[
        A::ML_DSA_44,
        A::ML_DSA_65,
        A::ML_DSA_87,
        A::ECDSA_SECP256R1_SHA256,
        A::RSA_PSS_RSAE_SHA256,
        A::RSA_PKCS1_SHA256,
        A::ECDSA_SECP384R1_SHA384,
        A::RSA_PSS_RSAE_SHA384,
        A::RSA_PKCS1_SHA384,
        A::RSA_PSS_RSAE_SHA512,
        A::RSA_PKCS1_SHA512,
    ];

    /// Trust Anchor Identifiers（`0xca34` 扩展）：Chrome 158 根证书库的 ID，原样照抄（每个 1 字节长度 + ID）。
    const TRUST_ANCHORS: &[u8] = &[
        0x05, 0x82, 0xdf, 0x13, 0x02, 0x01, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x06, 0x05, 0x82, 0xdf,
        0x13, 0x02, 0x0d, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
        0x05, 0x82, 0xdf, 0x13, 0x02, 0x12, 0x05, 0x82, 0xdf, 0x13, 0x02, 0x13, 0x05, 0x82, 0xdf,
        0x13, 0x02, 0x14, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07, 0x08, 0x83, 0x9a,
        0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09,
        0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b,
        0x2d, 0x01, 0x0b, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c, 0x08, 0x83, 0x9a,
        0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d, 0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12,
        0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13, 0x04, 0xd6, 0x79, 0x09, 0x01, 0x04,
        0xd6, 0x79, 0x09, 0x04, 0x04, 0xd6, 0x79, 0x09, 0x05, 0x04, 0xd6, 0x79, 0x09, 0x06, 0x04,
        0xd6, 0x79, 0x09, 0x07, 0x04, 0xd6, 0x79, 0x09, 0x08, 0x04, 0xd6, 0x79, 0x09, 0x0a, 0x04,
        0xd6, 0x79, 0x09, 0x0b, 0x04, 0xd6, 0x79, 0x09, 0x0c, 0x04, 0xd6, 0x79, 0x09, 0x0d, 0x04,
        0xd6, 0x79, 0x09, 0x0f,
    ];

    /// 整个设置（`SSL_CTX`）上的。
    pub fn context(builder: &mut SslContextBuilder) -> anyhow::Result<()> {
        builder.set_cipher_list(CIPHERS)?;
        builder.set_curves_list(GROUPS)?;
        builder.set_verify_algorithm_prefs(SIGALGS)?;
        builder.set_grease_enabled(true);
        builder.set_permute_extensions(true);
        builder.enable_ocsp_stapling();
        builder.enable_signed_cert_timestamps();
        builder.add_certificate_compression_algorithm(Brotli)?;
        Ok(())
    }

    /// 每条连接（`SSL`）上的。`builtin`：用的是内置根证书才发 Trust Anchor IDs：
    /// 支持它的服务器会按它挑证书链，自定义 CA、自签证书时 Chrome 的 ID 对不上我们信任的东西，
    /// 可能让服务器挑一条我们验不过的链。这时不发（和 Chrome 的一处差异）。
    pub fn ssl(ssl: &mut Ssl, builtin: bool) -> Result<(), boring::error::ErrorStack> {
        // SAFETY: 有效的 SSL*；两个函数都复制传入的数据
        let ok = unsafe {
            boring_sys::SSL_set1_client_key_shares(
                ssl.as_ptr(),
                KEY_SHARES.as_ptr(),
                KEY_SHARES.len(),
            ) == 1
                && (!builtin
                    || boring_sys::SSL_set1_requested_trust_anchors(
                        ssl.as_ptr(),
                        TRUST_ANCHORS.as_ptr(),
                        TRUST_ANCHORS.len(),
                    ) == 1)
        };
        if !ok {
            return Err(boring::error::ErrorStack::get());
        }
        // 没配 ECH 时发 ECH GREASE（配了就是真的 ECH，这个不起作用）
        ssl.set_enable_ech_grease(true);
        Ok(())
    }

    /// brotli 证书压缩（RFC 8879），只解压。输出的长度 BoringSSL 先限住了（声明的长度最多 100 KiB，
    /// 写多写少都报错）；解压器自己的工作内存（环形缓冲按数据流里声明的窗口分配，最大能到 16 MiB）
    /// 另用 [`DECOMPRESS_BUDGET`] 限住，超了就解压失败、握手失败。不用非标准的 large-window。
    struct Brotli;

    /// 一次解压最多占多少工作内存。证书最多 100 KiB，正常的流远用不到。
    pub const DECOMPRESS_BUDGET: usize = 1 << 20;

    impl CertificateCompressor for Brotli {
        const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
        const CAN_COMPRESS: bool = false;
        const CAN_DECOMPRESS: bool = true;

        fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
            decompress(input, output, DECOMPRESS_BUDGET)
        }
    }

    pub fn decompress<W: Write>(input: &[u8], output: &mut W, budget: usize) -> io::Result<()> {
        use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState};
        let budget = budget::Budget::new(budget);
        let mut state = BrotliState::new_strict(budget.clone(), budget.clone(), budget);
        let mut buf = [0u8; 4096];
        let (mut available_in, mut input_offset) = (input.len(), 0);
        loop {
            let (mut available_out, mut output_offset, mut total_out) = (buf.len(), 0, 0);
            let result = BrotliDecompressStream(
                &mut available_in,
                &mut input_offset,
                input,
                &mut available_out,
                &mut output_offset,
                &mut buf,
                &mut total_out,
                &mut state,
            );
            output.write_all(&buf[..output_offset])?;
            match result {
                BrotliResult::ResultSuccess if available_in == 0 => return Ok(()),
                BrotliResult::ResultSuccess => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "brotli 数据后面还有多余的字节",
                    ));
                }
                BrotliResult::NeedsMoreOutput => {}
                BrotliResult::NeedsMoreInput => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "brotli 数据不完整",
                    ));
                }
                BrotliResult::ResultFailure => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "brotli 解压失败（数据不对，或者要的内存超过上限）",
                    ));
                }
            }
        }
    }

    /// 有总量上限的分配器：超了就返回空的内存，解压器把它当成分配失败。
    mod budget {
        use std::cell::Cell;
        use std::rc::Rc;

        use brotli_decompressor::{Allocator, SliceWrapper, SliceWrapperMut};

        #[derive(Clone)]
        pub struct Budget(Rc<Cell<usize>>);

        impl Budget {
            pub fn new(bytes: usize) -> Self {
                Budget(Rc::new(Cell::new(bytes)))
            }
        }

        pub struct Mem<T>(Box<[T]>);

        impl<T> Default for Mem<T> {
            fn default() -> Self {
                Mem(Vec::new().into_boxed_slice())
            }
        }

        impl<T> SliceWrapper<T> for Mem<T> {
            fn slice(&self) -> &[T] {
                &self.0
            }
        }

        impl<T> SliceWrapperMut<T> for Mem<T> {
            fn slice_mut(&mut self) -> &mut [T] {
                &mut self.0
            }
        }

        impl<T: Clone + Default> Allocator<T> for Budget {
            type AllocatedMemory = Mem<T>;

            fn alloc_cell(&mut self, len: usize) -> Mem<T> {
                let bytes = len.saturating_mul(size_of::<T>());
                let left = self.0.get();
                if bytes > left {
                    return Mem::default();
                }
                self.0.set(left - bytes);
                Mem(vec![T::default(); len].into_boxed_slice())
            }

            fn free_cell(&mut self, data: Mem<T>) {
                self.0.set(self.0.get() + data.0.len() * size_of::<T>());
            }
        }
    }
}

/// 怎么认服务器（docs/design/tls.md 6.2，四选一）。
pub enum Trust {
    /// 内置的根证书。
    Builtin,
    /// 只信任这些证书（PEM 文本，可以有多张）：CA，或者自签的服务器证书。
    Pem(String),
    /// 只按指纹认：链、名字、有效期都不看。
    Pins(Pins),
    /// 不校验（证书链、名字都不看；握手签名还是要对）。
    Insecure,
}

impl Trust {
    /// （校验名字、不校验、只按指纹、内置根）
    fn flags(&self) -> (bool, bool, bool, bool) {
        match self {
            Trust::Builtin => (true, false, false, true),
            Trust::Pem(_) => (true, false, false, false),
            Trust::Pins(_) => (false, false, true, false),
            Trust::Insecure => (false, true, false, false),
        }
    }
}

/// 服务器叶子证书的指纹（SHA-256），命中任一个就认。
#[derive(Clone, Debug)]
pub enum Pins {
    /// 整张证书（DER）的。
    Certificate(Vec<[u8; 32]>),
    /// 证书里公钥（DER 编码的 SubjectPublicKeyInfo，含算法标识）的。
    PublicKey(Vec<[u8; 32]>),
}

impl Pins {
    /// 解析一个指纹：64 个十六进制字符（字节之间可以用 `:`、`-`、空格中的一个分隔，不能放在开头、结尾或半个字节中间），
    /// 或者 44 个字符的标准 base64。两种长度不重叠。
    pub fn parse(text: &str) -> anyhow::Result<[u8; 32]> {
        use base64::Engine;
        let hex = || -> Option<[u8; 32]> {
            let mut digest = [0u8; 32];
            let mut rest = text.as_bytes();
            for (i, byte) in digest.iter_mut().enumerate() {
                if i > 0
                    && let [b':' | b'-' | b' ', tail @ ..] = rest
                {
                    rest = tail;
                }
                let [hi, lo, tail @ ..] = rest else {
                    return None;
                };
                // from_str_radix 认 `+f` 这种带符号的写法，先确认两个都是十六进制数字
                if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                    return None;
                }
                *byte = u8::from_str_radix(std::str::from_utf8(&[*hi, *lo]).ok()?, 16).ok()?;
                rest = tail;
            }
            rest.is_empty().then_some(digest)
        };
        let base64 = || -> Option<[u8; 32]> {
            if text.len() != 44 {
                return None;
            }
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(text)
                .ok()?;
            bytes.try_into().ok()
        };
        match hex().or_else(base64) {
            Some(digest) => Ok(digest),
            None => bail!(
                "`{text}` 不是 SHA-256：要 64 个十六进制字符（字节之间可以用 : - 空格分隔），或者 44 个字符的标准 base64"
            ),
        }
    }

    /// 握手里对方的叶子证书对不对得上（自定义验证回调，见 [`context`]）。对不上时返回原因。
    fn check(&self, ssl: &boring::ssl::SslRef) -> Result<(), &'static str> {
        let Some(cert) = ssl.peer_certificate() else {
            return Err("服务器没有给证书");
        };
        let (der, list) = match self {
            Pins::Certificate(list) => (cert.to_der().ok(), list),
            Pins::PublicKey(list) => (spki_der(&cert), list),
        };
        let Some(der) = der else {
            return Err("读不出服务器的证书");
        };
        let Ok(digest) = boring::hash::hash(boring::hash::MessageDigest::sha256(), &der) else {
            return Err("算不出证书的 SHA-256");
        };
        // 逐个比完，不提前退出
        let hit = list
            .iter()
            .fold(false, |hit, pin| boring::memcmp::eq(pin, &digest) | hit);
        match (hit, self) {
            (true, _) => Ok(()),
            (false, Pins::Certificate(_)) => Err("服务器证书的 SHA-256 不在 certificate-sha256 里"),
            (false, Pins::PublicKey(_)) => Err("服务器公钥的 SHA-256 不在 public-key-sha256 里"),
        }
    }
}

/// 证书里原样的 SubjectPublicKeyInfo（DER）。不能用 `public_key()?.public_key_to_der()`：那是从解析出的公钥
/// 重新编码，压缩形式的 EC 点会变成非压缩的，摘要就和证书里的对不上了。`X509_PUBKEY` 存着原来的算法标识和公钥位串，
/// 编码它得到的是证书里的那一段。
fn spki_der(cert: &X509) -> Option<Vec<u8>> {
    let ptr = foreign_types::ForeignType::as_ptr(cert);
    // SAFETY: 有效的 X509*；X509_get_X509_PUBKEY 返回证书内部的指针，不转移所有权。
    // i2d 先传空指针问长度，再写进足够大的缓冲区
    unsafe {
        let key = boring_sys::X509_get_X509_PUBKEY(ptr);
        if key.is_null() {
            return None;
        }
        let len = boring_sys::i2d_X509_PUBKEY(key, std::ptr::null_mut());
        let len = usize::try_from(len).ok().filter(|&len| len > 0)?;
        let mut der = vec![0u8; len];
        let mut out = der.as_mut_ptr();
        let written = boring_sys::i2d_X509_PUBKEY(key, &mut out);
        (usize::try_from(written).ok() == Some(len)).then_some(der)
    }
}

/// 指纹对不上的原因，挂在那条连接的 `SSL` 上，握手失败时带进错误（自定义验证的失败在 verify_result 里只是
/// "application verification failure"）。
fn pin_reason_index() -> boring::ex_data::Index<Ssl, &'static str> {
    static INDEX: OnceLock<boring::ex_data::Index<Ssl, &'static str>> = OnceLock::new();
    *INDEX.get_or_init(|| Ssl::new_ex_index().expect("SSL ex_data 索引"))
}

/// SNI 和证书校验用的名字。
#[derive(Clone, Debug)]
enum Name {
    /// 发 SNI，按 SAN 里的域名校验。
    Domain(String),
    /// 不发 SNI（IP 不能放进 SNI），按 SAN 里的 IP 校验。
    Ip(IpAddr),
}

/// 检查一个名字能不能当 SNI / 证书校验名（[`connect_https`] 用的同一套写法）。
pub(crate) fn check_server_name(name: &str) -> anyhow::Result<()> {
    Name::parse(name).map(drop)
}

impl Name {
    /// 写法的检查和第一版（rustls 的 `ServerName`）一样：可以带末尾的点；IPv6 不加方括号。
    fn parse(name: &str) -> anyhow::Result<Self> {
        use rustls_pki_types::ServerName;
        match ServerName::try_from(name) {
            Ok(ServerName::IpAddress(ip)) => Ok(Name::Ip(IpAddr::from(ip))),
            // SNI 和证书里的名字都不带末尾的点
            Ok(ServerName::DnsName(dns)) => Ok(Name::Domain(
                dns.as_ref().trim_end_matches('.').to_ascii_lowercase(),
            )),
            _ => bail!("`{name}` 不是合法的域名或 IP（IPv6 不加方括号）"),
        }
    }
}

/// 一组 TLS 客户端设置，build 时建好（不可变的 `SSL_CTX`），每条连接从它建一个 `SSL`。
pub struct Connector {
    ctx: SslContext,
    name: Name,
    /// 按证书链认服务器（内置根或 `trusted-certificate`）：要校验名字。指纹、不校验时都不看名字。
    verify_name: bool,
    /// 不校验服务器身份（`insecure`）。
    insecure: bool,
    /// 只按指纹认。
    pinned: bool,
    fingerprint: Fingerprint,
    /// 用的是内置根证书：chrome 指纹才发 Trust Anchor IDs（见 `chrome::ssl`）。
    builtin: bool,
    require: Require,
}

/// 对对方选的 ALPN 的要求。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Require {
    /// 选什么都行。
    Any,
    /// 要么不选，要么选 http/1.1（WebSocket、DoH 的 HTTP/1.1 客户端只能跑在 HTTP/1.1 上）。
    Http1,
    /// 必须选 h2（RFC 9113 3.2）：不选的话对方多半不会 HTTP/2，早点报错比发过去才断开清楚。
    H2,
}

impl Connector {
    /// `name`：SNI 和证书校验用的名字，域名或 IP；是 IP 时按 IP 校验证书、不发 SNI。
    /// `require`：对对方选的 ALPN 的要求；要 http/1.1 时 `alpn` 为空就发它。
    pub fn new(
        trust: Trust,
        name: &str,
        alpn: &[String],
        require: Require,
        fingerprint: Fingerprint,
    ) -> anyhow::Result<Self> {
        let name = Name::parse(name)?;
        let mut alpn: Vec<&[u8]> = alpn.iter().map(|p| p.as_bytes()).collect();
        // 线上每项 1 字节长度、整个列表 2 字节长度（RFC 7301 3.1）
        if alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
            bail!("alpn 的每一项要在 1 到 255 字节之间");
        }
        // 整个 ClientHello 的扩展区也只有 2 字节长度，和别的扩展共用，留足余量
        if alpn.iter().map(|p| p.len() + 1).sum::<usize>() > 1024 {
            bail!("alpn 太长（一共最多 1024 字节）");
        }
        if require == Require::Http1 && alpn.is_empty() {
            alpn.push(b"http/1.1");
        }
        let (verify_name, insecure, pinned, builtin) = trust.flags();
        let ctx = context(trust, &alpn, fingerprint, false)?;
        Ok(Connector {
            ctx,
            name,
            verify_name,
            insecure,
            pinned,
            fingerprint,
            builtin,
            require,
        })
    }

    /// 在 `stream` 上握手。
    pub async fn connect<S>(&self, stream: S) -> io::Result<TlsStream<S>>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let ssl = new_ssl(
            &self.ctx,
            &self.name,
            self.verify_name,
            self.fingerprint,
            self.builtin,
        )
        .map_err(io::Error::other)?;
        let stream = handshake(ssl, stream).await?;
        self.check_alpn(&stream)?;
        Ok(stream)
    }
}

impl Connector {
    /// QUIC 连接的 TLS 设置（只有 TLS 1.3，不定制指纹：QUIC 的 ClientHello 本来就和 TCP 上的不一样）。
    /// 证书的信任方式、校验名的规则和 TCP 上的 TLS 一样。`alpn` 不能为空（QUIC 必须协商应用协议）。
    pub fn quic(trust: Trust, name: &str, alpn: &[&str]) -> anyhow::Result<Self> {
        let name = Name::parse(name)?;
        let alpn: Vec<&[u8]> = alpn.iter().map(|p| p.as_bytes()).collect();
        if alpn.is_empty() || alpn.iter().any(|p| p.is_empty() || p.len() > 255) {
            bail!("QUIC 的 alpn 不能为空，每一项要在 1 到 255 字节之间");
        }
        if alpn.iter().map(|p| p.len() + 1).sum::<usize>() > 1024 {
            bail!("alpn 太长（一共最多 1024 字节）");
        }
        let (verify_name, insecure, pinned, builtin) = trust.flags();
        let ctx = context(trust, &alpn, Fingerprint::Default, true)?;
        Ok(Connector {
            ctx,
            name,
            verify_name,
            insecure,
            pinned,
            fingerprint: Fingerprint::Default,
            builtin,
            require: Require::Any,
        })
    }

    /// 给一条 QUIC 连接建 `SSL`：SNI、校验名已经设好，握手由 QUIC 层驱动（transport/quic/crypto.rs）。
    pub fn quic_ssl(&self) -> Result<Ssl, boring::error::ErrorStack> {
        new_ssl(
            &self.ctx,
            &self.name,
            self.verify_name,
            self.fingerprint,
            self.builtin,
        )
    }
}

/// 握手失败时证书校验的原因（过期、不受信任、名字不对），没有就是空串。
pub fn verify_reason(ssl: &boring::ssl::SslRef) -> String {
    if let Some(reason) = ssl.ex_data(pin_reason_index()) {
        return format!("（证书：{reason}）");
    }
    match ssl.verify_result() {
        Err(r) => format!("（证书：{}）", r.error_string()),
        Ok(()) => String::new(),
    }
}

/// ECH 握手的结果里，调用方要分开处理的两种失败。
#[derive(Debug)]
pub enum EchError {
    /// 服务器拒绝了我们的 ECH 配置，给了新的（外层证书已经验证过，新配置非空）。
    /// 这条连接不能再用，调用方用新配置重连同一个地址再试一次（tls.md 3.3）。
    Retry(Vec<u8>),
    /// 别的失败：连接失败，不重试。
    Fatal(io::Error),
}

impl From<io::Error> for EchError {
    fn from(e: io::Error) -> Self {
        EchError::Fatal(e)
    }
}

impl Connector {
    /// 用 ECH 握手（`configs` 是 ECHConfigList），严格：要么协商成真正的 ECH，要么失败（tls.md 3.2）。
    /// - 配置里没有一个能用（比如只有不支持的 HPKE 参数）时，发 ClientHello 之前就失败，
    ///   不会退回带明文 SNI 的普通握手；
    /// - 被拒绝且给了新配置时返回 [`EchError::Retry`]；
    /// - 握手成功后再确认 ECH 被接受了。
    ///
    /// `S: Debug` 是 boring 取错误栈（`Error::source`）的要求。
    pub async fn connect_ech<S>(&self, stream: S, configs: &[u8]) -> Result<TlsStream<S>, EchError>
    where
        S: AsyncRead + AsyncWrite + Unpin + std::fmt::Debug,
    {
        let Name::Domain(_) = &self.name else {
            return Err(EchError::Fatal(io::Error::other(
                "ECH 要求 server-name 是域名",
            )));
        };
        // 被拒绝时要靠验证外层证书才能信服务器给的新配置；不校验证书的设置不能用 ECH。
        // 指纹认的是内层的服务器，拿去比外层 public_name 的证书不对，外层另用什么认还没做（tls.md 6.3）
        if self.insecure {
            return Err(EchError::Fatal(io::Error::other(
                "不校验证书（insecure）时不能用 ECH",
            )));
        }
        if self.pinned {
            return Err(EchError::Fatal(io::Error::other(
                "只按指纹认服务器时还不支持 ECH",
            )));
        }
        let mut ssl = new_ssl(
            &self.ctx,
            &self.name,
            self.verify_name,
            self.fingerprint,
            self.builtin,
        )
        .map_err(io::Error::other)?;
        ssl.set_ech_config_list(configs).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("ECH 配置不合法: {e}"))
        })?;
        // 安全绑定里没有这个：没有能用的配置时握手直接失败，而不是悄悄发普通的 ClientHello
        // SAFETY: ssl 是有效的 SSL*，这个函数只设一个标志
        unsafe {
            boring_sys::SSL_set_reject_unusable_ech_config(
                foreign_types::ForeignType::as_ptr(&ssl),
                1,
            );
        }
        let stream = match tokio_boring::SslStreamBuilder::new(ssl, Coalesce::new(stream))
            .connect()
            .await
        {
            Ok(stream) => TlsStream(stream),
            Err(e) => {
                if let Some(retry) = rejected_with_retry(&e) {
                    return Err(EchError::Retry(retry));
                }
                return Err(EchError::Fatal(handshake_error(&e)));
            }
        };
        if !stream.ssl().ech_accepted() {
            return Err(EchError::Fatal(io::Error::other("服务器没有接受 ECH")));
        }
        self.check_alpn(&stream)?;
        Ok(stream)
    }

    /// 让 BoringSSL 实际解析一遍 ECHConfigList（外形对、内容坏的也能查出来）。
    /// 不检查 HPKE 参数是否支持：那个在握手时查（`reject_unusable`）。
    pub fn check_ech_config(&self, list: &[u8]) -> anyhow::Result<()> {
        check_ech_config_list(list)?;
        let mut ssl = Ssl::new(&self.ctx).context("TLS 设置")?;
        ssl.set_ech_config_list(list)
            .map_err(|e| anyhow::anyhow!("ECH 配置不合法: {e}"))?;
        Ok(())
    }

    fn check_alpn<S>(&self, stream: &TlsStream<S>) -> io::Result<()> {
        let selected = stream.ssl().selected_alpn_protocol();
        let want = match (self.require, selected) {
            (Require::Any, _) | (Require::Http1, None | Some(b"http/1.1")) => return Ok(()),
            (Require::H2, Some(b"h2")) => return Ok(()),
            (Require::Http1, Some(_)) => "http/1.1",
            (Require::H2, _) => "h2",
        };
        let got = match selected {
            Some(proto) => String::from_utf8_lossy(proto).into_owned(),
            None => "空的（服务器没有选）".to_owned(),
        };
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("TLS 协商出的 ALPN 是 {got}，要的是 {want}"),
        ))
    }
}

/// BoringSSL 能不能解析这个 ECHConfigList（DNS 查到的候选在缓存前过一遍）。不管 HPKE 参数是否支持。
pub fn ech_config_parses(list: &[u8]) -> bool {
    static CTX: OnceLock<SslContext> = OnceLock::new();
    let ctx = CTX.get_or_init(|| {
        SslContextBuilder::new(SslMethod::tls())
            .expect("建 TLS 设置")
            .build()
    });
    check_ech_config_list(list).is_ok()
        && Ssl::new(ctx).is_ok_and(|mut ssl| ssl.set_ech_config_list(list).is_ok())
}

/// 握手失败是不是"ECH 被拒绝、服务器给了新配置"：只认错误栈里 SSL 库的 `SSL_R_ECH_REJECTED`
/// （`code() == SSL` 只是大类）。BoringSSL 只在用外层的 `public_name` 验证过证书之后才报这个，
/// 所以这时拿到的新配置是可信的。
fn rejected_with_retry<S: std::fmt::Debug>(e: &tokio_boring::HandshakeError<S>) -> Option<Vec<u8>> {
    use std::error::Error as _;
    let ssl_error = e.source()?.downcast_ref::<boring::ssl::Error>()?;
    let stack = ssl_error.ssl_error()?;
    let rejected = stack.errors().iter().any(|err| {
        err.library_reason(boring_sys::ERR_LIB_SSL) == Some(boring_sys::SSL_R_ECH_REJECTED)
    });
    if !rejected {
        return None;
    }
    let retry = e.ssl()?.get_ech_retry_configs()?;
    (!retry.is_empty()).then(|| retry.to_vec())
}

/// 健康检查连 https 测试站用：内置根证书、ALPN http/1.1，按名字连。设置整个进程共用一份。
pub async fn connect_https<S>(stream: S, host: &str) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    static CTX: OnceLock<SslContext> = OnceLock::new();
    // 只用内置的设置，不会失败；放在 get_or_init 里，并发冷启动时也只建一次
    let ctx = CTX.get_or_init(|| {
        context(Trust::Builtin, &[b"http/1.1"], Fingerprint::Default, false)
            .expect("内置根证书的 TLS 设置不会失败")
    });
    let name = Name::parse(host)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let ssl = new_ssl(ctx, &name, true, Fingerprint::Default, true).map_err(io::Error::other)?;
    handshake(ssl, stream).await
}

/// TLS 1.2 只用 ECDHE + AEAD（和之前 rustls 的默认一样；BoringSSL 默认的集合更宽）。
/// TLS 1.3 的密码套件 BoringSSL 自己定，都是 AEAD。
const TLS12_CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
    ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:\
    ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";

/// 建一份设置：TLS 1.2 和 1.3。从空白的 `SSL_CTX` 开始（不用 `SslConnector::builder`：
/// 它会加载系统默认的证书路径，内核不信系统的根）。
/// `quic`：给 QUIC 用（RFC 9001 4.2：只能是 TLS 1.3）。
fn context(
    trust: Trust,
    alpn: &[&[u8]],
    fingerprint: Fingerprint,
    quic: bool,
) -> anyhow::Result<SslContext> {
    let mut builder = SslContextBuilder::new(SslMethod::tls()).context("TLS 设置")?;
    // 写到一半 WANT_WRITE 时，BoringSSL 默认要求拿同一个地址的缓冲重试（内容不变）。转发做不到：读进栈上
    // 小缓冲的数据写到一半要等时，搬进堆上的缓冲再重试（tunnel/relay.rs）。允许换地址
    builder.set_mode(boring::ssl::SslMode::ACCEPT_MOVING_WRITE_BUFFER);
    let min = if quic {
        SslVersion::TLS1_3
    } else {
        SslVersion::TLS1_2
    };
    builder
        .set_min_proto_version(Some(min))
        .context("TLS 设置")?;
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .context("TLS 设置")?;
    match fingerprint {
        Fingerprint::Default => {
            builder.set_cipher_list(TLS12_CIPHERS).context("TLS 设置")?;
            // 握手签名：和第一版 rustls 一样，没有 SHA-1，有 Ed25519、P-521（BoringSSL 默认相反）
            builder
                .set_verify_algorithm_prefs(VERIFY_ALGORITHMS)
                .context("TLS 设置")?;
        }
        Fingerprint::Chrome => chrome::context(&mut builder).context("client-fingerprint")?,
    }
    match trust {
        Trust::Builtin => {
            builder.set_cert_store(builtin_roots());
            builder.set_verify_callback(SslVerifyMode::PEER, check_policy);
        }
        Trust::Pem(pem) => {
            let certs = X509::stack_from_pem(pem.as_bytes())
                .context("trusted-certificate 不是合法的 PEM")?;
            if certs.is_empty() {
                bail!("trusted-certificate 里没有证书（要 PEM 格式，-----BEGIN CERTIFICATE-----）");
            }
            let mut store = X509StoreBuilder::new().context("TLS 设置")?;
            // 自签的服务器证书（不是 CA）：不进证书库，只认一模一样的那张（见 pinned_leaf）
            let mut pinned = Vec::new();
            for cert in certs {
                if is_ca(&cert) {
                    store
                        .add_cert(cert)
                        .context("trusted-certificate 里的证书不能用作 CA")?;
                } else if self_signed(&cert) {
                    pinned.push(cert.to_der().context("trusted-certificate")?);
                } else {
                    // 普通的服务器证书不行：证书库开了 PARTIAL_CHAIN，放进去的叶子会被直接信任，
                    // 绕过本该有的那条链
                    bail!(
                        "trusted-certificate 里要放 CA 证书或者自签的证书，不能是别人签的服务器证书（{:?}）；只想认这一张证书就用 certificate-sha256",
                        cert.subject_name()
                    );
                }
            }
            // 给的可以是中间 CA：链到它就停（第一版的 rustls 也是这样），不要求一直链到自签的根
            store.set_flags(boring::x509::verify::X509VerifyFlags::PARTIAL_CHAIN);
            builder.set_cert_store(store.build());
            builder.set_verify_callback(SslVerifyMode::PEER, move |ok, ctx| {
                let ok = ok || pinned_leaf(ctx, &pinned);
                check_policy(ok, ctx)
            });
        }
        Trust::Pins(pins) => {
            // 整个证书验证换成比指纹：在握手里做，对不上就发 alert、握手失败，
            // TCP、QUIC 都走这里，协议不用握手之后自己再查
            builder.set_custom_verify_callback(SslVerifyMode::PEER, move |ssl| {
                pins.check(ssl).map_err(|reason| {
                    ssl.set_ex_data(pin_reason_index(), reason);
                    boring::ssl::SslVerifyError::Invalid(boring::ssl::SslAlert::BAD_CERTIFICATE)
                })
            });
        }
        Trust::Insecure => builder.set_verify(SslVerifyMode::NONE),
    }
    if !alpn.is_empty() {
        let mut wire = Vec::new();
        for proto in alpn {
            wire.push(proto.len() as u8);
            wire.extend_from_slice(proto);
        }
        builder.set_alpn_protos(&wire).context("alpn")?;
    }
    Ok(builder.build())
}

/// 证书是不是 CA。v3 的看 basicConstraints 的 CA:TRUE（`X509_check_ca` 在这个版本只返回 0 或 1）；
/// 老式的 v1 证书没有扩展，`X509_check_ca` 只看名字就当成自签的 CA，这里要真的用自己的公钥验过签名。
fn is_ca(cert: &X509) -> bool {
    let ptr = foreign_types::ForeignType::as_ptr(cert);
    // SAFETY: 有效的 X509*，只读
    if unsafe { boring_sys::X509_get_version(ptr) }
        == boring_sys::X509_VERSION_1 as std::ffi::c_long
    {
        return self_signed(cert);
    }
    // SAFETY: 同上
    unsafe { boring_sys::X509_check_ca(ptr) == 1 }
}

/// 自签：签发者就是自己（按 DN 比较，不比编码），而且用自己的公钥验得过签名。
fn self_signed(cert: &X509) -> bool {
    let same_name = cert
        .subject_name()
        .try_cmp(cert.issuer_name())
        .is_ok_and(|o| o == std::cmp::Ordering::Equal);
    same_name
        && cert
            .public_key()
            .is_ok_and(|key| cert.verify(&key).unwrap_or(false))
}

/// 对端出示的正是配置里的某张自签服务器证书（逐字节相同），而且只是因为"自签"才没通过：放行。
/// 只覆盖这一个错误，主机名、有效期这些检查照常（它们各自报错）。证书要能用作服务器证书。
fn pinned_leaf(ctx: &mut boring::x509::X509StoreContextRef, pinned: &[Vec<u8>]) -> bool {
    if pinned.is_empty() || ctx.error_depth() != 0 {
        return false;
    }
    // SAFETY: 有效的 X509_STORE_CTX*，只读
    let error =
        unsafe { boring_sys::X509_STORE_CTX_get_error(foreign_types::ForeignTypeRef::as_ptr(ctx)) };
    // 自签的叶子：BoringSSL 认出它是自签的报 DEPTH_ZERO_SELF_SIGNED_CERT；带了 keyUsage（没有 keyCertSign）时
    // 认不出来，报找不到签发者。配置里的这些加载时都验过自签名，这两种都按"就是它"处理
    if error != boring_sys::X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT
        && error != boring_sys::X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY
    {
        return false;
    }
    // 必须看到一条只有它自己的链
    if !ctx.chain().is_some_and(|chain| chain.len() == 1) {
        return false;
    }
    let Some(cert) = ctx.current_cert() else {
        return false;
    };
    let matches = cert.to_der().is_ok_and(|der| pinned.contains(&der));
    // SAFETY: 有效的 X509*；X509_check_purpose 只缓存扩展的解析结果，不改证书内容
    let server = unsafe {
        boring_sys::X509_check_purpose(
            foreign_types::ForeignTypeRef::as_ptr(cert),
            boring_sys::X509_PURPOSE_SSL_SERVER,
            0,
        ) == 1
    };
    if matches && server {
        ctx.set_error(Ok(()));
        return true;
    }
    false
}

/// 握手签名接受的算法（TLS 1.2 的 ServerKeyExchange、TLS 1.3 的 CertificateVerify）。
const VERIFY_ALGORITHMS: &[boring::ssl::SslSignatureAlgorithm] = {
    use boring::ssl::SslSignatureAlgorithm as A;
    &[
        A::ECDSA_SECP256R1_SHA256,
        A::ECDSA_SECP384R1_SHA384,
        A::ECDSA_SECP521R1_SHA512,
        A::ED25519,
        A::RSA_PSS_RSAE_SHA256,
        A::RSA_PSS_RSAE_SHA384,
        A::RSA_PSS_RSAE_SHA512,
        A::RSA_PKCS1_SHA256,
        A::RSA_PKCS1_SHA384,
        A::RSA_PKCS1_SHA512,
    ]
};

/// 证书链的额外策略，和第一版的 rustls（webpki）一样，BoringSSL 的证书验证本身不管这些：
/// - RSA 公钥要在 2048 到 8192 位之间（链上每张证书都算，包括信任锚：下级是用它的公钥验的）；
/// - 用 SHA-1 签的证书不认（信任锚自己的自签名除外）。
///
/// 不通过时设上"应用拒绝"的错误，日志里记下原因。
fn check_policy(preverify_ok: bool, ctx: &mut boring::x509::X509StoreContextRef) -> bool {
    use boring::nid::Nid;
    if !preverify_ok {
        return false;
    }
    let Some(cert) = ctx.current_cert() else {
        return true;
    };
    let depth = ctx.error_depth() as usize;
    let anchor = ctx.chain().is_some_and(|chain| depth + 1 == chain.len());
    let mut reason = None;
    if let Ok(key) = cert.public_key()
        && key.id() == boring::pkey::Id::RSA
        && !(2048..=8192).contains(&key.bits())
    {
        reason = Some(format!("RSA 公钥 {} 位，要 2048 到 8192 位", key.bits()));
    }
    let nid = cert.signature_algorithm().object().nid();
    let sha1 = [
        Nid::SHA1WITHRSAENCRYPTION,
        Nid::SHA1WITHRSA,
        Nid::ECDSA_WITH_SHA1,
        Nid::DSAWITHSHA1,
        Nid::DSAWITHSHA1_2,
    ];
    if !anchor && sha1.contains(&nid) {
        reason = Some("证书是用 SHA-1 签的".into());
    }
    match reason {
        None => true,
        Some(reason) => {
            tracing::debug!("证书链第 {depth} 张不符合要求: {reason}");
            ctx.set_error(Err(boring::x509::X509VerifyError::APPLICATION_VERIFICATION));
            false
        }
    }
}

/// 给一条连接建 `SSL`：SNI、证书名字校验。
fn new_ssl(
    ctx: &SslContext,
    name: &Name,
    verify_name: bool,
    fingerprint: Fingerprint,
    builtin: bool,
) -> Result<Ssl, boring::error::ErrorStack> {
    let mut ssl = Ssl::new(ctx)?;
    if fingerprint == Fingerprint::Chrome {
        chrome::ssl(&mut ssl, builtin)?;
    }
    if let Name::Domain(domain) = name {
        ssl.set_hostname(domain)?;
    }
    if verify_name {
        let param = ssl.param_mut();
        // 通配符只能是整个最左边的标签（*.example.com），不认 a*.example.com；
        // 只看 SAN，证书没有 SAN 时也不退回去比 CN（BoringSSL 默认会退回，rustls 不会）
        param.set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        match name {
            Name::Domain(domain) => param.set_host(domain)?,
            Name::Ip(ip) => param.set_ip(*ip)?,
        }
    }
    Ok(ssl)
}

async fn handshake<S>(ssl: Ssl, stream: S) -> io::Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio_boring::SslStreamBuilder::new(ssl, Coalesce::new(stream))
        .connect()
        .await
        .map(TlsStream)
        .map_err(|e| handshake_error(&e))
}

/// 握手失败的错误。证书校验失败时把原因带上（过期、不受信任、名字不对）。
fn handshake_error<S>(e: &tokio_boring::HandshakeError<S>) -> io::Error {
    let verify = e.ssl().map(verify_reason).unwrap_or_default();
    // 底层的 I/O 错误（对方 reset、超时）保留原来的类别，协议、证书错误是 InvalidData
    let kind = e
        .as_io_error()
        .map_or(io::ErrorKind::InvalidData, io::Error::kind);
    io::Error::new(kind, format!("TLS 握手失败: {e}{verify}"))
}

/// 检查 ECHConfigList 的外形：2 字节总长度 + 若干个 ECHConfig（每个 2 字节版本 + 2 字节长度 + 内容）。
/// 内容（HPKE 参数是否支持）由 BoringSSL 在握手时检查。
pub fn check_ech_config_list(list: &[u8]) -> anyhow::Result<()> {
    let Some((len, rest)) = list.split_first_chunk::<2>() else {
        bail!("ECHConfigList 太短");
    };
    if usize::from(u16::from_be_bytes(*len)) != rest.len() || rest.is_empty() {
        bail!("ECHConfigList 的长度不对");
    }
    let mut rest = rest;
    while !rest.is_empty() {
        let Some((head, body)) = rest.split_first_chunk::<4>() else {
            bail!("ECHConfig 不完整");
        };
        let len = usize::from(u16::from_be_bytes([head[2], head[3]]));
        if body.len() < len {
            bail!("ECHConfig 不完整");
        }
        rest = &body[len..];
    }
    Ok(())
}

/// 内置的 Mozilla 根证书，解析一次，所有设置共用（`X509Store` 的 clone 只加引用计数）。
fn builtin_roots() -> X509Store {
    static ROOTS: OnceLock<X509Store> = OnceLock::new();
    // 编进程序的数据，解析失败是构建出了问题（测试 constrained_roots_match 会先发现）
    ROOTS
        .get_or_init(|| {
            let mut store = X509StoreBuilder::new().expect("建证书库");
            for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                if constrained(der) {
                    continue;
                }
                let cert = X509::from_der(der).expect("内置根证书解析失败");
                store.add_cert(cert).expect("内置根证书");
            }
            store.build()
        })
        .clone()
}

/// Mozilla 只允许用在某些域名下的根（`name_constraints`）。BoringSSL 执行不了这种附加的约束，
/// 放进来就等于让它给任何域名签证书，所以不要（docs/design/tls.md 1.1）。代价是只链到它的站点连不上。
/// 按证书 DER 的 SHA-256 认；测试 `constrained_roots_match` 和 webpki-roots 对账，升级根证书时会提醒。
const CONSTRAINED_SHA256: &[&str] = &[
    // TUBITAK Kamu SM SSL Kok Sertifikasi - Surum 1（只能用于 .tr）
    "46edc3689046d53a453fb3104ab80dcaec658b2660ea1629dd7e867990648716",
];

fn constrained(der: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(der);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    CONSTRAINED_SHA256.contains(&hex.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 底层：记下每次写了什么；`open` 为 false 时写不动（Pending）。
    #[derive(Default)]
    struct Recorder {
        writes: Vec<Vec<u8>>,
        open: bool,
    }

    impl AsyncRead for Recorder {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for Recorder {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            if !this.open {
                return Poll::Pending;
            }
            this.writes.push(data.to_vec());
            Poll::Ready(Ok(data.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 底层每次只收一部分、之后马上又写不动（短写）：缓冲长度只跟着待发的字节走，不随累计流量变长。
    #[test]
    fn coalesce_bounded_under_short_writes() {
        struct Short {
            turn: bool,
        }
        impl AsyncWrite for Short {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.turn = !self.turn;
                if self.turn {
                    Poll::Ready(Ok(data.len().min(512)))
                } else {
                    Poll::Pending
                }
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let mut c = Coalesce::new(Short { turn: false });
        let mut peak = 0;
        for _ in 0..1000 {
            let _ = Pin::new(&mut c).poll_write(&mut cx, &[1; 1024]);
            let _ = c.poll_drain(&mut cx);
            peak = peak.max(c.buf.len());
        }
        assert!(peak <= COALESCE_LIMIT + 1024, "缓冲长到了 {peak}");
    }

    /// 写端出错后，只读的调用方在读不到东西时拿到这个错误，而不是一直等。
    #[test]
    fn coalesce_reports_write_error() {
        struct Broken;
        impl AsyncWrite for Broken {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let mut c = Coalesce::new(Broken);
        assert!(matches!(
            Pin::new(&mut c).poll_write(&mut cx, b"req"),
            Poll::Ready(Ok(3))
        ));
        assert!(matches!(c.poll_drain(&mut cx), Poll::Ready(Err(_))));
        assert_eq!(c.error().map(|e| e.kind()), Some(io::ErrorKind::BrokenPipe));
        assert!(matches!(
            Pin::new(&mut c).poll_write(&mut cx, b"x"),
            Poll::Ready(Err(_))
        ));
    }

    /// 一次 SSL_write 的几次写（BoringSSL 一条记录一次）攒在一起，drain 时一次写给底层；
    /// 底层写不动、又攒满了时 Pending。
    #[test]
    fn coalesce_merges_writes() {
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let mut c = Coalesce::new(Recorder {
            open: true,
            ..Default::default()
        });
        c.expect_batch(5);
        for part in [&b"ab"[..], b"cd", b"e"] {
            assert!(matches!(
                Pin::new(&mut c).poll_write(&mut cx, part),
                Poll::Ready(Ok(_))
            ));
        }
        assert!(c.inner.writes.is_empty(), "还没 drain 就不写底层");
        assert!(c.poll_drain(&mut cx).is_ready());
        assert_eq!(c.inner.writes, vec![b"abcde".to_vec()]);

        c.inner.open = false;
        let big = vec![7u8; COALESCE_LIMIT];
        assert!(matches!(
            Pin::new(&mut c).poll_write(&mut cx, &big),
            Poll::Ready(Ok(_))
        ));
        assert!(
            Pin::new(&mut c).poll_write(&mut cx, b"x").is_pending(),
            "攒满了、发不出去"
        );
        assert!(Pin::new(&mut c).poll_flush(&mut cx).is_pending());
        c.inner.open = true;
        assert!(matches!(
            Pin::new(&mut c).poll_write(&mut cx, b"x"),
            Poll::Ready(Ok(1))
        ));
        assert!(Pin::new(&mut c).poll_flush(&mut cx).is_ready());
        let total: usize = c.inner.writes.iter().map(Vec::len).sum();
        assert_eq!(total, 5 + COALESCE_LIMIT + 1);
        assert!(
            c.buf.capacity() <= KEEP_COALESCE_CAPACITY,
            "大的缓冲发完就还掉"
        );
    }

    /// 一批记录（TLS 1.3 的四条满记录）在追加第一条时就一次分配够：之后追加不再扩、不搬家。
    #[test]
    fn coalesce_allocates_batch_once() {
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let mut c = Coalesce::new(Recorder::default());
        c.expect_batch(4 * RECORD_PLAINTEXT);
        let record = vec![1u8; RECORD_PLAINTEXT + 22];
        let mut seen = Vec::new();
        for _ in 0..4 {
            assert!(matches!(
                Pin::new(&mut c).poll_write(&mut cx, &record),
                Poll::Ready(Ok(_))
            ));
            seen.push((c.buf.capacity(), c.buf.as_ptr()));
        }
        assert!(seen.iter().all(|&x| x == seen[0]), "追加时扩了缓冲");
        assert_eq!(seen[0].0, COALESCE_LIMIT);
    }

    /// socket 只收了一部分：没发的原地留着，后面放得下就接着追加；放不下就等它发完（Pending），不往前挪。
    /// 底层收到的字节按顺序、不丢不重。
    #[test]
    fn coalesce_waits_instead_of_moving() {
        /// 每次 `budget` 允许多少就收多少，没有了就写不动。
        #[derive(Default)]
        struct Budgeted {
            budget: usize,
            got: Vec<u8>,
        }
        impl AsyncWrite for Budgeted {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                data: &[u8],
            ) -> Poll<io::Result<usize>> {
                let n = data.len().min(self.budget);
                if n == 0 {
                    return Poll::Pending;
                }
                self.budget -= n;
                self.got.extend_from_slice(&data[..n]);
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        let mut cx = TaskContext::from_waker(std::task::Waker::noop());
        let mut c = Coalesce::new(Budgeted::default());
        let mut sent = Vec::new();
        // 接受了就记下，返回接受了没有
        let mut write = |c: &mut Coalesce<Budgeted>, byte: u8, len: usize| {
            let data = vec![byte; len];
            let mut cx = TaskContext::from_waker(std::task::Waker::noop());
            let accepted = matches!(
                Pin::new(&mut *c).poll_write(&mut cx, &data),
                Poll::Ready(Ok(n)) if n == len
            );
            if accepted {
                sent.extend(data);
            }
            accepted
        };
        // 没发的第一个字节在哪、还有多少
        let pending =
            |c: &Coalesce<Budgeted>| (c.buf.as_ptr() as usize + c.pos, c.buf.len() - c.pos);
        c.expect_batch(4 * RECORD_PLAINTEXT);
        assert!(write(&mut c, 1, 3000));
        c.inner.budget = 1000;
        assert!(c.poll_drain(&mut cx).is_pending());
        let (at, _) = pending(&c);
        assert!(write(&mut c, 2, 3000));
        assert_eq!(pending(&c), (at, 5000), "放得下就接着追加，没发的不动");
        // 待发的没超过上限，可后面放不下了：等没发的发完，不前移
        assert!(!write(&mut c, 3, COALESCE_LIMIT - 5000));
        assert_eq!(pending(&c), (at, 5000));
        c.inner.budget = usize::MAX;
        assert!(write(&mut c, 3, COALESCE_LIMIT - 5000));
        assert_eq!(c.pos, 0, "发完了，新的一批从头放");
        assert!(c.poll_drain(&mut cx).is_ready());
        assert!(c.inner.got == sent, "发出去的字节乱了");
    }

    /// 像写满的 socket：每次"可写"时 `budget` 加一点，写到用完就 Pending。数一数写出去多少。
    struct Throttle<S> {
        inner: S,
        budget: usize,
        sent: usize,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Throttle<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Throttle<S> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = data.len().min(self.budget);
            if n == 0 {
                return Poll::Pending;
            }
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &data[..n]))?;
            self.budget -= n;
            self.sent += n;
            Poll::Ready(Ok(n))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// socket 写满时的上传，照转发的用法驱动真的 TLS 连接：每次可写时 socket 只收 `step` 字节，转发一次写一块
    /// （桌面 64 KiB、移动端 16 KiB），写到 Pending 为止。每次写（包括只会 Pending 的重试）都不前移、不搬动还没
    /// 发出去的数据；合并缓冲不超过上限；对方收到的字节不丢不重。
    #[tokio::test]
    async fn coalesce_congested_upload_moves_nothing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const TOTAL: usize = 2 << 20;
        let data: Vec<u8> = (0..TOTAL).map(|i| (i * 7 + i / 251) as u8).collect();
        for chunk in [64 * 1024, 16 * 1024] {
            for step in [1460, 4096, 16 * 1024, 64 * 1024] {
                let (ca, server) = issue(&["a.test"], "a.test");
                let (client, srv) = tokio::io::duplex(TOTAL + (1 << 20));
                let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
                let reader = tokio::spawn(async move {
                    let mut s = acceptor.accept(srv).await.unwrap();
                    let mut got = Vec::new();
                    s.read_to_end(&mut got).await.unwrap();
                    got
                });
                let connector = Connector::new(
                    Trust::Pem(ca),
                    "a.test",
                    &[],
                    Require::Any,
                    Fingerprint::Default,
                )
                .unwrap();
                let throttle = Throttle {
                    inner: client,
                    budget: usize::MAX,
                    sent: 0,
                };
                let mut tls = connector.connect(throttle).await.unwrap();
                tls.0.get_mut().inner.budget = 0;
                // 没发的第一个字节在哪、还有多少，底层一共收了多少
                let pending = |tls: &TlsStream<Throttle<tokio::io::DuplexStream>>| {
                    let c = tls.0.get_ref();
                    (
                        c.buf.as_ptr() as usize + c.pos,
                        c.buf.len() - c.pos,
                        c.inner.sent,
                    )
                };
                let mut cx = TaskContext::from_waker(std::task::Waker::noop());
                let (mut off, mut moved, mut peak) = (0, 0, 0);
                while off < TOTAL {
                    // 回到调度器：复原协作式预算（duplex 用光预算就 Pending），也让对方读走
                    tokio::task::yield_now().await;
                    tls.0.get_mut().inner.budget += step;
                    while off < TOTAL {
                        let (at, left, sent) = pending(&tls);
                        let end = (off + chunk).min(TOTAL);
                        let wrote = Pin::new(&mut tls).poll_write(&mut cx, &data[off..end]);
                        // 这次写之前没发的，发出去 `out` 字节后剩下的应该原地不动
                        let (now, _, sent_now) = pending(&tls);
                        let out = sent_now - sent;
                        if left > out && now != at + out {
                            moved += left - out;
                        }
                        peak = peak.max(tls.0.get_ref().buf.capacity());
                        match wrote {
                            Poll::Ready(Ok(n)) => off += n,
                            Poll::Ready(Err(e)) => panic!("{e}"),
                            Poll::Pending => break,
                        }
                    }
                }
                assert_eq!(
                    moved, 0,
                    "块 {chunk}、每次 {step}：没发的被挪了 {moved} 字节"
                );
                assert!(
                    peak <= COALESCE_LIMIT,
                    "块 {chunk}、每次 {step}：缓冲长到了 {peak}"
                );
                tls.0.get_mut().inner.budget = usize::MAX;
                tls.shutdown().await.unwrap();
                assert!(reader.await.unwrap() == data, "对方收到的字节乱了");
            }
        }
    }

    /// 排除的根正好是 webpki-roots 里带 name_constraints 的那些。
    #[test]
    fn constrained_roots_match() {
        let constrained_subjects: Vec<&[u8]> = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .filter(|a| a.name_constraints.is_some())
            .map(|a| a.subject.as_ref())
            .collect();
        let mut excluded = 0;
        for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            let cert = X509::from_der(der).unwrap();
            // webpki 的 subject 是 Name 的内容（不含外层 SEQUENCE 的标签和长度）
            let name = cert.subject_name().to_der().unwrap();
            let is_constrained = constrained_subjects.contains(&strip_sequence(&name));
            assert_eq!(
                constrained(der),
                is_constrained,
                "{:?}",
                cert.subject_name()
            );
            excluded += usize::from(is_constrained);
        }
        assert_eq!(excluded, constrained_subjects.len());
        assert_eq!(excluded, CONSTRAINED_SHA256.len(), "列表里有对不上的项");
        // 两个库的根是同一份：按（subject，公钥）整个集合比
        let anchors: std::collections::BTreeSet<(Vec<u8>, Vec<u8>)> =
            webpki_roots::TLS_SERVER_ROOTS
                .iter()
                .map(|a| (a.subject.to_vec(), a.subject_public_key_info.to_vec()))
                .collect();
        let certs: std::collections::BTreeSet<(Vec<u8>, Vec<u8>)> =
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .map(|der| {
                    let cert = X509::from_der(der).unwrap();
                    let subject = cert.subject_name().to_der().unwrap();
                    let spki = cert.public_key().unwrap().public_key_to_der().unwrap();
                    (
                        strip_sequence(&subject).to_vec(),
                        strip_sequence(&spki).to_vec(),
                    )
                })
                .collect();
        assert_eq!(
            anchors, certs,
            "webpki-roots 和 webpki-root-certs 的根对不上"
        );
        let _ = builtin_roots();
    }

    fn strip_sequence(der: &[u8]) -> &[u8] {
        assert_eq!(der[0], 0x30);
        match der[1] {
            n if n < 0x80 => &der[2..],
            0x81 => &der[3..],
            0x82 => &der[4..],
            _ => panic!("太长"),
        }
    }

    /// 一个 CA 和它签的服务器证书。`sans` 里能解析成 IP 的是 IP SAN，`cn` 是主体的 CN。
    fn issue(sans: &[&str], cn: &str) -> (String, rustls::ServerConfig) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut leaf =
            rcgen::CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        leaf.distinguished_name.push(rcgen::DnType::CommonName, cn);
        let leaf = leaf.signed_by(&key, &ca).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        (ca.pem(), config)
    }

    /// 用 `name` 连一个拿着 `server` 证书的服务端，看能不能握手成功。
    async fn handshake_ok(ca: &str, server: rustls::ServerConfig, name: &str) -> bool {
        let (client, srv) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
        tokio::spawn(async move {
            let _ = acceptor.accept(srv).await;
        });
        let connector = Connector::new(
            Trust::Pem(ca.into()),
            name,
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .unwrap();
        connector.connect(client).await.is_ok()
    }

    /// 只认 SAN：只有 CN、SAN 不对、把 IP 写进了 DNS SAN 都不行。
    #[tokio::test]
    async fn san_only() {
        let (ca, server) = issue(&["a.test"], "a.test");
        assert!(handshake_ok(&ca, server, "a.test").await);
        let (ca, server) = issue(&["*.a.test"], "x");
        assert!(handshake_ok(&ca, server, "b.a.test").await);
        let (ca, server) = issue(&["127.0.0.1"], "x");
        assert!(handshake_ok(&ca, server, "127.0.0.1").await, "IP SAN");

        // 证书没有 SAN，只有 CN：不退回去比 CN
        let (ca, server) = issue(&[], "a.test");
        assert!(!handshake_ok(&ca, server, "a.test").await, "只有 CN");
        let (ca, server) = issue(&["b.test"], "a.test");
        assert!(
            !handshake_ok(&ca, server, "a.test").await,
            "SAN 不对，CN 对"
        );
        let (ca, server) = issue(&["*.a.test"], "x");
        assert!(
            !handshake_ok(&ca, server, "a.test").await,
            "通配符不匹配裸域名"
        );
        // IP 只写在 CN 里，不算
        let (ca, server) = issue(&["a.test"], "127.0.0.1");
        assert!(
            !handshake_ok(&ca, server, "127.0.0.1").await,
            "IP 只在 CN 里"
        );
        // 别的 CA 签的
        let (_, server) = issue(&["a.test"], "a.test");
        let (other_ca, _) = issue(&["a.test"], "a.test");
        assert!(!handshake_ok(&other_ca, server, "a.test").await, "CA 不对");
    }

    /// 自签的服务器证书：（证书 DER、公钥 SPKI DER、服务端设置）。
    fn self_signed(name: &str) -> (Vec<u8>, Vec<u8>, rustls::ServerConfig) {
        use rcgen::PublicKeyData;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        (cert.der().to_vec(), key.subject_public_key_info(), config)
    }

    async fn connect_pinned(
        pins: Pins,
        server: rustls::ServerConfig,
        name: &str,
    ) -> io::Result<()> {
        let (client, srv) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
        tokio::spawn(async move {
            let _ = acceptor.accept(srv).await;
        });
        let connector = Connector::new(
            Trust::Pins(pins),
            name,
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .unwrap();
        connector.connect(client).await.map(drop)
    }

    fn sha256(der: &[u8]) -> [u8; 32] {
        boring::hash::hash(boring::hash::MessageDigest::sha256(), der)
            .unwrap()
            .as_ref()
            .try_into()
            .unwrap()
    }

    /// 只按指纹认（tls.md 6.2）：命中任一个就行，名字不看；对不上时握手失败，错误里有原因。
    #[tokio::test]
    async fn pinned() {
        let (cert, spki, server) = self_signed("a.test");
        let other = [0x11; 32];
        // 名字对不上也认：只看指纹
        connect_pinned(
            Pins::Certificate(vec![other, sha256(&cert)]),
            server.clone(),
            "b.test",
        )
        .await
        .unwrap();
        connect_pinned(
            Pins::PublicKey(vec![sha256(&spki)]),
            server.clone(),
            "127.0.0.1",
        )
        .await
        .unwrap();
        let e = connect_pinned(Pins::Certificate(vec![other]), server.clone(), "a.test")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("certificate-sha256"), "{e}");
        // 整张证书的指纹不能当公钥的用
        let e = connect_pinned(Pins::PublicKey(vec![sha256(&cert)]), server, "a.test")
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("public-key-sha256"), "{e}");
    }

    /// 公钥指纹算的是证书里原样的 SubjectPublicKeyInfo：压缩形式的 EC 点不能被重新编码成非压缩的。
    #[test]
    fn spki_is_taken_verbatim() {
        let cert = X509::from_pem(include_bytes!("testdata/compressed-ec.pem")).unwrap();
        let der = cert.to_der().unwrap();
        // 用 openssl asn1parse 看过：SubjectPublicKeyInfo 在 136，头 2 字节、内容 57 字节（压缩点 33 字节）
        let verbatim = &der[136..136 + 2 + 57];
        assert_eq!(spki_der(&cert).unwrap(), verbatim);
        let reencoded = cert.public_key().unwrap().public_key_to_der().unwrap();
        assert_ne!(reencoded, verbatim, "重新编码会变成非压缩的点");
    }

    #[test]
    fn pin_parse_is_strict() {
        let hex = "ab".repeat(32);
        assert_eq!(Pins::parse(&hex).unwrap(), [0xab; 32]);
        assert_eq!(Pins::parse(&vec!["AB"; 32].join(":")).unwrap(), [0xab; 32]);
        // 分隔符只能在字节之间、只能一个
        for bad in [
            format!(":{hex}"),
            format!("{hex}:"),
            format!("a:b{}", &hex[2..]),
            vec!["ab"; 32].join("::"),
            "+f".repeat(32),
            "ab".repeat(31),
            "ab".repeat(33),
            "zz".repeat(32),
        ] {
            assert!(Pins::parse(&bad).is_err(), "{bad}");
        }
    }

    /// 纯 TLS 关了写方向之后还能读（半关闭，trojan.md 3.1）。
    #[tokio::test]
    async fn read_after_shutdown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ca, server) = issue(&["a.test"], "a.test");
        let (client, srv) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
        tokio::spawn(async move {
            let mut s = acceptor.accept(srv).await.unwrap();
            let mut got = Vec::new();
            s.read_to_end(&mut got).await.unwrap();
            s.write_all(&got).await.unwrap();
            s.shutdown().await.unwrap();
        });
        let connector = Connector::new(
            Trust::Pem(ca),
            "a.test",
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .unwrap();
        let mut s = connector.connect(client).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        s.shutdown().await.unwrap();
        let mut back = Vec::new();
        s.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"ping");
    }

    /// 对方发完数据直接断开、没有 close_notify：先读到数据，再读到 UnexpectedEof（不是正常结束）。
    #[tokio::test]
    async fn eof_without_close_notify() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (ca, server) = issue(&["a.test"], "a.test");
        let (client, srv) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
        tokio::spawn(async move {
            let mut s = acceptor.accept(srv).await.unwrap();
            s.write_all(b"partial").await.unwrap();
            s.flush().await.unwrap();
            // 不 shutdown，直接把底层断掉
            drop(s);
        });
        let connector = Connector::new(
            Trust::Pem(ca),
            "a.test",
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .unwrap();
        let mut s = connector.connect(client).await.unwrap();
        let mut buf = [0u8; 7];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"partial");
        let e = s.read(&mut [0u8; 16]).await.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
    }

    /// 用 boring 自己签证书：可以选签名的哈希（SHA-1）和 CA 层级。
    mod chain {
        use boring::asn1::Asn1Time;
        use boring::bn::BigNum;
        use boring::ec::{EcGroup, EcKey};
        use boring::hash::MessageDigest;
        use boring::nid::Nid;
        use boring::pkey::{PKey, Private};
        use boring::ssl::SslAcceptor;
        use boring::x509::extension::{BasicConstraints, SubjectAlternativeName};
        use boring::x509::{X509, X509NameBuilder};

        use super::*;

        pub fn rsa_key() -> PKey<Private> {
            PKey::from_rsa(boring::rsa::Rsa::generate(2048).unwrap()).unwrap()
        }

        pub fn key() -> PKey<Private> {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
            PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
        }

        /// `issuer` 为 None 时自签。`ca`：是不是 CA。`san`：叶子证书的域名。
        pub fn cert(
            cn: &str,
            key: &PKey<Private>,
            issuer: Option<(&X509, &PKey<Private>)>,
            ca: bool,
            san: Option<&str>,
            digest: MessageDigest,
        ) -> X509 {
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
            let name = name.build();
            let mut b = X509::builder().unwrap();
            b.set_version(2).unwrap();
            b.set_serial_number(
                &BigNum::from_u32(rand_serial())
                    .unwrap()
                    .to_asn1_integer()
                    .unwrap(),
            )
            .unwrap();
            b.set_subject_name(&name).unwrap();
            match issuer {
                Some((issuer, _)) => b.set_issuer_name(issuer.subject_name()).unwrap(),
                None => b.set_issuer_name(&name).unwrap(),
            }
            b.set_pubkey(key).unwrap();
            b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
                .unwrap();
            if ca {
                b.append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
                    .unwrap();
            }
            if let Some(san) = san {
                let ext = SubjectAlternativeName::new()
                    .dns(san)
                    .build(&b.x509v3_context(issuer.map(|i| &**i.0), None))
                    .unwrap();
                b.append_extension(&ext).unwrap();
            }
            let signer = issuer.map_or(key, |i| i.1);
            b.sign(signer, digest).unwrap();
            b.build()
        }

        fn rand_serial() -> u32 {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b).unwrap();
            u32::from_le_bytes(b) >> 1
        }

        /// 服务端发 `leaf` 和 `extra` 这几张中间证书。`sigalgs`：服务端握手签名用什么。
        pub fn server(
            leaf: &X509,
            key: &PKey<Private>,
            extra: &[&X509],
            sigalgs: Option<&str>,
        ) -> SslAcceptor {
            let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            b.set_certificate(leaf).unwrap();
            for c in extra {
                b.add_extra_chain_cert((*c).clone()).unwrap();
            }
            b.set_private_key(key).unwrap();
            if let Some(sigalgs) = sigalgs {
                b.set_max_proto_version(Some(SslVersion::TLS1_2)).unwrap();
                b.set_sigalgs_list(sigalgs).unwrap();
            }
            b.build()
        }

        pub async fn ok(acceptor: SslAcceptor, trust: &[&X509], name: &str) -> bool {
            let (client, srv) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let _ = tokio_boring::accept(&acceptor, srv).await;
            });
            let pem: String = trust
                .iter()
                .map(|c| String::from_utf8(c.to_pem().unwrap()).unwrap())
                .collect();
            let connector = Connector::new(
                Trust::Pem(pem),
                name,
                &[],
                Require::Any,
                Fingerprint::Default,
            )
            .unwrap();
            connector.connect(client).await.is_ok()
        }
    }

    /// `certificate` 给的是中间 CA：链到它就够了；同名、不同密钥的另一个 CA 不行。
    #[tokio::test]
    async fn intermediate_as_anchor() {
        use boring::hash::MessageDigest;
        let (root_key, inter_key, leaf_key) = (chain::key(), chain::key(), chain::key());
        let root = chain::cert("root", &root_key, None, true, None, MessageDigest::sha256());
        let inter = chain::cert(
            "inter",
            &inter_key,
            Some((&root, &root_key)),
            true,
            None,
            MessageDigest::sha256(),
        );
        let leaf = chain::cert(
            "leaf",
            &leaf_key,
            Some((&inter, &inter_key)),
            false,
            Some("a.test"),
            MessageDigest::sha256(),
        );
        let server = || chain::server(&leaf, &leaf_key, &[&inter], None);
        assert!(
            chain::ok(server(), &[&inter], "a.test").await,
            "只信任中间 CA"
        );
        assert!(chain::ok(server(), &[&root], "a.test").await, "信任根");
        let fake_key = chain::key();
        let fake = chain::cert(
            "inter",
            &fake_key,
            None,
            true,
            None,
            MessageDigest::sha256(),
        );
        assert!(
            !chain::ok(server(), &[&fake], "a.test").await,
            "同名不同密钥的 CA"
        );
    }

    /// SHA-1 签的证书（非信任锚）不认；根证书自己用 SHA-1 自签没关系。握手签名只给 SHA-1 也不认。
    #[tokio::test]
    async fn sha1_rejected() {
        use boring::hash::MessageDigest;
        let (root_key, leaf_key) = (chain::key(), chain::key());
        let root = chain::cert("root", &root_key, None, true, None, MessageDigest::sha1());
        let good = chain::cert(
            "leaf",
            &leaf_key,
            Some((&root, &root_key)),
            false,
            Some("a.test"),
            MessageDigest::sha256(),
        );
        let bad = chain::cert(
            "leaf",
            &leaf_key,
            Some((&root, &root_key)),
            false,
            Some("a.test"),
            MessageDigest::sha1(),
        );
        assert!(
            chain::ok(
                chain::server(&good, &leaf_key, &[], None),
                &[&root],
                "a.test"
            )
            .await
        );
        assert!(
            !chain::ok(
                chain::server(&bad, &leaf_key, &[], None),
                &[&root],
                "a.test"
            )
            .await,
            "SHA-1 签的叶子"
        );
        // 握手签名：BoringSSL 默认接受 RSA+SHA1（不接受 ECDSA+SHA1），所以用 RSA 的证书测
        let rsa_key = chain::rsa_key();
        let rsa_leaf = chain::cert(
            "leaf",
            &rsa_key,
            Some((&root, &root_key)),
            false,
            Some("a.test"),
            MessageDigest::sha256(),
        );
        assert!(
            chain::ok(
                chain::server(&rsa_leaf, &rsa_key, &[], Some("RSA+SHA256")),
                &[&root],
                "a.test"
            )
            .await,
            "RSA+SHA256 可以"
        );
        assert!(
            !chain::ok(
                chain::server(&rsa_leaf, &rsa_key, &[], Some("RSA+SHA1")),
                &[&root],
                "a.test"
            )
            .await,
            "TLS 1.2 握手签名只有 SHA-1"
        );
    }

    /// 1024 位 RSA 的叶子证书不认（2048 位的可以），哪怕 CA 是可信的。
    #[tokio::test]
    async fn weak_rsa_rejected() {
        use boring::hash::MessageDigest;
        let root_key = chain::key();
        let root = chain::cert("root", &root_key, None, true, None, MessageDigest::sha256());
        for (bits, ok) in [(1024, false), (2048, true)] {
            let key =
                boring::pkey::PKey::from_rsa(boring::rsa::Rsa::generate(bits).unwrap()).unwrap();
            let leaf = chain::cert(
                "leaf",
                &key,
                Some((&root, &root_key)),
                false,
                Some("a.test"),
                MessageDigest::sha256(),
            );
            assert_eq!(
                chain::ok(chain::server(&leaf, &key, &[], None), &[&root], "a.test").await,
                ok,
                "{bits} 位"
            );
        }
    }

    /// `certificate` 里放别人签的服务器证书（不是 CA、不是自签）：加载时报错。自签的可以。
    #[test]
    fn certificate_must_be_ca_or_self_signed() {
        use boring::hash::MessageDigest;
        let pem = |c: &X509| String::from_utf8(c.to_pem().unwrap()).unwrap();
        let (root_key, leaf_key) = (chain::key(), chain::key());
        let root = chain::cert("root", &root_key, None, true, None, MessageDigest::sha256());
        let leaf = chain::cert(
            "leaf",
            &leaf_key,
            Some((&root, &root_key)),
            false,
            Some("a.test"),
            MessageDigest::sha256(),
        );
        let own = chain::cert(
            "own",
            &leaf_key,
            None,
            false,
            Some("a.test"),
            MessageDigest::sha256(),
        );
        assert!(
            Connector::new(
                Trust::Pem(pem(&root)),
                "a.test",
                &[],
                Require::Any,
                Fingerprint::Default
            )
            .is_ok()
        );
        assert!(
            Connector::new(
                Trust::Pem(pem(&own)),
                "a.test",
                &[],
                Require::Any,
                Fingerprint::Default
            )
            .is_ok(),
            "自签的叶子"
        );
        let e = Connector::new(
            Trust::Pem(pem(&leaf)),
            "a.test",
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .err()
        .unwrap();
        assert!(format!("{e:#}").contains("CA"), "{e:#}");
    }

    /// 自签的叶子证书（自签节点的常见写法）放进 certificate 就能连，但只认这一张：
    /// 名字不对不行；用它的密钥签出来的另一张叶子不行（它不是 CA）。
    #[tokio::test]
    async fn self_signed_leaf() {
        use boring::hash::MessageDigest;
        let key = chain::key();
        let own = chain::cert(
            "own",
            &key,
            None,
            false,
            Some("a.test"),
            MessageDigest::sha256(),
        );
        assert!(chain::ok(chain::server(&own, &key, &[], None), &[&own], "a.test").await);
        assert!(
            !chain::ok(chain::server(&own, &key, &[], None), &[&own], "b.test").await,
            "名字不对"
        );
        // 带 keyUsage=digitalSignature（没有 keyCertSign）的自签叶子：BoringSSL 认不出它是自签的，照样要能连
        let ku_key = chain::key();
        let ku = {
            let mut name = boring::x509::X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(boring::nid::Nid::COMMONNAME, "ku")
                .unwrap();
            let name = name.build();
            let mut b = X509::builder().unwrap();
            b.set_version(2).unwrap();
            let serial = boring::bn::BigNum::from_u32(7).unwrap();
            b.set_serial_number(&serial.to_asn1_integer().unwrap())
                .unwrap();
            b.set_subject_name(&name).unwrap();
            b.set_issuer_name(&name).unwrap();
            b.set_pubkey(&ku_key).unwrap();
            b.set_not_before(&boring::asn1::Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&boring::asn1::Asn1Time::days_from_now(2).unwrap())
                .unwrap();
            let ext = boring::x509::extension::KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap();
            b.append_extension(&ext).unwrap();
            let san = boring::x509::extension::SubjectAlternativeName::new()
                .dns("a.test")
                .build(&b.x509v3_context(None, None))
                .unwrap();
            b.append_extension(&san).unwrap();
            b.sign(&ku_key, boring::hash::MessageDigest::sha256())
                .unwrap();
            b.build()
        };
        assert!(
            chain::ok(chain::server(&ku, &ku_key, &[], None), &[&ku], "a.test").await,
            "带 keyUsage 的自签叶子"
        );
        let other_key = chain::key();
        let signed = chain::cert(
            "other",
            &other_key,
            Some((&own, &key)),
            false,
            Some("a.test"),
            MessageDigest::sha256(),
        );
        assert!(
            !chain::ok(
                chain::server(&signed, &other_key, &[&own], None),
                &[&own],
                "a.test"
            )
            .await,
            "自签叶子签出来的证书"
        );
    }

    /// Ed25519 的服务器证书能用（BoringSSL 默认的握手签名列表里没有它）。
    #[tokio::test]
    async fn ed25519_certificate() {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "leaf");
        let leaf = leaf.signed_by(&key, &ca).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        assert!(handshake_ok(&ca.pem(), server, "a.test").await);
    }

    #[test]
    fn names() {
        assert!(matches!(Name::parse("1.2.3.4").unwrap(), Name::Ip(_)));
        assert!(matches!(Name::parse("::1").unwrap(), Name::Ip(_)));
        assert!(
            matches!(Name::parse("A.Example.com").unwrap(), Name::Domain(d) if d == "a.example.com")
        );
        // 末尾的点可以写（第一版能用），SNI 里去掉
        assert!(
            matches!(Name::parse("proxy.example.").unwrap(), Name::Domain(d) if d == "proxy.example")
        );
        let long = "a".repeat(64);
        for bad in ["", "a..b", "a b", "[::1]", "-edge.example", long.as_str()] {
            assert!(Name::parse(bad).is_err(), "{bad}");
        }
    }
}

/// 测试用：一个合法的 ECHConfigList（新生成的 X25519 密钥）。
#[cfg(test)]
pub fn test_ech_config_list(public_name: &str) -> Vec<u8> {
    let key = ech_tests::ech_key(1, public_name);
    ech_tests::list(&[&key.config])
}

/// ECH（tls.md 第 3 节）：服务端用 BoringSSL 带 ECH 密钥，客户端写出的字节都记下来，
/// 检查内层的名字从没以明文出现在线上。
#[cfg(test)]
pub(crate) mod ech_tests {
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use boring::pkey::PKey;
    use boring::ssl::{SslAcceptor, SslEchKeys};
    use tokio::io::{DuplexStream, ReadBuf};

    use super::*;

    const INNER: &str = "inner.test";
    const PUBLIC: &str = "public.test";

    /// 一个 ECH 密钥：单个 ECHConfig 和 HPKE 私钥。
    pub struct EchKey {
        pub config: Vec<u8>,
        private: Vec<u8>,
    }

    pub fn ech_key(id: u8, public_name: &str) -> EchKey {
        use boring_sys as ffi;
        let name = std::ffi::CString::new(public_name).unwrap();
        // SAFETY: 都是 BoringSSL 的公开接口，按文档用；分配的内存都释放了
        unsafe {
            let key = ffi::EVP_HPKE_KEY_new();
            assert_eq!(
                ffi::EVP_HPKE_KEY_generate(key, ffi::EVP_hpke_x25519_hkdf_sha256()),
                1
            );
            let mut out = std::ptr::null_mut();
            let mut len = 0;
            assert_eq!(
                ffi::SSL_marshal_ech_config(&mut out, &mut len, id, key, name.as_ptr(), 32),
                1
            );
            let config = std::slice::from_raw_parts(out, len).to_vec();
            ffi::OPENSSL_free(out.cast());
            let mut private = vec![0u8; 64];
            let mut plen = 0;
            assert_eq!(
                ffi::EVP_HPKE_KEY_private_key(key, private.as_mut_ptr(), &mut plen, private.len()),
                1
            );
            private.truncate(plen);
            ffi::EVP_HPKE_KEY_free(key);
            EchKey { config, private }
        }
    }

    /// ECHConfigList：2 字节总长度 + 这些 ECHConfig。
    pub fn list(configs: &[&[u8]]) -> Vec<u8> {
        let body: Vec<u8> = configs.concat();
        let mut out = (body.len() as u16).to_be_bytes().to_vec();
        out.extend(body);
        out
    }

    /// 服务端：证书签给 `sans`，带这些 ECH 密钥（bool：是不是发给客户端的 retry config）。
    fn server(sans: &[&str], keys: &[(&EchKey, bool)]) -> (String, SslAcceptor) {
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut leaf =
            rcgen::CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "leaf");
        let leaf = leaf.signed_by(&key, &ca).unwrap();

        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        builder
            .set_certificate(&X509::from_pem(leaf.pem().as_bytes()).unwrap())
            .unwrap();
        builder
            .set_private_key(&PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap())
            .unwrap();
        if !keys.is_empty() {
            let mut ech = SslEchKeys::builder().unwrap();
            for (k, retry) in keys {
                let hpke = boring::hpke::HpkeKey::dhkem_p256_sha256(&k.private).unwrap();
                ech.add_key(*retry, &k.config, hpke).unwrap();
            }
            builder.set_ech_keys(&ech.build()).unwrap();
        }
        (ca.pem(), builder.build())
    }

    /// 记下写出去的所有字节。
    struct Tee {
        inner: DuplexStream,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncRead for Tee {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Tee {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let n = std::task::ready!(Pin::new(&mut self.inner).poll_write(cx, buf))?;
            self.written.lock().unwrap().extend_from_slice(&buf[..n]);
            Poll::Ready(Ok(n))
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    impl std::fmt::Debug for Tee {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Tee")
        }
    }

    /// 握一次手。返回客户端的结果、写出的字节、服务端看到的（接受了 ECH 吗，SNI）。
    async fn attempt(
        ca: &str,
        acceptor: &SslAcceptor,
        configs: &[u8],
    ) -> (
        Result<TlsStream<Tee>, EchError>,
        Vec<u8>,
        Option<(bool, Option<String>)>,
    ) {
        let (client, srv) = tokio::io::duplex(64 * 1024);
        let acceptor = acceptor.clone();
        let server = tokio::spawn(async move {
            let s = tokio_boring::accept(&acceptor, srv).await.ok()?;
            let ssl = s.ssl();
            let seen = (
                ssl.ech_accepted(),
                ssl.servername(boring::ssl::NameType::HOST_NAME)
                    .map(String::from),
            );
            // 保持连接，直到客户端看完结果
            let _keep = s;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            Some(seen)
        });
        let written = Arc::new(Mutex::new(Vec::new()));
        let tee = Tee {
            inner: client,
            written: written.clone(),
        };
        let connector = Connector::new(
            Trust::Pem(ca.into()),
            INNER,
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .unwrap();
        let result = connector.connect_ech(tee, configs).await;
        let seen = server.await.unwrap();
        let written = written.lock().unwrap().clone();
        (result, written, seen)
    }

    fn leaked(written: &[u8]) -> bool {
        written.windows(INNER.len()).any(|w| w == INNER.as_bytes())
    }

    /// 第一个 ClientHello 里 server_name 扩展的名字（外层 SNI）。
    fn outer_sni(written: &[u8]) -> Option<String> {
        let hello = written.get(5..)?;
        let mut p = 4 + 2 + 32;
        p += 1 + usize::from(*hello.get(p)?);
        p += 2 + usize::from(u16::from_be_bytes([*hello.get(p)?, *hello.get(p + 1)?]));
        p += 1 + usize::from(*hello.get(p)?);
        let end = p + 2 + usize::from(u16::from_be_bytes([*hello.get(p)?, *hello.get(p + 1)?]));
        p += 2;
        while p + 4 <= end {
            let t = u16::from_be_bytes([hello[p], hello[p + 1]]);
            let l = usize::from(u16::from_be_bytes([hello[p + 2], hello[p + 3]]));
            let v = hello.get(p + 4..p + 4 + l)?;
            if t == 0 {
                // list 长度(2) 类型(1) 名字长度(2) 名字
                let n = usize::from(u16::from_be_bytes([v[3], v[4]]));
                return String::from_utf8(v[5..5 + n].to_vec()).ok();
            }
            p += 4 + l;
        }
        None
    }

    #[tokio::test]
    async fn accepted() {
        let key = ech_key(1, PUBLIC);
        // 证书只签内层的名字：接受了 ECH 就按内层验
        let (ca, acceptor) = server(&[INNER], &[(&key, true)]);
        let (result, written, seen) = attempt(&ca, &acceptor, &list(&[&key.config])).await;
        let stream = result.unwrap();
        assert!(stream.ssl().ech_accepted());
        assert_eq!(
            seen,
            Some((true, Some(INNER.into()))),
            "服务端解出了内层的名字"
        );
        assert!(!leaked(&written), "内层的名字不能以明文出现在线上");
        assert_eq!(
            outer_sni(&written).as_deref(),
            Some(PUBLIC),
            "外层 SNI 是 public_name"
        );
    }

    /// 接受了 ECH、证书却只签了外层的名字：要按内层验，失败。
    #[tokio::test]
    async fn accepted_with_outer_cert_fails() {
        let key = ech_key(1, PUBLIC);
        let (ca, acceptor) = server(&[PUBLIC], &[(&key, true)]);
        let (result, written, _) = attempt(&ca, &acceptor, &list(&[&key.config])).await;
        assert!(
            matches!(result, Err(EchError::Fatal(_))),
            "{:?}",
            result.map(|_| ())
        );
        assert!(!leaked(&written));
    }

    /// 不校验证书的设置不能用 ECH：一个字节都不发。
    #[tokio::test]
    async fn insecure_refuses_ech() {
        let key = ech_key(1, PUBLIC);
        let (client, _srv) = tokio::io::duplex(4096);
        let written = Arc::new(Mutex::new(Vec::new()));
        let tee = Tee {
            inner: client,
            written: written.clone(),
        };
        let connector = Connector::new(
            Trust::Insecure,
            INNER,
            &[],
            Require::Any,
            Fingerprint::Default,
        )
        .unwrap();
        let result = connector.connect_ech(tee, &list(&[&key.config])).await;
        assert!(matches!(result, Err(EchError::Fatal(_))));
        assert!(written.lock().unwrap().is_empty());
    }

    /// 客户端拿着旧密钥：服务器拒绝、给出新配置；用新配置再连一次成功。
    #[tokio::test]
    async fn rejected_then_retry() {
        let old = ech_key(1, PUBLIC);
        let new = ech_key(2, PUBLIC);
        let (ca, acceptor) = server(&[INNER, PUBLIC], &[(&new, true)]);
        let (result, written, _) = attempt(&ca, &acceptor, &list(&[&old.config])).await;
        let Err(EchError::Retry(retry)) = result else {
            panic!("应该是 Retry: {result:?}", result = result.map(|_| ()));
        };
        assert_eq!(retry, list(&[&new.config]));
        assert!(!leaked(&written));
        let (result, written, seen) = attempt(&ca, &acceptor, &retry).await;
        assert!(result.is_ok());
        assert_eq!(seen, Some((true, Some(INNER.into()))));
        assert!(!leaked(&written));
    }

    /// 被拒绝时外层证书（public_name）验证不过：不能信它给的新配置，不重试。
    #[tokio::test]
    async fn rejected_with_bad_outer_cert() {
        let old = ech_key(1, PUBLIC);
        let new = ech_key(2, PUBLIC);
        let (ca, acceptor) = server(&[INNER], &[(&new, true)]);
        let (result, written, _) = attempt(&ca, &acceptor, &list(&[&old.config])).await;
        assert!(
            matches!(result, Err(EchError::Fatal(_))),
            "{:?}",
            result.map(|_| ())
        );
        assert!(!leaked(&written));
    }

    /// 服务器根本不支持 ECH：被当成普通握手，客户端拿不到新配置，失败，不退回普通 TLS。
    #[tokio::test]
    async fn server_without_ech() {
        let key = ech_key(1, PUBLIC);
        let (ca, acceptor) = server(&[INNER, PUBLIC], &[]);
        let (result, written, _) = attempt(&ca, &acceptor, &list(&[&key.config])).await;
        assert!(
            matches!(result, Err(EchError::Fatal(_))),
            "{:?}",
            result.map(|_| ())
        );
        assert!(!leaked(&written));
    }

    /// 配置格式对、但没有一个能用（KEM 不支持）：一个字节都不发，不退回带明文 SNI 的普通握手。
    #[tokio::test]
    async fn unusable_config_sends_nothing() {
        let key = ech_key(1, PUBLIC);
        let mut config = key.config.clone();
        // ECHConfig：version(2) length(2) config_id(1) kem_id(2) ...，把 KEM 改成不认识的
        config[5] = 0x99;
        config[6] = 0x99;
        let (ca, acceptor) = server(&[INNER, PUBLIC], &[(&key, true)]);
        let (result, written, _) = attempt(&ca, &acceptor, &list(&[&config])).await;
        assert!(
            matches!(result, Err(EchError::Fatal(_))),
            "{:?}",
            result.map(|_| ())
        );
        assert!(written.is_empty(), "发出了 {} 字节", written.len());
    }

    #[test]
    fn config_list_shape() {
        let key = ech_key(1, PUBLIC);
        check_ech_config_list(&list(&[&key.config])).unwrap();
        check_ech_config_list(&list(&[&key.config, &key.config])).unwrap();
        assert!(check_ech_config_list(&[]).is_err());
        assert!(check_ech_config_list(&[0, 0]).is_err());
        let mut bad = list(&[&key.config]);
        bad.pop();
        assert!(check_ech_config_list(&bad).is_err());
    }
}

/// `client-fingerprint: chrome`：我们发出的 ClientHello 和 Chrome 158 的抓包逐项对比（tls.md 第 2 节）。
/// 样本 `testdata/chrome158-wss.bin`：Chrome 158.0.8127.88，macOS，打开 `wss://` 时的第一个 TLS 记录
/// （ALPN 只有 http/1.1，和 trojan + ws 一样）。随机数、公钥、GREASE 的具体取值、扩展顺序（Chrome 每次随机）
/// 不比；GREASE 的存在、位置、个数要一样。
#[cfg(test)]
mod fingerprint_tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    const SAMPLE: &[u8] = include_bytes!("testdata/chrome158-wss.bin");

    fn grease(v: u16) -> bool {
        v & 0x0f0f == 0x0a0a && (v >> 8) == (v & 0xff)
    }

    /// 归一化：GREASE 都换成 0x0a0a。
    fn norm(v: u16) -> u16 {
        if grease(v) { 0x0a0a } else { v }
    }

    #[derive(Debug, PartialEq, Eq, Default)]
    struct Hello {
        session_id_len: usize,
        ciphers: Vec<u16>,
        /// 扩展的类型，按出现顺序（GREASE 归一化）。
        order: Vec<u16>,
        groups: Vec<u16>,
        key_shares: Vec<(u16, usize)>,
        sigalgs: Vec<u16>,
        alpn: Vec<u8>,
        versions: Vec<u16>,
        compression: Vec<u8>,
        psk_modes: Vec<u8>,
        ec_point_formats: Vec<u8>,
        status_request: Vec<u8>,
        trust_anchors: Vec<u8>,
        /// ECH（或 ECH GREASE）扩展的长度。
        ech_len: Option<usize>,
    }

    fn u16_list(v: &[u8], skip: usize) -> Vec<u16> {
        v[skip..]
            .chunks(2)
            .map(|c| norm(u16::from_be_bytes([c[0], c[1]])))
            .collect()
    }

    fn parse(record: &[u8]) -> Hello {
        assert_eq!(record[0], 0x16, "TLS 握手记录");
        let h = &record[5..];
        assert_eq!(h[0], 1, "ClientHello");
        let mut p = 4 + 2 + 32;
        let mut out = Hello {
            session_id_len: usize::from(h[p]),
            ..Default::default()
        };
        p += 1 + out.session_id_len;
        let n = usize::from(u16::from_be_bytes([h[p], h[p + 1]]));
        out.ciphers = u16_list(&h[p + 2..p + 2 + n], 0);
        p += 2 + n;
        p += 1 + usize::from(h[p]);
        let end = p + 2 + usize::from(u16::from_be_bytes([h[p], h[p + 1]]));
        p += 2;
        while p < end {
            let t = u16::from_be_bytes([h[p], h[p + 1]]);
            let l = usize::from(u16::from_be_bytes([h[p + 2], h[p + 3]]));
            let v = &h[p + 4..p + 4 + l];
            p += 4 + l;
            out.order.push(norm(t));
            match t {
                10 => out.groups = u16_list(v, 2),
                13 => out.sigalgs = u16_list(v, 2),
                16 => out.alpn = v.to_vec(),
                43 => out.versions = u16_list(v, 1),
                27 => out.compression = v.to_vec(),
                45 => out.psk_modes = v.to_vec(),
                11 => out.ec_point_formats = v.to_vec(),
                5 => out.status_request = v.to_vec(),
                0xca34 => out.trust_anchors = v.to_vec(),
                0xfe0d => out.ech_len = Some(l),
                51 => {
                    let mut q = 2;
                    while q < v.len() {
                        let g = u16::from_be_bytes([v[q], v[q + 1]]);
                        let kl = usize::from(u16::from_be_bytes([v[q + 2], v[q + 3]]));
                        out.key_shares.push((norm(g), kl));
                        q += 4 + kl;
                    }
                }
                _ => {}
            }
        }
        out
    }

    /// 抓我们发出的第一个 TLS 记录（ClientHello）。
    async fn capture() -> Vec<u8> {
        use tokio::io::AsyncReadExt;
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let got = Arc::new(Mutex::new(Vec::new()));
        let record = got.clone();
        let reader = tokio::spawn(async move {
            let mut head = [0u8; 5];
            server.read_exact(&mut head).await.unwrap();
            let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
            let mut body = vec![0u8; len];
            server.read_exact(&mut body).await.unwrap();
            let mut r = record.lock().unwrap();
            r.extend_from_slice(&head);
            r.extend_from_slice(&body);
            // 关掉，客户端的握手失败就结束了
        });
        // wss 的设置：ALPN 只有 http/1.1
        let connector = Connector::new(
            Trust::Builtin,
            "probe.test",
            &[],
            Require::Http1,
            Fingerprint::Chrome,
        )
        .unwrap();
        let _ = connector.connect(client).await;
        reader.await.unwrap();
        std::mem::take(&mut *got.lock().unwrap())
    }

    #[tokio::test]
    async fn chrome_matches_sample() {
        let chrome = parse(SAMPLE);
        let ours = parse(&capture().await);
        // 逐项比：出错时能看出是哪一项
        assert_eq!(
            ours.session_id_len, chrome.session_id_len,
            "legacy session id"
        );
        assert_eq!(ours.ciphers, chrome.ciphers, "密码套件");
        assert_eq!(ours.groups, chrome.groups, "supported_groups");
        assert_eq!(ours.key_shares, chrome.key_shares, "key_share");
        assert_eq!(ours.sigalgs, chrome.sigalgs, "签名算法");
        assert_eq!(ours.alpn, chrome.alpn, "ALPN");
        assert_eq!(ours.versions, chrome.versions, "supported_versions");
        assert_eq!(ours.compression, chrome.compression, "证书压缩");
        assert_eq!(ours.psk_modes, chrome.psk_modes, "psk_key_exchange_modes");
        assert_eq!(
            ours.ec_point_formats, chrome.ec_point_formats,
            "ec_point_formats"
        );
        assert_eq!(ours.status_request, chrome.status_request, "status_request");
        assert_eq!(ours.trust_anchors, chrome.trust_anchors, "trust anchor ids");
        // ECH GREASE 的长度 BoringSSL 每次随机：载荷 32 × (4..=7) 字节 + 16 字节标签，前面 42 字节的头
        let grease_lens = [186, 218, 250, 282].map(Some);
        assert!(
            grease_lens.contains(&chrome.ech_len),
            "{:?}",
            chrome.ech_len
        );
        assert!(grease_lens.contains(&ours.ech_len), "{:?}", ours.ech_len);
        // 扩展：集合一样；GREASE 一头一尾各一个
        let set = |h: &Hello| {
            let mut v = h.order.clone();
            v.sort();
            v
        };
        assert_eq!(
            set(&ours),
            set(&chrome),
            "扩展的集合\n我们: {:?}\nChrome: {:?}",
            ours.order,
            chrome.order
        );
        for h in [&ours, &chrome] {
            assert_eq!(h.order.first(), Some(&0x0a0a));
            assert_eq!(h.order.last(), Some(&0x0a0a));
            assert_eq!(h.order.iter().filter(|t| **t == 0x0a0a).count(), 2);
        }
    }

    /// 扩展的顺序每次随机（Chrome 106 起），GREASE 还在一头一尾。
    #[tokio::test]
    async fn chrome_permutes_extensions() {
        let first = parse(&capture().await).order;
        let mut differs = false;
        for _ in 0..5 {
            let next = parse(&capture().await).order;
            assert_eq!(next.first(), Some(&0x0a0a));
            differs |= next != first;
        }
        assert!(differs, "顺序没变过");
    }

    /// chrome 的设置能和服务器握手；服务器用 brotli 压缩证书时，解压的路径也走到了。
    #[tokio::test]
    async fn chrome_handshake_with_compressed_certificate() {
        use boring::pkey::PKey;
        use boring::ssl::{CertificateCompressionAlgorithm, CertificateCompressor, SslAcceptor};
        use std::sync::atomic::{AtomicUsize, Ordering};

        static COMPRESSED: AtomicUsize = AtomicUsize::new(0);
        struct Compress;
        impl CertificateCompressor for Compress {
            const ALGORITHM: CertificateCompressionAlgorithm =
                CertificateCompressionAlgorithm::BROTLI;
            const CAN_COMPRESS: bool = true;
            const CAN_DECOMPRESS: bool = false;
            fn compress<W: std::io::Write>(
                &self,
                input: &[u8],
                output: &mut W,
            ) -> std::io::Result<()> {
                COMPRESSED.fetch_add(1, Ordering::SeqCst);
                let mut w = brotli::CompressorWriter::new(output, 4096, 5, 22);
                std::io::Write::write_all(&mut w, input)?;
                Ok(())
            }
        }

        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "leaf");
        let leaf = leaf.signed_by(&key, &ca).unwrap();
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        b.set_certificate(&X509::from_pem(leaf.pem().as_bytes()).unwrap())
            .unwrap();
        b.set_private_key(&PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap())
            .unwrap();
        b.add_certificate_compression_algorithm(Compress).unwrap();
        let acceptor = b.build();

        let (client, srv) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let _s = tokio_boring::accept(&acceptor, srv).await;
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });
        let connector = Connector::new(
            Trust::Pem(ca.pem()),
            "a.test",
            &[],
            Require::Http1,
            Fingerprint::Chrome,
        )
        .unwrap();
        let stream = connector.connect(client).await.unwrap();
        assert!(COMPRESSED.load(Ordering::SeqCst) > 0, "服务器压缩了证书");
        // 协商出了后量子的密钥交换
        let group = unsafe {
            boring_sys::SSL_get_group_id(foreign_types::ForeignTypeRef::as_ptr(stream.ssl()))
        };
        assert_eq!(group, boring_sys::SSL_GROUP_X25519_MLKEM768 as u16);
    }

    /// brotli 解压：正常的流能解；不完整、后面多了字节、非标准的 large-window、要的工作内存超过上限都失败。
    #[test]
    fn brotli_decompress_limits() {
        use std::io::Write as _;
        let compress = |data: &[u8], lgwin: u32, large: bool| {
            let params = brotli::enc::BrotliEncoderParams {
                lgwin: lgwin as i32,
                large_window: large,
                quality: 5,
                ..Default::default()
            };
            let mut out = Vec::new();
            brotli::BrotliCompress(&mut &data[..], &mut out, &params).unwrap();
            out
        };
        let data: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
        let ok = compress(&data, 22, false);
        let mut out = Vec::new();
        super::chrome::decompress(&ok, &mut out, super::chrome::DECOMPRESS_BUDGET).unwrap();
        assert_eq!(out, data);
        assert!(super::chrome::decompress(&ok[..ok.len() - 3], &mut Vec::new(), 1 << 20).is_err());
        let mut extra = ok.clone();
        extra.push(0);
        assert!(super::chrome::decompress(&extra, &mut Vec::new(), 1 << 20).is_err());
        // large-window（窗口 2^26）：不是 RFC 7932 的格式，不认
        let large = compress(&data, 26, true);
        assert!(super::chrome::decompress(&large, &mut Vec::new(), 64 << 20).is_err());
        // 大窗口、数据大到要整个窗口：工作内存超过上限就失败
        let big: Vec<u8> = (0..3_000_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        let wide = compress(&big, 24, false);
        let e = super::chrome::decompress(&wide, &mut Vec::new(), 1 << 20).unwrap_err();
        assert!(e.to_string().contains("上限"), "{e}");
        let mut out = Vec::new();
        super::chrome::decompress(&wide, &mut out, 64 << 20).unwrap();
        assert_eq!(out.len(), big.len(), "预算够时能解");
        let _ = std::io::sink().write(&[]);
    }

    /// chrome 的签名算法里有 ML-DSA：服务器用 ML-DSA-65 的证书（传统 CA 签发）签 TLS 1.3 的握手，能验过；
    /// `none` 不发 ML-DSA，服务器只能用它的话握手失败。
    #[tokio::test]
    async fn chrome_verifies_ml_dsa() {
        use boring::pkey::PKey;
        use boring::ssl::SslAcceptor;
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test CA");
        let ca = rcgen::CertifiedIssuer::self_signed(ca, ca_key).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let mut leaf = rcgen::CertificateParams::new(vec!["a.test".to_string()]).unwrap();
        leaf.distinguished_name
            .push(rcgen::DnType::CommonName, "leaf");
        let leaf = leaf.signed_by(&key, &ca).unwrap();
        let server = || {
            let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
            b.set_min_proto_version(Some(SslVersion::TLS1_3)).unwrap();
            b.set_certificate(&X509::from_der(leaf.der()).unwrap())
                .unwrap();
            b.set_private_key(&PKey::private_key_from_der(&key.serialize_der()).unwrap())
                .unwrap();
            b.build()
        };
        for (fingerprint, ok) in [(Fingerprint::Chrome, true), (Fingerprint::Default, false)] {
            let acceptor = server();
            let (client, srv) = tokio::io::duplex(64 * 1024);
            tokio::spawn(async move {
                let _s = tokio_boring::accept(&acceptor, srv).await;
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            });
            let connector = Connector::new(
                Trust::Pem(ca.pem()),
                "a.test",
                &[],
                Require::Http1,
                fingerprint,
            )
            .unwrap();
            let result = connector.connect(client).await;
            assert_eq!(
                result.is_ok(),
                ok,
                "{fingerprint:?}: {:?}",
                result.as_ref().err()
            );
            if let Ok(stream) = result {
                // SAFETY: 有效的 SSL*，只读
                let sigalg = unsafe {
                    boring_sys::SSL_get_peer_signature_algorithm(
                        foreign_types::ForeignTypeRef::as_ptr(stream.ssl()),
                    )
                };
                assert_eq!(sigalg, 0x0905, "ML-DSA-65");
            }
        }
    }

    /// 没指定指纹时不是 Chrome 的样子（不发 GREASE），确认对比真的在比东西。
    #[tokio::test]
    async fn none_is_not_chrome() {
        use tokio::io::AsyncReadExt;
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let reader = tokio::spawn(async move {
            let mut head = [0u8; 5];
            server.read_exact(&mut head).await.unwrap();
            let mut body = vec![0u8; usize::from(u16::from_be_bytes([head[3], head[4]]))];
            server.read_exact(&mut body).await.unwrap();
            [head.to_vec(), body].concat()
        });
        let connector = Connector::new(
            Trust::Builtin,
            "probe.test",
            &[],
            Require::Http1,
            Fingerprint::Default,
        )
        .unwrap();
        let _ = connector.connect(client).await;
        let ours = parse(&reader.await.unwrap());
        assert!(!ours.order.contains(&0x0a0a));
        assert_ne!(ours.ciphers, parse(SAMPLE).ciphers);
    }
}
