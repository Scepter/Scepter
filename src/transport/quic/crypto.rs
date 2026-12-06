//! QUIC 的 TLS：quinn-proto 的加密接口（`crypto::Session` 等）用 BoringSSL 实现，只有客户端。
//!
//! BoringSSL 的 QUIC 接口是回调式的（`SSL_QUIC_METHOD`：给出各级的密钥、要发的握手数据），
//! quinn-proto 是拉取式的（`read_handshake` 喂进对方的 CRYPTO 数据，`write_handshake` 取出要发的数据和下一级的密钥）。
//! 回调把东西存进 [`State`]（挂在 `SSL` 的 ex_data 上，随 `SSL` 释放），拉取的方法再从里面取。
//!
//! 包保护（AEAD）、头部保护、初始密钥、密钥更新、Retry 校验都用 BoringSSL 的原语，不引入别的加密库。

use std::any::Any;
use std::ffi::c_int;
use std::sync::{Arc, LazyLock};

use boring::aead::{AeadCtx, Algorithm};
use boring::ex_data::Index;
use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boring::ssl::{Ssl, SslRef};
use bytes::BytesMut;
use foreign_types::ForeignTypeRef;
use quinn_proto::crypto::{
    self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectError, ConnectionId, Side, TransportError, TransportErrorCode};

use crate::transport::tls::{self, Connector};

/// QUIC v1（RFC 9000）。只支持这一个版本。
const VERSION_1: u32 = 1;

/// RFC 9001 5.2：v1 的初始盐。
const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9001 5.8：v1 的 Retry 完整性标签的密钥和 nonce（AES-128-GCM）。
const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// TLS 1.3 的三种密码套件（RFC 8446 B.4），QUIC 只用这三种。
const AES_128_GCM_SHA256: u16 = 0x1301;
const AES_256_GCM_SHA384: u16 = 0x1302;
const CHACHA20_POLY1305_SHA256: u16 = 0x1303;

/// BoringSSL 的加密级别（`ssl_encryption_level_t`）：初始、0-RTT、握手、应用。
const LEVELS: usize = 4;
const INITIAL: usize = 0;
const EARLY: usize = 1;
const HANDSHAKE: usize = 2;
const APPLICATION: usize = 3;

/// TLS 告警 internal_error（RFC 8446 6）：BoringSSL 没给告警时用它。
const ALERT_INTERNAL_ERROR: u8 = 80;

/// AEAD 的标签都是 16 字节。
const TAG_LEN: usize = 16;

/// 挂 [`State`] 的 ex_data 下标，进程里只申请一次。
static STATE_INDEX: LazyLock<Index<Ssl, State>> =
    LazyLock::new(|| Ssl::new_ex_index().expect("申请 SSL 的 ex_data 下标"));

/// 回调存下的东西。
#[derive(Default)]
struct State {
    /// 每一级的读、写密钥（流量密钥），BoringSSL 给出后存在这里，`write_handshake` 取走。
    read: [Option<Secret>; LEVELS],
    write: [Option<Secret>; LEVELS],
    /// 每一级要发的握手数据。
    pending: [Vec<u8>; LEVELS],
    /// BoringSSL 要发的告警（握手失败的原因），转成 QUIC 的 CRYPTO_ERROR。
    alert: Option<u8>,
}

/// 一个流量密钥和它所属的密码套件。
#[derive(Clone)]
struct Secret {
    suite: Suite,
    secret: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Suite {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20,
}

impl Suite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            AES_128_GCM_SHA256 => Some(Suite::Aes128Gcm),
            AES_256_GCM_SHA384 => Some(Suite::Aes256Gcm),
            CHACHA20_POLY1305_SHA256 => Some(Suite::Chacha20),
            _ => None,
        }
    }

    fn digest(self) -> MessageDigest {
        match self {
            Suite::Aes256Gcm => MessageDigest::sha384(),
            _ => MessageDigest::sha256(),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Suite::Aes128Gcm => 16,
            _ => 32,
        }
    }

    fn aead(self) -> Algorithm {
        match self {
            Suite::Aes128Gcm => Algorithm::aes_128_gcm(),
            Suite::Aes256Gcm => Algorithm::aes_256_gcm(),
            Suite::Chacha20 => Algorithm::chacha20_poly1305(),
        }
    }
}

/// HKDF-Expand-Label（RFC 8446 7.1），context 为空。
fn expand_label(digest: MessageDigest, secret: &[u8], label: &[u8], out: &mut [u8]) {
    let full_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    HkdfSuite::new(digest)
        .expand(secret, &info, out)
        .expect("HKDF-Expand 的输出长度在范围内");
}

impl Secret {
    /// 由流量密钥导出包保护和头部保护的密钥（RFC 9001 5.1）。
    fn keys(&self) -> (Box<dyn HeaderKey>, Box<dyn PacketKey>) {
        let digest = self.suite.digest();
        let len = self.suite.key_len();
        let mut key = vec![0; len];
        let mut iv = [0; 12];
        let mut hp = vec![0; len];
        expand_label(digest, &self.secret, b"quic key", &mut key);
        expand_label(digest, &self.secret, b"quic iv", &mut iv);
        expand_label(digest, &self.secret, b"quic hp", &mut hp);
        let packet = Packet {
            ctx: AeadCtx::new_default_tag(&self.suite.aead(), &key).expect("AEAD 密钥长度对"),
            iv,
            suite: self.suite,
        };
        let header = Header::new(self.suite, &hp);
        (Box::new(header), Box::new(packet))
    }

    /// 密钥更新（RFC 9001 6.1）：`secret_<n+1> = HKDF-Expand-Label(secret_<n>, "quic ku", "", Hash.length)`。
    fn next(&self) -> Secret {
        let digest = self.suite.digest();
        let mut secret = vec![0; self.secret.len()];
        expand_label(digest, &self.secret, b"quic ku", &mut secret);
        Secret {
            suite: self.suite,
            secret,
        }
    }
}

/// 包保护：AEAD，nonce 是 IV 异或包号。
struct Packet {
    ctx: AeadCtx,
    iv: [u8; 12],
    suite: Suite,
}

impl Packet {
    fn nonce(&self, packet: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        for (n, p) in nonce[4..].iter_mut().zip(packet.to_be_bytes()) {
            *n ^= p;
        }
        nonce
    }
}

impl PacketKey for Packet {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        let nonce = self.nonce(packet);
        let (header, rest) = buf.split_at_mut(header_len);
        let (payload, tag) = rest.split_at_mut(rest.len() - TAG_LEN);
        // 不用 TLS 专用的 AEAD（`*_tls13`，有内部计数），普通的 AES-GCM、ChaCha20-Poly1305 没有可变状态，
        // 多线程共用一个 `AeadCtx` 加密是安全的；`&self` 的版本因此标成了 deprecated（见 boring::aead）
        #[allow(deprecated)]
        self.ctx
            .seal_in_place(&nonce, payload, tag, header)
            .expect("AEAD 加密不会失败");
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        if payload.len() < TAG_LEN {
            return Err(CryptoError);
        }
        let nonce = self.nonce(packet);
        let plain = payload.len() - TAG_LEN;
        let (data, tag) = payload.split_at_mut(plain);
        #[allow(deprecated)]
        self.ctx
            .open_in_place(&nonce, data, tag, header)
            .map_err(|_| CryptoError)?;
        payload.truncate(plain);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    /// RFC 9001 6.6。
    fn confidentiality_limit(&self) -> u64 {
        match self.suite {
            Suite::Chacha20 => u64::MAX,
            _ => 1 << 23,
        }
    }

    fn integrity_limit(&self) -> u64 {
        match self.suite {
            Suite::Chacha20 => 1 << 36,
            _ => 1 << 52,
        }
    }
}

/// 头部保护（RFC 9001 5.4）：用包的密文取 16 字节样本算出掩码，盖住首字节的低位和包号。
#[allow(clippy::large_enum_variant)] // 每个密钥级别只建一两个，不值得装箱
enum Header {
    Aes(boring_sys::AES_KEY),
    Chacha([u8; 32]),
}

// SAFETY: AES_KEY 只是展开后的轮密钥（普通数组），建好后只读
unsafe impl Send for Header {}
unsafe impl Sync for Header {}

impl Header {
    fn new(suite: Suite, hp: &[u8]) -> Self {
        match suite {
            Suite::Chacha20 => Header::Chacha(hp.try_into().expect("ChaCha20 的 hp 是 32 字节")),
            _ => {
                let mut key = unsafe { std::mem::zeroed::<boring_sys::AES_KEY>() };
                // SAFETY: hp 是 16 或 32 字节，key 是可写的 AES_KEY
                let r = unsafe {
                    boring_sys::AES_set_encrypt_key(hp.as_ptr(), (hp.len() * 8) as u32, &mut key)
                };
                assert_eq!(r, 0, "AES 的 hp 长度对");
                Header::Aes(key)
            }
        }
    }

    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let mut mask = [0; 5];
        match self {
            Header::Aes(key) => {
                let mut block = [0u8; 16];
                // SAFETY: 样本 16 字节，输出 16 字节
                unsafe {
                    boring_sys::AES_ecb_encrypt(
                        sample.as_ptr(),
                        block.as_mut_ptr(),
                        key,
                        boring_sys::AES_ENCRYPT as c_int,
                    )
                };
                mask.copy_from_slice(&block[..5]);
            }
            Header::Chacha(key) => {
                let counter = u32::from_le_bytes(sample[..4].try_into().unwrap());
                let zeros = [0u8; 5];
                // SAFETY: key 32 字节，nonce 是样本的后 12 字节，输入输出各 5 字节
                unsafe {
                    boring_sys::CRYPTO_chacha_20(
                        mask.as_mut_ptr(),
                        zeros.as_ptr(),
                        5,
                        key.as_ptr(),
                        sample[4..16].as_ptr(),
                        counter,
                    )
                };
            }
        }
        mask
    }

    /// `pn_offset` 处是包号，样本从包号开头后 4 字节开始（RFC 9001 5.4.2）。
    fn apply(&self, pn_offset: usize, packet: &mut [u8], decrypt: bool) {
        let sample_start = pn_offset + 4;
        let mask = self.mask(&packet[sample_start..sample_start + 16]);
        let long = packet[0] & 0x80 != 0;
        let bits = if long { 0x0f } else { 0x1f };
        // 解密时先解开首字节才知道包号几个字节；加密时首字节还是明文
        if decrypt {
            packet[0] ^= mask[0] & bits;
        }
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        if !decrypt {
            packet[0] ^= mask[0] & bits;
        }
        for (b, m) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *b ^= m;
        }
    }
}

impl HeaderKey for Header {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, true);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet, false);
    }

    fn sample_size(&self) -> usize {
        16
    }
}

/// 初始密钥（RFC 9001 5.2）：由客户端选的第一个目的连接 ID 导出，AES-128-GCM。
fn initial_keys(dst_cid: &ConnectionId, side: Side) -> Keys {
    let suite = HkdfSuite::new(MessageDigest::sha256());
    let initial = suite
        .extract(&INITIAL_SALT, dst_cid)
        .expect("HKDF-Extract 不会失败");
    let derive = |label: &[u8]| {
        let mut secret = vec![0; 32];
        expand_label(MessageDigest::sha256(), &initial, label, &mut secret);
        Secret {
            suite: Suite::Aes128Gcm,
            secret,
        }
    };
    let client = derive(b"client in");
    let server = derive(b"server in");
    let (local, remote) = match side {
        Side::Client => (client, server),
        Side::Server => (server, client),
    };
    keys(&local, &remote)
}

fn keys(local: &Secret, remote: &Secret) -> Keys {
    let (local_header, local_packet) = local.keys();
    let (remote_header, remote_packet) = remote.keys();
    Keys {
        header: KeyPair {
            local: local_header,
            remote: remote_header,
        },
        packet: KeyPair {
            local: local_packet,
            remote: remote_packet,
        },
    }
}

// ---- BoringSSL 的 QUIC 回调 ----

/// 回调里取 [`State`]。
///
/// SAFETY: `ssl` 是 BoringSSL 传进来的有效指针；回调只在 [`Session`] 的方法调用 BoringSSL 期间同步发生，
/// 那时 `Session` 没有别的 `State` 引用。
unsafe fn state<'a>(ssl: *mut boring_sys::SSL) -> Option<&'a mut State> {
    unsafe { SslRef::from_ptr_mut(ssl) }.ex_data_mut(*STATE_INDEX)
}

fn secret(cipher: *const boring_sys::SSL_CIPHER, secret: *const u8, len: usize) -> Option<Secret> {
    // SAFETY: BoringSSL 给的密码套件和密钥，回调期间有效
    let id = unsafe { boring_sys::SSL_CIPHER_get_protocol_id(cipher) };
    let suite = Suite::from_id(id)?;
    let secret = unsafe { std::slice::from_raw_parts(secret, len) }.to_vec();
    Some(Secret { suite, secret })
}

unsafe extern "C" fn set_read_secret(
    ssl: *mut boring_sys::SSL,
    level: boring_sys::ssl_encryption_level_t,
    cipher: *const boring_sys::SSL_CIPHER,
    key: *const u8,
    len: usize,
) -> c_int {
    let (Some(state), Some(secret)) = (unsafe { state(ssl) }, secret(cipher, key, len)) else {
        return 0;
    };
    let Some(slot) = state.read.get_mut(level.0 as usize) else {
        return 0;
    };
    *slot = Some(secret);
    1
}

unsafe extern "C" fn set_write_secret(
    ssl: *mut boring_sys::SSL,
    level: boring_sys::ssl_encryption_level_t,
    cipher: *const boring_sys::SSL_CIPHER,
    key: *const u8,
    len: usize,
) -> c_int {
    let (Some(state), Some(secret)) = (unsafe { state(ssl) }, secret(cipher, key, len)) else {
        return 0;
    };
    let Some(slot) = state.write.get_mut(level.0 as usize) else {
        return 0;
    };
    *slot = Some(secret);
    1
}

unsafe extern "C" fn add_handshake_data(
    ssl: *mut boring_sys::SSL,
    level: boring_sys::ssl_encryption_level_t,
    data: *const u8,
    len: usize,
) -> c_int {
    let Some(state) = (unsafe { state(ssl) }) else {
        return 0;
    };
    let Some(pending) = state.pending.get_mut(level.0 as usize) else {
        return 0;
    };
    // SAFETY: 回调期间有效
    pending.extend_from_slice(unsafe { std::slice::from_raw_parts(data, len) });
    1
}

unsafe extern "C" fn flush_flight(_ssl: *mut boring_sys::SSL) -> c_int {
    1
}

unsafe extern "C" fn send_alert(
    ssl: *mut boring_sys::SSL,
    _level: boring_sys::ssl_encryption_level_t,
    alert: u8,
) -> c_int {
    let Some(state) = (unsafe { state(ssl) }) else {
        return 0;
    };
    state.alert = Some(alert);
    1
}

static QUIC_METHOD: boring_sys::SSL_QUIC_METHOD = boring_sys::SSL_QUIC_METHOD {
    set_read_secret: Some(set_read_secret),
    set_write_secret: Some(set_write_secret),
    add_handshake_data: Some(add_handshake_data),
    flush_flight: Some(flush_flight),
    send_alert: Some(send_alert),
};

// ---- quinn-proto 的接口 ----

/// 客户端设置：TLS 的信任方式、校验名、ALPN（[`Connector::quic`]），每条连接从它建一个 `SSL`。
pub struct ClientConfig {
    connector: Arc<Connector>,
}

impl ClientConfig {
    pub fn new(connector: Arc<Connector>) -> Self {
        ClientConfig { connector }
    }
}

impl crypto::ClientConfig for ClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        _server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        if version != VERSION_1 {
            return Err(ConnectError::UnsupportedVersion);
        }
        let session = Session::new(&self.connector, params).map_err(|e| {
            tracing::warn!("QUIC 的 TLS 设置失败: {e}");
            // quinn 的 ConnectError 没有"本地设置失败"这一种，借用它（调用方只当作连接失败）
            ConnectError::EndpointStopping
        })?;
        Ok(Box::new(session))
    }
}

pub struct Session {
    ssl: Ssl,
    /// quinn 现在写到哪一级（初始 → 握手 → 应用），`write_handshake` 从这一级取数据、往下一级升。
    level: usize,
    /// 握手完成后第一次告诉 quinn 握手数据好了。
    reported: bool,
    /// 应用级（1-RTT）的当前流量密钥，密钥更新从它往下导出。
    app: Option<(Secret, Secret)>,
}

impl Session {
    fn new(connector: &Connector, params: &TransportParameters) -> Result<Self, String> {
        let mut ssl = connector.quic_ssl().map_err(|e| e.to_string())?;
        ssl.set_ex_data(*STATE_INDEX, State::default());
        let mut encoded = Vec::new();
        params.write(&mut encoded);
        let ptr = ssl.as_ptr();
        // SAFETY: ssl 有效；QUIC_METHOD 是 'static
        unsafe {
            boring_sys::SSL_set_connect_state(ptr);
            cvt(boring_sys::SSL_set_quic_method(ptr, &QUIC_METHOD)).map_err(|e| e.to_string())?;
            cvt(boring_sys::SSL_set_quic_transport_params(
                ptr,
                encoded.as_ptr(),
                encoded.len(),
            ))
            .map_err(|e| e.to_string())?;
            // RFC 9001 的扩展号（0x39），不是草案的
            boring_sys::SSL_set_quic_use_legacy_codepoint(ptr, 0);
        }
        let mut session = Session {
            ssl,
            level: INITIAL,
            reported: false,
            app: None,
        };
        // 生成 ClientHello（初始级的握手数据）
        session.advance().map_err(|e| e.reason)?;
        Ok(session)
    }

    fn state(&mut self) -> &mut State {
        self.ssl
            .ex_data_mut(*STATE_INDEX)
            .expect("建 Session 时挂上了 State")
    }

    /// 推进握手。还要等对方的数据不算错误。
    fn advance(&mut self) -> Result<(), TransportError> {
        let ptr = self.ssl.as_ptr();
        // SAFETY: ssl 有效；回调只访问 ex_data 里的 State
        let r = unsafe {
            if boring_sys::SSL_in_init(ptr) != 0 {
                boring_sys::SSL_do_handshake(ptr)
            } else {
                boring_sys::SSL_process_quic_post_handshake(ptr)
            }
        };
        if r == 1 {
            return Ok(());
        }
        // SAFETY: 同上
        let code = unsafe { boring_sys::SSL_get_error(ptr, r) };
        if code == boring_sys::SSL_ERROR_WANT_READ as c_int {
            return Ok(());
        }
        let reason = boring::error::ErrorStack::get();
        let verify = tls::verify_reason(&self.ssl);
        let alert = self.state().alert.unwrap_or(ALERT_INTERNAL_ERROR);
        // `reason` 会写进发给对方的 CONNECTION_CLOSE：只放 alert，不把本地的校验细节
        // （用的是哪种指纹、证书为什么不认）告诉一个还没认过的对端。细节记在本地日志里
        tracing::debug!("QUIC 的 TLS 握手失败（alert {alert}）: {reason}{verify}");
        Err(TransportError {
            code: TransportErrorCode::crypto(alert),
            frame: None,
            reason: format!("TLS 握手失败（alert {alert}）"),
        })
    }
}

fn cvt(r: c_int) -> Result<(), boring::error::ErrorStack> {
    if r == 1 {
        Ok(())
    } else {
        Err(boring::error::ErrorStack::get())
    }
}

/// 握手完成后给 quinn 的握手信息：协商出的 ALPN。
pub struct HandshakeData {
    pub alpn: Option<Vec<u8>>,
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.reported {
            return None;
        }
        Some(Box::new(HandshakeData {
            alpn: self.ssl.selected_alpn_protocol().map(<[u8]>::to_vec),
        }))
    }

    /// 服务器的证书（叶子，DER），现在没有用到（证书指纹在握手里由自定义验证回调查）。
    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        let der = self.ssl.peer_certificate()?.to_der().ok()?;
        Some(Box::new(der))
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        // SAFETY: ssl 有效
        unsafe { boring_sys::SSL_in_init(self.ssl.as_ptr()) != 0 }
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let ptr = self.ssl.as_ptr();
        // quinn 交来的数据属于哪一级：就是 quinn 现在装着的最高一级密钥（`self.level`，quinn 处理完整个包才来取新密钥），
        // 不问 BoringSSL 想读哪一级。同一个包里的数据处理到一半时 BoringSSL 可能已经升了级，
        // 剩下的（对方多发的旧级数据）这时交给它会被当成新一级的；按我们的级别交，它会因级别不对而拒绝
        let level = self.level;
        // SAFETY: ssl 有效，缓冲区长度如实传入
        let ok = unsafe {
            boring_sys::SSL_provide_quic_data(
                ptr,
                boring_sys::ssl_encryption_level_t(level as _),
                buf.as_ptr(),
                buf.len(),
            )
        };
        if ok != 1 {
            return Err(TransportError {
                code: TransportErrorCode::PROTOCOL_VIOLATION,
                frame: None,
                reason: "CRYPTO 数据的级别不对或太大".into(),
            });
        }
        self.advance()?;
        if !self.reported && !self.is_handshaking() {
            self.reported = true;
            return Ok(true);
        }
        Ok(false)
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let mut ptr = std::ptr::null();
        let mut len = 0;
        // SAFETY: ssl 有效，返回的指针在 ssl 存活期间有效
        unsafe {
            boring_sys::SSL_get_peer_quic_transport_params(self.ssl.as_ptr(), &mut ptr, &mut len)
        };
        if len == 0 {
            return Ok(None);
        }
        let mut data = unsafe { std::slice::from_raw_parts(ptr, len) };
        Ok(Some(TransportParameters::read(Side::Client, &mut data)?))
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let level = self.level;
        let state = self.state();
        buf.append(&mut state.pending[level]);
        let next = match level {
            INITIAL => HANDSHAKE,
            HANDSHAKE => APPLICATION,
            _ => return None,
        };
        let (Some(local), Some(remote)) = (state.write[next].clone(), state.read[next].clone())
        else {
            return None;
        };
        // 用过的密钥不留在内存里
        for l in [INITIAL, EARLY, level] {
            state.read[l] = None;
            state.write[l] = None;
        }
        state.read[next] = None;
        state.write[next] = None;
        self.level = next;
        let keys = keys(&local, &remote);
        if next == APPLICATION {
            self.app = Some((local, remote));
        }
        Some(keys)
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let (local, remote) = self.app.as_mut()?;
        *local = local.next();
        *remote = remote.next();
        Some(KeyPair {
            local: local.keys().1,
            remote: remote.keys().1,
        })
    }

    fn is_valid_retry(&self, orig_dst_cid: &ConnectionId, header: &[u8], payload: &[u8]) -> bool {
        let Some(split) = payload.len().checked_sub(TAG_LEN) else {
            return false;
        };
        let (body, tag) = payload.split_at(split);
        // Retry 伪包（RFC 9001 5.8）：原目的连接 ID（带长度）+ Retry 包本身（不含标签）
        let mut pseudo = Vec::with_capacity(1 + orig_dst_cid.len() + header.len() + body.len());
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        pseudo.extend_from_slice(body);
        let mut ctx =
            AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &RETRY_KEY).expect("固定的密钥");
        let mut expected = [0; TAG_LEN];
        if ctx
            .seal_in_place_mut(&RETRY_NONCE, &mut [], &mut expected, &pseudo)
            .is_err()
        {
            return false;
        }
        boring::memcmp::eq(&expected, tag)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        // SAFETY: ssl 有效，缓冲区长度如实传入
        let r = unsafe {
            boring_sys::SSL_export_keying_material(
                self.ssl.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
                label.as_ptr().cast(),
                label.len(),
                context.as_ptr(),
                context.len(),
                1,
            )
        };
        if r == 1 {
            Ok(())
        } else {
            Err(ExportKeyingMaterialError)
        }
    }
}

/// 无状态重置令牌用的 HMAC-SHA256 密钥（`EndpointConfig` 要它；客户端只在对方发来重置时校验）。
pub struct HmacKey([u8; 32]);

impl HmacKey {
    pub fn random() -> Self {
        let mut key = [0; 32];
        boring::rand::rand_bytes(&mut key).expect("系统随机数");
        HmacKey(key)
    }
}

impl crypto::HmacKey for HmacKey {
    fn sign(&self, data: &[u8], signature_out: &mut [u8]) {
        let mut out = [0u8; 32];
        let mut len = 0u32;
        // SAFETY: 输入输出长度如实传入，SHA-256 输出 32 字节
        let ok = unsafe {
            boring_sys::HMAC(
                boring_sys::EVP_sha256(),
                self.0.as_ptr().cast(),
                self.0.len(),
                data.as_ptr(),
                data.len(),
                out.as_mut_ptr(),
                &mut len,
            )
        };
        // 只在内存分配失败时失败；那时输出全 0，校验也就对不上（不会把别人的令牌当成对的）
        assert!(!ok.is_null() && len == 32, "HMAC-SHA256 失败");
        signature_out.copy_from_slice(&out[..signature_out.len()]);
    }

    fn signature_len(&self) -> usize {
        32
    }

    fn verify(&self, data: &[u8], signature: &[u8]) -> Result<(), CryptoError> {
        let mut expected = [0; 32];
        self.sign(data, &mut expected);
        if signature.len() == expected.len() && boring::memcmp::eq(&expected, signature) {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9001 附录 A.1、A.2：初始密钥和客户端 Initial 包的头部保护。
    #[test]
    fn rfc9001_initial() {
        let dcid = ConnectionId::new(&[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
        let suite = HkdfSuite::new(MessageDigest::sha256());
        let initial = suite.extract(&INITIAL_SALT, &dcid).unwrap();
        let mut client = [0; 32];
        expand_label(MessageDigest::sha256(), &initial, b"client in", &mut client);
        assert_eq!(
            hex(&client),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        let secret = Secret {
            suite: Suite::Aes128Gcm,
            secret: client.to_vec(),
        };
        let mut key = [0; 16];
        let mut iv = [0; 12];
        let mut hp = [0; 16];
        expand_label(
            MessageDigest::sha256(),
            &secret.secret,
            b"quic key",
            &mut key,
        );
        expand_label(MessageDigest::sha256(), &secret.secret, b"quic iv", &mut iv);
        expand_label(MessageDigest::sha256(), &secret.secret, b"quic hp", &mut hp);
        assert_eq!(hex(&key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex(&iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex(&hp), "9f50449e04a0e810283a1e9933adedd2");
        // A.2 的样本和掩码
        let header = Header::new(Suite::Aes128Gcm, &hp);
        let sample = unhex("d1b1c98dd7689fb8ec11d242b123dc9b");
        assert_eq!(hex(&header.mask(&sample)), "437b9aec36");
    }

    /// RFC 9001 附录 A.5：ChaCha20-Poly1305 的短包头，包号 654360564。
    #[test]
    fn rfc9001_chacha() {
        let secret = Secret {
            suite: Suite::Chacha20,
            secret: unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b"),
        };
        let (header, packet) = secret.keys();
        let mut buf = vec![0x42, 0x00, 0xbf, 0xf4, 0x01];
        buf.extend_from_slice(&[0; TAG_LEN]);
        packet.encrypt(654360564, &mut buf, 4);
        header.encrypt(1, &mut buf);
        assert_eq!(hex(&buf), "4cfe4189655e5cd55c41f69080575d7999c25a5bfb");
        // 解回去
        header.decrypt(1, &mut buf);
        let mut payload = BytesMut::from(&buf[4..]);
        packet.decrypt(654360564, &buf[..4], &mut payload).unwrap();
        assert_eq!(&payload[..], &[0x01]);
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
