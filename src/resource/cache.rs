//! 远程规则集的缓存（docs/design/rule-set.md 7.4）：`<缓存目录>/rule-sets/` 下，每份名单一个清单和若干不可变的正文。
//!
//! - 键：`SHA-256(tag + "\n" + url)` 的前 32 个十六进制字符。tag 不进文件名，没有路径穿越。
//! - 正文：`<键>-<正文 SHA-256 前 16 位>.yaml`，写好后不再改；读的时候按清单里的完整 SHA-256 核对。
//! - 清单：`<键>.meta`（YAML），`current`（启动用的版本）和 `candidate`（刷新下来、下次准备时检查的版本）。
//!   整个文件原子替换：同目录下独占创建的临时文件，fsync 后 rename，再 fsync 目录。
//!
//! App 和扩展会同时用同一个缓存目录：写正文、写清单、清理旧正文都在跨进程的锁里做（[`Lock`]，锁文件上的 `flock`，
//! docs/design/rule-set.md 7.5）。读不加锁：清单整个原子替换、正文写好后不再改，读到的总是完整的一份
//! （正文可能刚被清理掉，读的一方按"没有这一版"处理）。

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 子目录名：以后代理订阅用别的目录。
const SUBDIR: &str = "rule-sets";
/// 清单文件最多多大（只有几行）。
const MANIFEST_LIMIT: usize = 64 * 1024;

/// 一个版本的正文和它的元数据。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Version {
    /// 正文的文件名（只有文件名，不含目录）。
    pub file: String,
    /// 正文完整的 SHA-256（十六进制小写）。
    pub sha256: String,
    pub etag: Option<String>,
    /// 下载到这份正文的时间（Unix 秒）。
    pub fetched_at: u64,
    /// 上次确认它还是最新的时间（200 或 304），刷新按它排期。
    pub validated_at: u64,
}

/// 一份名单的清单。`tag`、URL 和配置对不上时当作没有缓存。
/// 不存 URL 原文（查询串里可能有 token），只存它的 SHA-256。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Manifest {
    pub tag: String,
    pub url_sha256: String,
    /// 不写进文件：调用方给的原文，算键和写正文时用。
    #[serde(skip)]
    pub url: String,
    pub current: Option<Version>,
    pub candidate: Option<Version>,
    /// 上次尝试下载的时间（Unix 秒），成功失败都记。
    #[serde(default)]
    pub checked_at: Option<u64>,
    /// 上次失败的原因，成功时清掉。
    #[serde(default)]
    pub error: Option<String>,
}

/// 打开的缓存目录（`<缓存目录>/rule-sets`）。
#[derive(Clone, Debug)]
pub struct Cache {
    dir: PathBuf,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// 一份名单在缓存里的键。
pub fn key(tag: &str, url: &str) -> String {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(b"\n");
    h.update(url.as_bytes());
    hex(&h.finalize())[..32].to_string()
}

/// 只是文件名（没有目录、`..`），而且是我们起的那种名字：清单里的 `file` 不能指到别处。
fn plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        && !name.starts_with('.')
        && !name.contains("..")
}

impl Cache {
    /// 打开（没有就建）`<root>/rule-sets`。这个目录不能是符号链接。
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(root)
            .with_context(|| format!("缓存目录 {} 建不了", root.display()))?;
        let dir = root.join(SUBDIR);
        match std::fs::symlink_metadata(&dir) {
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("缓存目录 {} 是符号链接", dir.display())
            }
            Ok(meta) if !meta.is_dir() => bail!("缓存目录 {} 不是目录", dir.display()),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&dir) {
                    // 别的进程刚建好：再查一遍不是链接
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
                            bail!("缓存目录 {} 不是目录", dir.display());
                        }
                    }
                    r => r.with_context(|| format!("缓存目录 {} 建不了", dir.display()))?,
                }
            }
            Err(e) => return Err(e).with_context(|| format!("缓存目录 {}", dir.display())),
        }
        Ok(Cache { dir })
    }

    /// 读清单。没有、坏了、`tag`/`url` 对不上都返回空的（当作没有缓存），只有读盘出错才报错。
    pub fn manifest(&self, tag: &str, url: &str) -> anyhow::Result<Manifest> {
        let empty = Manifest {
            tag: tag.to_string(),
            url_sha256: sha256_hex(url.as_bytes()),
            url: url.to_string(),
            ..Default::default()
        };
        let path = self.dir.join(format!("{}.meta", key(tag, url)));
        let Some(bytes) = read_regular(&path, MANIFEST_LIMIT)? else {
            return Ok(empty);
        };
        // 两个版本分开解析：候选那一段坏了不连累当前版本
        let Ok(value) = serde_yaml_ng::from_slice::<serde_yaml_ng::Value>(&bytes) else {
            tracing::warn!("规则集 {tag}：缓存的清单坏了，当作没有缓存");
            return Ok(empty);
        };
        let text = |key: &str| value.get(key).and_then(|v| v.as_str()).unwrap_or_default();
        if text("tag") != empty.tag || text("url-sha256") != empty.url_sha256 {
            return Ok(empty);
        }
        let version = |key: &str| {
            value
                .get(key)
                .filter(|v| !v.is_null())
                .and_then(|v| serde_yaml_ng::from_value::<Version>(v.clone()).ok())
        };
        let mut manifest = Manifest {
            current: version("current"),
            candidate: version("candidate"),
            checked_at: value.get("checked-at").and_then(|v| v.as_u64()),
            error: value.get("error").and_then(|v| v.as_str()).map(Into::into),
            ..empty.clone()
        };
        manifest.url = empty.url;
        // 两个版本分开判断：候选坏了不连累当前版本
        for v in [&mut manifest.current, &mut manifest.candidate] {
            if v.as_ref().is_some_and(|v| !plain_file_name(&v.file)) {
                tracing::warn!("规则集 {tag}：缓存的清单里文件名不对，丢掉这个版本");
                *v = None;
            }
        }
        Ok(manifest)
    }

    /// 读一个版本的正文，最多 `limit` 字节。文件没了、比 `limit` 大、SHA-256 对不上时返回 None。
    pub fn read(&self, version: &Version, limit: usize) -> anyhow::Result<Option<Vec<u8>>> {
        if !plain_file_name(&version.file) {
            return Ok(None);
        }
        let Some(bytes) = read_regular(&self.dir.join(&version.file), limit)? else {
            return Ok(None);
        };
        if sha256_hex(&bytes) != version.sha256 {
            return Ok(None);
        }
        Ok(Some(bytes))
    }

    /// 正文文件的大小（不核对内容）。
    pub fn size(&self, version: &Version) -> Option<u64> {
        if !plain_file_name(&version.file) {
            return None;
        }
        std::fs::symlink_metadata(self.dir.join(&version.file))
            .ok()
            .filter(|m| m.is_file())
            .map(|m| m.len())
    }

    /// 正文还在、而且和清单对得上（决定能不能发 `If-None-Match`、显示状态、写正文前看有没有）。
    /// 边读边算 SHA-256，不把正文留在内存里：一次刷新要核对好几回，正文最多 8 MiB。
    pub fn intact(&self, version: &Version, limit: usize) -> bool {
        matches!(self.verify(version, limit), Ok(true))
    }

    /// 同 [`intact`](Self::intact)，读盘出错（没权限之类）时报错，不当作"对不上"。
    pub fn verify(&self, version: &Version, limit: usize) -> anyhow::Result<bool> {
        if !plain_file_name(&version.file) {
            return Ok(false);
        }
        let sha256 = hash_regular(&self.dir.join(&version.file), limit)?;
        Ok(sha256.is_some_and(|sha256| sha256 == version.sha256))
    }

    /// 写一份新正文，返回它的版本（`etag`、时间由调用方填）。同样的内容已经有了就直接用。
    pub fn write_body(&self, tag: &str, url: &str, body: &[u8]) -> anyhow::Result<Version> {
        let sha256 = sha256_hex(body);
        let file = format!("{}-{}.yaml", key(tag, url), &sha256[..16]);
        let path = self.dir.join(&file);
        let existing = Version {
            file: file.clone(),
            sha256: sha256.clone(),
            etag: None,
            fetched_at: 0,
            validated_at: 0,
        };
        if !self.intact(&existing, body.len()) {
            self.replace(&path, body)?;
        }
        Ok(existing)
    }

    /// 原子替换清单，再删掉这份名单不再引用的正文。
    pub fn commit(&self, manifest: &Manifest) -> anyhow::Result<()> {
        self.write_manifest(manifest)?;
        self.collect(manifest);
        Ok(())
    }

    /// 只原子替换清单，不删旧正文（几份一起提交时，全部写成功后再 [`collect`](Self::collect)，失败了还能恢复）。
    pub fn write_manifest(&self, manifest: &Manifest) -> anyhow::Result<()> {
        let key = key(&manifest.tag, &manifest.url);
        let text = serde_yaml_ng::to_string(manifest).context("清单")?;
        self.replace(&self.dir.join(format!("{key}.meta")), text.as_bytes())
    }

    /// 删掉这份名单不再被清单引用的正文，和被打断的写入留下的临时文件（[`replace`](Self::replace)
    /// 写好临时文件、还没 rename 时进程被杀掉，比如 iOS 刷新到一半扩展被系统终止，最多留下一份 8 MiB 的）。
    /// 调用方持有缓存目录的锁（docs/design/rule-set.md 7.5）：写缓存都在锁内，这时的临时文件没有人在写，
    /// 不管是哪份名单的都可以删。
    pub fn collect(&self, manifest: &Manifest) {
        let key = key(&manifest.tag, &manifest.url);
        let keep: Vec<&str> = [&manifest.current, &manifest.candidate]
            .into_iter()
            .flatten()
            .map(|v| v.file.as_str())
            .collect();
        let prefix = format!("{key}-");
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else { continue };
                let stale =
                    name.starts_with(&prefix) && name.ends_with(".yaml") && !keep.contains(&name);
                if stale || temp_name(name) {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }

    /// 写同目录下独占创建、不跟随链接的临时文件（名字见 [`temp_name`]），fsync，rename 到 `path`，再 fsync 目录。
    fn replace(&self, path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("x");
        let mut suffix = [0u8; TEMP_SUFFIX];
        getrandom::fill(&mut suffix).context("随机数")?;
        let tmp = self.dir.join(format!(".{name}.{}.tmp", hex(&suffix)));
        let write = || -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            // 只有自己能读：CLI 的缓存在配置文件旁边，目录可能别人也能进
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW).mode(0o600);
            }
            let mut file = options.open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp, path)?;
            // 目录也 fsync：rename 本身落盘（失败不致命，有的文件系统不支持）
            if let Ok(dir) = File::open(&self.dir) {
                let _ = dir.sync_all();
            }
            Ok(())
        };
        write().map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            anyhow::Error::from(e).context(format!("写缓存 {}", path.display()))
        })
    }
}

/// 临时文件名里随机后缀的字节数（写成两倍长的十六进制）。
const TEMP_SUFFIX: usize = 8;

/// [`Cache::replace`] 起的临时文件名：`.<目标文件名>.<随机后缀>.tmp`。
fn temp_name(name: &str) -> bool {
    name.strip_prefix('.')
        .and_then(|n| n.strip_suffix(".tmp"))
        .and_then(|n| n.rsplit_once('.'))
        .is_some_and(|(target, suffix)| {
            !target.is_empty()
                && suffix.len() == TEMP_SUFFIX * 2
                && suffix.bytes().all(|b| b.is_ascii_hexdigit())
        })
}

/// 缓存目录的跨进程锁（docs/design/rule-set.md 7.5）：锁文件上的 `flock` 排他锁，drop 时释放。
/// 只在同步的短段里持有；进程死了随 fd 关闭释放。
pub struct Lock {
    _file: File,
}

/// 等锁最多多久。
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// 重试间隔。
const LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(20);

impl Lock {
    fn open(path: &Path) -> anyhow::Result<File> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("锁文件的目录 {}", dir.display()))?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW).mode(0o600);
        }
        options
            .open(path)
            .with_context(|| format!("锁文件 {}", path.display()))
    }

    /// 试一次，拿不到返回 None。
    fn try_lock(file: &File) -> anyhow::Result<bool> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: fd 在 file 活着时有效
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(true);
            }
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Ok(false);
            }
            Err(anyhow::Error::from(e).context("锁缓存目录"))
        }
        #[cfg(not(unix))]
        {
            let _ = file;
            Ok(true)
        }
    }

    /// 同步地等锁（最多 5 秒）；`cancel` 触发后不再取。
    pub fn acquire(
        path: &Path,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<Self> {
        let file = Self::open(path)?;
        let deadline = std::time::Instant::now() + LOCK_WAIT;
        loop {
            if cancel.is_cancelled() {
                bail!(super::remote::CANCELLED);
            }
            if Self::try_lock(&file)? {
                return Ok(Lock { _file: file });
            }
            if std::time::Instant::now() >= deadline {
                bail!("缓存目录被别的进程占着（等了 {} 秒）", LOCK_WAIT.as_secs());
            }
            std::thread::sleep(LOCK_RETRY);
        }
    }

    /// 在异步任务里等锁（最多 5 秒），不占着线程；`cancel` 触发后不再取。
    pub async fn acquire_async(
        path: &Path,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> anyhow::Result<Self> {
        let file = Self::open(path)?;
        let deadline = tokio::time::Instant::now() + LOCK_WAIT;
        loop {
            if cancel.is_cancelled() {
                bail!(super::remote::CANCELLED);
            }
            if Self::try_lock(&file)? {
                return Ok(Lock { _file: file });
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("缓存目录被别的进程占着（等了 {} 秒）", LOCK_WAIT.as_secs());
            }
            tokio::time::sleep(LOCK_RETRY).await;
        }
    }
}

/// 打开一个普通文件来读（不跟随符号链接）。不存在、不是普通文件时返回 None。
fn open_regular(path: &Path) -> anyhow::Result<Option<File>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // O_NOFOLLOW 打开符号链接时是 ELOOP：当作没有
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("读缓存 {}", path.display())),
    };
    Ok(file.metadata()?.is_file().then_some(file))
}

/// 读一个普通文件（不跟随符号链接），最多 `limit` 字节。不存在、不是普通文件、超过 `limit` 时返回 None。
fn read_regular(path: &Path, limit: usize) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(file) = open_regular(path)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// 边读边算一个普通文件（不跟随符号链接）的 SHA-256（十六进制小写），最多 `limit` 字节，内存只占一块读缓冲。
/// 不存在、不是普通文件、超过 `limit` 时返回 None。
fn hash_regular(path: &Path, limit: usize) -> anyhow::Result<Option<String>> {
    let Some(file) = open_regular(path)? else {
        return Ok(None);
    };
    let mut reader = file.take(limit as u64 + 1);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).with_context(|| format!("读缓存 {}", path.display())),
        };
        total += n;
        if total > limit {
            return Ok(None);
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(hex(&hasher.finalize())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("scepter-cache-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn write_commit_read_and_gc() {
        let root = temp("basic");
        let cache = Cache::open(&root).unwrap();
        let (tag, url) = ("cn", "https://a.example/cn.yaml");
        assert_eq!(cache.manifest(tag, url).unwrap().current, None);

        let mut v1 = cache.write_body(tag, url, b"one").unwrap();
        v1.etag = Some("\"1\"".into());
        let mut m = cache.manifest(tag, url).unwrap();
        m.current = Some(v1.clone());
        cache.commit(&m).unwrap();
        assert_eq!(cache.manifest(tag, url).unwrap(), m);
        assert_eq!(cache.read(&v1, 16).unwrap().as_deref(), Some(&b"one"[..]));
        // 超过上限、换了 url、换了 tag 都读不到
        assert_eq!(cache.read(&v1, 2).unwrap(), None);
        assert_eq!(
            cache
                .manifest(tag, "https://b.example/cn.yaml")
                .unwrap()
                .current,
            None
        );
        assert_eq!(cache.manifest("cn2", url).unwrap().current, None);

        // 新正文成为候选后再提升：旧正文被删掉
        let v2 = cache.write_body(tag, url, b"two").unwrap();
        m.candidate = Some(v2.clone());
        cache.commit(&m).unwrap();
        assert!(root.join(SUBDIR).join(&v1.file).exists());
        m.current = m.candidate.take();
        cache.commit(&m).unwrap();
        assert!(!root.join(SUBDIR).join(&v1.file).exists());
        assert_eq!(cache.read(&v2, 16).unwrap().as_deref(), Some(&b"two"[..]));

        // 正文被改过：SHA-256 对不上就当没有
        std::fs::write(root.join(SUBDIR).join(&v2.file), b"tw0").unwrap();
        assert_eq!(cache.read(&v2, 16).unwrap(), None);
        assert!(!cache.intact(&v2, 16));
        // 没有留下临时文件
        let leftovers: Vec<_> = std::fs::read_dir(root.join(SUBDIR))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// 写到一半被打断（临时文件还没 rename）留下的临时文件在下一次提交时清掉，哪份名单的都一样；
    /// 不是我们起的名字不动。
    #[test]
    fn commit_removes_interrupted_writes() {
        let root = temp("interrupted");
        let cache = Cache::open(&root).unwrap();
        let (tag, url) = ("cn", "https://a.example/cn.yaml");
        let dir = root.join(SUBDIR);
        let other = key("other", "https://b.example/x.yaml");
        let leftovers = [
            format!(
                ".{}-0123456789abcdef.yaml.00112233aabbccdd.tmp",
                key(tag, url)
            ),
            format!(".{other}.meta.ffeeddccbbaa9988.tmp"),
        ];
        let foreign = [
            ".DS_Store",
            ".a.b.tmp",
            "notes.tmp",
            ".x.0011223344556677.tmp.bak",
        ];
        for name in leftovers.iter().map(String::as_str).chain(foreign) {
            std::fs::write(dir.join(name), b"partial").unwrap();
        }
        let mut m = cache.manifest(tag, url).unwrap();
        m.current = Some(cache.write_body(tag, url, b"one").unwrap());
        cache.commit(&m).unwrap();
        for name in &leftovers {
            assert!(!dir.join(name).exists(), "{name}");
        }
        for name in foreign {
            assert!(dir.join(name).exists(), "{name}");
        }
        assert!(temp_name(".a.yaml.0123456789abcdef.tmp"));
        assert!(!temp_name("..0123456789abcdef.tmp") && !temp_name(".a.0123456789abcdeg.tmp"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// 核对正文是边读边算的：比读缓冲大得多的正文照样核对，最后一个字节改了也看得出；上限按实际读到的算。
    #[test]
    fn intact_hashes_while_reading() {
        let root = temp("large");
        let cache = Cache::open(&root).unwrap();
        let (tag, url) = ("big", "https://a.example/big.yaml");
        let body: Vec<u8> = (0..100_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let v = cache.write_body(tag, url, &body).unwrap();
        assert!(cache.intact(&v, body.len()));
        assert!(!cache.intact(&v, body.len() - 1), "超过上限");
        let mut tampered = body.clone();
        *tampered.last_mut().unwrap() ^= 1;
        std::fs::write(root.join(SUBDIR).join(&v.file), &tampered).unwrap();
        assert!(!cache.intact(&v, body.len()));
        // 同样的内容再写一次：看出正文坏了，重写
        assert_eq!(cache.write_body(tag, url, &body).unwrap(), v);
        assert!(cache.intact(&v, body.len()));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn lock_is_exclusive_across_handles() {
        let root = temp("lock");
        let path = root.join(".lock");
        let held = Lock::acquire(&path, &Default::default()).unwrap();
        // flock 按打开的文件算：另一个打开（同进程也一样）拿不到
        let other = Lock::open(&path).unwrap();
        assert!(!Lock::try_lock(&other).unwrap());
        drop(held);
        assert!(Lock::try_lock(&other).unwrap());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn rejects_bad_manifests_and_links() {
        let root = temp("bad");
        let cache = Cache::open(&root).unwrap();
        let (tag, url) = ("x", "https://a.example/x.yaml");
        let meta = root.join(SUBDIR).join(format!("{}.meta", key(tag, url)));
        std::fs::write(&meta, "not: [valid").unwrap();
        assert_eq!(cache.manifest(tag, url).unwrap().current, None);
        // 清单里的文件名指到别处
        let escape = Manifest {
            tag: tag.into(),
            url_sha256: sha256_hex(url.as_bytes()),
            url: url.into(),
            current: Some(Version {
                file: "../../etc/passwd".into(),
                sha256: "00".into(),
                etag: None,
                fetched_at: 0,
                validated_at: 0,
            }),
            candidate: None,
            checked_at: None,
            error: None,
        };
        std::fs::write(&meta, serde_yaml_ng::to_string(&escape).unwrap()).unwrap();
        assert_eq!(cache.manifest(tag, url).unwrap().current, None);
        // 清单里没有 URL 原文
        assert!(
            !std::fs::read_to_string(&meta)
                .unwrap()
                .contains("a.example")
        );
        // 候选那一段坏了（时间写成字符串）：当前版本照样能用
        let good = cache.write_body(tag, url, b"body").unwrap();
        let mut m = cache.manifest(tag, url).unwrap();
        m.current = Some(good.clone());
        m.candidate = Some(good.clone());
        cache.commit(&m).unwrap();
        let text = std::fs::read_to_string(&meta).unwrap();
        // 第二个 validated-at（候选的）改坏
        let at = text.rfind("validated-at: 0").unwrap();
        let broken = format!(
            "{}validated-at: soon{}",
            &text[..at],
            &text[at + "validated-at: 0".len()..]
        );
        std::fs::write(&meta, broken).unwrap();
        let m = cache.manifest(tag, url).unwrap();
        assert_eq!((m.current, m.candidate), (Some(good), None));
        #[cfg(unix)]
        {
            // 正文是符号链接：不跟随
            let outside = root.join("outside");
            std::fs::write(&outside, b"secret").unwrap();
            let v = Version {
                file: format!("{}-{}.yaml", key(tag, url), &sha256_hex(b"secret")[..16]),
                sha256: sha256_hex(b"secret"),
                etag: None,
                fetched_at: 0,
                validated_at: 0,
            };
            std::os::unix::fs::symlink(&outside, root.join(SUBDIR).join(&v.file)).unwrap();
            assert_eq!(cache.read(&v, 64).unwrap(), None);
            // rule-sets 本身是符号链接：打开失败
            let other = temp("link");
            std::fs::create_dir_all(&other).unwrap();
            std::os::unix::fs::symlink(root.join(SUBDIR), other.join(SUBDIR)).unwrap();
            assert!(Cache::open(&other).is_err());
            std::fs::remove_dir_all(&other).unwrap();
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
}
