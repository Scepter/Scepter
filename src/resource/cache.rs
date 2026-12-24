//! 远程规则集的缓存（docs/design/rule-set.md 7.4）：`<缓存目录>/rule-sets/` 下，每份名单一个清单和若干不可变的正文。
//!
//! - 键：`SHA-256(tag + "\n" + url)` 的前 32 个十六进制字符。tag 不进文件名，没有路径穿越。
//! - 正文：`<键>-<正文 SHA-256 前 16 位>.yaml`，写好后不再改；读的时候按清单里的完整 SHA-256 核对。
//! - 清单：`<键>.meta`（YAML），`current`（启动用的版本）和 `candidate`（刷新下来、下次准备时检查的版本）。
//!   整个文件原子替换：同目录下独占创建的临时文件，fsync 后 rename，再 fsync 目录。
//!
//! App 和扩展会同时用同一个缓存目录：写正文、写清单、清理旧正文都在跨进程的锁里做（[`lock`]，锁文件上的 `flock`，
//! docs/design/rule-set.md 7.5）。读不加锁：清单整个原子替换、正文写好后不再改，读到的总是完整的一份
//! （正文可能刚被清理掉，读的一方按"没有这一版"处理）。

use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use crate::storage::fs::{self, Access, FileLock};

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
            fs::replace(&path, body)?;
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
        fs::replace(&self.dir.join(format!("{key}.meta")), text.as_bytes())
    }

    /// 删掉这份名单不再被清单引用的正文，和被打断的写入留下的临时文件（[`fs::replace`]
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
                if stale || fs::temp_name(name).is_some() {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
}

/// 缓存目录的跨进程锁（docs/design/rule-set.md 7.5）。
pub type Lock = FileLock<'static>;

/// 等锁最多多久。
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
const LOCK_WHAT: &str = "缓存目录";

fn open_lock(path: &Path) -> anyhow::Result<File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("锁文件的目录 {}", dir.display()))?;
    }
    fs::open_lock(path).with_context(|| format!("锁文件 {}", path.display()))
}

/// 同步地等锁（最多 5 秒）；`cancel` 触发后不再取。
pub fn lock<'a>(path: &Path, cancel: &'a CancellationToken) -> anyhow::Result<FileLock<'a>> {
    let access = Access {
        gate: None,
        cancel: Some(cancel),
        wait: LOCK_WAIT,
    };
    FileLock::acquire(open_lock(path)?, LOCK_WHAT, access)
}

/// 在异步任务里等锁（最多 5 秒），不占着线程；`cancel` 触发后不再取。
pub async fn lock_async(path: &Path, cancel: &CancellationToken) -> anyhow::Result<Lock> {
    FileLock::acquire_async(open_lock(path)?, LOCK_WHAT, LOCK_WAIT, cancel).await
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
mod tests;
