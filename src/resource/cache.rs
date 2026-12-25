//! 下载下来的规则集在磁盘上的样子（docs/design/rule-set.md 7.2）：`<缓存目录>/rule-sets/` 下，一份名单一个文件。
//!
//! 第一行是 ETag（没有就是空行），后面是原文；修改时间是上次确认它还是最新的时间。整个文件原子替换，
//! 读到的总是完整的一份，不用锁。只有检查过、能用的内容才写进来。随时可能被系统清掉。

use std::fs::{File, FileTimes, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};

use crate::ruleset::SOURCE_LIMIT;
use crate::storage::fs;

/// 子目录名：以后代理订阅用别的目录。
const SUBDIR: &str = "rule-sets";
/// 第一行最多多少字节：ETag 的上限（http.rs）加换行，留些富余。
const HEAD_LIMIT: usize = 1024;
/// 写到一半的进程被杀掉会留下临时文件，这么久以后清掉：早就不会有人在写了。
const TEMP_EXPIRES: Duration = Duration::from_secs(3600);

/// 缓存目录。随时可能被清掉，所以每次按路径打开。
#[derive(Clone, Debug)]
pub struct Cache {
    dir: PathBuf,
}

/// 读出来的一份。
pub struct Cached {
    pub etag: Option<String>,
    pub text: String,
}

/// 一份名单的文件名。tag 不原样进文件名（没有路径穿越）；换了 URL 就是另一份，不会用错旧内容。
pub fn cache_key(tag: &str, url: &str) -> String {
    let digest = Sha256::digest(format!("{tag}\n{url}"));
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

impl Cache {
    /// `root` 是宿主给的缓存目录。不碰磁盘。
    pub fn new(root: &Path) -> Self {
        Cache {
            dir: root.join(SUBDIR),
        }
    }

    fn path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.cache"))
    }

    /// 没有是 None。
    fn open(&self, key: &str, write: bool) -> anyhow::Result<Option<File>> {
        let mut options = OpenOptions::new();
        options.read(true).write(write);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = match options.open(self.path(key)) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context("打开缓存"),
        };
        if !file.metadata()?.is_file() {
            bail!("缓存不是普通文件");
        }
        Ok(Some(file))
    }

    pub fn load(&self, key: &str) -> anyhow::Result<Option<Cached>> {
        let Some(file) = self.open(key, false)? else {
            return Ok(None);
        };
        let mut reader = BufReader::new(file.take((HEAD_LIMIT + SOURCE_LIMIT) as u64 + 1));
        let etag = head(&mut reader)?;
        let mut text = String::new();
        reader.read_to_string(&mut text).context("读缓存")?;
        if text.len() > SOURCE_LIMIT {
            bail!("缓存太大");
        }
        Ok(Some(Cached { etag, text }))
    }

    /// 磁盘上那一份的 ETag。没有文件、读不出来、没有 ETag 都是 None。
    pub fn etag(&self, key: &str) -> Option<String> {
        let file = self.open(key, false).ok()??;
        head(&mut BufReader::new(file)).ok()?
    }

    /// 上次确认还是最新的时间。没有是 None。
    pub fn checked_at(&self, key: &str) -> Option<SystemTime> {
        self.open(key, false)
            .ok()??
            .metadata()
            .ok()?
            .modified()
            .ok()
    }

    /// 刚确认过 ETag 是 `etag` 的那一份还是最新的。磁盘上已经不是它了（没了、换了）返回 false。
    pub fn touch(&self, key: &str, etag: &str) -> anyhow::Result<bool> {
        let Some(file) = self.open(key, true)? else {
            return Ok(false);
        };
        // 看的和改的是同一个打开的文件：之后被换掉也不会给别的内容续期
        if head(&mut BufReader::new(&file))?.as_deref() != Some(etag) {
            return Ok(false);
        }
        file.set_times(FileTimes::new().set_modified(SystemTime::now()))
            .context("更新缓存的时间")?;
        Ok(true)
    }

    pub fn store(&self, key: &str, etag: Option<&str>, text: &str) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.dir)
            .with_context(|| format!("建缓存目录 {}", self.dir.display()))?;
        self.sweep();
        let etag = etag.unwrap_or_default();
        fs::replace(&self.path(key), &[etag.as_bytes(), b"\n", text.as_bytes()])
    }

    /// 清掉没写完就被打断的。只是打扫，不成也不要紧。
    fn sweep(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let target = name.to_str().and_then(fs::temp_name);
            let abandoned = target.is_some_and(|t| t.ends_with(".cache"))
                && entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .is_ok_and(|at| at.elapsed().is_ok_and(|age| age > TEMP_EXPIRES));
            if abandoned {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// 读第一行：ETag。
fn head(reader: &mut impl BufRead) -> anyhow::Result<Option<String>> {
    let mut line = Vec::new();
    reader
        .take(HEAD_LIMIT as u64)
        .read_until(b'\n', &mut line)
        .context("读缓存")?;
    if line.pop() != Some(b'\n') {
        bail!("缓存的格式不对");
    }
    let etag = String::from_utf8(line).context("缓存的格式不对")?;
    Ok((!etag.is_empty()).then_some(etag))
}

#[cfg(test)]
mod tests;
