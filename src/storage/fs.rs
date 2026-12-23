//! 小文件的读写：严格地读、原子替换、跨进程锁。

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use tokio_util::sync::CancellationToken;

pub(crate) const CANCELLED: &str = "已取消";

/// 等锁时重试的间隔。
const LOCK_RETRY: Duration = Duration::from_millis(10);

/// 宿主对"持着锁"这段时间的许可。iOS 的 App 在共享容器里持着文件锁时被挂起会被系统杀掉（0xdead10cc），
/// 它要知道什么时候持着锁，后台时间用完后不能再去取（docs/design/storage.md 第 5 节）。
///
/// 每次试着加锁之前调 `enter`，返回 false 就不再试、报错；没拿到锁、或者放开锁**之后**调 `leave`。
pub trait LockGate: Sync {
    fn enter(&self) -> bool;
    fn leave(&self);
}

/// 怎么等跨进程锁。默认：最多等 10 秒，没有许可，不能取消。
#[derive(Clone, Copy)]
pub struct Access<'a> {
    /// 有许可时等多久由它决定，不看 `wait`。
    pub gate: Option<&'a dyn LockGate>,
    pub cancel: Option<&'a CancellationToken>,
    pub wait: Duration,
}

impl Default for Access<'_> {
    fn default() -> Self {
        Access {
            gate: None,
            cancel: None,
            wait: Duration::from_secs(10),
        }
    }
}

/// 锁文件上的跨进程排他锁（Unix 上是 `flock`，和 Swift 那边的 `SharedLock` 是同一种），drop 时释放；
/// 进程死了随文件关闭释放。锁文件不会被替换、删除。只在同步的短段里持有。
pub(crate) struct FileLock<'a> {
    /// 只有 drop 时才取走。
    file: Option<File>,
    gate: Option<&'a dyn LockGate>,
}

impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        // 先放锁（关掉文件一定会放开），再告诉宿主出来了：它这时才能交还后台时间
        drop(self.file.take());
        if let Some(gate) = self.gate {
            gate.leave();
        }
    }
}

/// 打开（没有就建）锁文件。不建它的目录。
pub(crate) fn open_lock(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    private(&mut options);
    options.open(path)
}

fn try_lock(file: &File) -> anyhow::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(e)) if e.kind() == std::io::ErrorKind::Interrupted => Ok(false),
        Err(TryLockError::Error(e)) => Err(e).context("加锁"),
    }
}

impl<'a> FileLock<'a> {
    /// 同步地等锁。`what` 是报错时锁着的东西的名字。
    pub fn acquire(file: File, what: &str, access: Access<'a>) -> anyhow::Result<Self> {
        // 有许可时没有期限；加不出来（太久）也当作没有
        let deadline = match access.gate {
            Some(_) => None,
            None => Instant::now().checked_add(access.wait),
        };
        loop {
            if access.cancel.is_some_and(|c| c.is_cancelled()) {
                bail!(CANCELLED);
            }
            // 先进许可再试：拿到锁的那一刻已经在里面，后台时间不会在这之间被交还
            if access.gate.is_some_and(|g| !g.enter()) {
                bail!("App 进入后台，没有完成");
            }
            let locked = try_lock(&file);
            if matches!(locked, Ok(true)) {
                return Ok(FileLock {
                    file: Some(file),
                    gate: access.gate,
                });
            }
            if let Some(gate) = access.gate {
                gate.leave();
            }
            locked?;
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                bail!("{what}被别的进程占着（等了 {} 秒）", access.wait.as_secs());
            }
            std::thread::sleep(LOCK_RETRY);
        }
    }
}

impl FileLock<'static> {
    /// 在异步任务里等锁，不占着线程。
    pub async fn acquire_async(
        file: File,
        what: &str,
        wait: Duration,
        cancel: &CancellationToken,
    ) -> anyhow::Result<Self> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if cancel.is_cancelled() {
                bail!(CANCELLED);
            }
            if try_lock(&file)? {
                return Ok(FileLock {
                    file: Some(file),
                    gate: None,
                });
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("{what}被别的进程占着（等了 {} 秒）", wait.as_secs());
            }
            tokio::time::sleep(LOCK_RETRY).await;
        }
    }
}

/// 只读地打开已有的锁文件：不能写这个目录的进程（只读的文件系统、别的用户的目录）照样能和写的一方互斥。
pub(crate) fn open_lock_read_only(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    private(&mut options);
    options.open(path)
}

/// 只有自己能读写，不跟随符号链接（Unix）。
fn private(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW).mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = options;
}

/// 严格地读一个小文件：不存在是 None；符号链接（Unix 上）、不是普通文件、超过 `limit`、读不出来都报错
/// （调用方不能把读不到的当成没有，再拿空的覆盖它）。
pub(crate) fn read_strict(path: &Path, limit: usize) -> anyhow::Result<Option<Vec<u8>>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // 不阻塞：没有写端的 FIFO 不能把启动卡住
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.is_file() {
        bail!("不是普通文件");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        bail!("超过 {limit} 字节");
    }
    Ok(Some(bytes))
}

/// 原子替换 `path`：写同目录下独占创建、不跟随链接的临时文件（名字见 [`temp_name`]，权限 0600），
/// fsync，rename，再 fsync 目录。失败时原来的文件不变。
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("x");
    let mut suffix = [0u8; TEMP_SUFFIX];
    getrandom::fill(&mut suffix).context("随机数")?;
    let suffix: String = suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".{name}.{suffix}.tmp"));
    let write = || -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        private(&mut options);
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        // 目录也 fsync：rename 本身落盘（失败不致命，有的文件系统不支持）
        if let Ok(dir) = File::open(dir) {
            let _ = dir.sync_all();
        }
        Ok(())
    };
    write().map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        anyhow::Error::from(e).context(format!("写 {}", path.display()))
    })
}

/// 临时文件名里随机后缀的字节数（写成两倍长的十六进制）。
pub(crate) const TEMP_SUFFIX: usize = 8;

/// `name` 是不是 [`replace`] 起的临时文件名（`.<目标文件名>.<随机后缀>.tmp`），是就返回目标文件名。
/// 进程在 rename 之前被杀掉会留下它，由持锁的写入者清掉。
pub(crate) fn temp_name(name: &str) -> Option<&str> {
    let (target, suffix) = name
        .strip_prefix('.')?
        .strip_suffix(".tmp")?
        .rsplit_once('.')?;
    let ours = !target.is_empty()
        && suffix.len() == TEMP_SUFFIX * 2
        && suffix.bytes().all(|b| b.is_ascii_hexdigit());
    ours.then_some(target)
}
