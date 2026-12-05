//! 外部资源的来源：规则集（以后还有代理订阅）的内容从哪来（docs/design/rule-set.md 第 6、7 节）。
//!
//! 现在只有内联和本地文件。本地文件相对宿主给的资源目录（CLI 是主配置所在的目录，iOS 是 App Group 里的
//! `Library/Spectra/`），配置里不能写资源目录本身，也不能跑出它。
//!
//! 越界检查（解析符号链接后要在资源目录里）和打开之间没有加锁：要求宿主保证读取期间没有别人改资源目录
//! （CLI 是用户自己的目录，iOS 是 App 自己的容器）。

use std::borrow::Cow;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};

use anyhow::{Context, bail};

/// 一项资源的来源，各种资源的声明里写法相同。
pub enum ResourceSource<'a> {
    /// 写在配置里的原文。
    Inline(&'a str),
    /// 资源目录下的相对路径。
    Path(&'a str),
}

impl<'a> ResourceSource<'a> {
    /// 来源要恰好写一个。
    pub fn pick(inline: Option<&'a str>, path: Option<&'a str>) -> anyhow::Result<Self> {
        match (inline, path) {
            (Some(text), None) => Ok(ResourceSource::Inline(text)),
            (None, Some(path)) => Ok(ResourceSource::Path(path)),
            (None, None) => bail!("要写 inline 或 path"),
            (Some(_), Some(_)) => bail!("inline 和 path 只能写一个"),
        }
    }

    /// 读出内容，最多 `limit` 字节（按实际读到的算，不信文件大小，读到超出就停）。内联的不复制。
    /// 超出时的错误说明带上 `limit_note`（这个额度是怎么来的）。来源（inline 或路径）由调用方加在外层。
    pub fn read(
        &self,
        root: Option<&Path>,
        limit: usize,
        limit_note: &str,
    ) -> anyhow::Result<Cow<'a, str>> {
        let too_big = || anyhow::anyhow!("太大：{limit_note}（这次最多还能有 {limit} 字节）");
        match *self {
            ResourceSource::Inline(text) => {
                if text.len() > limit {
                    return Err(too_big());
                }
                Ok(Cow::Borrowed(text))
            }
            ResourceSource::Path(path) => match read_file(root, path, limit)? {
                Some(text) => Ok(Cow::Owned(text)),
                None => Err(too_big()),
            },
        }
    }

    /// 报错时说明来源：`inline`，或者带引号的路径。
    pub fn origin(&self) -> String {
        match self {
            ResourceSource::Inline(_) => "inline".to_string(),
            ResourceSource::Path(path) => format!("{path:?}"),
        }
    }
}

/// 超出 `limit` 时返回 None。
fn read_file(root: Option<&Path>, path: &str, limit: usize) -> anyhow::Result<Option<String>> {
    let Some(root) = root else {
        bail!("没有资源目录（只给了配置文本），只能用 inline");
    };
    let relative = Path::new(path);
    if path.is_empty() {
        bail!("路径是空的");
    }
    for component in relative.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir => bail!("不能有 `..`：要在资源目录里"),
            Component::RootDir | Component::Prefix(_) => {
                bail!("要写相对资源目录的路径，不能是绝对路径")
            }
        }
    }
    let root = root
        .canonicalize()
        .with_context(|| format!("资源目录 {} 不可用", root.display()))?;
    // 解析符号链接后再检查一次：链接也不能指到资源目录外面
    let full = root.join(relative).canonicalize()?;
    if !full.starts_with(&root) {
        bail!("指到了资源目录外面");
    }
    let file = open_nonblocking(&full)?;
    // 在打开的这个文件上判断，不再按路径查一次
    if !file.metadata()?.is_file() {
        bail!("不是普通文件");
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Ok(None);
    }
    String::from_utf8(bytes).map(Some).map_err(|e| {
        let at = e.utf8_error().valid_up_to();
        let line = e.as_bytes()[..at].iter().filter(|&&b| b == b'\n').count() + 1;
        anyhow::anyhow!("第 {line} 行不是 UTF-8")
    })
}

/// 不阻塞地打开：路径指向没有写端的 FIFO 时，普通的只读打开会一直等（iOS 上会卡住启动）。
/// 打开后由调用方确认是普通文件，普通文件的读不受 `O_NONBLOCK` 影响。
fn open_nonblocking(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(root: Option<&Path>, path: &str) -> anyhow::Result<String> {
        ResourceSource::Path(path)
            .read(root, 16, "测试")
            .map(|text| text.into_owned())
    }

    #[test]
    fn paths_stay_inside_root() {
        let dir = std::env::temp_dir().join(format!("spectra-resource-{}", std::process::id()));
        let root = dir.join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/a.rules"), "hello").unwrap();
        std::fs::write(dir.join("outside"), "secret").unwrap();
        std::fs::write(root.join("big"), "x".repeat(17)).unwrap();
        std::fs::write(root.join("bad"), b"ok\n\xff").unwrap();

        assert_eq!(read(Some(&root), "sub/a.rules").unwrap(), "hello");
        assert_eq!(read(Some(&root), "./sub/a.rules").unwrap(), "hello");
        let err = |path: &str| format!("{:#}", read(Some(&root), path).unwrap_err());
        assert!(err("../outside").contains(".."), "{}", err("../outside"));
        assert!(err("/etc/hosts").contains("绝对路径"));
        assert!(err("sub").contains("不是普通文件"));
        assert!(err("big").contains("太大"));
        assert!(err("bad").contains("第 2 行不是 UTF-8"));
        assert!(read(Some(&root), "missing").is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.join("outside"), root.join("link")).unwrap();
            assert!(err("link").contains("外面"), "{}", err("link"));
            // 没有写端的 FIFO：不能卡住（放在别的线程里，万一卡住测试也会失败而不是一直挂着）
            let fifo = std::ffi::CString::new(root.join("fifo").to_str().unwrap()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let (tx, rx) = std::sync::mpsc::channel();
            let fifo_root = root.clone();
            std::thread::spawn(move || {
                let _ = tx.send(format!("{:#}", read(Some(&fifo_root), "fifo").unwrap_err()));
            });
            let e = rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("打开 FIFO 卡住了");
            assert!(e.contains("不是普通文件"), "{e}");
        }
        let none = format!("{:#}", read(None, "sub/a.rules").unwrap_err());
        assert!(none.contains("只能用 inline"), "{none}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exactly_one_source() {
        assert!(ResourceSource::pick(Some("a"), None).is_ok());
        assert!(ResourceSource::pick(None, Some("a")).is_ok());
        assert!(ResourceSource::pick(None, None).is_err());
        assert!(ResourceSource::pick(Some("a"), Some("b")).is_err());
    }
}
