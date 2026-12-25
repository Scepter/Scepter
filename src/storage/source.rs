//! 文件来源 [`FileSource`] 和一次取定的输入 [`Inputs`]。

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};

use super::fs::{self, Access};
use super::policy::{Choice, PolicyProblems, PolicyStore, SavedPolicy};
use crate::config::{Config, Defaults};
use crate::resource::{self, Cache, RuleSetStatus};
use crate::ruleset::{RuleSets, Sources};

/// 用哪一份配置，在 `root` 里。
const CURRENT: &str = "current";
const CURRENT_LIMIT: usize = 256;
/// 放各份配置的目录，在 `root` 里。
const CONFIGS: &str = "configs";

/// 内核的文件在哪。只能由宿主给，配置里不能写。路径在构造时定下来，之后换工作目录不影响。
#[derive(Debug, Clone)]
pub struct FileSource {
    config: PathBuf,
    /// 资源目录：规则集的 `path` 相对它。
    pub(crate) resources: PathBuf,
    /// 丢了就找不回来的数据。
    state: PathBuf,
    /// 只跟着这份配置的状态（分组选择）。只有一份配置时就是 `state`。
    own: PathBuf,
    /// 有好几份配置可以换（[`shared`](Self::shared)）：每次读输入时在 `state` 里看用哪一份。
    many: bool,
    /// 可以重新下载的数据，随时可能被清掉。
    pub(crate) cache: PathBuf,
}

impl FileSource {
    /// 主配置文件的路径，其余的都放在它旁边（CLI）：规则集的 `path` 相对它所在的目录，状态在
    /// `.scepter-state/<配置文件名>/`，缓存在 `.scepter-cache/`。
    ///
    /// 状态按配置文件名分开：同一个目录里的两份配置可能有同名的分组，意思却不一样。
    pub fn at(config: impl AsRef<Path>) -> anyhow::Result<Self> {
        let config = std::path::absolute(config).context("配置文件的路径")?;
        let (Some(dir), Some(name)) = (config.parent(), config.file_name()) else {
            bail!("{} 不是文件的路径", config.display());
        };
        let state = dir.join(".scepter-state").join(name);
        Ok(FileSource {
            resources: dir.into(),
            own: state.clone(),
            state,
            many: false,
            cache: dir.join(".scepter-cache"),
            config,
        })
    }

    /// 一个专用的目录（iOS 的 App Group）：`root` 里是配置、规则集文件和状态，不能被系统清理；
    /// `cache` 是可以被清理的缓存目录。
    ///
    /// 可以有好几份配置，各在 `root/configs/<编号>/` 里，分组选择也在那里；`root/current` 写着用哪一份的编号，
    /// 由宿主持锁替换。没有 `current` 时用 `root/config.yaml`，分组选择就在 `root` 里。
    /// 每次读输入时重新看，重载也是：换了 `current` 再重载就换到另一份。
    pub fn shared(root: impl AsRef<Path>, cache: impl AsRef<Path>) -> anyhow::Result<Self> {
        let root = std::path::absolute(root).context("数据目录")?;
        Ok(FileSource {
            config: root.join("config.yaml"),
            resources: root.clone(),
            own: root.clone(),
            state: root,
            many: true,
            cache: std::path::absolute(cache).context("缓存目录")?,
        })
    }

    pub(crate) fn policy(&self) -> PolicyStore {
        PolicyStore::new(&self.state, &self.own)
    }

    /// 定下现在用的是哪一份配置，要持锁。
    fn resolve(&self) -> anyhow::Result<FileSource> {
        let mut files = self.clone();
        if !self.many {
            return Ok(files);
        }
        let current = fs::read_strict(&self.state.join(CURRENT), CURRENT_LIMIT)
            .context("读不出现在用哪一份配置")?;
        files.own = match &current {
            None => self.state.clone(),
            Some(id) => {
                let id = std::str::from_utf8(id).unwrap_or_default().trim();
                // 只能是 configs 里的一个目录名
                if id.is_empty() || id.starts_with('.') || id.contains(['/', '\\', '\0']) {
                    bail!("{CURRENT} 里的配置编号不对");
                }
                self.state.join(CONFIGS).join(id)
            }
        };
        files.config = files.own.join("config.yaml");
        Ok(files)
    }

    /// 读配置和保存的策略。没有配置文件时报错。
    pub fn load(&self, defaults: &Defaults) -> anyhow::Result<Inputs> {
        self.load_with(defaults, Access::default())?
            .with_context(|| format!("没有配置文件 {}", self.config.display()))
    }

    /// 同 [`load`](Self::load)，没有配置文件时是 None。
    ///
    /// 配置和策略在同一次持锁里读出来，是同一刻的；解析在锁外。
    pub fn load_with(
        &self,
        defaults: &Defaults,
        access: Access<'_>,
    ) -> anyhow::Result<Option<Inputs>> {
        self.load_by(defaults, access, Self::read_config)
    }

    /// 重载时再读一遍。配置要是普通文件：管道读过就没了，再读会一直等，停止也等不完。
    pub(crate) fn load_again(
        &self,
        defaults: &Defaults,
        access: Access<'_>,
    ) -> anyhow::Result<Inputs> {
        self.load_by(defaults, access, Self::read_regular)?
            .with_context(|| format!("没有配置文件 {}", self.config.display()))
    }

    fn load_by(
        &self,
        defaults: &Defaults,
        access: Access<'_>,
        read: impl FnOnce(&Self) -> anyhow::Result<Option<Vec<u8>>>,
    ) -> anyhow::Result<Option<Inputs>> {
        let read = || {
            let files = self.resolve()?;
            let bytes = read(&files)?;
            Ok(bytes.map(|bytes| ((bytes, files.clone()), files.policy())))
        };
        let Some(((bytes, files), raw)) = self.policy().read_with(access, read)? else {
            return Ok(None);
        };
        let store = files.policy();
        let digest = Sha256::digest(&bytes).into();
        let text = std::str::from_utf8(&bytes).context("配置要用 UTF-8 编码")?;
        let config = Config::parse_with(text, defaults)?;
        // iOS 上资源和状态在同一个目录：第一次保存就会把这份名单整个换掉
        for set in &config.rule_sets {
            if let Some(path) = &set.path
                && let Ok(path) = self.resources.join(path).canonicalize()
                && store.owns(&path)
            {
                bail!(
                    "规则集 {} 的 path 是内核自己的状态文件，要换个名字",
                    set.tag
                );
            }
        }
        let (saved, problems) = raw.parse();
        Ok(Some(Inputs {
            config,
            files: Some(files),
            defaults: defaults.clone(),
            saved,
            digest: Some(digest),
            problems,
        }))
    }

    /// 实例没在运行时保存一次选择：持锁确认配置文件还是摘要为 `digest` 的那一份才写，不是就返回 false。
    /// 会阻塞（等锁、写盘）。
    pub(crate) fn save_if_unchanged(
        &self,
        choice: &Choice,
        digest: Option<[u8; 32]>,
        access: Access<'_>,
    ) -> anyhow::Result<bool> {
        // 持着锁重读管道会一直卡住
        if std::fs::metadata(&self.config).is_ok_and(|m| !m.is_file()) {
            bail!("配置不是普通文件，不能预选");
        }
        let store = self.policy();
        let _lock = store.lock_for_write(access)?;
        let now = self.read_config()?.map(|b| Sha256::digest(&b).into());
        if now != digest {
            return Ok(false);
        }
        store.commit(choice)?;
        Ok(true)
    }

    /// 同 [`read_config`](Self::read_config)，不是普通文件时报错，任何时候都不会卡住：
    /// 看的是打开的那一个，不是路径，看完再被换掉也不要紧。
    fn read_regular(&self) -> anyhow::Result<Option<Vec<u8>>> {
        let failed = || format!("读取配置 {} 失败", self.config.display());
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // 没有写端的 FIFO 不能把打开卡住
            options.custom_flags(libc::O_NONBLOCK);
        }
        let mut file = match options.open(&self.config) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(failed),
        };
        if !file.metadata().with_context(failed)?.is_file() {
            bail!("配置不是普通文件，不能重载");
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).with_context(failed)?;
        Ok(Some(bytes))
    }

    /// 位置是宿主给的：可以是符号链接，也可以是管道。
    fn read_config(&self) -> anyhow::Result<Option<Vec<u8>>> {
        match std::fs::read(&self.config) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("读取配置 {} 失败", self.config.display())),
        }
    }
}

/// 一次取定的输入：解析好的配置和同一刻保存的策略。预览、更新规则集、启动都用它，之后文件再变也不影响。
///
/// 从 [`FileSource::load`] 来；也可以从只有文本的 [`Config`] 转换：没有文件来源，规则集只能用 `inline`，
/// 切换只在这次运行有效。
#[derive(Debug)]
pub struct Inputs {
    pub(crate) config: Config,
    pub(crate) files: Option<FileSource>,
    /// 解析时用的默认值，重载时再用一次。
    pub(crate) defaults: Defaults,
    pub(crate) saved: SavedPolicy,
    digest: Option<[u8; 32]>,
    pub(crate) problems: PolicyProblems,
}

impl From<Config> for Inputs {
    fn from(config: Config) -> Self {
        Inputs {
            config,
            files: None,
            defaults: Defaults::default(),
            saved: SavedPolicy::default(),
            digest: None,
            problems: PolicyProblems::default(),
        }
    }
}

impl Inputs {
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// 配置文件原始字节的 SHA-256。没有文件来源时是 None。
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.digest
    }

    /// 下载下来的规则集放在哪。没有文件来源时是 None。
    pub(crate) fn cache(&self) -> Option<Cache> {
        self.files.as_ref().map(|f| Cache::new(&f.cache))
    }

    fn sources(&self) -> Sources<'_> {
        Sources {
            resource_dir: self.files.as_ref().map(|f| f.resources.as_path()),
            cache: self.cache(),
        }
    }

    /// 读取、解析所有规则集。远程的用下载好的，还没下载的先空着。
    pub(crate) fn rule_sets(&self) -> anyhow::Result<Arc<RuleSets>> {
        let config = &self.config;
        RuleSets::load(&config.rule_sets, &config.dns.rule_sets(), &self.sources()).map(Arc::new)
    }

    /// 内核没在运行时，远程规则集的状态：磁盘上有什么。不联网。会读、解析所有名单，要一会儿。
    /// 在运行时问 [`Control::rule_sets`](crate::Control::rule_sets)。
    pub fn rule_set_status(&self) -> anyhow::Result<Vec<RuleSetStatus>> {
        resource::offline_status(&self.config, &self.sources())
    }

    /// 启动时把读策略文件遇到的问题记进日志：读的时候宿主可能还没装上日志。
    pub(crate) fn log_problems(&self) {
        for problem in [&self.problems.selections, &self.problems.mode]
            .into_iter()
            .flatten()
        {
            tracing::warn!("{problem}");
        }
    }
}

#[cfg(test)]
mod tests;
