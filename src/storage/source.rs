//! 文件来源 [`FileSource`] 和一次取定的输入 [`Inputs`]。

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};

use super::fs::Access;
use super::policy::{Choice, PolicyProblems, PolicyStore, SavedPolicy};
use crate::mode::ModeInfo;
use crate::{
    build::GroupPreview,
    config::{Config, Defaults},
};

/// 内核的文件在哪。只能由宿主给，配置里不能写。路径在构造时定下来，之后换工作目录不影响。
#[derive(Debug, Clone)]
pub struct FileSource {
    config: PathBuf,
    /// 资源目录：规则集的 `path` 相对它。
    pub(crate) resources: PathBuf,
    /// 丢了就找不回来的数据。
    state: PathBuf,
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
        Ok(FileSource {
            resources: dir.into(),
            state: dir.join(".scepter-state").join(name),
            cache: dir.join(".scepter-cache"),
            config,
        })
    }

    /// 一个专用的目录（iOS 的 App Group）：`root` 里是 `config.yaml`、规则集文件和状态，不能被系统清理；
    /// `cache` 是可以被清理的缓存目录。
    pub fn shared(root: impl AsRef<Path>, cache: impl AsRef<Path>) -> anyhow::Result<Self> {
        let root = std::path::absolute(root).context("数据目录")?;
        Ok(FileSource {
            config: root.join("config.yaml"),
            resources: root.clone(),
            state: root,
            cache: std::path::absolute(cache).context("缓存目录")?,
        })
    }

    pub(crate) fn policy(&self) -> PolicyStore {
        PolicyStore::new(&self.state)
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
        let store = self.policy();
        let Some((bytes, raw)) = store.read_with(access, || self.read_config())? else {
            return Ok(None);
        };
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
            files: Some(self.clone()),
            saved,
            digest: Some(digest),
            problems,
        }))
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

/// 一次取定的输入：解析好的配置和同一刻保存的策略。预览、下载规则集、启动都用它，之后文件再变也不影响。
///
/// 从 [`FileSource::load`] 来；也可以从只有文本的 [`Config`] 转换：没有文件来源，规则集只能用 `inline`，
/// 切换只在这次运行有效。
#[derive(Debug)]
pub struct Inputs {
    pub(crate) config: Config,
    pub(crate) files: Option<FileSource>,
    pub(crate) saved: SavedPolicy,
    digest: Option<[u8; 32]>,
    problems: PolicyProblems,
}

impl From<Config> for Inputs {
    fn from(config: Config) -> Self {
        Inputs {
            config,
            files: None,
            saved: SavedPolicy::default(),
            digest: None,
            problems: PolicyProblems::default(),
        }
    }
}

/// 启动时会是什么样：各分组（按书写顺序）和出站模式。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Preview {
    pub groups: Vec<GroupPreview>,
    pub mode: ModeInfo,
    pub problems: PolicyProblems,
}

/// [`Inputs::preselect`] 的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preselected {
    Saved,
    /// 配置文件已经不是这一份：没有写。
    ConfigChanged,
}

impl Inputs {
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// 配置文件原始字节的 SHA-256。没有文件来源时是 None。
    pub fn digest(&self) -> Option<[u8; 32]> {
        self.digest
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

    /// 不需要实例，也不建任何运行时对象、不读名单、不联网：给 App 在隧道没运行时显示、预选
    /// （docs/design/groups.md 7.1）。规则和启动时完全相同（同一份代码），但只检查分组和模式的目标，
    /// 路由、DNS、TUN 的错误要到启动时才报。
    pub fn preview(&self) -> anyhow::Result<Preview> {
        let (groups, mode) = self.config.preview(&self.saved)?;
        Ok(Preview {
            groups,
            mode,
            problems: self.problems.clone(),
        })
    }

    /// 实例没在运行时预先选好，下次启动生效。按这一份配置检查，持锁确认配置文件还是这一份才写。
    /// 会阻塞（等锁、写盘）。
    pub fn preselect(&self, choice: &Choice, access: Access<'_>) -> anyhow::Result<Preselected> {
        let Some(files) = &self.files else {
            bail!("没有文件来源（只给了配置文本），不能保存");
        };
        // 模式的目标也在这里检查
        let (groups, _) = self.config.preview(&self.saved)?;
        if let Choice::Member { group, member } = choice {
            let found = groups
                .iter()
                .find(|g| &g.tag == group)
                .with_context(|| format!("分组 `{group}` 不存在"))?;
            if found.kind != "selector" {
                bail!("分组 {group} 是自动选择的，只有 selector 能手动切换");
            }
            if !found.members.iter().any(|m| &m.tag == member) {
                bail!("`{member}` 不是分组 {group} 的成员");
            }
        }
        // 持着锁重读管道会一直卡住
        if std::fs::metadata(&files.config).is_ok_and(|m| !m.is_file()) {
            bail!("配置不是普通文件，不能预选");
        }
        let store = files.policy();
        let _lock = store.lock_for_write(access)?;
        let now = files.read_config()?.map(|b| Sha256::digest(&b).into());
        if now != self.digest {
            return Ok(Preselected::ConfigChanged);
        }
        store.commit(choice)?;
        Ok(Preselected::Saved)
    }

    /// 更新远程规则集（docs/design/rule-set.md 7.5）：不需要实例、不开隧道也行，下载的只写成候选版本，
    /// 下次启动的本地准备再换上。必须在 tokio 运行时里调用。
    pub async fn update_resources(
        &self,
        request: crate::resource::UpdateRequest<'_>,
    ) -> anyhow::Result<crate::resource::UpdateReport> {
        crate::resource::update(self, request).await
    }

    /// 远程规则集的状态（磁盘上的版本），不联网。
    pub fn resource_status(&self) -> anyhow::Result<Vec<crate::resource::SetStatus>> {
        crate::resource::status(self)
    }
}

#[cfg(test)]
mod tests;
