//! 内核的文件：从哪来、怎么读写（docs/design/storage.md）。
//!
//! 位置由宿主用 [`FileSource`] 指定，配置里不能写；内核负责读配置、读写自己的状态和缓存。
//! 主配置和本地规则集只读。
//!
//! - [`source`]：[`FileSource`] 和一次取定的输入 [`Inputs`]；
//! - [`policy`]：用户显式选过的分组选择、出站模式的保存；
//! - [`fs`]：原子替换、跨进程锁，规则集的缓存也用。

pub(crate) mod fs;
mod policy;
mod source;

pub use fs::{Access, LockGate};
pub use policy::{Choice, Persistence, PolicyProblems, Selections, Stopped};
pub(crate) use policy::{PolicyWriter, SavedPolicy};
pub use source::{FileSource, Inputs, Preselected, Preview};
