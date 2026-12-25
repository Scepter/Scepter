//! 从输入到建好的运行时对象：启动、重载都走 [`assemble`]。缺的远程规则集在这里先下载
//! （docs/design/rule-set.md 7.4）：名单是规则的一部分，空着就启动的话，流量不会按用户写的走。

use std::sync::Arc;

use anyhow::bail;
use tokio_util::sync::CancellationToken;

use crate::blocking::blocking;
use crate::build::build_with;
use crate::dial::Dialer;
use crate::resource::{RuleSetStatus, Wanted};
use crate::storage::Inputs;
use crate::tunnel::{Carry, Tunnel};

/// 按 `inputs` 建好要运行的对象，所有检查都在这里做完。缺规则集时会联网下载；有一份下载不了就报错。
/// 必须在 tokio 运行时里调用，但建好的对象不绑定它，可以交给别的运行时启动。
///
/// 参数同 [`build_with`]。`carry` 是 Some 时有实例正在运行。
pub(crate) async fn assemble(
    inputs: &Arc<Inputs>,
    dialer: &Dialer,
    hosted: bool,
    carry: Option<Carry>,
    cancel: &CancellationToken,
) -> anyhow::Result<Tunnel> {
    let rule_sets = {
        let inputs = inputs.clone();
        blocking(cancel, move || inputs.rule_sets()).await?
    };
    if !rule_sets.missing().is_empty() {
        // 只用来下载的一份：不接流量、不起后台任务，和正在运行的没有关系
        let downloader = {
            let (inputs, dialer, sets) = (inputs.clone(), dialer.clone(), rule_sets.clone());
            blocking(cancel, move || {
                build_with(&inputs, sets, &dialer, hosted, None)
            })
            .await?
        };
        if carry.is_some() {
            // 正在运行的那一套用着同一把 WireGuard 私钥、同一个端口：要经它才能下载的，这里就下载不了
            downloader.stop_endpoints();
        }
        let lacking: Vec<String> = download(&downloader, Wanted::Missing, cancel)
            .await?
            .into_iter()
            .filter(|s| s.size.is_none())
            .map(|s| format!("{}：{}", s.tag, s.error.as_deref().unwrap_or("还没下载")))
            .collect();
        if !lacking.is_empty() {
            bail!("规则集没有下载成：{}", lacking.join("；"));
        }
    }
    let (inputs, dialer) = (inputs.clone(), dialer.clone());
    blocking(cancel, move || {
        build_with(&inputs, rule_sets, &dialer, hosted, carry.as_ref())
    })
    .await
}

/// 用 `tunnel` 下载规则集，下载来的直接填进它的规则集里，返回之后的状态。`tunnel` 只为这个建，用完收掉。
async fn download(
    tunnel: &Tunnel,
    wanted: Wanted<'_>,
    cancel: &CancellationToken,
) -> anyhow::Result<Vec<RuleSetStatus>> {
    let Some(updater) = tunnel.updater() else {
        return Ok(Vec::new());
    };
    let result = updater.update(wanted, cancel).await;
    // 代理的连接还要告诉对方关闭：等它们做完
    tunnel.shutdown().await;
    result?;
    let mut status = updater.status();
    // 没有在运行，不会自己再更新
    status.iter_mut().for_each(|s| s.next_at = None);
    Ok(status)
}

impl Inputs {
    /// 内核没在运行时更新远程规则集：`tag` 是 None 时更新全部。下载来的存进缓存，下次启动用。
    /// 返回更新之后的状态，每份成没成功看它的 `error`。`hosted` 同启动时。
    ///
    /// 内核在运行时要用 [`Control::update_rule_sets`](crate::Control::update_rule_sets)：这里更新的它看不到。
    /// 必须在 tokio 运行时里调用。取消时已经下载完的照样留着。
    pub async fn update_rule_sets(
        &self,
        tag: Option<&str>,
        hosted: bool,
        cancel: &CancellationToken,
    ) -> anyhow::Result<Vec<RuleSetStatus>> {
        let tunnel = build_with(self, self.rule_sets()?, &Dialer::default(), hosted, None)?;
        download(&tunnel, tag.map_or(Wanted::All, Wanted::One), cancel).await
    }
}

#[cfg(test)]
mod tests;
