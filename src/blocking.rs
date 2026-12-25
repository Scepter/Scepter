//! 在阻塞线程上跑同步的重活：整份检查配置、读写缓存（核对正文、fsync）。

use std::sync::{Arc, Mutex};

use anyhow::bail;
use tokio_util::sync::CancellationToken;

use crate::storage::fs::CANCELLED;

/// 跑 `work`，不占着运行时的工作线程：iOS 的扩展只有两个，几十毫秒的重活会让排在同一个线程上的转发、DNS 应答都等着。
///
/// `cancel` 触发时：还没轮到它就放弃，连同它拿着的东西（文件锁、正文）当场丢掉；已经开始的等它做完，
/// 返回之后不会还有工作在后台改文件。还没轮到的不能等：宿主的阻塞线程可能只有一个，正被等着我们停下的人占着。
pub(crate) async fn blocking<T: Send + 'static>(
    cancel: &CancellationToken,
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    if cancel.is_cancelled() {
        bail!(CANCELLED);
    }
    // 谁先取走谁算数：开始跑，或者放弃。排着队的只弱引用：这个 future 被直接丢掉时，工作也跟着丢掉
    let slot = Arc::new(Mutex::new(Some(work)));
    let take = |slot: &Mutex<Option<_>>| slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    let queued = Arc::downgrade(&slot);
    let mut task =
        tokio::task::spawn_blocking(
            move || match queued.upgrade().and_then(|slot| take(&slot)) {
                Some(work) => work(),
                None => bail!(CANCELLED),
            },
        );
    let done = tokio::select! {
        done = &mut task => done,
        () = cancel.cancelled() => {
            if take(&slot).is_some() {
                bail!(CANCELLED);
            }
            task.await
        }
    };
    match done {
        Ok(result) => result,
        Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
        Err(e) => bail!("后台任务没有完成: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// 唯一的阻塞线程被占着：取消后马上返回，工作连同它拿着的东西已经丢掉，不等轮到它。
    #[test]
    fn gives_up_when_not_started() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        runtime.block_on(async {
            let busy = tokio::task::spawn_blocking(move || held.recv());
            let cancel = CancellationToken::new();
            let lock = Arc::new(());
            let holding = lock.clone();
            let work = blocking(&cancel, move || {
                drop(holding);
                Ok(())
            });
            let later = async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                cancel.cancel();
            };
            let both = async { tokio::join!(work, later).0 };
            let done = tokio::time::timeout(Duration::from_secs(5), both).await;
            assert!(done.expect("没有放弃").is_err());
            assert_eq!(Arc::strong_count(&lock), 1, "还拿着");
            // 直接丢掉 future 也一样
            let holding = lock.clone();
            let never = CancellationToken::new();
            let work = blocking(&never, move || {
                drop(holding);
                Ok(())
            });
            let dropped = tokio::time::timeout(Duration::from_millis(20), work).await;
            assert!(dropped.is_err());
            assert_eq!(Arc::strong_count(&lock), 1, "还拿着");
            release.send(()).unwrap();
            busy.await.unwrap().unwrap();
        });
    }
}
