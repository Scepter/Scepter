//! 有运行状态（socket、连接、后台任务）的出站：换网时一起 reset，停止时一起回收。

use std::sync::{Arc, Mutex, MutexGuard};

use crate::outbound::Runtime;

pub(super) struct Runtimes(Mutex<Vec<Arc<dyn Runtime>>>);

impl Runtimes {
    pub fn new(runtimes: Vec<Arc<dyn Runtime>>) -> Self {
        Runtimes(Mutex::new(runtimes))
    }

    /// 用到时才登记的（direct 的 ping 出口）。登记过的不重复：多块 TUN 共用一个出口，换网时只能 reset 一次。
    pub fn add(&self, runtime: Arc<dyn Runtime>) {
        let mut runtimes = self.lock();
        // 只比地址：同一个对象经不同的 trait 转过来，vtable 可能不同
        let same = |r: &Arc<dyn Runtime>| std::ptr::addr_eq(Arc::as_ptr(r), Arc::as_ptr(&runtime));
        if !runtimes.iter().any(same) {
            runtimes.push(runtime);
        }
    }

    pub fn reset(&self) {
        for runtime in self.lock().iter() {
            runtime.reset();
        }
    }

    pub fn stop_now(&self) {
        for runtime in self.lock().iter() {
            runtime.stop_now();
        }
    }

    pub async fn shutdown(&self) {
        let runtimes = std::mem::take(&mut *self.lock());
        // 先全部停掉、收齐句柄再等：等的途中被取消时，后面的也已经停了（端口还回去了）
        let tasks: Vec<_> = runtimes.iter().flat_map(|r| r.shutdown()).collect();
        for task in tasks {
            let _ = task.await;
        }
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Arc<dyn Runtime>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}
