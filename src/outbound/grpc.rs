//! grpc 传输层的连接池：一个节点的所有 TCP 和 UDP 通道共用少数几条 HTTP/2 连接（docs/design/grpc.md 第 3 节）。
//!
//! - 连接第一次用时才建；同一条 detour 路径上的复用，流数到了上限才再建一条。同时来的几个请求只建一条。
//! - 连接上没有流 90 秒后自己关；对方关闭、GOAWAY、不回应 PING 的不再用，下一次用时重建。
//! - 换网（[`Runtime::reset`]）、停止时关掉所有连接，正在建的也放弃。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::Runtime;
use crate::dial::Stream;
use crate::transport::grpc::{Conn, GrpcStream, Request, Windows};

/// 一条连接上最多开几个流（对方允许的更少时按对方的）。所有流共用一条 TCP 连接的拥塞窗口和接收窗口，
/// 丢一个包、几个不读数据的流都会拖住整条连接，所以不把所有流都压在一条上。
const MAX_STREAMS: usize = 64;

pub struct Pool {
    tag: String,
    request: Request,
    windows: Windows,
    state: Arc<Mutex<State>>,
    /// 建连时拿着，同一条路径上同时来的请求只建一条；不同路径互不挡着。
    connecting: Mutex<HashMap<Vec<String>, Weak<tokio::sync::Mutex<()>>>>,
    /// 代次变了（换网、停止）的通知：正在建的连接立刻放弃，不占着建连锁。
    changed: watch::Sender<u64>,
}

#[derive(Default)]
struct State {
    /// 换网、停止时加一：之前开始建的连接建好了也不用。
    generation: u64,
    /// 停止了：不再建新连接。
    stopped: bool,
    next: u64,
    conns: Vec<Entry>,
    /// 所有还没结束的驱动任务，停止时等它们退出。
    drivers: Vec<JoinHandle<()>>,
}

struct Entry {
    id: u64,
    path: Vec<String>,
    conn: Arc<Conn>,
}

impl Pool {
    pub fn new(tag: &str, request: Request, windows: Windows) -> Self {
        Pool {
            tag: tag.to_owned(),
            request,
            windows,
            state: Arc::default(),
            connecting: Mutex::default(),
            changed: watch::Sender::new(0),
        }
    }

    #[cfg(test)]
    pub fn request(&self) -> &Request {
        &self.request
    }

    /// 在 `path`（detour 路径的键，本机直接连是空的）上开一个流，没有能用的连接就用 `dial` 建一条。
    /// `dial` 连到服务器、握完 TLS，只在要新建时才调。
    pub async fn open<F>(
        &self,
        path: Vec<String>,
        dial: impl FnOnce() -> F,
    ) -> io::Result<GrpcStream>
    where
        F: Future<Output = io::Result<(Stream, SocketAddr)>>,
    {
        if let Some(stream) = self.reuse(&path).await {
            return Ok(stream);
        }
        let lock = {
            let mut locks = self.connecting.lock().unwrap();
            locks.retain(|_, l| l.strong_count() > 0);
            match locks.get(&path).and_then(Weak::upgrade) {
                Some(lock) => lock,
                None => {
                    let lock = Arc::new(tokio::sync::Mutex::new(()));
                    locks.insert(path.clone(), Arc::downgrade(&lock));
                    lock
                }
            }
        };
        let _guard = lock.lock().await;
        // 等锁的时候别人可能已经建好了
        if let Some(stream) = self.reuse(&path).await {
            return Ok(stream);
        }
        let mut changed = self.changed.subscribe();
        let generation = {
            let state = self.state.lock().unwrap();
            if state.stopped {
                return Err(self.aborted("内核在停止"));
            }
            changed.borrow_and_update();
            state.generation
        };
        let connect = async {
            let (stream, peer) = dial().await?;
            // 不再开新流的也算：上面的流还占着窗口
            let live = self.state.lock().unwrap().conns.len();
            Conn::start(stream, peer, self.windows.for_nth(live)).await
        };
        let (conn, driver) = tokio::select! {
            conn = connect => conn?,
            _ = changed.changed() => return Err(self.aborted("网络变了，放弃换网前开始建的连接")),
        };
        let conn = Arc::new(conn);
        // 先占住流再放进池里：别的请求不会把名额占满
        let stream = conn
            .open(&self.request, MAX_STREAMS)?
            .ok_or_else(|| self.aborted("对方一个流都不让开"))?;
        let mut state = self.state.lock().unwrap();
        if state.generation != generation || state.stopped {
            return Err(self.aborted("网络变了，放弃换网前开始建的连接"));
        }
        let id = state.next;
        state.next += 1;
        let pool = Arc::downgrade(&self.state);
        state.drivers.retain(|t| !t.is_finished());
        state.drivers.push(tokio::spawn(async move {
            driver.await;
            // 连接结束了：从池里摘掉，之后没人用这个节点时也不留着它
            let removed = pool.upgrade().and_then(|pool| {
                let mut state = pool.lock().unwrap();
                let at = state.conns.iter().position(|e| e.id == id)?;
                Some(state.conns.swap_remove(at))
            });
            drop(removed);
        }));
        state.conns.push(Entry { id, path, conn });
        tracing::debug!("{} 建了一条 gRPC 连接，连到 {}", self.tag, stream.peer());
        Ok(stream)
    }

    /// 在已有的连接上开流：流最少的那条。很久没动静的先确认还活着，不行就不再用它，换下一条。
    async fn reuse(&self, path: &[String]) -> Option<GrpcStream> {
        loop {
            let conns: Vec<Arc<Conn>> = {
                let state = self.state.lock().unwrap();
                let mine = state.conns.iter().filter(|e| e.path == path);
                mine.map(|e| e.conn.clone()).collect()
            };
            let usable = conns.iter().filter(|c| c.usable(MAX_STREAMS));
            let Some(conn) = usable.min_by_key(|c| (c.congested(), c.streams())) else {
                // 刚建的连接还不知道对方允许几个流：等一下，不各自再去建
                let conn = conns.iter().find(|c| c.settling())?;
                conn.settled().await;
                continue;
            };
            // 不读数据的流占满了窗口：另建一条，新的流不跟着卡住。只多建一条，占着的内存有上限
            if conn.congested() && conns.iter().filter(|c| !c.closed()).count() < 2 {
                return None;
            }
            if conn.quiet() && !conn.verify().await {
                tracing::debug!("{} 的 gRPC 连接很久没有动静，换一条", self.tag);
                // 不断开：上面的流可能还活着，死了的话由保活发现
                conn.retire();
                continue;
            }
            match conn.open(&self.request, MAX_STREAMS) {
                Ok(Some(stream)) => return Some(stream),
                // 名额刚被别人占满：重新选
                Ok(None) => {}
                // 请求没发出去（刚好断了、收到了 GOAWAY）：换一条，不会重复
                Err(e) => {
                    tracing::debug!("{} 的 gRPC 连接不能再用: {e}", self.tag);
                    conn.retire();
                }
            }
        }
    }

    fn aborted(&self, why: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            format!("{} 的 gRPC 连接: {why}", self.tag),
        )
    }

    fn clear(&self, stop: bool) {
        let conns = {
            let mut state = self.state.lock().unwrap();
            state.generation += 1;
            state.stopped |= stop;
            self.changed.send_replace(state.generation);
            std::mem::take(&mut state.conns)
        };
        // 在锁外关：驱动任务结束时要拿这把锁
        for entry in conns {
            entry.conn.close();
        }
    }
}

impl Runtime for Pool {
    fn reset(&self) {
        self.clear(false);
    }

    fn stop_now(&self) {
        self.clear(true);
    }

    fn shutdown(&self) -> Vec<JoinHandle<()>> {
        self.clear(true);
        std::mem::take(&mut self.state.lock().unwrap().drivers)
    }
}
