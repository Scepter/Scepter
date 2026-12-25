//! 更新远程规则集（docs/design/rule-set.md 7.3）：下载、检查、存盘、换上，只有 [`Updater::update_one`] 这一条路。
//!
//! 内核在运行时由 [`Updater::run`] 发起：到点的、手动要求的都是它，换上以后新的连接马上用新的。
//! 内核没在运行、或者启动时缺名单，为下载临时建一份对象，直接 [`Updater::update`]。
//!
//! 要么整个成功，要么什么都没变：存不下也不换上，磁盘和内存总是同一份。

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use futures_util::StreamExt;
use futures_util::stream::{self, FuturesUnordered};
use tokio::sync::{Notify, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::cache::{Cache, cache_key};
use super::fetch::{Fetcher, Net};
use super::http::{BodyBudget, Response};
use super::remote::{Remote, RemoteUrl, backoff, check_interval};
use crate::blocking::blocking;
use crate::config::Config;
use crate::dns::Dns;
use crate::ruleset::{RuleSet, RuleSets, Sources, TOTAL_SOURCE_LIMIT};
use crate::storage::fs::CANCELLED;

/// 没有在运行时同时最多更新几份：这时没有流量，内存、网络都是空的。
const BATCH: usize = 4;

/// 更新哪些。
#[derive(Clone, Copy, Debug)]
pub enum Wanted<'a> {
    All,
    One(&'a str),
    /// 还没有内容的。
    Missing,
}

/// 一份远程规则集的状态。时间是 Unix 秒。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RuleSetStatus {
    pub tag: String,
    /// 去掉查询串（里面可能有 token）。
    pub url: String,
    /// 多久更新一次，秒。
    pub interval: u64,
    pub detour: Option<String>,
    /// 原文多少字节、多少个能用的条目。还没下载过是 None。
    pub size: Option<usize>,
    pub entries: Option<usize>,
    /// 上次确认内容是最新的时间。
    pub checked_at: Option<u64>,
    /// 下次自动更新的时间。内核没在运行时没有人更新，是 None。
    pub next_at: Option<u64>,
    /// 正在更新，或者排着队。
    pub updating: bool,
    /// 上一次更新失败的原因，成功后清掉。失败时原来的内容照样在用。
    pub error: Option<String>,
}

/// 一份配置里的远程规则集，和怎么更新它们。
pub struct Updater {
    sets: Arc<RuleSets>,
    remotes: Vec<Remote>,
    states: Mutex<Vec<State>>,
    cache: Cache,
    dns: Arc<Dns>,
    fetcher: Box<dyn Fetcher>,
    /// 运行期间同时最多更新几份。
    parallel: usize,
    /// 同时在内存里的正文合计：所有名单的原文合起来本来就不能超过它。
    budget: BodyBudget,
    /// 有手动要求的。
    wake: Notify,
    /// 状态变了发一次。
    changes: watch::Sender<()>,
}

#[derive(Default)]
struct State {
    checked_at: Option<SystemTime>,
    /// 下次自动更新。None 是还没排。
    next: Option<Due>,
    /// 连续失败几次。
    failures: u32,
    error: Option<String>,
    /// 手动要求的，还没做完。
    requested: bool,
    running: bool,
}

/// 一个以后的时刻。`wall` 只给人看：定下来以后不变，不能每次从 `at` 重新换算（会前后差一秒）。
#[derive(Clone, Copy)]
struct Due {
    at: Instant,
    wall: SystemTime,
}

impl Due {
    fn after(wait: Duration) -> Self {
        let (at, wall) = (Instant::now(), SystemTime::now());
        Due {
            at: at.checked_add(wait).unwrap_or(at),
            wall: wall.checked_add(wait).unwrap_or(wall),
        }
    }
}

impl Updater {
    /// 会读缓存文件的时间，不联网，不起任务。
    pub fn new(
        sets: Arc<RuleSets>,
        remotes: Vec<Remote>,
        cache: Cache,
        dns: Arc<Dns>,
        parallel: usize,
        changes: watch::Sender<()>,
    ) -> Self {
        let states = remotes
            .iter()
            .map(|r| State {
                // 文件在、内容用不了的不算
                checked_at: sets.get(r.index).and_then(|_| cache.checked_at(&r.key)),
                ..Default::default()
            })
            .collect();
        Updater {
            sets,
            remotes,
            states: Mutex::new(states),
            cache,
            dns,
            fetcher: Box::new(Net),
            parallel,
            budget: BodyBudget::new(TOTAL_SOURCE_LIMIT),
            wake: Notify::new(),
            changes,
        }
    }

    fn states(&self) -> MutexGuard<'_, Vec<State>> {
        self.states.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn changed(&self) {
        self.changes.send_replace(());
    }

    pub fn status(&self) -> Vec<RuleSetStatus> {
        let states = self.states();
        self.remotes
            .iter()
            .zip(states.iter())
            .map(|(r, s)| RuleSetStatus {
                checked_at: s.checked_at.map(unix),
                next_at: s.next.map(|due| unix(due.wall)),
                updating: s.requested || s.running,
                error: s.error.clone(),
                ..describe(
                    &r.tag,
                    &r.url,
                    r.interval,
                    r.detour.as_deref(),
                    self.sets.get(r.index).as_deref(),
                )
            })
            .collect()
    }

    fn pick(&self, wanted: Wanted<'_>) -> anyhow::Result<Vec<usize>> {
        let missing = self.sets.missing();
        let picked: Vec<usize> = (0..self.remotes.len())
            .filter(|&i| match wanted {
                Wanted::All => true,
                Wanted::One(tag) => self.remotes[i].tag == tag,
                Wanted::Missing => missing.contains(&self.remotes[i].index),
            })
            .collect();
        if let Wanted::One(tag) = wanted
            && picked.is_empty()
        {
            bail!("没有远程规则集 `{tag}`");
        }
        Ok(picked)
    }

    /// 要求 [`run`](Self::run) 更新，马上返回，进度和结果看 [`status`](Self::status)。正在更新的不再来一次。
    pub fn request(&self, wanted: Wanted<'_>) -> anyhow::Result<()> {
        let picked = self.pick(wanted)?;
        let mut states = self.states();
        for i in picked {
            states[i].requested = true;
        }
        drop(states);
        self.wake.notify_one();
        self.changed();
        Ok(())
    }

    /// 更新选中的，都有结果了才返回；一份失败不影响别的。给没有在 [`run`](Self::run) 的用。
    pub async fn update(
        &self,
        wanted: Wanted<'_>,
        cancel: &CancellationToken,
    ) -> anyhow::Result<()> {
        stream::iter(self.pick(wanted)?)
            .for_each_concurrent(BATCH, |i| self.update_one(i, cancel))
            .await;
        if cancel.is_cancelled() {
            bail!(CANCELLED);
        }
        Ok(())
    }

    /// 内核运行期间的更新。`cancel` 触发后尽快返回，已经开始存盘、换上的做完：要等它返回，不要直接取消任务。
    /// 之后还可以再 `run`，排期、手动要求都接着算。`resets` 是换网的通知。
    pub async fn run(&self, mut resets: watch::Receiver<()>, cancel: &CancellationToken) {
        self.schedule();
        let mut running = FuturesUnordered::new();
        loop {
            let next = loop {
                if running.len() >= self.parallel || cancel.is_cancelled() {
                    break None;
                }
                match self.next() {
                    Next::Now(i) => running.push(self.update_one(i, cancel)),
                    Next::At(at) => break Some(at),
                    Next::Idle => break None,
                }
            };
            tokio::select! {
                // 先收尾：停止时等正在做的都退出
                Some(()) = running.next() => {}
                () = cancel.cancelled(), if running.is_empty() => return,
                () = self.wake.notified() => {}
                () = tokio::time::sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => {}
                Ok(()) = resets.changed() => {
                    // 换网：失败退避中的提前到现在
                    for state in self.states().iter_mut().filter(|s| s.failures > 0) {
                        state.next = Some(Due::after(Duration::ZERO));
                    }
                }
            }
        }
    }

    /// 重载时从旧的那份接过还没做完的手动要求。
    pub fn inherit(&self, old: &Updater) {
        let old_states = old.states();
        for (state, remote) in self.states().iter_mut().zip(&self.remotes) {
            state.requested |= old
                .remotes
                .iter()
                .zip(old_states.iter())
                .any(|(r, s)| s.requested && r.key == remote.key);
        }
    }

    /// 给还没排过的排上。
    fn schedule(&self) {
        let wall = SystemTime::now();
        for (state, remote) in self.states().iter_mut().zip(&self.remotes) {
            // 系统时间被调过时，上次的时间可能在将来：当作刚确认过，最多等一个间隔
            let age = state.checked_at.map_or(remote.interval, |at| {
                wall.duration_since(at).unwrap_or_default()
            });
            if state.failures > 0 {
                // 停下来的这段时间可能换过网
                state.next = Some(Due::after(Duration::ZERO));
            }
            state
                .next
                .get_or_insert_with(|| Due::after(remote.interval.saturating_sub(age)));
        }
        self.changed();
    }

    /// 下一个该做的。手动要求的在前面。
    fn next(&self) -> Next {
        let states = self.states();
        let idle = || states.iter().enumerate().filter(|(_, s)| !s.running);
        if let Some((i, _)) = idle().find(|(_, s)| s.requested) {
            return Next::Now(i);
        }
        let due = idle().filter_map(|(i, s)| Some((s.next?.at, i))).min();
        match due {
            Some((at, i)) if at <= Instant::now() => Next::Now(i),
            Some((at, _)) => Next::At(at),
            None => Next::Idle,
        }
    }

    /// 更新一份，结果记进状态。被调用时就算开始了，不等第一次轮询。
    fn update_one<'a>(
        &'a self,
        i: usize,
        cancel: &'a CancellationToken,
    ) -> impl Future<Output = ()> + Send + 'a {
        self.states()[i].running = true;
        self.changed();
        async move {
            let remote = &self.remotes[i];
            let result = self.fetch(remote, cancel).await;
            {
                let state = &mut self.states()[i];
                state.running = false;
                match result {
                    Ok(()) => {
                        state.requested = false;
                        state.failures = 0;
                        state.error = None;
                        state.checked_at = Some(SystemTime::now());
                        state.next = Some(Due::after(remote.interval));
                    }
                    // 被打断的不算失败，手动要求也还在，下次接着做
                    Err(_) if cancel.is_cancelled() => return,
                    Err(e) => {
                        tracing::warn!("规则集 {}：更新失败: {e:#}", remote.tag);
                        state.requested = false;
                        state.failures += 1;
                        state.error = Some(format!("{e:#}"));
                        state.next = Some(Due::after(backoff(state.failures, remote.interval)));
                    }
                }
            }
            self.changed();
        }
    }

    async fn fetch(&self, remote: &Remote, cancel: &CancellationToken) -> anyhow::Result<()> {
        // 磁盘上的和正在用的是同一份才能只问变没变：被清掉了、别的进程换过了，都要重新下载
        let using = self.sets.get(remote.index);
        let using = using.as_deref().and_then(RuleSet::etag);
        let etag = {
            let (cache, key) = (self.cache.clone(), remote.key.clone());
            let on_disk = blocking(cancel, move || Ok(cache.etag(&key))).await?;
            using.filter(|etag| on_disk.as_deref() == Some(etag))
        };
        let mut response = self.download(remote, etag, cancel).await?;
        if let (Response::NotModified, Some(etag)) = (&response, etag) {
            let (cache, key, etag) = (self.cache.clone(), remote.key.clone(), etag.to_owned());
            if blocking(cancel, move || cache.touch(&key, &etag)).await? {
                return Ok(());
            }
            // 问的期间没了、换了
            response = self.download(remote, None, cancel).await?;
        }
        let Response::Ok { body, etag } = response else {
            bail!("没有内容（304）");
        };
        let taken = body.len();
        let (cache, key) = (self.cache.clone(), remote.key.clone());
        let (sets, index, tag) = (self.sets.clone(), remote.index, remote.tag.clone());
        let done = blocking(cancel, move || {
            let text = String::from_utf8(body).context("不是 UTF-8")?;
            let next = sets.prepare(index, &text, etag.clone())?;
            cache.store(&key, etag.as_deref(), &text)?;
            next.publish();
            tracing::info!("规则集 {tag}：已更新（{} 字节）", text.len());
            Ok(())
        })
        .await;
        self.budget.release(taken);
        done
    }

    async fn download(
        &self,
        remote: &Remote,
        etag: Option<&str>,
        cancel: &CancellationToken,
    ) -> anyhow::Result<Response> {
        tokio::select! {
            biased;
            () = cancel.cancelled() => bail!(CANCELLED),
            response = self.fetcher.fetch(remote, &self.dns, etag, &self.budget) => response,
        }
    }
}

enum Next {
    Now(usize),
    At(Instant),
    Idle,
}

fn unix(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// 状态里不随更新变的，和内容的大小。
fn describe(
    tag: &str,
    url: &RemoteUrl,
    interval: Duration,
    detour: Option<&str>,
    set: Option<&RuleSet>,
) -> RuleSetStatus {
    RuleSetStatus {
        tag: tag.into(),
        url: url.display(),
        interval: interval.as_secs(),
        detour: detour.map(str::to_owned),
        size: set.map(RuleSet::size),
        entries: set.map(RuleSet::entries),
        checked_at: None,
        next_at: None,
        updating: false,
        error: None,
    }
}

/// 内核没在运行时的状态：只看配置和磁盘上的缓存。会读、解析所有名单，在阻塞线程上调。
pub fn offline_status(
    config: &Config,
    sources: &Sources<'_>,
) -> anyhow::Result<Vec<RuleSetStatus>> {
    let sets = RuleSets::load(&config.rule_sets, &config.dns.rule_sets(), sources)?;
    let mut found = Vec::new();
    for (index, c) in config.rule_sets.iter().enumerate() {
        let Some(url) = &c.url else { continue };
        let set = sets.get(index);
        let checked_at = sources
            .cache
            .as_ref()
            .filter(|_| set.is_some())
            .and_then(|cache| cache.checked_at(&cache_key(&c.tag, url)));
        found.push(RuleSetStatus {
            checked_at: checked_at.map(unix),
            ..describe(
                &c.tag,
                &RemoteUrl::parse(url)?,
                check_interval(c.interval)?,
                c.detour.as_deref(),
                set.as_deref(),
            )
        });
    }
    Ok(found)
}

#[cfg(test)]
mod tests;
