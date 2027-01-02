//! The services of plugins: started with the server, watched while it
//! runs, and stopped with it. See
//! `docs/decisions/0045-plugin-services.md`.

use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context;
use rustscale_core::Tailnet;
use rustscale_plugin_api::{Host, HostOps, Service, Work};
use tokio::sync::watch;
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::Instant;

use crate::metrics::Metrics;

/// How long the server waits for one service to start.
const START_LIMIT: Duration = Duration::from_secs(30);

/// How long work that failed waits before it is run again: this the
/// first time, then twice as long each time, up to [`LONGEST_WAIT`].
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(5 * 60);

/// The services of a server, each with the name of its plugin, in the
/// order they start in.
#[derive(Debug, Clone, Default)]
pub(crate) struct Services {
    list: Arc<Vec<(String, Arc<dyn Service>)>>,
    running: Arc<Running>,
}

/// What the services of one server share while it runs.
#[derive(Debug)]
struct Running {
    stopping: watch::Sender<bool>,
    /// How many services were started, which are the ones to stop.
    started: Mutex<usize>,
    work: Mutex<Vec<AbortHandle>>,
    /// The work that failed and waits to be run again: its plugin and
    /// its name.
    waiting: Mutex<Vec<(Arc<str>, &'static str)>>,
}

impl Default for Running {
    fn default() -> Self {
        Self {
            stopping: watch::channel(false).0,
            started: Mutex::default(),
            work: Mutex::default(),
            waiting: Mutex::default(),
        }
    }
}

impl Services {
    pub(crate) fn new(list: Vec<(String, Arc<dyn Service>)>) -> Self {
        Self {
            list: Arc::new(list),
            running: Arc::default(),
        }
    }

    /// Start every service, one after the other. The first that fails or
    /// takes longer than [`START_LIMIT`] is the error, which names its
    /// plugin. The caller then calls [`stop`](Self::stop), as it does
    /// when it gives up waiting for this: that is not done here, where
    /// giving up would cut it short.
    pub(crate) async fn start(
        &self,
        tailnet: &Tailnet,
        metrics: &Arc<Metrics>,
    ) -> anyhow::Result<()> {
        for (plugin, service) in self.list.iter() {
            let host = Host::new(Arc::new(ServerHost {
                plugin: plugin.as_str().into(),
                tailnet: tailnet.clone(),
                metrics: metrics.clone(),
                running: self.running.clone(),
            }));
            *lock(&self.running.started) += 1;
            let started = tokio::time::timeout(START_LIMIT, service.clone().start(host)).await;
            let started = match started {
                Ok(started) => started.with_context(|| format!("starting plugin {plugin}")),
                Err(_) => Err(anyhow::anyhow!(
                    "plugin {plugin} did not start within {} seconds",
                    START_LIMIT.as_secs()
                )),
            };
            started?;
            tracing::debug!(plugin, "service started");
        }
        Ok(())
    }

    /// The work of plugins that failed and waits to be run again, as
    /// `plugin/work`.
    pub(crate) fn not_running(&self) -> Vec<String> {
        let waiting = lock(&self.running.waiting);
        waiting
            .iter()
            .map(|(plugin, work)| format!("{plugin}/{work}"))
            .collect()
    }

    /// Tell the services that the server stops, give each that was
    /// started up to `limit` to give back what it holds, all at once,
    /// and drop their work.
    pub(crate) async fn stop(&self, tailnet: &Tailnet, limit: Duration) {
        self.running.stopping.send_replace(true);
        let started = std::mem::take(&mut *lock(&self.running.started));
        let ctx = tailnet.ctx().until((Instant::now() + limit).into_std());
        let mut stops = JoinSet::new();
        for (plugin, service) in self.list.iter().take(started) {
            let (plugin, service, ctx) = (plugin.clone(), service.clone(), ctx.clone());
            stops.spawn(async move {
                if let Err(error) = service.stop(&ctx).await {
                    tracing::warn!(plugin, %error, "stopping a plugin failed");
                }
            });
        }
        let all = async { while stops.join_next().await.is_some() {} };
        if tokio::time::timeout(limit, all).await.is_err() {
            tracing::warn!("a plugin took too long to stop and was not waited for");
        }
        for work in lock(&self.running.work).drain(..) {
            work.abort();
        }
        lock(&self.running.waiting).clear();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The server, for the service of one plugin.
#[derive(Debug)]
struct ServerHost {
    plugin: Arc<str>,
    tailnet: Tailnet,
    metrics: Arc<Metrics>,
    running: Arc<Running>,
}

impl HostOps for ServerHost {
    fn changed(&self) {
        self.tailnet.notify_changed();
    }

    fn spawn(&self, name: &'static str, work: Box<dyn Fn() -> Work + Send + Sync>) {
        // Held from here to the end, so that work is either listed
        // before a stopping server drops what is listed, or not begun.
        let mut listed = lock(&self.running.work);
        if *self.running.stopping.borrow() {
            return;
        }
        let plugin = self.plugin.clone();
        let metrics = self.metrics.clone();
        let stopping = self.running.stopping.subscribe();
        let running = self.running.clone();
        let work: Arc<dyn Fn() -> Work + Send + Sync> = Arc::from(work);
        let watched = tokio::spawn(async move {
            let mut wait = FIRST_WAIT;
            loop {
                let began = Instant::now();
                // A task of its own, so that a panic ends only this run,
                // whether in the future or in the call that makes it.
                let again = work.clone();
                let mut run = AbortOnDrop(tokio::spawn(async move { again().await }));
                let ended = (&mut run.0).await;
                drop(run);
                let error = match ended {
                    Ok(Ok(())) => return,
                    Ok(Err(error)) => error.to_string(),
                    Err(ended) if ended.is_panic() => "it panicked".to_owned(),
                    // Dropped with the runtime.
                    Err(_) => return,
                };
                if *stopping.borrow() {
                    return;
                }
                // Work that ran well for a while starts over with short waits.
                if began.elapsed() >= LONGEST_WAIT {
                    wait = FIRST_WAIT;
                }
                metrics.plugin_work_failed(&plugin, name);
                tracing::warn!(
                    %plugin,
                    work = name,
                    error,
                    again_in = ?wait,
                    "the work of a plugin failed and is started again"
                );
                lock(&running.waiting).push((plugin.clone(), name));
                tokio::time::sleep(wait).await;
                let mut waiting = lock(&running.waiting);
                if let Some(at) = waiting.iter().position(|(p, w)| *p == plugin && *w == name) {
                    waiting.remove(at);
                }
                drop(waiting);
                wait = (wait * 2).min(LONGEST_WAIT);
            }
        });
        listed.push(watched.abort_handle());
    }

    fn stopping(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let mut stopping = self.running.stopping.subscribe();
        Box::pin(async move {
            let _ = stopping.wait_for(|stop| *stop).await;
        })
    }
}

/// A task that ends with the one waiting for it.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}
