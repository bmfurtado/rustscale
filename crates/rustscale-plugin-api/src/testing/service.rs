//! A stand-in for the server, for the tests of a [`Service`].
//!
//! [`Service`]: crate::Service

use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::{Host, HostOps, PluginResult, Work};

/// What a test hands a [`Service`](crate::Service) in place of the
/// server: it counts the changes the service reports and runs its work.
///
/// Work is run once and not again when it fails, so that a test sees the
/// failure: [`finished`](Self::finished) gives it.
#[derive(Debug, Clone)]
pub struct TestHost(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    changes: watch::Sender<usize>,
    stopping: watch::Sender<bool>,
    tasks: Mutex<Vec<Spawned>>,
}

/// Work a service spawned, and its name.
type Spawned = (&'static str, JoinHandle<PluginResult<()>>);

impl Default for TestHost {
    fn default() -> Self {
        Self::new()
    }
}

impl TestHost {
    pub fn new() -> Self {
        Self(Arc::new(Inner {
            changes: watch::channel(0).0,
            stopping: watch::channel(false).0,
            tasks: Mutex::default(),
        }))
    }

    /// What to give [`Service::start`](crate::Service::start).
    pub fn host(&self) -> Host {
        Host::new(self.0.clone())
    }

    /// How often the service has called [`Host::changed`].
    pub fn changes(&self) -> usize {
        *self.0.changes.borrow()
    }

    /// Wait until the service has reported more than `seen` changes.
    pub async fn more_changes_than(&self, seen: usize) {
        let mut changes = self.0.changes.subscribe();
        let _ = changes.wait_for(|count| *count > seen).await;
    }

    /// The names of the work the service has given to [`Host::spawn`].
    pub fn spawned(&self) -> Vec<&'static str> {
        let tasks = self.0.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        tasks.iter().map(|(name, _)| *name).collect()
    }

    /// Begin to stop, as the server does: [`Host::stopping`] ends.
    pub fn stop(&self) {
        self.0.stopping.send_replace(true);
    }

    /// Wait for the work called `name` to end, and give what it ended
    /// with.
    ///
    /// # Panics
    ///
    /// If there is no such work, or the work itself panicked.
    pub async fn finished(&self, name: &str) -> PluginResult<()> {
        let task = {
            let mut tasks = self.0.tasks.lock().unwrap_or_else(PoisonError::into_inner);
            let at = tasks.iter().position(|(spawned, _)| *spawned == name);
            let at = at.unwrap_or_else(|| panic!("no work called {name} was spawned"));
            tasks.remove(at).1
        };
        task.await.expect("the work panicked")
    }
}

impl HostOps for Inner {
    fn changed(&self) {
        self.changes.send_modify(|count| *count += 1);
    }

    fn spawn(&self, name: &'static str, work: Box<dyn Fn() -> Work + Send + Sync>) {
        let task = tokio::spawn(work());
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        tasks.push((name, task));
    }

    fn stopping(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let mut stopping = self.stopping.subscribe();
        Box::pin(async move {
            let _ = stopping.wait_for(|stop| *stop).await;
        })
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let tasks = self.tasks.get_mut().unwrap_or_else(PoisonError::into_inner);
        for (_, task) in tasks.drain(..) {
            task.abort();
        }
    }
}
