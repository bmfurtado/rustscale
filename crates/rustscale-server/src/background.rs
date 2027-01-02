//! The server's recurring work: what it does on its own, again and
//! again, for as long as it runs.
//!
//! Each piece is a task of a [`Background`], which the server state
//! holds. A task that ends or panics is said so in the log and started
//! again after a pause, is counted in the metrics, and is named by
//! `/health` while it is not running. All of them stop with the server.

use std::any::Any;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::FutureExt;

use crate::metrics::Metrics;

/// How long a task that ended waits to be started again. Twice as long
/// after each time it ends, up to [`LONGEST_PAUSE`], so that one that
/// cannot run does not fill the log.
const FIRST_PAUSE: Duration = Duration::from_secs(1);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
/// A task that ran this long before it ended is started again as soon
/// as one that ends for the first time.
const SETTLED: Duration = Duration::from_secs(60);

/// The recurring work of one server. Clones are the same work.
#[derive(Debug, Clone)]
pub struct Background {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    metrics: Arc<Metrics>,
    /// `None` once the work has been stopped.
    tasks: Mutex<Option<Vec<Task>>>,
}

#[derive(Debug)]
struct Task {
    name: &'static str,
    running: Arc<AtomicBool>,
    /// The task that runs the work and starts it again.
    keeper: tokio::task::JoinHandle<()>,
}

impl Background {
    /// No work yet. What is started again is counted in `metrics`.
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self {
            inner: Arc::new(Inner {
                metrics,
                tasks: Mutex::new(Some(Vec::new())),
            }),
        }
    }

    /// Work that runs for as long as the process does, with nobody to
    /// stop it or ask after it: for tests and tools that have no server
    /// state to hold it.
    pub(crate) fn detached() -> Self {
        let background = Self::new(Arc::default());
        std::mem::forget(background.clone());
        background
    }

    /// Run the future `start` makes, until [`stop`](Self::stop). Work of
    /// this kind never ends by itself: when the future ends or panics,
    /// `start` makes another after a pause. `name` is what the log, the
    /// metrics and `/health` call the task: a few lower-case words
    /// joined by `-`, and no other task's name.
    ///
    /// Work that fails now and then without ending, such as a request to
    /// another service, says so itself and goes on; this is for what
    /// nobody foresaw.
    pub fn run<F, Fut>(&self, name: &'static str, start: F)
    where
        F: Fn() -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let mut tasks = self.inner.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tasks) = &mut *tasks else {
            tracing::debug!(task = name, "not started: the server is stopping");
            return;
        };
        let running = Arc::new(AtomicBool::new(true));
        let keeper = tokio::spawn(keep_running(
            name,
            start,
            Arc::clone(&running),
            Arc::clone(&self.inner.metrics),
        ));
        tasks.push(Task {
            name,
            running,
            keeper,
        });
    }

    /// The tasks that are not running now: each has ended and waits to
    /// be started again.
    pub fn not_running(&self) -> Vec<&'static str> {
        let tasks = self.inner.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let tasks = tasks.iter().flatten();
        tasks
            .filter(|task| !task.running.load(Ordering::Relaxed))
            .map(|task| task.name)
            .collect()
    }

    /// Stop every task where it is, and start none from now on. Returns
    /// once they are gone.
    pub async fn stop(&self) {
        let tasks = {
            let mut tasks = self.inner.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.take().unwrap_or_default()
        };
        for task in &tasks {
            task.keeper.abort();
        }
        for task in tasks {
            // It was cancelled, which is the point.
            let _ = task.keeper.await;
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        let tasks = self.tasks.get_mut().unwrap_or_else(|e| e.into_inner());
        for task in tasks.iter().flatten() {
            task.keeper.abort();
        }
    }
}

/// Run what `start` makes, and again whenever it ends.
async fn keep_running<F, Fut>(
    name: &'static str,
    start: F,
    running: Arc<AtomicBool>,
    metrics: Arc<Metrics>,
) where
    F: Fn() -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut pause = FIRST_PAUSE;
    loop {
        running.store(true, Ordering::Relaxed);
        let started = tokio::time::Instant::now();
        // Making the future may panic as well as running it.
        let ended = match std::panic::catch_unwind(AssertUnwindSafe(&start)) {
            Ok(work) => AssertUnwindSafe(work).catch_unwind().await,
            Err(panic) => Err(panic),
        };
        running.store(false, Ordering::Relaxed);
        metrics.background_task_restarted(name);
        if started.elapsed() >= SETTLED {
            pause = FIRST_PAUSE;
        }
        match ended {
            Ok(()) => tracing::error!(
                task = name,
                again_in = ?pause,
                "a background task ended, which it never should; it is started again"
            ),
            Err(panic) => tracing::error!(
                task = name,
                panic = panic_text(&*panic),
                again_in = ?pause,
                "a background task panicked; it is started again"
            ),
        }
        tokio::time::sleep(pause).await;
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
}

/// What a panic said, if it said it in words.
fn panic_text(panic: &(dyn Any + Send)) -> &str {
    if let Some(text) = panic.downcast_ref::<&'static str>() {
        text
    } else if let Some(text) = panic.downcast_ref::<String>() {
        text
    } else {
        "(no message)"
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU32;

    use super::*;

    fn restarts(metrics: &Metrics, task: &str) -> Option<f64> {
        let series = format!("rustscale_background_task_restarts_total{{task=\"{task}\"}}");
        crate::metrics::sample(&metrics.encode().unwrap(), &series)
    }

    /// Let the tasks run up to where they wait.
    async fn settle() {
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_panics_or_ends_is_started_again_after_a_growing_pause() {
        let metrics = Arc::new(Metrics::new());
        let background = Background::new(Arc::clone(&metrics));
        let starts = Arc::new(AtomicU32::new(0));
        let healthy = Arc::new(AtomicBool::new(false));
        background.run("steady", std::future::pending);
        background.run("flaky", {
            let (starts, healthy) = (Arc::clone(&starts), Arc::clone(&healthy));
            move || {
                let (starts, healthy) = (Arc::clone(&starts), Arc::clone(&healthy));
                async move {
                    match starts.fetch_add(1, Ordering::Relaxed) {
                        _ if healthy.load(Ordering::Relaxed) => std::future::pending().await,
                        // The first time it ends, then it panics.
                        0 => {}
                        n => panic!("start {n} went wrong"),
                    }
                }
            }
        });
        let count = || starts.load(Ordering::Relaxed);

        settle().await;
        assert_eq!(count(), 1);
        assert_eq!(background.not_running(), ["flaky"]);
        assert_eq!(restarts(&metrics, "flaky"), Some(1.0));
        assert_eq!(restarts(&metrics, "steady"), None);

        // Started again after 1, 2, 4 seconds and so on, and no longer
        // apart than a minute.
        for (after, started) in [(1, 2), (2, 3), (4, 4), (8, 5), (16, 6), (32, 7), (60, 8)] {
            tokio::time::sleep(Duration::from_secs(after) - Duration::from_millis(1)).await;
            settle().await;
            assert_eq!(count(), started - 1, "before {after} s were over");
            tokio::time::sleep(Duration::from_millis(1)).await;
            settle().await;
            assert_eq!(count(), started, "after {after} s");
            assert_eq!(background.not_running(), ["flaky"]);
        }
        assert_eq!(restarts(&metrics, "flaky"), Some(8.0));

        // Once what ailed it is gone it runs, and is not counted again.
        healthy.store(true, Ordering::Relaxed);
        tokio::time::sleep(LONGEST_PAUSE).await;
        settle().await;
        assert_eq!(count(), 9);
        assert!(background.not_running().is_empty());
        assert_eq!(restarts(&metrics, "flaky"), Some(8.0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_that_ran_for_long_is_started_again_soon() {
        let background = Background::new(Arc::default());
        let starts = Arc::new(AtomicU32::new(0));
        background.run("daily", {
            let starts = Arc::clone(&starts);
            move || {
                let starts = Arc::clone(&starts);
                async move {
                    starts.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
                    panic!("a bad day");
                }
            }
        });
        for day in 1..=3 {
            tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
            settle().await;
            assert_eq!(background.not_running(), ["daily"]);
            tokio::time::sleep(FIRST_PAUSE).await;
            settle().await;
            assert_eq!(starts.load(Ordering::Relaxed), day + 1);
            assert!(background.not_running().is_empty());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stopping_ends_every_task_and_starts_none_after() {
        /// Says when the task that holds it is gone.
        struct Gone(Arc<AtomicU32>);
        impl Drop for Gone {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let background = Background::new(Arc::default());
        let gone = Arc::new(AtomicU32::new(0));
        let started = Arc::new(AtomicU32::new(0));
        let task = |gone: &Arc<AtomicU32>, started: &Arc<AtomicU32>| {
            let (gone, started) = (Arc::clone(gone), Arc::clone(started));
            move || {
                let held = Gone(Arc::clone(&gone));
                started.fetch_add(1, Ordering::Relaxed);
                async move {
                    let _held = held;
                    std::future::pending::<()>().await;
                }
            }
        };
        background.run("one", task(&gone, &started));
        background.run("two", task(&gone, &started));
        settle().await;
        assert_eq!(started.load(Ordering::Relaxed), 2);

        background.clone().stop().await;
        assert_eq!(gone.load(Ordering::Relaxed), 2);
        background.run("three", task(&gone, &started));
        settle().await;
        assert_eq!(started.load(Ordering::Relaxed), 2);
        assert!(background.not_running().is_empty());

        // Work nobody holds any more stops too.
        let dropped = Background::new(Arc::default());
        dropped.run("four", task(&gone, &started));
        settle().await;
        drop(dropped);
        settle().await;
        assert_eq!(gone.load(Ordering::Relaxed), 3);
    }
}
