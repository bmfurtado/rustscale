use std::fmt;
use std::pin::Pin;
use std::sync::Arc;

use crate::{Ctx, PluginResult, async_trait};

/// The part of a plugin that lives with the server: it is started when
/// the server starts, may keep work running beside it, and is told when
/// the server stops.
///
/// A plugin usually hands over one object twice, as what it adds (its
/// relays, say) and as the service that keeps that up to date. See
/// `docs/decisions/0045-plugin-services.md`.
#[async_trait]
pub trait Service: Send + Sync + fmt::Debug {
    /// Called once when a server starts, before it answers its first
    /// request. Never called by `rustscale configtest` or by a command
    /// that works on the database of a stopped server.
    ///
    /// Unlike [`Plugin::build`](crate::Plugin::build) this may contact
    /// other services and write. An error stops the server from
    /// starting, and so does taking longer than the server waits (half
    /// a minute). So fail only for what can never work: when another
    /// service is down, start with what there is and leave the rest to
    /// work given to [`Host::spawn`].
    async fn start(self: Arc<Self>, host: Host) -> PluginResult<()>;

    /// Called once when the server stops, to give back what is held
    /// elsewhere: a lease, a record, a connection. The server goes on
    /// answering requests in progress meanwhile, and does not wait
    /// longer than [`Ctx::deadline`], a few seconds. Work given to
    /// [`Host::spawn`] is dropped after this returns.
    ///
    /// Also called for a service whose start failed or took too long,
    /// and for those started before it, since the server does not run
    /// then: whatever a start got as far as taking is given back here.
    ///
    /// Not called when the process is killed, so what is held elsewhere
    /// has to run out by itself too.
    async fn stop(&self, _ctx: &Ctx) -> PluginResult<()> {
        Ok(())
    }
}

/// A future the server runs for a plugin.
pub type Work = Pin<Box<dyn Future<Output = PluginResult<()>> + Send>>;

/// What the server does for a [`Host`]. Implemented by the server, and by
/// `testing::service::TestHost` for a plugin's tests.
pub trait HostOps: Send + Sync + fmt::Debug {
    /// See [`Host::changed`].
    fn changed(&self);
    /// See [`Host::spawn`]. `work` makes the future again for each run.
    fn spawn(&self, name: &'static str, work: Box<dyn Fn() -> Work + Send + Sync>);
    /// See [`Host::stopping`].
    fn stopping(&self) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// The server, as a [`Service`] sees it. Cheap to clone, and good for as
/// long as the server runs.
///
/// It gives no way to the database or the devices: what a plugin may
/// read or change comes with the calls the server makes to it.
#[derive(Debug, Clone)]
pub struct Host(Arc<dyn HostOps>);

impl Host {
    pub fn new(ops: Arc<dyn HostOps>) -> Self {
        Self(ops)
    }

    /// Say that something the plugin answers with has changed, such as
    /// its relays. The server asks again and sends connected devices
    /// what differs for them, without waiting for their next update.
    ///
    /// It does not say what changed, costs little, and may be called
    /// often: calls close together lead to one round of asking.
    pub fn changed(&self) {
        self.0.changed();
    }

    /// Run work beside the server, such as reading a list again every
    /// hour. `work` is called for the future to run.
    ///
    /// The server watches it. When the future fails or panics, that is
    /// logged under `name`, counted, and `work` is called again after a
    /// wait that grows from a second to five minutes. A future that
    /// ends without an error is done and is not run again. When the
    /// server stops the future is dropped at its next `await`, after
    /// [`Service::stop`] has returned. Work given to a server that is
    /// already stopping is not run.
    pub fn spawn<F, W>(&self, name: &'static str, work: F)
    where
        F: Fn() -> W + Send + Sync + 'static,
        W: Future<Output = PluginResult<()>> + Send + 'static,
    {
        self.0.spawn(name, Box::new(move || Box::pin(work())));
    }

    /// Ends when the server begins to stop, so that work can end at a
    /// point of its choosing and not at whatever `await` it is at.
    ///
    /// The server waits for [`Service::stop`] and for nothing else: work
    /// is dropped as soon as every `stop` has returned, which is at once
    /// for a service that does not have one of its own. So what has to
    /// be given back is given back in `stop`, and a `stop` that needs
    /// its work to finish first waits for it there.
    pub async fn stopping(&self) {
        self.0.stopping().await;
    }
}
