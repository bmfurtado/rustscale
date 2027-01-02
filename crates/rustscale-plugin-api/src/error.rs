/// Errors any plugin may return. Plugins wrap their own error types in
/// [`PluginError::Backend`] so the core can log them without knowing them.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("invalid input: {0}")]
    Invalid(String),
    #[error("{plugin}: {source}")]
    Backend {
        plugin: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Like [`Backend`](Self::Backend), when it is certain that the
    /// failed call changed nothing: the service was never reached, or it
    /// said no. After any other error the change may have been made.
    #[error("{plugin}: {source}")]
    Unchanged {
        plugin: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The service the plugin asks cannot be asked now, and may be
    /// later: it is down, or does not answer as itself. Where a person
    /// waits for the outcome, they are told to try again later and not
    /// that something went wrong.
    ///
    /// This says nothing about whether the failed call made its change:
    /// like after [`Backend`](Self::Backend), it may have. A call that
    /// changes something and certainly did not fails with
    /// [`Unchanged`](Self::Unchanged), whatever the reason.
    #[error("{plugin}: {source}")]
    Unavailable {
        plugin: &'static str,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

pub type PluginResult<T> = Result<T, PluginError>;
