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
}

pub type PluginResult<T> = Result<T, PluginError>;
