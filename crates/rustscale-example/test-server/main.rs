//! A rustscale for the tests, with plugins that let in whoever asks.

use std::fs::File;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use base64::Engine;
use rustscale_dns_rfc2136::{KeyAlgorithm, Rfc2136};
use rustscale_plugin_api::types::{ProviderIdentity, UserProfile};
use rustscale_plugin_api::{
    AuthDecision, AuthProvider, Ctx, Extension, Grant, Host, Identity, InteractiveAuth,
    LoginAnswer, LoginOutcome, LoginRequest, LoginStart, OpenStore, Plugin, PluginError,
    PluginResult, RegistrationRequest, Service, Settings, StateCtx, Store, StorePurpose,
    async_trait,
};
use rustscale_store_sqlite::SqliteStore;

fn main() -> ExitCode {
    rustscale_server::App::new()
        .plugin(Badges)
        .plugin(FrontDesk)
        .plugin(Nameserver)
        .plugin(Cellar)
        .plugin(Lease)
        .run()
}

#[derive(Debug)]
struct Badges;

impl Plugin for Badges {
    fn name(&self) -> &'static str {
        "badges"
    }

    fn version(&self) -> &'static str {
        "0"
    }

    fn build(&self, _: &Settings) -> PluginResult<Vec<Extension>> {
        Ok(vec![Extension::Registration(Arc::new(Self))])
    }
}

#[async_trait]
impl AuthProvider for Badges {
    fn name(&self) -> &'static str {
        "badges"
    }

    /// Lets in whoever shows `badge-good`, as the first user, and answers
    /// for every other credential with its first letters.
    async fn authenticate(
        &self,
        ctx: &StateCtx<'_>,
        request: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        Ok(match request.auth_key.as_deref() {
            None => AuthDecision::NotHandled,
            Some("badge-good") => {
                let user = ctx.store().list_users().await?[0].id;
                AuthDecision::Authorized(Grant::user(user))
            }
            Some(other) => AuthDecision::Denied {
                reason: format!("no badge starts with {:.6}", other),
            },
        })
    }
}

/// Signs everybody in as alice, without a page of its own.
#[derive(Debug)]
struct FrontDesk;

const FRONT_DESK: &str = "https://front-desk.example.com";

impl Plugin for FrontDesk {
    fn name(&self) -> &'static str {
        "front-desk"
    }

    fn version(&self) -> &'static str {
        "0"
    }

    fn build(&self, _: &Settings) -> PluginResult<Vec<Extension>> {
        Ok(vec![Extension::Login(Arc::new(Self))])
    }
}

#[async_trait]
impl InteractiveAuth for FrontDesk {
    fn name(&self) -> &str {
        "front-desk"
    }

    fn vouches_for(&self, identity: &ProviderIdentity) -> bool {
        identity.issuer == FRONT_DESK
    }

    async fn begin(&self, _: &Ctx, login: &LoginRequest) -> PluginResult<LoginStart> {
        Ok(LoginStart {
            url: format!("{}?state={}&guest=alice", login.callback_url, login.state),
            kept: String::new(),
        })
    }

    async fn finish(&self, _: &Ctx, answer: LoginAnswer) -> PluginResult<LoginOutcome> {
        let Some(guest) = answer.parameter("guest") else {
            return Ok(LoginOutcome::Denied {
                reason: "the front desk knows no such guest".into(),
            });
        };
        Ok(LoginOutcome::Authenticated(Identity {
            profile: UserProfile {
                identity: ProviderIdentity::new(FRONT_DESK, guest),
                name: guest.into(),
                display_name: None,
                email: Some(format!("{guest}@example.com")),
                profile_pic_url: None,
            },
            key_expiry: None,
            role: None,
            email_unknown: false,
        }))
    }
}

/// Writes DNS records to the nameserver its settings name.
#[derive(Debug)]
struct Nameserver;

#[derive(serde::Deserialize)]
struct NameserverSettings {
    server: String,
    key_name: String,
    key_path: PathBuf,
}

impl Plugin for Nameserver {
    fn name(&self) -> &'static str {
        "nameserver"
    }

    fn version(&self) -> &'static str {
        "0"
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let NameserverSettings {
            server,
            key_name,
            key_path,
        } = settings.parse()?;
        let key =
            std::fs::read_to_string(key_path).map_err(|e| PluginError::Invalid(e.to_string()))?;
        let key = base64::engine::general_purpose::STANDARD
            .decode(key.trim())
            .map_err(|e| PluginError::Invalid(e.to_string()))?;
        let provider = Rfc2136::new(&server, &key_name, KeyAlgorithm::HmacSha256, key)
            .map_err(|e| PluginError::Invalid(e.to_string()))?;
        Ok(vec![Extension::Dns(Arc::new(provider))])
    }
}

/// Keeps everything in a SQLite database of its own.
#[derive(Debug)]
struct Cellar;

#[derive(Debug, serde::Deserialize)]
struct CellarFile {
    path: PathBuf,
}

impl Plugin for Cellar {
    fn name(&self) -> &'static str {
        "cellar"
    }

    fn version(&self) -> &'static str {
        "0"
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let file: CellarFile = settings.parse()?;
        Ok(vec![Extension::Store(Arc::new(file))])
    }
}

#[async_trait]
impl OpenStore for CellarFile {
    async fn open(&self, purpose: StorePurpose) -> PluginResult<Arc<dyn Store>> {
        let invalid = |e: String| PluginError::Invalid(e);
        if purpose == StorePurpose::Command && !self.path.exists() {
            return Err(invalid("the cellar is empty".into()));
        }
        let lock = File::create(self.path.with_extension("lock"));
        let lock = lock.map_err(|e| invalid(e.to_string()))?;
        lock.try_lock()
            .map_err(|_| invalid("somebody is in the cellar".into()))?;
        // Held until the process ends, which is long enough here.
        std::mem::forget(lock);
        Ok(Arc::new(SqliteStore::open(&self.path)?))
    }
}

/// Holds something for as long as the server runs: a file, which is
/// there from the server's start to its stop.
#[derive(Debug)]
struct Lease;

#[derive(Debug, serde::Deserialize)]
struct LeaseFile {
    path: PathBuf,
    /// Take the file and then never finish starting.
    #[serde(default)]
    hang_at_start: bool,
}

impl Plugin for Lease {
    fn name(&self) -> &'static str {
        "lease"
    }

    fn version(&self) -> &'static str {
        "0"
    }

    fn build(&self, settings: &Settings) -> PluginResult<Vec<Extension>> {
        let file: LeaseFile = settings.parse()?;
        Ok(vec![Extension::Service(Arc::new(file))])
    }
}

#[async_trait]
impl Service for LeaseFile {
    async fn start(self: Arc<Self>, _: Host) -> PluginResult<()> {
        std::fs::write(&self.path, "held").map_err(|e| PluginError::Invalid(e.to_string()))?;
        if self.hang_at_start {
            std::future::pending::<()>().await;
        }
        Ok(())
    }

    async fn stop(&self, _: &Ctx) -> PluginResult<()> {
        std::fs::remove_file(&self.path).map_err(|e| PluginError::Invalid(e.to_string()))
    }
}
