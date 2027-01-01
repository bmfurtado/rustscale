//! A rustscale for the tests, with plugins that let in whoever asks.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use base64::Engine;
use rustscale_dns_rfc2136::{KeyAlgorithm, Rfc2136};
use rustscale_plugin_api::types::{ProviderIdentity, UserProfile};
use rustscale_plugin_api::{
    AuthDecision, AuthProvider, Ctx, Extension, Grant, Identity, InteractiveAuth, LoginAnswer,
    LoginOutcome, LoginRequest, LoginStart, Plugin, PluginError, PluginResult, RegistrationRequest,
    Settings, StateCtx, async_trait,
};

fn main() -> ExitCode {
    rustscale_server::App::new()
        .plugin(Badges)
        .plugin(FrontDesk)
        .plugin(Nameserver)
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
