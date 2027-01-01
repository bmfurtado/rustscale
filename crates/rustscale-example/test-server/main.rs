//! A rustscale for the tests, with a plugin that lets devices in by a
//! word anybody can read here.

use std::process::ExitCode;
use std::sync::Arc;

use rustscale_plugin_api::{
    AuthDecision, AuthProvider, Extension, Grant, Plugin, PluginResult, RegistrationRequest,
    Settings, StateCtx, async_trait,
};

fn main() -> ExitCode {
    rustscale_server::App::new().plugin(Badges).run()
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
