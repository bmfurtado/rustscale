//! The logins that browsers have been sent to an identity provider for.
//!
//! What makes a login safe whatever the provider is kept here, so that no
//! login plugin has to: an answer is taken once, for a login started here
//! not too long ago, from the browser that started it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rustscale_plugin_api::{InteractiveAuth, LoginRequest, RegistrationId};
use subtle::ConstantTimeEq;
use tokio::time::Instant;

use super::hash;

/// How long a user has to finish logging in at the provider. The cookie
/// that ties the login to their browser lives as long.
pub(super) const LOGIN_LIFETIME: Duration = Duration::from_secs(15 * 60);
/// Logins in progress kept at once, whatever their provider.
const MAX_LOGINS: usize = 10_000;

/// A login the browser has been sent to a provider for.
pub(super) struct Login {
    /// What the login is for: a device, an SSH check or the console.
    pub(super) registration: RegistrationId,
    pub(super) provider: Arc<dyn InteractiveAuth>,
    pub(super) request: LoginRequest,
    /// What the plugin wants back with the answer.
    pub(super) kept: String,
}

struct InProgress {
    login: Login,
    /// SHA-256 of the cookie only the starting browser holds.
    browser_secret_hash: [u8; 32],
    expires: Instant,
}

/// Why an answer is not passed on to the provider's plugin.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refused {
    /// No login waits under that state: it ran out, was answered, gave
    /// way to a later one, or never was.
    Unknown,
    /// The browser is not the one that started the login.
    AnotherBrowser,
}

/// Every login in progress, by its state.
#[derive(Default)]
pub(crate) struct LoginsInProgress(Mutex<HashMap<String, InProgress>>);

impl std::fmt::Debug for LoginsInProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginsInProgress").finish_non_exhaustive()
    }
}

impl LoginsInProgress {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, InProgress>> {
        let mut logins = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        logins.retain(|_, login| login.expires > now);
        logins
    }

    /// Remember `login`, started by the browser that is given
    /// `browser_secret`. False if too many are in progress.
    ///
    /// There is one login per registration, and a new one ends the one
    /// before: reloading a login URL cannot use up the logins of others,
    /// and the console bounds its sign-ins by reusing a registration.
    pub(super) fn add(&self, login: Login, browser_secret: &str) -> bool {
        let mut logins = self.lock();
        logins.retain(|_, other| other.login.registration != login.registration);
        if logins.len() >= MAX_LOGINS {
            return false;
        }
        let in_progress = InProgress {
            browser_secret_hash: hash(browser_secret),
            expires: Instant::now() + LOGIN_LIFETIME,
            login,
        };
        logins.insert(in_progress.login.request.state.clone(), in_progress);
        true
    }

    /// Whether a login with `provider` waits under `state`.
    pub(super) fn waits(&self, provider: &str, state: &str) -> bool {
        (self.lock().get(state)).is_some_and(|l| l.login.provider.name() == provider)
    }

    /// The login with `provider` that an answer naming `state` is for,
    /// brought by a browser holding `browser_secret`. Whatever comes of
    /// it, no other answer to that login is taken.
    pub(super) fn take(
        &self,
        provider: &str,
        state: &str,
        browser_secret: Option<&str>,
    ) -> Result<Login, Refused> {
        let mut logins = self.lock();
        // An answer at the address of another provider is not an answer
        // to this login, and must not reach the plugin of either.
        if (logins.get(state)).is_none_or(|l| l.login.provider.name() != provider) {
            return Err(Refused::Unknown);
        }
        let found = logins.remove(state).ok_or(Refused::Unknown)?;
        let same_browser = browser_secret
            .is_some_and(|secret| bool::from(hash(secret).ct_eq(&found.browser_secret_hash)));
        match same_browser {
            true => Ok(found.login),
            false => {
                tracing::warn!(provider, registration = ?found.login.registration,
                    "login answered from a browser that did not start it");
                Err(Refused::AnotherBrowser)
            }
        }
    }
}
