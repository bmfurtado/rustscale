//! What every [`InteractiveAuth`] must do, whatever its provider.
//!
//! That a login belongs to one browser and is answered once is not here:
//! the server sees to it for every provider.

use std::sync::Arc;
use std::time::SystemTime;

use rustscale_types::ProviderIdentity;

use crate::{
    Ctx, InteractiveAuth, LoginAnswer, LoginOutcome, LoginPurpose, LoginRequest, RequestId,
};

/// Holds an [`InteractiveAuth`] to everything in this module: one test per
/// case. The argument makes an `Arc<dyn InteractiveAuth>` and may await.
#[macro_export]
macro_rules! interactive_auth_tests {
    ($($plugin:tt)+) => {
        $crate::plugin_tests! {
            auth: $crate::InteractiveAuth = $($plugin)+;
            its_name_fits_an_address,
            it_does_not_vouch_for_local_users,
            the_login_page_is_told_which_login_it_is_for,
            an_answer_that_proves_nothing_is_denied,
        }
    };
}

fn login(state: &str, purpose: LoginPurpose) -> LoginRequest {
    LoginRequest {
        state: state.repeat(32),
        callback_url: format!("https://ts.example.com/callback/{state}"),
        purpose,
        started: SystemTime::now(),
    }
}

/// The name is part of the callback address.
pub async fn its_name_fits_an_address(provider: Arc<dyn InteractiveAuth>) {
    let name = provider.name();
    assert!(
        !name.is_empty()
            && name
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')),
        "{name:?} is not a name of lower-case letters, digits and `-`"
    );
    assert!(!provider.title().trim().is_empty());
    assert!(!provider.state_parameter().is_empty());
}

/// Users an administrator created are no provider's to sign in.
pub async fn it_does_not_vouch_for_local_users(provider: Arc<dyn InteractiveAuth>) {
    let local = ProviderIdentity::new(ProviderIdentity::LOCAL, "1");
    assert!(!provider.vouches_for(&local));
}

/// The state is in the address of the login page, where the provider
/// gets it from, and what the plugin has the server keep is not.
pub async fn the_login_page_is_told_which_login_it_is_for(provider: Arc<dyn InteractiveAuth>) {
    let ctx = Ctx::start(RequestId(0));
    for purpose in [LoginPurpose::Join, LoginPurpose::ProveNow] {
        for state in ["a1", "b2"] {
            let login = login(state, purpose);
            let start = provider
                .begin(&ctx, &login)
                .await
                .expect("starting a login");
            assert!(
                start.url.starts_with("https://") || start.url.starts_with("http://"),
                "{} is not an address to send a browser to",
                start.url
            );
            assert!(
                start.url.contains(&login.state),
                "{} does not carry the login's state",
                start.url
            );
            assert!(
                start.kept.is_empty() || !start.url.contains(&start.kept),
                "what the server is to keep to itself is in {}",
                start.url
            );
        }
    }
}

/// Anyone can start a login and come back without having signed in.
pub async fn an_answer_that_proves_nothing_is_denied(provider: Arc<dyn InteractiveAuth>) {
    let ctx = Ctx::start(RequestId(0));
    let login = login("c3", LoginPurpose::Join);
    let state = (provider.state_parameter().to_owned(), login.state.clone());
    for parameters in [vec![], vec![state]] {
        let start = provider
            .begin(&ctx, &login)
            .await
            .expect("starting a login");
        let answer = LoginAnswer {
            login: login.clone(),
            kept: start.kept,
            parameters,
        };
        let outcome = provider
            .finish(&ctx, answer)
            .await
            .expect("an answer that proves nothing is denied, not an error");
        assert!(
            matches!(outcome, LoginOutcome::Denied { .. }),
            "an answer without proof signed someone in: {outcome:?}"
        );
    }
}
