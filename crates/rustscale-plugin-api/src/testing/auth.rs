//! What every [`InteractiveAuth`] must do, whatever its provider.

use crate::{
    Ctx, InteractiveAuth, LoginCallback, LoginOutcome, LoginPurpose, RegistrationId, RequestId,
};

/// Starting a login again for a registration ends the one started
/// before: its callback is denied, even from the browser that started it.
///
/// Front ends rely on it to bound how many logins they keep in progress
/// at a provider: they reuse a registration to take a login's place.
pub async fn a_registration_has_one_login_in_progress(provider: &dyn InteractiveAuth) {
    let ctx = Ctx::start(RequestId(0));
    let registration = RegistrationId::from_bytes([7; 32]);
    let first = provider
        .begin(&ctx, &registration, LoginPurpose::Join)
        .await
        .expect("starting a login");
    let second = provider
        .begin(&ctx, &registration, LoginPurpose::Join)
        .await
        .expect("starting the login again");
    assert_ne!(first.state, second.state);
    let outcome = provider
        .finish(
            &ctx,
            LoginCallback {
                state: first.state,
                code: Some("code".into()),
                error: None,
                browser_secret: Some(first.browser_secret),
            },
        )
        .await
        .expect("a superseded login is denied, not an error");
    assert!(
        matches!(outcome, LoginOutcome::Denied { .. }),
        "a login superseded by a newer one for its registration was finished"
    );
}
