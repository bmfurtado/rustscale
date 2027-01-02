//! What every [`AuthProvider`] must do that admits devices by a
//! credential they present.

use std::sync::Arc;
use std::time::Duration;

use rustscale_types::{MachineKey, NodeKey, UserId};

use super::policy_engine::Permissive;
use crate::{
    AuthDecision, AuthProvider, Ctx, RegistrationRequest, RequestId, StateCtx, Store, StoreOps,
    async_trait,
};

/// A provider, the store its credentials are kept in, and a way to make
/// one.
#[async_trait]
pub trait CredentialIssuer: Send + Sync {
    fn provider(&self) -> &dyn AuthProvider;
    /// An empty store: any will do, such as the in-memory one.
    fn store(&self) -> &dyn Store;
    /// Make a credential that admits one device of `user`, and return it
    /// as the client would present it. One that can be used only once
    /// proves more than one that can be used again.
    async fn issue(&self, user: UserId) -> String;
}

/// Holds an [`AuthProvider`] to everything in this module: one test per
/// case. The argument makes an `Arc<dyn CredentialIssuer>` and may await.
#[macro_export]
macro_rules! auth_provider_tests {
    ($($plugin:tt)+) => {
        $crate::plugin_tests! {
            auth_provider: $crate::testing::auth_provider::CredentialIssuer = $($plugin)+;
            a_credential_admits_a_device,
            nobody_is_admitted_without_a_credential_of_the_provider,
            an_undone_registration_leaves_the_credential_as_it_was,
        }
    };
}

/// Ask as the core does: in a transaction, with every other change to
/// the store waiting for it to end.
async fn ask(
    issuer: &dyn CredentialIssuer,
    state: &dyn StoreOps,
    credential: Option<&str>,
) -> AuthDecision {
    let base = Ctx::start(RequestId(0));
    let ctx = StateCtx::new(&base, state, Some(&Permissive(())));
    let request = RegistrationRequest {
        machine_key: MachineKey::from_bytes([1; 32]),
        node_key: NodeKey::from_bytes([2; 32]),
        hostname: "laptop".into(),
        auth_key: credential.map(str::to_owned),
    };
    tokio::time::timeout(
        Duration::from_secs(10),
        issuer.provider().authenticate(&ctx, &request),
    )
    .await
    .expect("no answer in 10 seconds: the provider has to use the store of its context")
    .expect("asking the provider")
}

/// A good credential is accepted, for an owner the core can register the
/// device under.
pub async fn a_credential_admits_a_device(issuer: Arc<dyn CredentialIssuer>) {
    let user = issuer.store().create_user("alice").await.unwrap();
    let credential = issuer.issue(user.id).await;
    let tx = issuer.store().begin().await.unwrap();
    let decision = ask(&*issuer, &*tx, Some(&credential)).await;
    let AuthDecision::Authorized(grant) = decision else {
        panic!("a good credential was not accepted: {decision:?}");
    };
    assert_eq!(grant.user, Some(user.id));
    tx.commit().await.unwrap();
}

/// A device that presents nothing, something that is not the provider's,
/// or something close to a credential of it is not admitted. None of
/// these is a failure of the provider: the next one is to be asked.
pub async fn nobody_is_admitted_without_a_credential_of_the_provider(
    issuer: Arc<dyn CredentialIssuer>,
) {
    let user = issuer.store().create_user("alice").await.unwrap();
    let credential = issuer.issue(user.id).await;
    let mut shortened = credential.clone();
    shortened.pop();
    let longer = format!("{credential}0");
    let tx = issuer.store().begin().await.unwrap();
    for presented in [
        None,
        Some(""),
        Some("someone-elses-credential"),
        Some(shortened.as_str()),
        Some(longer.as_str()),
    ] {
        let decision = ask(&*issuer, &*tx, presented).await;
        assert!(
            !matches!(decision, AuthDecision::Authorized(_)),
            "{presented:?} was accepted"
        );
    }
    // And none of them used the real one up.
    let decision = ask(&*issuer, &*tx, Some(&credential)).await;
    assert!(
        matches!(decision, AuthDecision::Authorized(_)),
        "{decision:?}"
    );
}

/// What the provider notes about a credential, such as that it was used,
/// goes with the registration: if that is undone, the credential is as
/// good as before.
pub async fn an_undone_registration_leaves_the_credential_as_it_was(
    issuer: Arc<dyn CredentialIssuer>,
) {
    let user = issuer.store().create_user("alice").await.unwrap();
    let credential = issuer.issue(user.id).await;
    let mut decisions = Vec::new();
    for _ in 0..2 {
        let tx = issuer.store().begin().await.unwrap();
        decisions.push(ask(&*issuer, &*tx, Some(&credential)).await);
        drop(tx);
    }
    assert!(
        matches!(decisions[0], AuthDecision::Authorized(_)),
        "{:?}",
        decisions[0]
    );
    assert_eq!(decisions[0], decisions[1]);
}
