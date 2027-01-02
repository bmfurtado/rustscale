//! Whether a credential may exist is decided when it is stored.

use std::pin::pin;
use std::task::Poll;

use rustscale_plugin_api::{NewAuthKey, NewOAuthClient};
use rustscale_store_sqlite::SqliteStore;
use rustscale_types::{ApiToken, OAuthClientId, PersonalToken};

use super::*;

fn key(created_by: Actor, user: Option<UserId>, tags: &[&str]) -> NewAuthKey {
    NewAuthKey {
        prefix: "key".into(),
        secret_hash: [1; 32],
        user,
        created_by,
        reusable: true,
        ephemeral: false,
        tags: set(tags),
        created_at: SystemTime::now(),
        expires_at: None,
        preapproved: true,
        description: String::new(),
        zone: None,
    }
}

fn token(user: UserId) -> PersonalToken {
    PersonalToken {
        prefix: "token".into(),
        secret_hash: [2; 32],
        user,
        description: String::new(),
        created_at: SystemTime::now(),
        expires_at: SystemTime::now() + Duration::from_secs(3600),
    }
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

/// A tailnet on `store` with alice, who may create credentials.
async fn with_alice(store: &Arc<dyn Store>) -> (Tailnet, UserId) {
    let net = Setup::on(Arc::clone(store)).build();
    let alice = store.create_user("alice").await.unwrap().id;
    store.set_user_role(alice, Role::ItAdmin).await.unwrap();
    (net, alice)
}

/// Creating a credential clears away those that have been dead for 30
/// days. Until then people can still see what became of them.
#[tokio::test]
async fn credentials_dead_for_long_are_cleared_by_the_next_one() {
    let day = Duration::from_secs(24 * 3600);
    for store in both_stores() {
        let (net, alice) = with_alice(&store).await;
        let by = Actor::User(alice);
        let now = SystemTime::now();
        for (name, died) in [("old", now - 31 * day), ("recent", now - 29 * day)] {
            let expired = NewAuthKey {
                prefix: format!("{name} expired"),
                expires_at: Some(died),
                ..key(by, Some(alice), &[])
            };
            store.create_auth_key(expired).await.unwrap();
            let spent = NewAuthKey {
                prefix: format!("{name} spent"),
                reusable: false,
                ..key(by, Some(alice), &[])
            };
            let spent = store.create_auth_key(spent).await.unwrap();
            store.mark_auth_key_used(spent.id, died).await.unwrap();
            let expired = PersonalToken {
                prefix: name.into(),
                expires_at: died,
                ..token(alice)
            };
            store.create_personal_token(expired).await.unwrap();
        }

        net.create_auth_key(by, None, key(by, Some(alice), &[]))
            .await
            .unwrap();
        let keys = store.list_auth_keys().await.unwrap();
        let keys: Vec<_> = keys.iter().map(|key| key.prefix.as_str()).collect();
        assert_eq!(keys, ["recent expired", "recent spent", "key"]);

        net.create_personal_token(by, token(alice)).await.unwrap();
        for (prefix, there) in [("old", false), ("recent", true), ("token", true)] {
            let found = store.personal_token_by_prefix(prefix).await.unwrap();
            assert_eq!(found.is_some(), there, "{prefix}");
        }
    }
}

/// A role taken away while a request to create a credential is on its
/// way leaves none behind, though the front end had let the request in.
#[tokio::test]
async fn a_role_taken_away_meanwhile_creates_no_credentials() {
    for store in both_stores() {
        let (net, alice) = with_alice(&store).await;
        let demotion = store.begin().await.unwrap();
        demotion.set_user_role(alice, Role::Auditor).await.unwrap();
        // Both wait for the demotion, which holds the store.
        let by = Actor::User(alice);
        let creations = tokio::spawn({
            let net = net.clone();
            async move {
                tokio::join!(
                    net.create_personal_token(by, token(alice)),
                    net.create_auth_key(by, None, key(by, Some(alice), &[])),
                )
            }
        });
        tokio::task::yield_now().await;
        demotion.commit().await.unwrap();

        let (token, key) = creations.await.unwrap();
        assert!(matches!(token, Err(CoreError::NotAllowed)), "{token:?}");
        assert!(matches!(key, Err(CoreError::NotAllowed)), "{key:?}");
        assert_eq!(store.list_personal_tokens().await.unwrap(), []);
        assert_eq!(store.list_auth_keys().await.unwrap(), []);
    }
}

/// The role is judged in the transaction that stores the token. The
/// request is held up at each point where it waits, long enough for a
/// demotion to go through, and none is stored after that.
#[tokio::test]
async fn a_role_taken_away_at_any_point_lets_no_token_be_stored_after() {
    let (mut demoted_first, mut demoted_after) = (false, false);
    for polls in 0.. {
        let store: Arc<dyn Store> = Arc::new(SqliteStore::temporary().unwrap());
        let (net, alice) = with_alice(&store).await;
        let mut creation = pin!(net.create_personal_token(Actor::User(alice), token(alice)));
        let mut left = polls;
        let finished = std::future::poll_fn(|cx| {
            if left == 0 {
                return Poll::Ready(false);
            }
            left -= 1;
            creation.as_mut().poll(cx).map(|_| true)
        })
        .await;
        if finished {
            break;
        }
        // Goes through now unless the creation holds the store; then it
        // waits for that to end.
        let mut demotion = tokio::spawn({
            let net = net.clone();
            async move { net.set_user_role(Actor::Admin, alice, Role::Auditor).await }
        });
        let now = tokio::time::timeout(Duration::from_millis(50), &mut demotion).await;
        let tokens = async || store.list_personal_tokens().await.unwrap().len();
        let stored = match now {
            Ok(_) => Some(tokens().await),
            Err(_) => None,
        };
        let created = creation.await;
        // All that is stored now was when the demotion went through.
        if let Some(stored) = stored {
            assert_eq!(tokens().await, stored, "held up after {polls} polls");
        }
        match now {
            Ok(done) => {
                done.unwrap().unwrap();
                demoted_first |= matches!(created, Err(CoreError::NotAllowed));
            }
            Err(_) => {
                demotion.await.unwrap().unwrap();
                demoted_after |= created.is_ok();
            }
        }
        let left = tokens().await;
        assert_eq!(left == 1, created.is_ok(), "{polls} polls: {created:?}");
    }
    assert!(demoted_first && demoted_after, "one order never happened");
}

/// Nor is one removed for someone whose role was taken away meanwhile.
#[tokio::test]
async fn a_role_taken_away_meanwhile_revokes_no_credentials() {
    for store in both_stores() {
        let (net, alice) = with_alice(&store).await;
        let admin = store.create_user("bob").await.unwrap().id;
        store.set_user_role(admin, Role::Admin).await.unwrap();
        let made = store.create_auth_key(key(Actor::User(admin), Some(admin), &[]));
        let made = made.await.unwrap();
        store.create_personal_token(token(admin)).await.unwrap();
        let demotion = store.begin().await.unwrap();
        demotion.set_user_role(alice, Role::Auditor).await.unwrap();
        let by = Actor::User(alice);
        let revocations = tokio::spawn({
            let net = net.clone();
            async move {
                tokio::join!(
                    net.expire_auth_key(by, made.id),
                    net.delete_auth_key(by, made.id),
                    net.revoke_auth_key(by, made.id),
                    net.delete_personal_token(by, "token"),
                )
            }
        });
        tokio::task::yield_now().await;
        demotion.commit().await.unwrap();

        let (expired, deleted, ended, revoked) = revocations.await.unwrap();
        for refused in [expired, deleted, ended, revoked] {
            assert!(matches!(refused, Err(CoreError::NotAllowed)), "{refused:?}");
        }
        assert_eq!(store.list_personal_tokens().await.unwrap().len(), 1);
        let keys = store.list_auth_keys().await.unwrap();
        assert_eq!((keys[0].expires_at, keys[0].revoked_at), (None, None));
    }
}

/// An administrator at the socket may make a key in the name of someone
/// who could not make it themselves, but not a token, which would do
/// what its user may.
#[tokio::test]
async fn an_administrator_makes_keys_but_no_tokens_for_members() {
    for store in both_stores() {
        let (net, _) = with_alice(&store).await;
        let bob = store.create_user("bob").await.unwrap().id;
        let made = key(Actor::User(bob), Some(bob), &[]);
        let made = net.create_auth_key(Actor::Admin, None, made).await.unwrap();
        assert_eq!(made.created_by, Actor::User(bob));
        let refused = net.create_personal_token(Actor::Admin, token(bob)).await;
        assert!(
            matches!(refused, Err(CoreError::Plugin(PluginError::Invalid(_)))),
            "{refused:?}"
        );
        let nobody = net
            .create_personal_token(Actor::Admin, token(UserId(99)))
            .await;
        assert!(
            matches!(nobody, Err(CoreError::Plugin(PluginError::NotFound(_)))),
            "{nobody:?}"
        );
    }
}

/// A key gives only tags that look like tags, that its creator may give
/// and that whoever asks holds. The policy asked is the stored one.
#[tokio::test]
async fn a_key_gives_only_tags_its_creator_and_the_caller_may_give() {
    for store in both_stores() {
        let client = NewOAuthClient {
            client_id: "client".into(),
            secret_hash: [3; 32],
            scopes: set(&["auth_keys"]),
            tags: set(&["tag:a", "tag:b"]),
            description: String::new(),
            created_at: SystemTime::now(),
        };
        let net = Setup::on(Arc::clone(&store))
            .policy(Arc::new(WordPolicy::default()))
            .build();
        let malformed = NewOAuthClient {
            tags: set(&["ci"]),
            ..client.clone()
        };
        assert!(
            net.create_oauth_client(Actor::Admin, malformed)
                .await
                .is_err()
        );
        let client = net
            .create_oauth_client(Actor::Admin, client)
            .await
            .unwrap()
            .id;

        let by = Actor::OAuthClient(client);
        let held = set(&["tag:a"]);
        let create = async |by, tags| {
            net.create_auth_key(by, Some(&held), key(by, None, tags))
                .await
        };
        for tags in [&["tag:b"][..], &["tag:a", "tag:b"], &["a"]] {
            let refused = create(by, tags).await;
            assert!(
                matches!(refused, Err(CoreError::Plugin(PluginError::Invalid(_)))),
                "{tags:?}: {refused:?}"
            );
        }
        // Stored behind the engine's back, as by a change that has not
        // reached it yet.
        store.set_policy(Some("closed")).await.unwrap();
        assert!(create(by, &["tag:a"]).await.is_err());
        store.set_policy(Some("open")).await.unwrap();
        let made = create(by, &["tag:a"]).await.unwrap();

        // Nothing is created for a client that is gone.
        assert!(net.delete_auth_key(by, made.id).await.unwrap());
        assert!(!net.delete_auth_key(by, made.id).await.unwrap());
        assert!(net.delete_oauth_client(Actor::Admin, client).await.unwrap());
        let gone = create(by, &["tag:a"]).await;
        assert!(matches!(gone, Err(CoreError::NotAllowed)), "{gone:?}");
        let token = ApiToken {
            prefix: "token".into(),
            secret_hash: [4; 32],
            client: OAuthClientId(client.0),
            scopes: BTreeSet::new(),
            tags: BTreeSet::new(),
            created_at: SystemTime::now(),
            expires_at: SystemTime::now(),
        };
        assert!(net.create_api_token(token).await.is_err());
        assert_eq!(store.list_auth_keys().await.unwrap(), []);
    }
}

#[test]
fn a_registration_shows_no_auth_key_when_logged() {
    let input = input(1, 1, Some("rskey-auth-secret"));
    let request = request(Some("rskey-auth-secret"));
    for shown in [format!("{input:?}"), format!("{request:?}")] {
        assert!(!shown.contains("secret"), "{shown}");
        assert!(shown.contains("hidden"), "{shown}");
    }
}
