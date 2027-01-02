//! A stored change is announced whatever becomes of the caller, and is
//! never reported as undone. Each operation is broken off, or held up,
//! at every point where it waits.

use std::pin::{Pin, pin};
use std::task::Poll;

use rustscale_plugin_api::{NewAuthKey, NewOAuthClient};
use rustscale_store_sqlite::SqliteStore;
use rustscale_types::{Actor, ApiToken, AuthKeyId, OAuthClientId, PersonalToken};

use super::*;

type Work<'a> = Pin<Box<dyn Future<Output = CoreResult<()>> + Send + 'a>>;
type Operation = for<'a> fn(&'a Tailnet, &'a Known) -> Work<'a>;

/// What an operation finds in the tailnet.
struct Known {
    /// Is logged in on a node.
    user: UserId,
    /// Has no nodes.
    idle_user: UserId,
    /// Is tagged and advertises exit routes.
    node: NodeId,
    /// Is ephemeral, and has no addresses yet.
    bare_node: NodeId,
    waiting: RegistrationId,
    auth_key: AuthKeyId,
    oauth_client: OAuthClientId,
}

/// Lets a device in with the stored key it names, which that spends.
#[derive(Debug)]
struct SpendsKey(Grant);

#[async_trait]
impl AuthProvider for SpendsKey {
    fn name(&self) -> &'static str {
        "test-spends-key"
    }

    async fn authenticate(
        &self,
        state: &StateCtx<'_>,
        r: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        let prefix = r.auth_key.as_deref().unwrap_or_default();
        let Some(key) = state.store().auth_key_by_prefix(prefix).await? else {
            return Ok(AuthDecision::NotHandled);
        };
        assert!(
            state
                .store()
                .mark_auth_key_used(key.id, std::time::SystemTime::now())
                .await?
        );
        Ok(AuthDecision::Authorized(self.0.clone()))
    }
}

fn auth_key(prefix: &str) -> NewAuthKey {
    NewAuthKey {
        prefix: prefix.into(),
        secret_hash: [0; 32],
        user: None,
        created_by: Actor::Admin,
        reusable: false,
        ephemeral: false,
        tags: ["tag:router".to_owned()].into(),
        created_at: SystemTime::now(),
        expires_at: None,
        preapproved: false,
        description: String::new(),
        zone: None,
    }
}

fn oauth_client(client_id: &str) -> NewOAuthClient {
    NewOAuthClient {
        client_id: client_id.into(),
        secret_hash: [0; 32],
        scopes: [].into(),
        tags: [].into(),
        description: String::new(),
        created_at: SystemTime::now(),
    }
}

fn personal_token(prefix: &str, user: UserId) -> PersonalToken {
    let now = SystemTime::now();
    PersonalToken {
        prefix: prefix.into(),
        secret_hash: [0; 32],
        user,
        description: String::new(),
        created_at: now,
        expires_at: now + Duration::from_secs(60),
    }
}

/// A tailnet with what [`Known`] lists. The store is one that really
/// suspends.
async fn tailnet(timeout: Duration) -> (Tailnet, Known, Arc<Permissive<RouteApprover>>) {
    let store: Arc<dyn Store> = Arc::new(SqliteStore::in_memory().unwrap());
    let user = store.create_user("alice").await.unwrap().id;
    let idle_user = store.create_user("erin").await.unwrap().id;
    let auth_key = store.create_auth_key(auth_key("stored")).await.unwrap().id;
    let oauth_client = store.create_oauth_client(oauth_client("stored")).await;
    let oauth_client = oauth_client.unwrap().id;
    let token = personal_token("stored", user);
    store.create_personal_token(token).await.unwrap();
    let engine = Arc::new(Permissive(RouteApprover::default()));
    let mut plugins = Plugins::with_store(store);
    plugins.policy = Some(engine.clone());
    plugins.auth.push(Arc::new(KeyAuth {
        key: "good",
        grant: Grant {
            tags: ["tag:router".to_owned()].into(),
            ..Grant::user(user)
        },
    }));
    plugins.auth.push(Arc::new(SpendsKey(Grant::user(user))));
    // The preparations are not held to the time limit under test.
    let ready = Tailnet::new(plugins.clone());
    let router = RegisterInput {
        hostinfo: Some(serde_json::json!({"RoutableIPs": ["0.0.0.0/0", "::/0"]})),
        ..input(1, 1, Some("good"))
    };
    let node = authorized(ready.register(router).await.unwrap()).id;
    for zone in ["lisbon", "porto"] {
        ready.create_zone(Actor::Admin, zone).await.unwrap();
    }
    // A node that holds its user's login, to log out.
    let login = ready
        .inner
        .pending
        .insert(&input(4, 4, None), None)
        .unwrap();
    ready
        .complete_registration(&login.unwrap(), Approval::Admin(user))
        .await
        .unwrap();
    let bare = ready.register(input(5, 5, Some("good"))).await.unwrap();
    let mut bare = authorized(bare);
    (bare.ephemeral, bare.ipv4, bare.ipv6) = (true, None, None);
    let bare_node = bare.id;
    ready.store().update_node(bare).await.unwrap();
    let config = CoreConfig {
        operation_timeout: timeout,
        ..CoreConfig::default()
    };
    let net = Tailnet::with_config(plugins, config);
    let waiting = net.inner.pending.insert(&input(2, 2, None), None).unwrap();
    let waiting = waiting.unwrap();
    (
        net,
        Known {
            user,
            idle_user,
            node,
            bare_node,
            waiting,
            auth_key,
            oauth_client,
        },
        engine,
    )
}

/// Run `work` until it has been polled `polls` times and could go on,
/// then drop it. Returns what it came to if it finished before that.
async fn abandoned_after<T>(polls: usize, work: impl Future<Output = T>) -> Option<T> {
    let mut work = pin!(work);
    let mut left = polls;
    std::future::poll_fn(|cx| {
        if left == 0 {
            return Poll::Ready(None);
        }
        left -= 1;
        work.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Run `work` to its end, but stall for `stall` once it has been polled
/// `polls` times and could go on. Returns whether it got to the stall.
async fn stalled_after<T>(
    polls: usize,
    stall: Duration,
    work: impl Future<Output = T>,
) -> (T, bool) {
    let mut work = pin!(work);
    let mut polled = 0;
    let done = std::future::poll_fn(|cx| {
        if polled == polls {
            std::thread::sleep(stall);
        }
        polled += 1;
        work.as_mut().poll(cx)
    })
    .await;
    (done, polled > polls)
}

/// Wait until no operation holds the store.
async fn settled(net: &Tailnet) {
    drop(net.store().begin().await.unwrap());
}

/// Every operation that changes something clients see.
const OPERATIONS: &[(&str, Operation)] = &[
    ("register", |net, _| {
        Box::pin(async {
            let outcome = net.register(input(3, 3, Some("good"))).await?;
            authorized(outcome);
            Ok(())
        })
    }),
    ("complete_registration", |net, known| {
        Box::pin(async {
            let approval = Approval::Admin(known.user);
            let done = net.complete_registration(&known.waiting, approval).await;
            done.map(drop)
        })
    }),
    ("logout", |net, _| {
        Box::pin(async {
            let logout = RegisterInput {
                expiry: Some(SystemTime::UNIX_EPOCH),
                ..input(4, 4, None)
            };
            net.register(logout).await.map(drop)
        })
    }),
    ("set_node_expiry", |net, known| {
        Box::pin(async {
            let at = Some(SystemTime::UNIX_EPOCH);
            net.set_node_expiry(Actor::Admin, known.node, at)
                .await
                .map(drop)
        })
    }),
    ("resume_node_expiry", |net, known| {
        Box::pin(async {
            net.resume_node_expiry(Actor::Admin, known.node)
                .await
                .map(drop)
        })
    }),
    ("set_node_approval", |net, known| {
        Box::pin(async {
            net.set_node_approval(Actor::Admin, known.node, false)
                .await
                .map(drop)
        })
    }),
    ("create_user", |net, _| {
        Box::pin(async {
            let profile = LocalProfile::default();
            net.create_user(Actor::Admin, "bob", profile)
                .await
                .map(drop)
        })
    }),
    ("set_user_role", |net, known| {
        Box::pin(net.set_user_role(Actor::Admin, known.user, Role::Admin))
    }),
    ("rename_user", |net, known| {
        Box::pin(async {
            net.rename_user(Actor::Admin, known.user, "carol")
                .await
                .map(drop)
        })
    }),
    ("delete_user", |net, known| {
        Box::pin(async {
            assert!(net.delete_user(Actor::Admin, known.idle_user).await?);
            Ok(())
        })
    }),
    ("update_endpoints", |net, known| {
        Box::pin(async {
            let endpoint = SocketAddr::from(([192, 0, 2, 1], 1));
            net.update_endpoints(known.node, None, vec![endpoint], None, 0)
                .await
        })
    }),
    ("fill_in_endpoints", |net, known| {
        Box::pin(async {
            let endpoint = SocketAddr::from(([192, 0, 2, 1], 1));
            net.fill_in_endpoints(known.node, None, vec![endpoint], None, 0)
                .await
        })
    }),
    ("set_approved_routes", |net, known| {
        Box::pin(async {
            let routes = ["10.0.0.0/8".parse().unwrap()];
            net.set_approved_routes(Actor::Admin, known.node, &routes)
                .await
                .map(drop)
        })
    }),
    ("rename_node", |net, known| {
        Box::pin(async {
            net.rename_node(Actor::Admin, known.node, Some("router"))
                .await
                .map(drop)
        })
    }),
    ("create_zone", |net, _| {
        Box::pin(async { net.create_zone(Actor::Admin, "faro").await.map(drop) })
    }),
    ("delete_zone", |net, _| {
        Box::pin(async { net.delete_zone(Actor::Admin, "lisbon").await.map(drop) })
    }),
    ("set_node_zone", |net, known| {
        Box::pin(async {
            net.set_node_zone(Actor::Admin, known.node, Some("porto"))
                .await
                .map(drop)
        })
    }),
    ("set_node_tags", |net, known| {
        Box::pin(async {
            let tags = ["tag:other".to_owned()].into();
            net.set_node_tags(Actor::Admin, known.node, tags)
                .await
                .map(drop)
        })
    }),
    ("delete_node", |net, known| {
        Box::pin(async { net.delete_node(Actor::Admin, known.node).await.map(drop) })
    }),
    ("remove_if_ephemeral", |net, known| {
        Box::pin(net.remove_if_ephemeral(known.bare_node))
    }),
    ("backfill_addresses", |net, _| {
        Box::pin(async {
            assert_eq!(net.backfill_addresses(Actor::Admin).await?.len(), 2);
            Ok(())
        })
    }),
    ("change_dns", |net, _| {
        Box::pin(async {
            net.change_dns(Actor::Admin, other_search_domains)
                .await
                .map(drop)
        })
    }),
    ("console_sign_in", |net, _| {
        Box::pin(async {
            let admin = Identity {
                role: Some(Role::Admin),
                ..identity("dora", "dora")
            };
            net.console_sign_in(admin).await.map(drop)
        })
    }),
    ("replace_policy", |net, _| {
        Box::pin(net.set_policy(Actor::Admin, "exits"))
    }),
];

fn other_search_domains(_: &DnsSettings) -> DnsChoices {
    DnsChoices {
        search_domains: Some(vec!["example.com".into()]),
        ..DnsChoices::default()
    }
}

/// However far an operation got when its caller went away, map streams
/// are woken if it changed anything.
#[tokio::test]
async fn a_stored_change_is_announced_when_the_caller_goes_away() {
    for (name, operation) in OPERATIONS {
        // How often the store's thread answers before it is waited for
        // differs from run to run, so a round over all the points may
        // miss the ones after the commit. Rounds go on until one did not.
        let mut missed_rounds = 0;
        let mut stored_and_abandoned = false;
        let mut polls = 0;
        loop {
            polls += 1;
            let (net, known, _) = tailnet(Duration::from_secs(60)).await;
            let before = net.store().generation().await.unwrap();
            let mut changes = net.subscribe();
            changes.borrow_and_update();

            let done = abandoned_after(polls, operation(&net, &known)).await;
            settled(&net).await;
            if net.store().generation().await.unwrap() != before {
                stored_and_abandoned |= done.is_none();
                tokio::time::timeout(Duration::from_secs(10), changes.changed())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("{name} abandoned after {polls} polls: stored, not announced")
                    })
                    .unwrap();
            }
            if let Some(done) = done {
                done.unwrap_or_else(|e| panic!("{name}: {e}"));
                if stored_and_abandoned {
                    break;
                }
                missed_rounds += 1;
                assert!(
                    missed_rounds < 100,
                    "{name} was never abandoned once stored"
                );
                polls = 0;
            }
        }
    }
}

/// A stored policy is the one in force, and routes it approves are
/// approved, also when whoever set it went away.
#[tokio::test]
async fn a_stored_policy_takes_effect_when_the_caller_goes_away() {
    for polls in 1.. {
        let (net, known, engine) = tailnet(Duration::from_secs(60)).await;
        let mut changes = net.subscribe();
        changes.borrow_and_update();
        let done = abandoned_after(polls, net.set_policy(Actor::Admin, "exits")).await;
        settled(&net).await;
        if net.policy().await.unwrap().is_some() {
            tokio::time::timeout(Duration::from_secs(10), changes.changed())
                .await
                .expect("map streams are woken")
                .unwrap();
            assert!(*engine.0.exits.lock().unwrap(), "after {polls} polls");
            let node = net.store().get_node(known.node).await.unwrap().unwrap();
            assert_eq!(node.approved_routes.len(), 2, "after {polls} polls");
        }
        if let Some(done) = done {
            done.unwrap();
            break;
        }
    }
}

/// An operation reported as abandoned for taking too long has changed
/// nothing, wherever it was when its time ran out.
#[tokio::test]
async fn an_operation_that_timed_out_stored_nothing() {
    const TIMEOUT: Duration = Duration::from_millis(20);
    // These store something no client sees, besides those above. The
    // proof of an SSH check is private to its module and not here.
    let unseen: &[(&str, Operation)] = &[
        ("set_device_approval", |net, _| {
            Box::pin(async { net.set_device_approval(Actor::Admin, true).await.map(drop) })
        }),
        ("open_web_session", |net, known| {
            Box::pin(async {
                let opened = net.open_web_session(known.user, [9; 32]).await?;
                assert!(opened.is_some());
                Ok(())
            })
        }),
        ("authenticate", |net, _| {
            Box::pin(async {
                let decision = net.authenticate(&request(Some("stored"))).await?;
                assert!(matches!(decision, AuthDecision::Authorized(_)));
                Ok(())
            })
        }),
        ("create_auth_key", |net, _| {
            Box::pin(async {
                net.create_auth_key(Actor::Admin, None, auth_key("new"))
                    .await
                    .map(drop)
            })
        }),
        ("create_oauth_client", |net, _| {
            Box::pin(async {
                net.create_oauth_client(Actor::Admin, oauth_client("new"))
                    .await
                    .map(drop)
            })
        }),
        ("create_api_token", |net, known| {
            Box::pin(net.create_api_token(ApiToken {
                prefix: "new".into(),
                secret_hash: [0; 32],
                client: known.oauth_client,
                scopes: [].into(),
                tags: [].into(),
                created_at: SystemTime::now(),
                expires_at: SystemTime::now() + Duration::from_secs(60),
            }))
        }),
        ("create_personal_token", |net, known| {
            let token = personal_token("new", known.user);
            Box::pin(net.create_personal_token(Actor::Admin, token))
        }),
        ("delete_personal_token", |net, _| {
            Box::pin(async {
                assert!(net.delete_personal_token(Actor::Admin, "stored").await?);
                Ok(())
            })
        }),
        ("expire_auth_key", |net, known| {
            Box::pin(async {
                assert!(net.expire_auth_key(Actor::Admin, known.auth_key).await?);
                Ok(())
            })
        }),
        ("revoke_auth_key", |net, known| {
            Box::pin(async {
                assert!(net.revoke_auth_key(Actor::Admin, known.auth_key).await?);
                Ok(())
            })
        }),
        ("delete_auth_key", |net, known| {
            Box::pin(async {
                assert!(net.delete_auth_key(Actor::Admin, known.auth_key).await?);
                Ok(())
            })
        }),
        ("delete_oauth_client", |net, known| {
            Box::pin(async {
                assert!(
                    net.delete_oauth_client(Actor::Admin, known.oauth_client)
                        .await?
                );
                Ok(())
            })
        }),
    ];
    for (name, operation) in OPERATIONS.iter().chain(unseen) {
        // As above, a round may miss the points that matter.
        let mut missed_rounds = 0;
        let mut timed_out = false;
        let mut polls = 0;
        loop {
            polls += 1;
            let (net, known, _) = tailnet(TIMEOUT).await;
            net.store()
                .set_user_role(known.user, Role::Admin)
                .await
                .unwrap();
            let before = state(&net).await;
            let work = operation(&net, &known);
            let (done, stalled) = stalled_after(polls, 2 * TIMEOUT, work).await;
            settled(&net).await;
            match done {
                Err(CoreError::TimedOut) => {
                    timed_out = true;
                    assert_eq!(state(&net).await, before, "{name}, after {polls} polls");
                }
                done => done.unwrap_or_else(|e| panic!("{name}: {e}")),
            }
            if !stalled {
                if timed_out {
                    break;
                }
                missed_rounds += 1;
                assert!(missed_rounds < 100, "{name} never ran out of time");
                polls = 0;
            }
        }
    }
}

/// What the operations under test may have written.
async fn state(net: &Tailnet) -> impl PartialEq + std::fmt::Debug {
    let store = net.store();
    (
        store.generation().await.unwrap(),
        store.tailnet_settings().await.unwrap(),
        store.list_web_sessions().await.unwrap(),
        store.list_auth_keys().await.unwrap(),
        store.list_oauth_clients().await.unwrap(),
        store.list_personal_tokens().await.unwrap(),
        store.api_token_by_prefix("new").await.unwrap(),
    )
}
