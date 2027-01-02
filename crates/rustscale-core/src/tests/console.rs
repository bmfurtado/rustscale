//! Signing in to the admin console.

use super::*;

/// A console sign-in admits the holders of a role that opens the
/// console, stores the provider's word on the role as a device login
/// does, and makes no user of a stranger without such a role.
#[tokio::test]
async fn a_console_sign_in_admits_administrators_and_leaves_no_trace_of_strangers() {
    for store in both_stores() {
        let net = Setup::on(Arc::clone(&store)).build();
        let sign_in = async |sub: &str, role: Option<Role>| {
            let identity = Identity {
                role,
                ..identity(sub, sub)
            };
            net.console_sign_in(identity).await.unwrap()
        };

        // Nobody the tailnet knows, and no role from the provider.
        assert_eq!(sign_in("eve", None).await, ConsoleSignIn::NotAdministrator);
        let member = Some(Role::Member);
        assert_eq!(
            sign_in("eve", member).await,
            ConsoleSignIn::NotAdministrator
        );
        assert_eq!(store.list_users().await.unwrap(), []);

        // Nobody the tailnet knows, with a role from the provider: an
        // administrator's first sign-in needs no device.
        let ConsoleSignIn::Administrator(alice) = sign_in("alice", Some(Role::ItAdmin)).await
        else {
            panic!("an IT admin opens the console");
        };
        assert_eq!(alice.role, Role::ItAdmin);
        // It is noted that she was here.
        let stored = store.get_user(alice.id).await.unwrap().unwrap();
        assert!(stored.last_seen.is_some());
        assert_eq!(
            store.list_users().await.unwrap(),
            [User {
                last_seen: stored.last_seen,
                ..alice.clone()
            }]
        );
        let alice = stored;

        // No word on the role: the stored one decides.
        assert_eq!(
            sign_in("alice", None).await,
            ConsoleSignIn::Administrator(alice.clone())
        );
        net.set_user_role(Actor::Admin, alice.id, Role::Member)
            .await
            .unwrap();
        assert_eq!(
            sign_in("alice", None).await,
            ConsoleSignIn::NotAdministrator
        );
        net.set_user_role(Actor::Admin, alice.id, Role::Auditor)
            .await
            .unwrap();
        let ConsoleSignIn::Administrator(auditor) = sign_in("alice", None).await else {
            panic!("an auditor opens the console");
        };
        assert_eq!(auditor.role, Role::Auditor);

        // The provider takes the role away: the sign-in it refuses is
        // the one that stores it.
        assert_eq!(
            sign_in("alice", member).await,
            ConsoleSignIn::NotAdministrator
        );
        assert_eq!(store.list_users().await.unwrap()[0].role, Role::Member);
        assert_eq!(store.list_users().await.unwrap().len(), 1);
    }
}

/// Nodes are told when a console sign-in changes a role, since role
/// autogroups feed their packet filters, and are left alone when it
/// changes nothing.
#[tokio::test]
async fn a_console_sign_in_tells_nodes_only_when_it_changes_something() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = Setup::on(Arc::clone(&store)).build();
    let admin = Identity {
        role: Some(Role::Admin),
        ..identity("sub-1", "alice")
    };
    net.console_sign_in(admin.clone()).await.unwrap();
    let generation = store.generation().await.unwrap();
    let mut changes = net.subscribe();
    changes.mark_unchanged();

    net.console_sign_in(admin.clone()).await.unwrap();
    assert_eq!(store.generation().await.unwrap(), generation);
    assert!(!changes.has_changed().unwrap());

    let demoted = Identity {
        role: Some(Role::Auditor),
        ..admin
    };
    net.console_sign_in(demoted).await.unwrap();
    assert!(store.generation().await.unwrap() > generation);
    assert!(changes.has_changed().unwrap());
}

/// Approves every route an administrator's node advertises.
#[derive(Debug)]
struct RoutesOfAdministrators;

impl Differs for RoutesOfAdministrators {
    fn auto_approved_routes(&self, tailnet: TailnetView<'_>, node: NodeId) -> Vec<IpNet> {
        let node = tailnet.nodes.iter().find(|n| n.id == node).unwrap();
        let owner = tailnet.users.iter().find(|user| Some(user.id) == node.user);
        match owner.is_some_and(|user| user.role == Role::Admin) {
            true => node.advertised_routes(),
            false => Vec::new(),
        }
    }
}

/// The policy may approve routes by role, and a console sign-in is one of
/// the ways a role changes.
#[tokio::test]
async fn a_console_sign_in_approves_the_routes_of_the_new_role() {
    let setup = Setup::new().policy(Arc::new(Permissive(RoutesOfAdministrators)));
    let net = setup.build();
    let node = log_in(&net, 1, 1, "sub-1").await;
    advertise(&net, node.id, &["10.1.0.0/16"]).await;
    let approved = async || {
        let node = net.plugins().store.get_node(node.id).await.unwrap();
        node.unwrap().approved_routes
    };
    assert_eq!(approved().await, []);

    let admin = Identity {
        role: Some(Role::Admin),
        ..identity("sub-1", "alice")
    };
    net.console_sign_in(admin).await.unwrap();
    assert_eq!(approved().await, nets(&["10.1.0.0/16"]));
}

/// A console session lasts until it runs out, goes unused for too long,
/// is closed, or its user loses the role or is removed. The role comes
/// from the user as they are at each use.
#[tokio::test(start_paused = true)]
async fn a_console_session_ends_with_its_time_its_use_and_its_users_role() {
    let hour = Duration::from_secs(3600);
    let config = CoreConfig {
        web_session_lifetime: 10 * hour,
        web_session_idle_timeout: Some(2 * hour),
        ..CoreConfig::default()
    };
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = Tailnet::with_config(Plugins::with_store(Arc::clone(&store)), config);
    let alice = store.create_user("alice").await.unwrap();
    let bob = store.create_user("bob").await.unwrap();

    // A member gets no session, and neither does nobody.
    assert_eq!(net.open_web_session(alice.id, [1; 32]).await.unwrap(), None);
    assert_eq!(
        net.open_web_session(UserId(99), [1; 32]).await.unwrap(),
        None
    );
    assert_eq!(store.list_web_sessions().await.unwrap(), []);

    net.set_user_role(Actor::Admin, alice.id, Role::Admin)
        .await
        .unwrap();
    net.set_user_role(Actor::Admin, bob.id, Role::Auditor)
        .await
        .unwrap();
    let (session, user) = net
        .open_web_session(alice.id, [1; 32])
        .await
        .unwrap()
        .unwrap();
    assert_eq!((user.id, user.role), (alice.id, Role::Admin));
    assert_eq!(
        net.web_session(&[2; 32], SessionUse::Person).await.unwrap(),
        None
    );
    let found = net
        .web_session(&[1; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.0, session);
    // Opening it noted that she was here.
    let last_seen = Some(session.created_at);
    assert_eq!(found.1, User { last_seen, ..user });

    // The role is the user's of the moment.
    net.set_user_role(Actor::Admin, alice.id, Role::NetworkAdmin)
        .await
        .unwrap();
    let (_, user) = net
        .web_session(&[1; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(user.role, Role::NetworkAdmin);

    // Losing the role ends the session there and then, and regaining
    // it does not bring the session back: not even when the browser
    // made no request in between.
    net.set_user_role(Actor::Admin, alice.id, Role::Member)
        .await
        .unwrap();
    assert_eq!(store.list_web_sessions().await.unwrap(), []);
    net.set_user_role(Actor::Admin, alice.id, Role::Admin)
        .await
        .unwrap();
    assert_eq!(
        net.web_session(&[1; 32], SessionUse::Person).await.unwrap(),
        None
    );
    assert_eq!(store.list_web_sessions().await.unwrap(), []);

    // Removing the user ends theirs and nobody else's.
    net.open_web_session(alice.id, [3; 32])
        .await
        .unwrap()
        .unwrap();
    let (bobs, _) = net
        .open_web_session(bob.id, [4; 32])
        .await
        .unwrap()
        .unwrap();
    assert!(net.delete_user(Actor::Admin, alice.id).await.unwrap());
    assert_eq!(
        net.web_session(&[3; 32], SessionUse::Person).await.unwrap(),
        None
    );
    assert!(
        net.web_session(&[4; 32], SessionUse::Person)
            .await
            .unwrap()
            .is_some()
    );
    let listed = net.web_sessions().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].0.id, listed[0].1.id), (bobs.id, bob.id));

    // Closed by id, once.
    assert!(net.close_web_session(Actor::Admin, bobs.id).await.unwrap());
    assert!(!net.close_web_session(Actor::Admin, bobs.id).await.unwrap());
    assert_eq!(
        net.web_session(&[4; 32], SessionUse::Person).await.unwrap(),
        None
    );
}

/// The clock side of a console session, on a store whose times the test
/// sets: the core reads the time of each use from its context.
#[tokio::test]
async fn a_console_session_runs_out_and_times_out_when_unused() {
    let hour = Duration::from_secs(3600);
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let bob = store.create_user("bob").await.unwrap();
    store.set_user_role(bob.id, Role::Auditor).await.unwrap();
    let net_with = |idle| {
        let config = CoreConfig {
            web_session_lifetime: 10 * hour,
            web_session_idle_timeout: idle,
            ..CoreConfig::default()
        };
        Tailnet::with_config(Plugins::with_store(Arc::clone(&store)), config)
    };
    let now = SystemTime::now();
    let put = async |token: u8, created: Duration, seen: Duration, expires_in: Duration| {
        let session = store
            .create_web_session(NewWebSession {
                user: bob.id,
                token_hash: [token; 32],
                created_at: now - created,
                expires_at: now + expires_in,
            })
            .await
            .unwrap();
        store
            .touch_web_session(session.id, now - seen)
            .await
            .unwrap();
        session.id
    };

    // Without an idle timeout only the lifetime counts. A session that
    // has just run out is ended and cleared away.
    let net = net_with(None);
    put(1, 9 * hour, 9 * hour, hour).await;
    put(2, 11 * hour, hour / 60, Duration::ZERO).await;
    let (unused, _) = net
        .web_session(&[1; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    // Its use is noted, so it is no longer idle.
    assert!(unused.last_seen >= now);
    assert_eq!(
        net.web_session(&[2; 32], SessionUse::Person).await.unwrap(),
        None
    );
    assert_eq!(store.list_web_sessions().await.unwrap().len(), 1);

    // With one, a session unused for that long is over although its
    // lifetime is not, and one used within it goes on.
    let net = net_with(Some(2 * hour));
    put(3, 5 * hour, 3 * hour, 5 * hour).await;
    let fresh = put(4, 5 * hour, hour, 5 * hour).await;
    assert_eq!(
        net.web_session(&[3; 32], SessionUse::Person).await.unwrap(),
        None
    );
    let (used, _) = net
        .web_session(&[4; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(used.id, fresh);
    assert!(used.last_seen >= now);
    // Use is also noted on the user, whom signing out leaves as seen.
    assert!(net.close_web_session(Actor::Admin, fresh).await.unwrap());
    let bob = store.get_user(bob.id).await.unwrap().unwrap();
    assert_eq!(bob.last_seen, Some(used.last_seen));
    let fresh = put(4, 5 * hour, Duration::ZERO, 5 * hour).await;
    let used = WebSession {
        id: fresh,
        last_seen: now,
        ..used
    };

    // A page that refreshes itself is answered and does not put the end
    // off.
    let left_open = put(9, 5 * hour, hour, 5 * hour).await;
    let before = now - hour;
    for _ in 0..2 {
        let (session, _) = (net.web_session(&[9; 32], SessionUse::Background).await)
            .unwrap()
            .unwrap();
        assert_eq!((session.id, session.last_seen), (left_open, before));
    }
    put(8, 5 * hour, 2 * hour, 5 * hour).await;
    let ended = net.web_session(&[8; 32], SessionUse::Background).await;
    assert_eq!(ended.unwrap(), None);

    // Use within the last minute is not written again.
    let seen = used.last_seen;
    let (again, _) = net
        .web_session(&[4; 32], SessionUse::Person)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.last_seen, seen);

    // One that ended without its browser coming back is not listed as
    // signed in, whether it ran out or went unused.
    put(5, 11 * hour, 11 * hour, Duration::ZERO).await;
    put(7, 5 * hour, 3 * hour, 5 * hour).await;
    let listed = net.web_sessions().await.unwrap();
    assert!(listed.iter().any(|(session, _)| session.id == fresh));
    let ended = |session: &WebSession| [[5; 32], [7; 32]].contains(&session.token_hash);
    assert!(!listed.iter().any(|(session, _)| ended(session)));

    // Opening a session clears such ones away.
    let held = store.list_web_sessions().await.unwrap();
    assert_eq!(held.iter().filter(|session| ended(session)).count(), 2);
    net.open_web_session(bob.id, [6; 32])
        .await
        .unwrap()
        .unwrap();
    let left = store.list_web_sessions().await.unwrap();
    assert!(!left.iter().any(ended));
    let new = left.iter().find(|session| session.token_hash == [6; 32]);
    let lifetime = new
        .unwrap()
        .expires_at
        .duration_since(new.unwrap().created_at);
    assert_eq!(lifetime.unwrap(), 10 * hour);
}

/// Signing out is ending one's own session, which any role may.
/// Ending someone else's is managing users.
#[tokio::test]
async fn a_console_session_is_ended_by_its_user_or_by_who_manages_users() {
    let store: Arc<dyn Store> = Arc::new(MemoryStore::new());
    let net = Tailnet::new(Plugins::with_store(Arc::clone(&store)));
    let mut users = Vec::new();
    for (name, role) in [
        ("ada", Role::Auditor),
        ("nia", Role::NetworkAdmin),
        ("ida", Role::ItAdmin),
    ] {
        let user = store.create_user(name).await.unwrap();
        net.set_user_role(Actor::Admin, user.id, role)
            .await
            .unwrap();
        users.push(user.id);
    }
    let [auditor, network_admin, it_admin] = users[..] else {
        unreachable!()
    };
    let open = async |user: UserId, token: u8| {
        let opened = net.open_web_session(user, [token; 32]).await.unwrap();
        opened.unwrap().0.id
    };

    // Not by someone whose role does not manage users, nor by someone
    // who is gone.
    let audits = open(auditor, 1).await;
    for by in [Actor::User(network_admin), Actor::User(UserId(99))] {
        let refused = net.close_web_session(by, audits).await;
        assert!(matches!(refused, Err(CoreError::NotAllowed)), "{by:?}");
    }
    assert_eq!(store.list_web_sessions().await.unwrap().len(), 1);

    // By its own user, whatever their role, and by who manages users.
    let own = Actor::User(auditor);
    assert!(net.close_web_session(own, audits).await.unwrap());
    let audits = open(auditor, 2).await;
    let manager = Actor::User(it_admin);
    assert!(net.close_web_session(manager, audits).await.unwrap());
    assert!(!net.close_web_session(manager, audits).await.unwrap());
    assert_eq!(store.list_web_sessions().await.unwrap(), []);
}
