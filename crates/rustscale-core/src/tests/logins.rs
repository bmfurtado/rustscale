//! Registrations that wait for somebody to log in.

use super::*;

#[tokio::test]
async fn registration_without_credentials_waits_for_a_login() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let mut first = input(1, 1, None);
    first.hostinfo = Some(serde_json::json!({"OS": "linux", "Hostname": "ignored"}));
    let id = pending(net.register(first).await.unwrap());
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());
    let shown = net.pending_registration(&id).unwrap();
    assert_eq!(
        (shown.hostname.as_str(), shown.os.as_str()),
        ("Host 1!", "linux")
    );
    assert_eq!(shown.machine_key, MachineKey::from_bytes([1; 32]));

    // The client asks again and is held until the login completes.
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter.is_finished());

    let (node, user) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(user.name, "bob");
    assert_eq!(
        user.provider,
        ProviderIdentity::new("https://idp.example", "sub-1")
    );
    assert_eq!(node.hostname, "host-1");
    assert_eq!(authorized(waiter.await.unwrap()), node);

    // Completed once: the id is spent, and the node now re-attaches.
    assert!(matches!(
        net.complete_registration(&id, Approval::Login(identity("sub-2", "eve")))
            .await,
        Err(CoreError::NoSuchRegistration)
    ));
    assert!(net.pending_registration(&id).is_none());
    let again = authorized(net.register(followup(1, 1, &id)).await.unwrap());
    assert_eq!((again.id, again.user), (node.id, Some(user.id)));
}

#[tokio::test]
async fn unknown_credentials_do_not_start_a_login() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let outcome = net.register(input(1, 1, Some("bad"))).await.unwrap();
    assert!(matches!(outcome, RegisterOutcome::Denied { .. }));
}

#[tokio::test]
async fn only_the_machine_that_asked_can_wait_on_a_registration() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(1, 1, None)).await.unwrap());

    // Another machine presenting the id gets a registration of its own
    // and learns nothing about the first.
    let other = pending(net.register(followup(2, 2, &id)).await.unwrap());
    assert_ne!(other, id);

    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(node.machine_key, MachineKey::from_bytes([1; 32]));
    let nodes = net.plugins().store.list_nodes().await.unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        net.pending_registration(&other).unwrap().machine_key,
        MachineKey::from_bytes([2; 32])
    );
}

#[tokio::test]
async fn the_node_key_of_the_latest_followup_is_registered() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 7, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    assert_eq!(node.node_key, NodeKey::from_bytes([7; 32]));
    assert_eq!(authorized(waiter.await.unwrap()).id, node.id);
}

#[tokio::test(start_paused = true)]
async fn pending_registrations_expire() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    tokio::time::sleep(Duration::from_secs(14 * 60)).await;
    assert!(!waiter.is_finished());
    assert!(net.pending_registration(&id).is_some());

    tokio::time::sleep(Duration::from_secs(2 * 60)).await;
    // The held request ends with a new login URL, and the old one is dead.
    let fresh = pending(waiter.await.unwrap());
    assert_ne!(fresh, id);
    assert!(net.pending_registration(&id).is_none());
    assert!(matches!(
        net.complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
            .await,
        Err(CoreError::NoSuchRegistration)
    ));
    assert!(net.plugins().store.list_nodes().await.unwrap().is_empty());
}

#[tokio::test]
async fn pending_registrations_are_bounded() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let mut last = None;
    for n in 0..10_001u32 {
        let mut request = input(1, 1, None);
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(&n.to_be_bytes());
        request.machine_key = MachineKey::from_bytes(key);
        last = Some(net.register(request).await.unwrap());
    }
    assert_eq!(last, Some(RegisterOutcome::Busy));
}

#[tokio::test]
async fn a_machine_holds_one_pending_registration_however_often_it_asks() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let first = pending(net.register(input(1, 1, None)).await.unwrap());
    for _ in 0..10_001 {
        // The login URL it was first given stays the one that works.
        assert_eq!(
            pending(net.register(input(1, 1, None)).await.unwrap()),
            first
        );
    }

    // Asking again with a new node key or hostname updates what is waiting.
    let mut renamed = input(1, 7, None);
    renamed.hostname = "renamed".into();
    assert_eq!(pending(net.register(renamed).await.unwrap()), first);
    let waiting = net.pending_registration(&first).unwrap();
    assert_eq!(waiting.node_key, NodeKey::from_bytes([7; 32]));
    assert_eq!(waiting.hostname, "renamed");

    // The table is not full: another machine can still ask.
    let other = pending(net.register(input(2, 2, None)).await.unwrap());
    assert_ne!(other, first);
    assert!(net.pending_registration(&other).is_some());
}

#[tokio::test]
async fn logins_are_matched_to_users_by_issuer_and_subject_only() {
    let (net, alice) = tailnet_with_user(Grant::user).await;
    // The provider reports the local user's name and an email: it still
    // gets a user of its own.
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    let (first, user) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "alice")))
        .await
        .unwrap();
    assert_ne!(user.id, alice);

    // The same identity on a second device, renamed at the provider.
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (second, same) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "alice.smith")))
        .await
        .unwrap();
    assert_eq!(same.id, user.id);
    assert_eq!(same.name, "alice.smith");
    assert_eq!((first.user, second.user), (Some(user.id), Some(user.id)));
    assert_eq!(net.plugins().store.list_users().await.unwrap().len(), 2);
}

/// A login whose provider could not be asked for the email leaves the
/// email it would have cleared, and the user with it, alone.
#[tokio::test]
async fn a_login_does_not_clear_an_email_the_provider_could_not_be_asked_for() {
    for store in both_stores() {
        let net = Setup::on(Arc::clone(&store)).build();
        let mut unanswered = identity("sub-1", "alice");
        unanswered.profile.email = None;
        unanswered.profile.name = "renamed".into();
        unanswered.role = Some(Role::Admin);
        unanswered.email_unknown = true;

        // Someone new has no email to lose.
        let id = pending(net.register(input(1, 1, None)).await.unwrap());
        net.complete_registration(&id, Approval::Login(unanswered.clone()))
            .await
            .unwrap();
        let id = pending(net.register(input(2, 2, None)).await.unwrap());
        let (_, alice) = net
            .complete_registration(&id, Approval::Login(identity("sub-1", "alice")))
            .await
            .unwrap();
        assert_eq!(alice.email.as_deref(), Some("alice@example.com"));

        let id = pending(net.register(input(3, 3, None)).await.unwrap());
        assert!(matches!(
            net.complete_registration(&id, Approval::Login(unanswered.clone()))
                .await,
            Err(CoreError::ProviderSilent)
        ));
        assert!(matches!(
            net.console_sign_in(unanswered.clone()).await,
            Err(CoreError::ProviderSilent)
        ));
        assert_eq!(
            store.get_user(alice.id).await.unwrap().as_ref(),
            Some(&alice)
        );
        assert_eq!(store.list_nodes().await.unwrap().len(), 2);

        // A provider that says there is none is believed.
        unanswered.email_unknown = false;
        net.console_sign_in(unanswered).await.unwrap();
        let user = store.get_user(alice.id).await.unwrap().unwrap();
        assert_eq!(user.email, None);
    }
}

#[tokio::test]
async fn an_administrator_can_approve_a_pending_registration() {
    let (net, alice) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(1, 1, None)).await.unwrap());
    assert!(
        net.complete_registration(&id, Approval::Admin(UserId(99)))
            .await
            .is_err()
    );
    // A failed approval spends the id too; the client gets a new one.
    let id = pending(net.register(followup(1, 1, &id)).await.unwrap());
    let (node, user) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!((node.user, user.id), (Some(alice), alice));
}

/// Authorizes everyone and remembers the time its operation ran at.
#[derive(Debug)]
struct Clock {
    user: UserId,
    asked_at: Mutex<Option<SystemTime>>,
}

#[async_trait]
impl AuthProvider for Clock {
    fn name(&self) -> &'static str {
        "test-clock"
    }

    async fn authenticate(
        &self,
        ctx: &StateCtx<'_>,
        _: &RegistrationRequest,
    ) -> PluginResult<AuthDecision> {
        *self.asked_at.lock().unwrap() = Some(ctx.base().now());
        Ok(AuthDecision::Authorized(Grant::user(self.user)))
    }
}

#[tokio::test]
async fn credentials_are_judged_after_the_wait_for_a_login_not_before() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap().id;
    let clock = Arc::new(Clock {
        user,
        asked_at: Mutex::new(None),
    });
    let net = Setup::on(store).auth(clock.clone()).build();

    // A request with no credential waits for a login; none comes while
    // the client asks again, this time with a key.
    let id = net
        .inner
        .pending
        .insert(&input(1, 1, None), None)
        .unwrap()
        .unwrap();
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move {
            let held = RegisterInput {
                auth_key: Some("a key that expires during the wait".into()),
                ..followup(1, 1, &id)
            };
            net.register(held).await.unwrap()
        }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiter.is_finished());
    assert_eq!(*clock.asked_at.lock().unwrap(), None);

    // The wait ends without a login.
    let wait_ended = SystemTime::now();
    net.inner
        .pending
        .remove_machine(&MachineKey::from_bytes([1; 32]));
    authorized(waiter.await.unwrap());
    let asked_at = clock.asked_at.lock().unwrap().unwrap();
    assert!(
        asked_at >= wait_ended,
        "the key was judged at a time from before the wait"
    );
}

/// One address can neither take every place there is for a login nor
/// get in the way of anyone else's.
#[tokio::test]
async fn logins_waiting_at_one_address_are_limited() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let source = |text: &str| Some(Source::from(text.parse::<std::net::IpAddr>().unwrap()));
    let (flood, other) = (source("192.0.2.1"), source("192.0.2.2"));
    let machine = |n: usize| {
        let mut input = input(0, 1, None);
        let mut key = [0; 32];
        key[..8].copy_from_slice(&n.to_be_bytes());
        input.machine_key = MachineKey::from_bytes(key);
        input.node_key = NodeKey::from_bytes(key);
        input
    };
    let limit = crate::pending::MAX_PENDING_PER_SOURCE;
    let first = pending(net.register_from(machine(0), flood).await.unwrap());
    let second = pending(net.register_from(machine(1), flood).await.unwrap());
    for n in 2..limit {
        pending(net.register_from(machine(n), flood).await.unwrap());
    }
    let refused = net.register_from(machine(limit), flood).await.unwrap();
    assert_eq!(refused, RegisterOutcome::Busy);
    // A machine that waits already keeps its place, also when it asks for
    // other tags and so gets a new login page.
    let again = net.register_from(machine(0), flood).await.unwrap();
    assert_eq!(pending(again), first);
    let tagged = RegisterInput {
        hostinfo: asking_for(&["tag:a"], 1, 1, None).hostinfo,
        ..machine(0)
    };
    let replaced = pending(net.register_from(tagged, other).await.unwrap());
    assert_ne!(replaced, first);
    let refused = net.register_from(machine(limit), flood).await.unwrap();
    assert_eq!(refused, RegisterOutcome::Busy);

    // Others are not held to it, nor those nobody can tell apart.
    pending(net.register_from(machine(limit), other).await.unwrap());
    for n in limit + 1..2 * limit + 2 {
        pending(net.register(machine(n)).await.unwrap());
    }
    // A place is free again once a login is done.
    let user = net
        .create_user(Actor::Admin, "bob", Default::default())
        .await
        .unwrap();
    net.complete_registration(&second, Approval::Admin(user.id))
        .await
        .unwrap();
    pending(net.register_from(machine(3 * limit), flood).await.unwrap());
}
