//! The tags a node asks for, is given by a key, or gets from an administrator.

use super::*;

#[tokio::test]
async fn a_client_gets_the_tags_it_asks_for_when_its_user_owns_them() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    net.set_policy(Actor::Admin, "open").await.unwrap();
    let stored = async || net.plugins().store.list_nodes().await.unwrap();

    // The login page is told which tags the device asks for.
    let request = asking_for(&["tag:server", "tag:db"], 1, 1, None);
    let id = pending(net.register(request).await.unwrap());
    let shown = net.pending_registration(&id).unwrap();
    let wanted: BTreeSet<String> = ["tag:db".to_owned(), "tag:server".to_owned()].into();
    assert_eq!(shown.request_tags, wanted);

    // Approved by a user who owns them, the node is tagged: it keeps
    // the user as the one who tagged it and its key does not expire.
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    let (node, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!(
        (&node.tags, node.user, node.key_expiry),
        (&wanted, Some(alice), None)
    );
    assert_eq!(authorized(waiter.await.unwrap()).tags, wanted);

    // Logging in again without asking for tags makes it the user's own
    // device again, with an expiry.
    let id = pending(net.register(input(1, 2, None)).await.unwrap());
    let (plain, _) = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap();
    assert_eq!((plain.id, plain.user), (node.id, Some(alice)));
    assert!(plain.tags.is_empty() && plain.key_expiry.is_some());

    assert_eq!(stored().await.len(), 1);
}

#[tokio::test]
async fn a_first_login_gives_tags_to_the_user_it_creates() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    net.set_policy(Actor::Admin, "open").await.unwrap();
    let users_before = store.list_users().await.unwrap().len();

    // The provider's login runs out in an hour, and bob has never
    // logged in before.
    let mut bob = identity("bob", "bob");
    bob.key_expiry = Some(SystemTime::now() + Duration::from_secs(3600));

    // A tag that is not his refuses the device and does not create him.
    let id = pending(
        net.register(asking_for(&["tag:notyours"], 1, 1, None))
            .await
            .unwrap(),
    );
    net.complete_registration(&id, Approval::Login(bob.clone()))
        .await
        .unwrap_err();
    assert_eq!(store.list_users().await.unwrap().len(), users_before);

    // A tag he may give is given in the login that creates him, and the
    // tagged node's key does not expire with his login.
    let id = pending(
        net.register(asking_for(&["tag:server"], 1, 1, None))
            .await
            .unwrap(),
    );
    let (node, user) = net
        .complete_registration(&id, Approval::Login(bob.clone()))
        .await
        .unwrap();
    assert_eq!(node.tags, ["tag:server".to_owned()].into());
    assert_eq!((node.user, node.key_expiry), (Some(user.id), None));
    assert_eq!(store.list_users().await.unwrap().len(), users_before + 1);

    // Without tags his login makes the node his own again, expiring
    // when the provider says.
    let id = pending(net.register(input(1, 2, None)).await.unwrap());
    let (plain, _) = net
        .complete_registration(&id, Approval::Login(bob.clone()))
        .await
        .unwrap();
    assert_eq!((plain.id, plain.key_expiry), (node.id, bob.key_expiry));
    assert!(plain.tags.is_empty());
}

#[tokio::test]
async fn a_login_asking_for_tags_leaves_other_users_nodes_alone() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    net.set_policy(Actor::Admin, "open").await.unwrap();
    let bob = store.create_user("bob").await.unwrap().id;
    let approve = async |request: RegisterInput, user| {
        let id = pending(net.register(request).await.unwrap());
        net.complete_registration(&id, Approval::Admin(user)).await
    };

    // Alice has the only node on the machine. Bob, who owns the tag he
    // asks for, gets a node of his own; hers is not taken over.
    let (hers, _) = approve(input(1, 1, None), alice).await.unwrap();
    let (his, _) = approve(asking_for(&["tag:any"], 1, 2, None), bob)
        .await
        .unwrap();
    assert_ne!(his.id, hers.id);
    assert_ne!(his.ipv4, hers.ipv4);
    assert_eq!(
        (his.user, &his.tags),
        (Some(bob), &["tag:any".to_owned()].into())
    );
    let kept = store.get_node(hers.id).await.unwrap().unwrap();
    assert_eq!(
        (kept.user, &kept.tags, kept.node_key, kept.key_expiry),
        (
            Some(alice),
            &BTreeSet::new(),
            hers.node_key,
            hers.key_expiry
        )
    );

    // The machine's tagged node is Bob's. Alice asking for a tag would
    // need it, and is refused and told why; nothing changes.
    let before = store.list_nodes().await.unwrap();
    let generation = store.generation().await.unwrap();
    let id = pending(
        net.register(asking_for(&["tag:server"], 1, 3, None))
            .await
            .unwrap(),
    );
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 3, &id)).await.unwrap() }
    });
    tokio::task::yield_now().await;
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::MachineTaggedByAnother),
        "{refused:?}"
    );
    assert_eq!(refusal(waiter.await.unwrap()), refused.to_string());
    assert_eq!(store.list_nodes().await.unwrap(), before);
    assert_eq!(store.generation().await.unwrap(), generation);

    // Bob asking again renews the node he tagged, and Alice asking for
    // tags on a machine where she has the only node tags her own.
    let (again, _) = approve(asking_for(&["tag:server"], 1, 4, None), bob)
        .await
        .unwrap();
    assert_eq!((again.id, again.user), (his.id, Some(bob)));
    assert_eq!(again.tags, ["tag:server".to_owned()].into());
    let (plain, _) = approve(input(2, 5, None), alice).await.unwrap();
    let (tagged, _) = approve(asking_for(&["tag:db"], 2, 6, None), alice)
        .await
        .unwrap();
    assert_eq!((tagged.id, tagged.user), (plain.id, Some(alice)));
    assert_eq!(store.list_nodes().await.unwrap().len(), 3);
}

#[tokio::test]
async fn tags_a_user_does_not_own_refuse_the_registration_and_tell_the_client() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    // With no policy set nobody owns a tag, though the engine would
    // refuse nobody.
    let request = asking_for(&["tag:server"], 1, 1, None);
    let id = pending(net.register(request).await.unwrap());
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    let words = "requested tags [tag:server] are invalid or not permitted";
    assert!(refused.to_string().contains(words), "{refused}");

    net.set_policy(Actor::Admin, "open").await.unwrap();
    let generation = store.generation().await.unwrap();

    let request = asking_for(&["tag:notyours"], 1, 1, None);
    let id = pending(net.register(request).await.unwrap());
    let waiter = tokio::spawn({
        let (net, id) = (net.clone(), id.clone());
        async move { net.register(followup(1, 1, &id)).await.unwrap() }
    });
    tokio::task::yield_now().await;
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    let not_yours = "requested tags [tag:notyours] are invalid or not permitted";
    assert!(
        matches!(&refused, CoreError::Plugin(PluginError::Invalid(reason)) if reason == not_yours),
        "{refused:?}"
    );
    // The client is told so instead of being sent to log in again, and
    // nothing was stored.
    assert_eq!(refusal(waiter.await.unwrap()), not_yours);
    assert!(net.pending_registration(&id).is_none());
    assert!(store.list_nodes().await.unwrap().is_empty());
    assert_eq!(store.generation().await.unwrap(), generation);

    // Beside a key of that user the same tag is refused in the same
    // words.
    net.set_policy(Actor::Admin, "open").await.unwrap();
    let outcome = net
        .register(asking_for(&["tag:notyours"], 1, 1, Some("good")))
        .await
        .unwrap();
    assert_eq!(refusal(outcome), not_yours);
    assert!(store.list_nodes().await.unwrap().is_empty());

    // Without a policy engine nobody owns any tag.
    let net = Setup::new().build();
    let request = asking_for(&["tag:server"], 1, 1, None);
    let id = pending(net.register(request).await.unwrap());
    let refused = net
        .complete_registration(&id, Approval::Login(identity("alice", "alice")))
        .await
        .unwrap_err();
    assert!(refused.to_string().contains(words), "{refused}");
    // The user who logged in is not created for a refused device.
    assert!(net.plugins().store.list_users().await.unwrap().is_empty());
}

#[test]
fn requested_tags_are_read_from_hostinfo_and_marked_when_not_kept_whole() {
    let read = |hostinfo: serde_json::Value| crate::pending::requested_tags(Some(&hostinfo));
    let whole = |tags: &[&str]| crate::pending::RequestedTags {
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        cut: false,
    };
    assert_eq!(crate::pending::requested_tags(None), whole(&[]));
    assert_eq!(read(serde_json::json!({ "OS": "linux" })), whole(&[]));
    assert_eq!(read(serde_json::json!({ "RequestTags": null })), whole(&[]));
    assert_eq!(read(serde_json::json!({ "RequestTags": [] })), whole(&[]));
    // Repeats are one tag, however many there are.
    let mut repeated = vec!["tag:a"; 40];
    repeated.push("tag:b");
    assert_eq!(
        read(serde_json::json!({ "RequestTags": repeated })),
        whole(&["tag:a", "tag:b"])
    );
    let most: Vec<String> = (0..32).map(|n| format!("tag:{n}")).collect();
    assert!(!read(serde_json::json!({ "RequestTags": most })).cut);

    // What is not kept whole is marked, so that it is refused and never
    // granted in part: too many tags, a name too long, not a name.
    let many: Vec<String> = (0..33).map(|n| format!("tag:{n}")).collect();
    let kept = read(serde_json::json!({ "RequestTags": many }));
    assert_eq!((kept.tags.len(), kept.cut), (32, true));
    let long = format!("tag:{}", "x".repeat(125));
    let kept = read(serde_json::json!({ "RequestTags": [long] }));
    assert_eq!(kept.tags.first().unwrap().chars().count(), 128);
    assert!(kept.cut);
    let fits = format!("tag:{}", "x".repeat(124));
    assert!(!read(serde_json::json!({ "RequestTags": [fits] })).cut);
    let kept = read(serde_json::json!({ "RequestTags": ["tag:a", 7] }));
    assert_eq!((kept.tags.len(), kept.cut), (1, true));
    assert!(read(serde_json::json!({ "RequestTags": "tag:a" })).cut);
}

#[tokio::test]
async fn tags_changed_after_they_were_shown_cannot_be_confirmed() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    net.set_policy(Actor::Admin, "open").await.unwrap();

    // Alice is shown a device that asks for no tags. Before she
    // confirms, the same machine asks for one she happens to own.
    let shown = pending(net.register(input(1, 1, None)).await.unwrap());
    assert!(
        net.pending_registration(&shown)
            .unwrap()
            .request_tags
            .is_empty()
    );
    let changed = pending(
        net.register(asking_for(&["tag:prod"], 1, 1, None))
            .await
            .unwrap(),
    );
    assert_ne!(changed, shown);
    // What she was shown is gone, so her confirmation gives nothing.
    assert!(net.pending_registration(&shown).is_none());
    let refused = net
        .complete_registration(&shown, Approval::Admin(alice))
        .await
        .unwrap_err();
    assert!(
        matches!(refused, CoreError::NoSuchRegistration),
        "{refused:?}"
    );
    assert!(store.list_nodes().await.unwrap().is_empty());

    // The same when tags are dropped or exchanged; asking again for the
    // same tags, in any order, keeps the registration and its URL.
    let two = |a, b| asking_for(&[a, b], 1, 2, None);
    let first = pending(net.register(two("tag:a", "tag:b")).await.unwrap());
    let again = pending(net.register(two("tag:b", "tag:a")).await.unwrap());
    assert_eq!(again, first);
    let other = pending(net.register(two("tag:a", "tag:c")).await.unwrap());
    assert_ne!(other, first);
    let none = pending(net.register(input(1, 2, None)).await.unwrap());
    assert_ne!(none, other);
    assert!(net.pending_registration(&other).is_none());

    // The registration that is left gives exactly what it shows.
    let (node, _) = net
        .complete_registration(&none, Approval::Admin(alice))
        .await
        .unwrap();
    assert!(node.tags.is_empty());
}

#[tokio::test]
async fn a_request_for_more_tags_than_are_kept_is_refused_not_granted_in_part() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let alice = store.list_users().await.unwrap()[0].id;
    net.set_policy(Actor::Admin, "open").await.unwrap();
    // Every tag is alice's to give under this policy, and still the
    // device is refused: 33 were asked for and 32 kept.
    let many: Vec<String> = (0..33).map(|n| format!("tag:{n:02}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let id = pending(net.register(asking_for(&many, 1, 1, None)).await.unwrap());
    let shown = net.pending_registration(&id).unwrap();
    assert_eq!(
        (shown.request_tags.len(), shown.request_tags_cut),
        (32, true)
    );
    let refused = net
        .complete_registration(&id, Approval::Admin(alice))
        .await
        .unwrap_err();
    assert!(
        refused.to_string().contains("are invalid or not permitted"),
        "{refused}"
    );
    assert!(store.list_nodes().await.unwrap().is_empty());

    // The same beside a key.
    let outcome = net
        .register(asking_for(&many, 1, 1, Some("good")))
        .await
        .unwrap();
    assert!(refusal(outcome).contains("are invalid or not permitted"));
    assert!(store.list_nodes().await.unwrap().is_empty());
}

#[tokio::test]
async fn asking_for_tags_a_key_already_gives_changes_nothing() {
    let store = Arc::new(MemoryStore::new());
    let ops = store.create_user("ops").await.unwrap().id;
    let net = Setup::on(store.clone())
        .key(
            "tagged",
            Grant {
                tags: ["tag:db".to_owned(), "tag:server".to_owned()].into(),
                ..Grant::user(ops)
            },
        )
        .policy(Arc::new(WordPolicy::default()))
        .build();

    // Some of the key's own tags: the node gets what the key gives.
    let outcome = net
        .register(asking_for(&["tag:server"], 1, 1, Some("tagged")))
        .await
        .unwrap();
    let node = authorized(outcome);
    assert_eq!(
        node.tags,
        ["tag:db".to_owned(), "tag:server".to_owned()].into()
    );

    // A tag beyond them that the key's tags do not own refuses the
    // registration and names that tag, though the policy would let the
    // key's user give it.
    let outcome = net
        .register(asking_for(&["tag:server", "tag:web"], 2, 2, Some("tagged")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:web] are invalid or not permitted"
    );
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);
}

#[tokio::test]
async fn tags_a_key_may_give_replace_the_keys_own_when_asked_for() {
    let store = Arc::new(MemoryStore::new());
    let ops = store.create_user("ops").await.unwrap().id;
    let mut plugins = Plugins::with_store(Arc::clone(&store) as Arc<dyn Store>);
    plugins.auth.push(Arc::new(KeyAuth {
        key: "tagged",
        grant: Grant {
            tags: ["tag:ci".to_owned()].into(),
            ..Grant::user(ops)
        },
    }));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "plain",
        grant: Grant::user(ops),
    }));
    plugins.auth.push(Arc::new(KeyAuth {
        key: "nobody",
        grant: Grant {
            user: None,
            tags: ["tag:ci".to_owned()].into(),
            tags_by: Actor::Admin,
            ephemeral: false,
            approves_device: false,
            zone: None,
        },
    }));
    // A key for `ops` made by another user.
    let maker = store.create_user("maker").await.unwrap().id;
    plugins.auth.push(Arc::new(KeyAuth {
        key: "made-by-another",
        grant: Grant {
            tags_by: Actor::User(maker),
            ..Grant::user(ops)
        },
    }));
    plugins.policy = Some(Arc::new(WordPolicy::default()));
    let net = Tailnet::new(plugins);
    let tags =
        |tags: &[&str]| -> BTreeSet<String> { tags.iter().map(|t| (*t).to_owned()).collect() };

    // Without a stored policy nobody owns a tag, and nothing replaces
    // what a key gives.
    let outcome = net
        .register(asking_for(&["tag:owned"], 1, 1, Some("tagged")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:owned] are invalid or not permitted"
    );
    net.set_policy(Actor::Admin, "open").await.unwrap();

    // A tag the key's tags own replaces them: the node gets what it
    // asked for and not the key's tag.
    let node = authorized(
        net.register(asking_for(&["tag:owned"], 1, 1, Some("tagged")))
            .await
            .unwrap(),
    );
    assert_eq!(node.tags, tags(&["tag:owned"]));
    // So does a mix of the key's tags and tags they own.
    let node = authorized(
        net.register(asking_for(&["tag:ci", "tag:owned"], 2, 2, Some("tagged")))
            .await
            .unwrap(),
    );
    assert_eq!(node.tags, tags(&["tag:ci", "tag:owned"]));
    // A tagged key stands for its tags alone, also when it has no user.
    let node = authorized(
        net.register(asking_for(&["tag:owned"], 3, 3, Some("nobody")))
            .await
            .unwrap(),
    );
    assert_eq!((node.user, node.tags), (None, tags(&["tag:owned"])));
    // What its user owns does not count for a tagged key: one tag the
    // key's tags do not own refuses the whole request.
    let outcome = net
        .register(asking_for(&["tag:owned", "tag:web"], 4, 4, Some("tagged")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:web] are invalid or not permitted"
    );

    // A key without tags gives the tags its user owns: the node is a
    // tagged node, kept under the user who vouched for it.
    let node = authorized(
        net.register(asking_for(&["tag:web"], 5, 5, Some("plain")))
            .await
            .unwrap(),
    );
    assert_eq!((node.user, node.tags), (Some(ops), tags(&["tag:web"])));
    assert_eq!(node.key_expiry, None);
    // And refuses the ones they do not.
    let outcome = net
        .register(asking_for(
            &["tag:web", "tag:notyours"],
            6,
            6,
            Some("plain"),
        ))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:notyours] are invalid or not permitted"
    );
    // As at a login, the tags a user's key gives this way never take
    // over the tagged node someone else put on the machine.
    let theirs = store.list_nodes().await.unwrap();
    let outcome = net
        .register(asking_for(&["tag:web"], 3, 9, Some("plain")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        CoreError::MachineTaggedByAnother.to_string()
    );
    assert_eq!(store.list_nodes().await.unwrap(), theirs);
    // A tagged key is made to do so, as before.
    let node = authorized(
        net.register(asking_for(&["tag:owned"], 3, 9, Some("tagged")))
            .await
            .unwrap(),
    );
    assert_eq!((node.id, node.user), (theirs[2].id, Some(ops)));

    // A key one user made for another gives only what both own:
    // `tag:opsonly` is the key's user's to give and not its maker's.
    let outcome = net
        .register(asking_for(&["tag:opsonly"], 7, 7, Some("made-by-another")))
        .await
        .unwrap();
    assert_eq!(
        refusal(outcome),
        "requested tags [tag:opsonly] are invalid or not permitted"
    );
    let node = authorized(
        net.register(asking_for(&["tag:opsonly"], 7, 7, Some("plain")))
            .await
            .unwrap(),
    );
    assert_eq!(node.tags, tags(&["tag:opsonly"]));
    let node = authorized(
        net.register(asking_for(&["tag:web"], 8, 8, Some("made-by-another")))
            .await
            .unwrap(),
    );
    assert_eq!(node.tags, tags(&["tag:web"]));
    assert_eq!(store.list_nodes().await.unwrap().len(), 6);
}

#[tokio::test]
async fn registration_is_denied_when_the_policy_refuses_the_credentials_tags() {
    let store = Arc::new(MemoryStore::new());
    let user = store.create_user("alice").await.unwrap();
    let net = Setup::on(store.clone())
        .key(
            "tagged",
            Grant {
                tags: BTreeSet::from(["tag:ci".to_owned()]),
                ..Grant::user(user.id)
            },
        )
        .key("plain", Grant::user(user.id))
        .policy(Arc::new(WordPolicy::default()))
        .build();

    // Accepted while the policy knows the tag.
    let node = authorized(net.register(input(1, 1, Some("tagged"))).await.unwrap());
    assert!(node.tags.contains("tag:ci"));

    // The policy changes after the credential was issued: the same
    // credential no longer registers a node, and nothing is stored.
    net.set_policy(Actor::Admin, "closed").await.unwrap();
    assert_eq!(
        net.register(input(2, 2, Some("tagged"))).await.unwrap(),
        RegisterOutcome::Denied {
            reason: "tag:ci is not defined".into()
        }
    );
    assert_eq!(store.list_nodes().await.unwrap().len(), 1);

    // Credentials without tags are unaffected.
    authorized(net.register(input(3, 3, Some("plain"))).await.unwrap());

    // Without a policy engine nothing restricts tags.
    let mut plugins = Plugins::with_store(Arc::new(MemoryStore::new()));
    plugins.store.create_user("alice").await.unwrap();
    plugins.auth.push(Arc::new(KeyAuth {
        key: "tagged",
        grant: Grant {
            tags: BTreeSet::from(["tag:ci".to_owned()]),
            ..Grant::user(UserId(1))
        },
    }));
    authorized(
        Tailnet::new(plugins)
            .register(input(1, 1, Some("tagged")))
            .await
            .unwrap(),
    );
}

#[tokio::test]
async fn an_administrator_sets_the_tags_the_policy_defines() {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(Arc::clone(&store)).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let tags = |names: &[&str]| -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    };
    let mut woken = net.subscribe();
    woken.mark_unchanged();
    let before = store.generation().await.unwrap();

    let tagged = net
        .set_node_tags(Actor::Admin, a.id, tags(&["tag:web", "tag:prod"]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        tagged,
        Node {
            tags_given: true,
            tags: tags(&["tag:prod", "tag:web"]),
            ..a.clone()
        }
    );
    assert!(store.generation().await.unwrap() > before);
    assert!(woken.has_changed().unwrap());
    // The node itself is told its tags.
    let map = net.netmap(a.id).await.unwrap().unwrap();
    assert_eq!(map.node.tags, tags(&["tag:prod", "tag:web"]));

    // The new set replaces the old one.
    let retagged = net
        .set_node_tags(Actor::Admin, a.id, tags(&["tag:db"]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retagged.tags, tags(&["tag:db"]));

    // Refusals and the same tags again change nothing.
    let before = store.generation().await.unwrap();
    woken.mark_unchanged();
    let invalid =
        async |wanted: &[&str]| match net.set_node_tags(Actor::Admin, a.id, tags(wanted)).await {
            Err(CoreError::Plugin(PluginError::Invalid(why))) => why,
            other => panic!("{wanted:?} should be refused, got {other:?}"),
        };
    assert!(invalid(&[]).await.contains("at least one tag"));
    assert!(invalid(&["web"]).await.contains("tag:name"));
    assert!(invalid(&["tag:web", "tag:"]).await.contains("tag:name"));
    assert_eq!(
        net.set_node_tags(Actor::Admin, NodeId(99), tags(&["tag:db"]))
            .await
            .unwrap(),
        None
    );
    net.set_node_tags(Actor::Admin, a.id, tags(&["tag:db"]))
        .await
        .unwrap();
    assert_eq!(store.generation().await.unwrap(), before);
    assert!(!woken.has_changed().unwrap());

    // A tag the policy in force does not define is refused, judged by
    // the policy the store holds even if the engine has not been handed
    // it yet.
    store.set_policy(Some("closed")).await.unwrap();
    assert_eq!(invalid(&["tag:web"]).await, "tag:web is not defined");
    let kept = store.get_node(a.id).await.unwrap().unwrap();
    assert_eq!(kept.tags, tags(&["tag:db"]));
}

#[tokio::test]
async fn tags_an_administrator_set_last_until_the_next_login() {
    let (net, user) = tailnet_with_user(Grant::user).await;
    let web: BTreeSet<String> = ["tag:web".to_owned()].into();
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    net.set_node_tags(Actor::Admin, a.id, web.clone())
        .await
        .unwrap();

    // The device coming back under the key it has is no login: it is
    // the tagged node it was, whether or not it sends its auth key.
    for key in [None, Some("good")] {
        let back = authorized(net.register(input(1, 1, key)).await.unwrap());
        assert_eq!((back.id, &back.tags), (a.id, &web), "{key:?}");
    }

    // A login as a user makes it that user's node again.
    let login = input(1, 2, Some("good"));
    let again = authorized(net.register(login).await.unwrap());
    assert_eq!((again.id, again.user), (a.id, Some(user)));
    assert!(again.tags.is_empty(), "{:?}", again.tags);
}

#[tokio::test]
async fn tagging_a_node_leaves_its_key_expiry_alone() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let id = pending(net.register(input(2, 2, None)).await.unwrap());
    let (node, _) = net
        .complete_registration(&id, Approval::Login(identity("sub-1", "bob")))
        .await
        .unwrap();
    let expiry = node.key_expiry;
    assert!(expiry.unwrap() > SystemTime::now());
    let web: BTreeSet<String> = ["tag:web".to_owned()].into();
    let tagged = net
        .set_node_tags(Actor::Admin, node.id, web)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tagged.key_expiry, expiry);

    // The login it still has is ended by logging out, as before it was
    // tagged.
    let logout = RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH),
        ..input(2, 2, None)
    };
    assert_eq!(
        net.register(logout).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    let stored = net.store().get_node(node.id).await.unwrap().unwrap();
    assert!(stored.key_expiry.unwrap() <= SystemTime::now());
    assert_eq!(stored.tags, tagged.tags);
}

#[tokio::test]
async fn tagging_a_node_approves_its_routes_anew() {
    for store in both_stores() {
        let user = store.create_user("alice").await.unwrap().id;
        let net = Setup::on(Arc::clone(&store))
            .key("good", Grant::user(user))
            .policy(Arc::new(Permissive(RouteApprover::default())))
            .build();
        let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
        advertise(&net, node.id, &["10.1.0.0/16", "192.168.0.0/24"]).await;
        // The policy approves nothing for an untagged node; an
        // administrator approves one route by hand.
        net.set_approved_routes(Actor::Admin, node.id, &nets(&["192.168.0.0/24"]))
            .await
            .unwrap();
        let tags = |name: &str| -> BTreeSet<String> { [name.to_owned()].into() };

        // Tagged, the node is another the policy has to judge: it keeps
        // no approval from before and gets those the policy gives its
        // tags.
        let tagged = net
            .set_node_tags(Actor::Admin, node.id, tags("tag:router"))
            .await
            .unwrap();
        assert_eq!(tagged.unwrap().approved_routes, nets(&["10.1.0.0/16"]));
        let stored = store.get_node(node.id).await.unwrap().unwrap();
        assert_eq!(stored.approved_routes, nets(&["10.1.0.0/16"]));

        // The same tags again change nothing, also not what was
        // approved by hand since.
        net.set_approved_routes(
            Actor::Admin,
            node.id,
            &nets(&["10.1.0.0/16", "192.168.0.0/24"]),
        )
        .await
        .unwrap();
        let same = net
            .set_node_tags(Actor::Admin, node.id, tags("tag:router"))
            .await
            .unwrap();
        assert_eq!(same.unwrap().approved_routes.len(), 2);
        let other = net
            .set_node_tags(Actor::Admin, node.id, tags("tag:edge"))
            .await
            .unwrap();
        assert_eq!(other.unwrap().approved_routes, nets(&["10.1.0.0/16"]));
    }
}

#[tokio::test]
async fn logging_out_ends_the_login_of_a_node_an_administrator_tagged() {
    let tags = |name: &str| -> BTreeSet<String> { [name.to_owned()].into() };
    let logout = |n: u8| RegisterInput {
        expiry: Some(SystemTime::UNIX_EPOCH),
        ..input(n, n, None)
    };
    let (net, _) = tailnet_with_user(Grant::user).await;
    let stored = async |id| net.store().get_node(id).await.unwrap().unwrap();

    // A user's node whose key never expires, tagged and tagged again:
    // it still holds its user's login, and logging out ends that.
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    net.set_node_expiry(Actor::Admin, node.id, None)
        .await
        .unwrap();
    net.set_node_tags(Actor::Admin, node.id, tags("tag:web"))
        .await
        .unwrap();
    let tagged = net
        .set_node_tags(Actor::Admin, node.id, tags("tag:db"))
        .await
        .unwrap();
    assert_eq!(tagged.unwrap().key_expiry, None);
    assert_eq!(
        net.register(logout(1)).await.unwrap(),
        RegisterOutcome::LoggedOut
    );
    let out = stored(node.id).await;
    assert!(out.key_expiry.unwrap() <= SystemTime::now());
    assert_eq!(out.tags, tags("tag:db"));

    // A node that logged in with tags holds no user's login, also when
    // an administrator has changed its tags since.
    let (net, _) = tailnet_with_user(|user| Grant {
        tags: tags("tag:web"),
        ..Grant::user(user)
    })
    .await;
    let stored = async |id| net.store().get_node(id).await.unwrap().unwrap();
    let node = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());
    net.set_node_tags(Actor::Admin, node.id, tags("tag:db"))
        .await
        .unwrap();
    net.register(logout(2)).await.unwrap();
    assert_eq!(stored(node.id).await.key_expiry, None);
}

#[tokio::test]
async fn a_machine_is_not_given_a_second_tagged_node() {
    let net = Setup::new().build();
    let alices = log_in(&net, 1, 1, "alice").await;
    let bobs = log_in(&net, 1, 2, "bob").await;
    let tags = |name: &str| -> BTreeSet<String> { [name.to_owned()].into() };
    net.set_node_tags(Actor::Admin, alices.id, tags("tag:web"))
        .await
        .unwrap();
    let second = net
        .set_node_tags(Actor::Admin, bobs.id, tags("tag:web"))
        .await;
    assert!(
        matches!(second, Err(CoreError::Plugin(PluginError::Conflict(_)))),
        "{second:?}"
    );
    let stored = net.store().get_node(bobs.id).await.unwrap().unwrap();
    assert_eq!(stored, bobs);
    // The tagged node's own tags can still be changed.
    let changed = net
        .set_node_tags(Actor::Admin, alices.id, tags("tag:db"))
        .await
        .unwrap();
    assert_eq!(changed.unwrap().tags, tags("tag:db"));
}
