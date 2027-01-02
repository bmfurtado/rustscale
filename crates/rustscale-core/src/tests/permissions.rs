//! Who may change what, asked by the core whoever the front end is.

use rustscale_plugin_api::NewOAuthClient;
use rustscale_types::{Action, AuthKeyId, OAuthClientId};

use super::*;

/// A tailnet with a policy engine, a node of alice's, a zone and one
/// user of each role.
async fn tailnet_with_every_role() -> (Tailnet, Arc<MemoryStore>, Node, BTreeMap<Role, UserId>) {
    let store = Arc::new(MemoryStore::new());
    let net = tailnet_with_policy_engine(store.clone()).await;
    let node = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    net.create_zone(Actor::Admin, "lab").await.unwrap();
    let mut users = BTreeMap::new();
    for role in Role::ALL {
        let user = store.create_user(&format!("a-{role}")).await.unwrap();
        store.set_user_role(user.id, role).await.unwrap();
        users.insert(role, user.id);
    }
    (net, store, node, users)
}

/// Every change the core makes on someone's behalf, asked for by `by`:
/// what it takes to be allowed it, and whether it was refused for lack
/// of that. Each is asked for something that would succeed.
async fn refusals(net: &Tailnet, by: Actor, node: NodeId) -> Vec<(&'static str, Action, bool)> {
    fn refused<T>(result: CoreResult<T>) -> bool {
        matches!(result, Err(CoreError::NotAllowed))
    }
    let later = SystemTime::now() + Duration::from_secs(3600);
    let routes = nets(&["10.9.0.0/16"]);
    let tags = BTreeSet::from(["tag:a".to_owned()]);
    let client = NewOAuthClient {
        client_id: format!("client-{by:?}"),
        secret_hash: [3; 32],
        scopes: ["devices:core".to_owned()].into(),
        tags: BTreeSet::new(),
        description: String::new(),
        created_at: SystemTime::now(),
    };
    let profile = LocalProfile::default();
    let policy = "open";
    use rustscale_types::Action::*;
    vec![
        (
            "set_node_expiry",
            WriteDevices,
            refused(net.set_node_expiry(by, node, Some(later)).await),
        ),
        (
            "resume_node_expiry",
            WriteDevices,
            refused(net.resume_node_expiry(by, node).await),
        ),
        (
            "set_node_approval",
            WriteDevices,
            refused(net.set_node_approval(by, node, true).await),
        ),
        (
            "rename_node",
            WriteDevices,
            refused(net.rename_node(by, node, Some("renamed")).await),
        ),
        (
            "set_node_tags",
            WriteDevices,
            refused(net.set_node_tags(by, node, tags).await),
        ),
        (
            "update_client",
            WriteDevices,
            refused(net.update_client(by, node).await),
        ),
        (
            "backfill_addresses",
            WriteDevices,
            refused(net.backfill_addresses(by).await),
        ),
        (
            "set_approved_routes",
            WriteRoutes,
            refused(net.set_approved_routes(by, node, &routes).await),
        ),
        (
            "set_policy",
            WritePolicy,
            refused(net.set_policy(by, policy).await),
        ),
        (
            "replace_policy",
            WritePolicy,
            refused(net.replace_policy(by, None, |_| true).await),
        ),
        (
            "change_dns",
            WriteDns,
            refused(net.change_dns(by, |_| DnsChoices::default()).await),
        ),
        (
            "set_device_approval",
            WriteSettings,
            refused(net.set_device_approval(by, false).await),
        ),
        (
            "create_zone",
            WriteDns,
            refused(net.create_zone(by, "den").await),
        ),
        (
            "set_node_zone",
            PlaceDevices,
            refused(net.set_node_zone(by, node, Some("lab")).await),
        ),
        (
            "delete_zone",
            WriteDns,
            refused(net.delete_zone(by, "nowhere").await),
        ),
        (
            "create_user",
            WriteUsers,
            refused(net.create_user(by, &format!("new-{by:?}"), profile).await),
        ),
        (
            "rename_user",
            WriteUsers,
            refused(net.rename_user(by, UserId(9999), "other").await),
        ),
        (
            "set_user_role",
            WriteUsers,
            refused(net.set_user_role(by, UserId(9999), Role::Auditor).await),
        ),
        (
            "delete_user",
            WriteUsers,
            refused(net.delete_user(by, UserId(9999)).await),
        ),
        (
            "create_oauth_client",
            WriteKeys,
            refused(net.create_oauth_client(by, client).await),
        ),
        (
            "delete_oauth_client",
            WriteKeys,
            refused(net.delete_oauth_client(by, OAuthClientId(9999)).await),
        ),
        (
            "expire_auth_key",
            WriteKeys,
            refused(net.expire_auth_key(by, AuthKeyId(9999)).await),
        ),
        (
            "delete_personal_token",
            WriteTokens,
            refused(net.delete_personal_token(by, "nothing").await),
        ),
        // Last, because it takes the node away.
        (
            "delete_node",
            WriteDevices,
            refused(net.delete_node(by, node).await),
        ),
    ]
}

/// The core asks the one table of roles for every change, so a front
/// end that forgets to ask opens nothing.
#[tokio::test]
async fn every_change_is_allowed_by_the_role_table_and_by_nothing_else() {
    for role in Role::ALL {
        let (net, _, node, users) = tailnet_with_every_role().await;
        let by = Actor::User(users[&role]);
        for (operation, action, refused) in refusals(&net, by, node.id).await {
            assert_eq!(refused, !role.may(action), "{operation} as {role}");
        }
    }
}

#[tokio::test]
async fn a_member_changes_nothing() {
    let (net, store, node, users) = tailnet_with_every_role().await;
    let before = (
        store.generation().await.unwrap(),
        store.list_nodes().await.unwrap(),
        store.list_users().await.unwrap(),
        store.tailnet_settings().await.unwrap(),
        store.policy().await.unwrap(),
        store.list_oauth_clients().await.unwrap(),
    );
    let by = Actor::User(users[&Role::Member]);
    for (operation, _, refused) in refusals(&net, by, node.id).await {
        assert!(refused, "{operation}");
    }
    let after = (
        store.generation().await.unwrap(),
        store.list_nodes().await.unwrap(),
        store.list_users().await.unwrap(),
        store.tailnet_settings().await.unwrap(),
        store.policy().await.unwrap(),
        store.list_oauth_clients().await.unwrap(),
    );
    assert_eq!(before, after);
}

/// The administrator at the socket may do all of it, and so may an OAuth
/// client, which its front end holds to its scopes, for as long as it
/// exists. Nobody acts as a user or a client that is gone.
#[tokio::test]
async fn the_administrator_is_refused_nothing_and_someone_who_is_gone_everything() {
    let (net, _, node, _) = tailnet_with_every_role().await;
    for (operation, _, refused) in refusals(&net, Actor::Admin, node.id).await {
        assert!(!refused, "{operation}");
    }

    let (net, store, node, users) = tailnet_with_every_role().await;
    let client = NewOAuthClient {
        client_id: "ci".into(),
        secret_hash: [3; 32],
        scopes: ["all".to_owned()].into(),
        tags: BTreeSet::new(),
        description: String::new(),
        created_at: SystemTime::now(),
    };
    let client = store.create_oauth_client(client).await.unwrap().id;
    for (operation, _, refused) in refusals(&net, Actor::OAuthClient(client), node.id).await {
        assert!(!refused, "{operation}");
    }

    let (net, store, node, users_again) = tailnet_with_every_role().await;
    drop(users);
    let owner = users_again[&Role::Owner];
    store.delete_user(owner).await.unwrap();
    for gone in [Actor::User(owner), Actor::OAuthClient(OAuthClientId(77))] {
        for (operation, _, refused) in refusals(&net, gone, node.id).await {
            assert!(refused, "{operation} as {gone:?}");
        }
    }
}

/// The role that counts is the one held when the change is made, not
/// one held at an earlier request. That it is read in the transaction
/// that stores the change is what
/// `every_operation_that_stores_a_change_is_told_who_asks` holds every
/// operation to.
#[tokio::test]
async fn a_role_taken_away_meanwhile_no_longer_counts() {
    let (net, store, node, users) = tailnet_with_every_role().await;
    let admin = users[&Role::Admin];
    let by = Actor::User(admin);
    net.rename_node(by, node.id, Some("first")).await.unwrap();
    store.set_user_role(admin, Role::Member).await.unwrap();
    let refused = net.rename_node(by, node.id, Some("second")).await;
    assert!(matches!(refused, Err(CoreError::NotAllowed)));
    let stored = store.get_node(node.id).await.unwrap().unwrap();
    assert_eq!(stored.given_name, "first");
}

/// An operation of the core that stores a change names who asked for
/// it, so that it can ask whether they may and say who did it. One added
/// without `by: Actor` fails here, unless it is among those below, which
/// are not an administrator's doing. So does one that does not ask
/// whether they may of the transaction the change is stored in.
#[test]
fn every_operation_that_stores_a_change_is_told_who_asks() {
    /// Why each of these is told of no actor.
    const BY_NOBODY: [(&str, &str); 6] = [
        ("authenticate", "a device shows its own credential"),
        ("register_from", "a device joins with its own credential"),
        (
            "complete_registration",
            "a login ends: the person is who the provider says",
        ),
        ("console_sign_in", "a person signs in as themselves"),
        ("open_web_session", "a person signs in as themselves"),
        (
            "create_api_token",
            "an OAuth client trades its own secret for a token",
        ),
    ];
    /// How the store's methods that change something begin.
    const WRITES: [&str; 11] = [
        "create_", "set_", "delete_", "update_", "rename_", "upsert_", "put_", "mark_", "revoke_",
        "touch_", "bump_",
    ];
    let sources = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut without = Vec::new();
    let mut unchecked = Vec::new();
    let mut seen = 0;
    for entry in std::fs::read_dir(sources).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        // Up to the file's own tests.
        let text = text.split("#[cfg(test)]").next().unwrap();
        // Each public operation, up to where the next item of the
        // `impl` begins.
        for operation in text.split("\n    pub async fn ").skip(1) {
            let end = ["\n    pub ", "\n    async fn ", "\n    fn ", "\n}\n"]
                .iter()
                .filter_map(|next| operation.find(next))
                .min()
                .unwrap_or(operation.len());
            let operation = &operation[..end];
            // Through the helper that saves a change, or straight to
            // the store.
            let stores = [".save(", ".save_unseen(", "commit_change(", ".commit()"]
                .iter()
                .any(|save| operation.contains(save))
                || operation.split("self.store()").skip(1).any(|call| {
                    let call = call.trim_start().trim_start_matches('.');
                    WRITES.iter().any(|write| call.starts_with(write))
                });
            if !stores {
                continue;
            }
            seen += 1;
            let name = operation.split(['(', '<']).next().unwrap();
            let signature = operation.split(" {\n").next().unwrap();
            let exempt = BY_NOBODY.iter().any(|(exempt, _)| *exempt == name);
            if exempt {
                continue;
            }
            if !signature.contains("by: Actor") {
                without.push(name.to_owned());
            } else if !operation.contains("still_may(&*tx, by,") {
                // Asked of the transaction that stores the change, so
                // that a role taken away meanwhile no longer counts.
                unchecked.push(name.to_owned());
            }
        }
    }
    assert!(seen > 25, "the operations were not found: {seen}");
    assert_eq!(without, Vec::<String>::new());
    assert_eq!(unchecked, Vec::<String>::new());
}
