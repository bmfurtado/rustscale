//! The audit line of a change, read from the log as a collector would.
//!
//! Alone in its own test binary: the log is captured for the thread,
//! and `tracing` decides once per call site whether anyone listens,
//! which tests running side by side would decide for each other.

use std::io::Write;
use std::sync::{Arc, Mutex};

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use rustscale_core::{AUDIT_LOG_KEPT, CoreError, DnsChoices, Plugins, Tailnet};
use rustscale_plugin_api::{LocalProfile, NewAuditRecord, StoreOps};
use rustscale_store_memory::MemoryStore;
use rustscale_types::{Actor, Role};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What the test reads of the log.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Every change leaves one line of one shape: who, what, and to what.
/// What was refused, and what changed nothing, leaves none. The same is
/// kept in the store, for 90 days.
#[tokio::test]
async fn a_change_is_logged_and_kept_once_with_who_made_it() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _logging = tracing::subscriber::set_default(subscriber);

    let store = Arc::new(MemoryStore::new());
    let net = Tailnet::new(Plugins::with_store(store.clone()));
    let admin = store.create_user("adam").await.unwrap().id;
    store.set_user_role(admin, Role::Admin).await.unwrap();
    let member = store.create_user("mia").await.unwrap().id;

    let profile = LocalProfile::default();
    let bob = net.create_user(Actor::User(admin), "bob", profile.clone());
    let bob = bob.await.unwrap().id;
    assert!(net.create_zone(Actor::Admin, "lab").await.unwrap());
    // Refused, and asked for what is so already.
    let refused = net.create_user(Actor::User(member), "eve", profile).await;
    assert!(matches!(refused, Err(CoreError::NotAllowed)));
    assert!(!net.create_zone(Actor::Admin, "lab").await.unwrap());
    let role = net.set_user_role(Actor::Admin, admin, Role::Admin);
    role.await.unwrap();

    // A default chosen by name is stored, though what is in force is
    // as before; choosing it again stores nothing.
    for _ in 0..2 {
        let named = net.change_dns(Actor::Admin, |now| DnsChoices {
            magic_dns: Some(now.magic_dns),
            ..DnsChoices::default()
        });
        assert!(!named.await.unwrap().1);
    }

    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = (text.lines())
        .filter(|line| line.contains("rustscale::audit"))
        .collect();
    assert_eq!(lines.len(), 3, "{text}");
    for part in [
        format!("by=user:{}", admin.0),
        "action=\"user.create\"".into(),
        format!("target=user:{}", bob.0),
    ] {
        assert!(lines[0].contains(&part), "{part}: {}", lines[0]);
    }
    for part in ["by=admin", "action=\"zone.create\"", "target=zone:lab"] {
        assert!(lines[1].contains(part), "{part}: {}", lines[1]);
    }
    for part in ["by=admin", "action=\"dns.set\"", "target=tailnet"] {
        assert!(lines[2].contains(part), "{part}: {}", lines[2]);
    }

    // The same three are kept in the store, and no more: what was
    // refused or changed nothing is not there either.
    let now = SystemTime::now();
    let kept = net.audit_log(SystemTime::UNIX_EPOCH, now).await.unwrap();
    let told: Vec<_> = (kept.iter())
        .map(|r| (r.actor, &*r.actor_name, &*r.action, r.target.clone()))
        .collect();
    assert_eq!(
        told,
        [
            (
                Actor::User(admin),
                "adam@local",
                "user.create",
                format!("user:{}", bob.0)
            ),
            (Actor::Admin, "", "zone.create", "zone:lab".to_owned()),
            (Actor::Admin, "", "dns.set", "tailnet".to_owned()),
        ]
    );
    assert!(kept.iter().all(|r| r.at <= now && r.at > now - DAY));

    // A record is kept for 90 days: the next change clears out what is
    // older.
    let aged = |days: u32| NewAuditRecord {
        at: now - DAY * days,
        actor: Actor::Admin,
        actor_name: String::new(),
        action: format!("{days}-days-ago"),
        target: "tailnet".into(),
        details: BTreeMap::new(),
    };
    store.add_audit_record(aged(91)).await.unwrap();
    store.add_audit_record(aged(89)).await.unwrap();
    assert_eq!(AUDIT_LOG_KEPT, DAY * 90);
    assert!(net.create_zone(Actor::Admin, "yard").await.unwrap());
    let kept = net.audit_log(SystemTime::UNIX_EPOCH, now + DAY).await;
    let actions: Vec<_> = kept.unwrap().into_iter().map(|r| r.action).collect();
    assert_eq!(
        actions,
        [
            "89-days-ago",
            "user.create",
            "zone.create",
            "dns.set",
            "zone.create"
        ]
    );

    // A detail too long for a line, as a policy file is, is in the
    // record alone.
    let long = "x".repeat(201);
    let named = net.create_user(Actor::Admin, &long, LocalProfile::default());
    let named = named.await.unwrap().id;
    let kept = net.audit_log(SystemTime::UNIX_EPOCH, now + DAY).await;
    let record = kept.unwrap().pop().unwrap();
    assert_eq!(record.details.get("name"), Some(&long));
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    let line = text.lines().rfind(|line| line.contains("rustscale::audit"));
    let line = line.unwrap();
    assert!(line.contains(&format!("target=user:{}", named.0)), "{line}");
    assert!(!line.contains("name="), "{line}");
}
