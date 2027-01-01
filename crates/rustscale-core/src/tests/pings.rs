//! Pings to connected clients.

use super::*;

fn ping(url: &str) -> Ping {
    Ping {
        url: url.to_owned(),
        url_is_noise: true,
        types: String::new(),
        payload: Vec::new(),
        log: false,
    }
}

#[tokio::test]
async fn a_ping_reaches_every_open_stream_of_its_node_and_no_other() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let b = authorized(net.register(input(2, 2, Some("good"))).await.unwrap());

    // Nothing is kept for a node without a stream.
    assert!(!net.send_ping(a.id, ping("https://control/1")));
    let mut first = net.connect(a.id);
    let mut second = net.connect(a.id);
    let mut other = net.connect(b.id);

    assert!(net.send_ping(a.id, ping("https://control/2")));
    assert_eq!(first.next_ping().await.url, "https://control/2");
    assert_eq!(second.next_ping().await.url, "https://control/2");
    let nothing = tokio::time::timeout(Duration::from_millis(50), other.next_ping());
    assert!(nothing.await.is_err(), "a ping reached another node");

    // A closed stream takes none, and the one left still does.
    drop(first);
    assert!(net.send_ping(a.id, ping("https://control/3")));
    assert_eq!(second.next_ping().await.url, "https://control/3");
    drop(second);
    assert!(!net.send_ping(a.id, ping("https://control/4")));
    assert!(!net.is_online(a.id));
}

#[tokio::test]
async fn a_stream_that_stops_taking_pings_holds_only_a_few() {
    let (net, _) = tailnet_with_user(Grant::user).await;
    let a = authorized(net.register(input(1, 1, Some("good"))).await.unwrap());
    let mut stuck = net.connect(a.id);

    let taken = (0..100)
        .filter(|n| net.send_ping(a.id, ping(&format!("https://control/{n}"))))
        .count();
    assert!(
        taken < 100,
        "every ping was kept for a stream that reads none"
    );
    // The ones kept come out in the order they were sent.
    for n in 0..taken {
        assert_eq!(stuck.next_ping().await.url, format!("https://control/{n}"));
    }
    assert!(net.send_ping(a.id, ping("https://control/again")));
}
