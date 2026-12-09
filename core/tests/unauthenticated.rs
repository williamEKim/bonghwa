//! Behavior of the `unauthenticated` build: the warning event, and cancels
//! that are shown but not honored (design decision Q8).

mod net;

use bonghwa_core::auth::{AcceptAll, NullSigner};
use bonghwa_core::rng::SplitMix64;
use bonghwa_core::wire::{CancelReason, SosKind};
use bonghwa_core::{AppEvent, Config, Node, Now, SosRequest, build_info};
use net::{Net, now_at};

type UNode = Node<SplitMix64, AcceptAll, NullSigner>;

fn make(i: usize, now: Now) -> UNode {
    let mut rng = SplitMix64::new(0xABCD ^ i as u64);
    let signer = NullSigner::new(&mut rng);
    Node::new(Config::default(), now, rng, AcceptAll, signer).unwrap()
}

#[test]
fn warns_and_does_not_honor_cancel() {
    assert!(!build_info().authenticated);
    let mut net = Net::line(3, make);
    // Every node announces the insecure build first.
    assert!(net.events.iter().all(Vec::is_empty));
    net.run_for(1_000);
    for events in &net.events {
        assert_eq!(events.first(), Some(&AppEvent::InsecureBuild));
    }
    net.nodes[0]
        .send_sos(
            now_at(net.now_ms),
            SosRequest {
                kind: SosKind::MEDICAL,
                people: 1,
                battery: 10,
                location: None,
            },
        )
        .unwrap();
    net.run_for(2_000);
    assert!(
        net.take_events(2)
            .iter()
            .any(|e| matches!(e, AppEvent::SosReceived { .. }))
    );
    net.nodes[0]
        .cancel_sos(now_at(net.now_ms), CancelReason::MISTAKE)
        .unwrap();
    net.run_for(2_000);
    let ev = net.take_events(2);
    assert!(
        ev.iter()
            .any(|e| matches!(e, AppEvent::SosCancelClaimed { .. }))
    );
    assert!(
        !ev.iter()
            .any(|e| matches!(e, AppEvent::SosCancelled { .. }))
    );
}
