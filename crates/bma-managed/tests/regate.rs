//! Signed gates the app cannot lower: who may change the set, and that the older envelope is dead
//! from the swap.
#![cfg(test)]

use bma_keysvc::KeyService;
use bma_managed::testing::{
    Approver, START, World, activation, address, gate_change, gate_change_until, item, plain,
};
use bma_managed::{GateSignature, RegateRequest};
use bma_resolve::ManagedKeys;
use bma_types::Code;

const VALUE: &[u8] = b"not-a-real-token-0001";

fn signed<'a>(by: &'a Approver, signature: &'a [u8]) -> Option<GateSignature<'a>> {
    Some(GateSignature {
        signer_spki: &by.spki,
        signature,
    })
}

#[test]
fn the_first_turn_on_needs_no_signature_and_kills_the_ungated_envelope_at_the_swap() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let phone = Approver::new(1);
    let v1 = address(1, 7, 1);
    let v2 = address(1, 7, 2);
    let open = world.seal_active(&world.a, v1, &plain(VALUE, world.clock.now()));
    world
        .b
        .vault
        .open_managed(&item(v1, &open.envelope))
        .unwrap();

    let gates = phone.gates(&["destroy_data"]);
    let statement = gate_change(v1, Some(gates.clone()));
    let gated = world
        .a
        .vault
        .regate(&RegateRequest {
            address: v1,
            envelope: &open.envelope,
            statement: &statement,
            signature: None,
        })
        .unwrap();
    assert_ne!(gated.dk_id, open.dk_id, "a new data key");
    // Before the swap neither replica opens the new envelope, and the old one still opens.
    for replica in [&world.a, &world.b] {
        assert_eq!(
            replica
                .vault
                .open_managed(&item(v2, &gated.envelope))
                .unwrap_err(),
            Code::SecretRevoked
        );
        assert!(
            replica
                .vault
                .open_managed(&item(v1, &open.envelope))
                .is_ok()
        );
    }
    world.a.vault.activate(&activation(v2, &gated)).unwrap();
    let opened = world
        .b
        .vault
        .open_managed(&item(v2, &gated.envelope))
        .unwrap();
    assert_eq!(opened.signed_gates, Some(gates));
    // The gated envelope is checked against the pointer on every call from here on: a later
    // version is refused at once on a warm replica, with no eviction.
    let off = gate_change(v2, None);
    let signature = phone.sign(&off);
    let ungated = world
        .a
        .vault
        .regate(&RegateRequest {
            address: v2,
            envelope: &gated.envelope,
            statement: &off,
            signature: signed(&phone, &signature),
        })
        .unwrap();
    world
        .a
        .vault
        .activate(&activation(address(1, 7, 3), &ungated))
        .unwrap();
    assert_eq!(
        world
            .b
            .vault
            .open_managed(&item(v2, &gated.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
}

#[test]
fn a_set_is_changed_only_by_a_key_already_in_it() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let (phone, stranger) = (Approver::new(1), Approver::new(2));
    let v1 = address(1, 7, 1);
    let mut entered = plain(VALUE, world.clock.now());
    // The class `payment` needs its tag on the secret.
    entered.tags.push("payments".into());
    entered.signed_gates = Some(phone.gates(&["destroy_data", "payment"]));
    let gated = world.seal_active(&world.a, v1, &entered);

    let regate = |statement: &[u8], signature: Option<GateSignature<'_>>| {
        world.b.vault.regate(&RegateRequest {
            address: v1,
            envelope: &gated.envelope,
            statement,
            signature,
        })
    };
    let refused = Code::HelperGateSignature;
    // Emptying the set, shrinking it, or handing it to another key: each without a signature,
    // signed by a key outside the set, and with a signature over another statement.
    let shrunk = Some(phone.gates(&["payment"]));
    let taken = Some(stranger.gates(&["destroy_data", "payment"]));
    for new in [None, shrunk.clone(), taken] {
        let statement = gate_change(v1, new);
        assert_eq!(regate(&statement, None).unwrap_err(), refused);
        let theirs = stranger.sign(&statement);
        assert_eq!(
            regate(&statement, signed(&stranger, &theirs)).unwrap_err(),
            refused
        );
        // The stranger's signature under the approver's name.
        assert_eq!(
            regate(&statement, signed(&phone, &theirs)).unwrap_err(),
            refused
        );
        let other = phone.sign(&gate_change(v1, None));
        assert_eq!(
            regate(&statement, signed(&phone, &other)).unwrap_err(),
            refused
        );
    }
    // A signed statement for another secret or version, or one that is not canonical.
    for elsewhere in [address(1, 8, 1), address(1, 7, 2), address(2, 7, 1)] {
        let statement = gate_change(elsewhere, None);
        let signature = phone.sign(&statement);
        assert_eq!(
            regate(&statement, signed(&phone, &signature)).unwrap_err(),
            refused
        );
    }
    let mut spaced = gate_change(v1, None);
    spaced.push(b' ');
    let signature = phone.sign(&spaced);
    assert_eq!(
        regate(&spaced, signed(&phone, &signature)).unwrap_err(),
        refused
    );
    // Nothing above wrote a candidate.
    let keys = world.a.keys.as_ref();
    assert_eq!(bma_keysvc::KeyService::list(keys, "dk/").unwrap().len(), 1);

    // The approver's own signature changes the set, through activate.
    let statement = gate_change(v1, shrunk.clone());
    let signature = phone.sign(&statement);
    let next = regate(&statement, signed(&phone, &signature)).unwrap();
    let v2 = address(1, 7, 2);
    world.a.vault.activate(&activation(v2, &next)).unwrap();
    let opened = world
        .a
        .vault
        .open_managed(&item(v2, &next.envelope))
        .unwrap();
    assert_eq!(opened.signed_gates, shrunk);
    // The older envelope, with its wider set, opens nowhere and regates nothing.
    for replica in [&world.a, &world.b] {
        assert_eq!(
            replica
                .vault
                .open_managed(&item(v1, &gated.envelope))
                .unwrap_err(),
            Code::SecretRevoked
        );
    }
    assert_eq!(
        regate(&statement, signed(&phone, &signature)).unwrap_err(),
        Code::SecretRevoked
    );
}

/// Review round 2 (A2): a statement applies once and has an end. The app that withheld the
/// activation of a signed change cannot post the same statement again later, while the pointer
/// still sits at the version it names, to get a fresh candidate of the weaker set.
#[test]
fn a_gate_change_statement_applies_once_and_not_past_its_expiry() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let phone = Approver::new(1);
    let v1 = address(1, 7, 1);
    let mut gated = plain(VALUE, world.clock.now());
    gated.signed_gates = Some(phone.gates(&["destroy_data", "payment"]));
    gated.tags.push("payments".into());
    let sealed = world.seal_active(&world.a, v1, &gated);
    let regate = |replica: &bma_managed::testing::Replica, statement: &[u8]| {
        let signature = phone.sign(statement);
        replica.vault.regate(&RegateRequest {
            address: v1,
            envelope: &sealed.envelope,
            statement,
            signature: signed(&phone, &signature),
        })
    };
    let weaker = gate_change_until(v1, Some(phone.gates(&["payment"])), START + 600);
    // The first post makes a candidate. The app never activates it.
    let first = regate(&world.a, &weaker).unwrap();
    // The same statement again, on the other replica, at once and after the candidate's window.
    assert_eq!(
        regate(&world.b, &weaker).unwrap_err().code,
        Code::BrokerRequestReplayed
    );
    world.clock.advance(590);
    assert_eq!(
        regate(&world.b, &weaker).unwrap_err().code,
        Code::BrokerRequestReplayed
    );
    // The replay left no candidate behind: only the first one's key and the active one.
    assert_eq!(world.a.keys.list("dk/").unwrap().len(), 2);
    assert_eq!(
        world
            .a
            .vault
            .activate(&activation(address(1, 7, 2), &first))
            .unwrap_err(),
        Code::SecretExpired
    );

    // A statement never posted is refused from its expiry on, and one that would outlive the
    // longest life of a nonce is not taken at all.
    let unused = gate_change_until(v1, None, world.clock.now() + 60);
    world.clock.advance(60);
    assert_eq!(
        regate(&world.a, &unused).unwrap_err().code,
        Code::SecretExpired
    );
    let endless = gate_change_until(v1, None, world.clock.now() + 2 * 86_400);
    assert_eq!(
        regate(&world.a, &endless).unwrap_err().code,
        Code::HelperGateSignature
    );
    // A fresh statement still works, and the sweep forgets a spent nonce only past its expiry.
    assert_eq!(world.a.keys.list("gatechanges/").unwrap().len(), 1);
    let fresh = gate_change_until(v1, None, world.clock.now() + 600);
    regate(&world.a, &fresh).unwrap();
    world.clock.advance(86_400 + 600);
    world.a.vault.sweep(None).unwrap();
    assert_eq!(world.a.keys.list("gatechanges/").unwrap().len(), 0);
}
