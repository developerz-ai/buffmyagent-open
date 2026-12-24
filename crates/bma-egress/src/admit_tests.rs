#![allow(clippy::unwrap_used)]

use std::str::FromStr;
use std::sync::Arc;

use super::*;
use crate::seal::Seal;

const OWNER: &str = "0192f0c0-4444-7000-8000-000000000004";
const MATE: &str = "0192f0c0-4444-7000-8000-000000000005";
const A: &str = "0192f0c0-3333-7000-8000-000000000001";

fn call(person: Option<&str>, open: bool, has_secret: bool) -> Call<'_> {
    Call {
        person,
        connection: ConnectionId::from_str(A).unwrap(),
        open,
        has_secret,
    }
}

fn granted(on: bool) -> Grants {
    let (dir, _seal) = crate::seal::test_dir();
    if on {
        crate::grants::set(dir.path(), ConnectionId::from_str(A).unwrap(), true).unwrap();
    }
    Grants::load(dir.path())
}

fn reason(result: Result<(), Refusal>) -> String {
    let refusal = result.unwrap_err();
    assert_eq!(refusal.code, Code::SecretNotGranted);
    refusal
        .meta
        .iter()
        .find(|(name, _)| *name == "reason")
        .map(|(_, value)| value.clone())
        .unwrap()
}

#[test]
fn the_owner_is_served_whatever_the_switch() {
    let owner = Owner::Known(OWNER.into());
    for (open, secret) in [(false, true), (true, false), (false, false)] {
        assert!(admit(&owner, &granted(false), &call(Some(OWNER), open, secret)).is_ok());
    }
}

#[test]
fn a_teammate_needs_the_switch_and_a_sealed_binding() {
    let owner = Owner::Known(OWNER.into());
    let off = admit(&owner, &granted(false), &call(Some(MATE), false, true));
    assert_eq!(reason(off), "owner_pc_off");
    assert!(admit(&owner, &granted(true), &call(Some(MATE), false, true)).is_ok());
    let open = admit(&owner, &granted(true), &call(Some(MATE), true, false));
    assert_eq!(reason(open), "unbound");
    let no_secret = admit(&owner, &granted(true), &call(Some(MATE), false, false));
    assert_eq!(reason(no_secret), "unbound");
}

#[test]
fn no_person_is_never_the_owner() {
    let owner = Owner::Known(OWNER.into());
    let refused = admit(&owner, &granted(false), &call(None, false, true));
    assert_eq!(reason(refused), "owner_pc_off");
    // An owner spelled differently is someone else.
    let upper = OWNER.to_ascii_uppercase();
    let refused = admit(&owner, &granted(false), &call(Some(&upper), false, true));
    assert_eq!(reason(refused), "owner_pc_off");
}

#[test]
fn an_unknown_owner_never_serves_an_open_fetch() {
    let refused = admit(
        &Owner::Unknown,
        &granted(true),
        &call(Some(OWNER), true, false),
    );
    assert_eq!(reason(refused), "owner_unknown");
}

#[test]
fn with_no_owner_known_only_a_granted_connection_runs() {
    // Nobody is the owner: a call on a connection the switch does not list is anyone's.
    for person in [Some(OWNER), Some(MATE), None] {
        let refused = admit(&Owner::Unknown, &granted(false), &call(person, false, true));
        assert_eq!(reason(refused), "owner_unknown", "{person:?}");
    }
    // Turned on here: a sealed binding runs, as a teammate's would; nothing unbound does.
    assert!(
        admit(
            &Owner::Unknown,
            &granted(true),
            &call(Some(MATE), false, true)
        )
        .is_ok()
    );
    let unbound = admit(
        &Owner::Unknown,
        &granted(true),
        &call(Some(MATE), false, false),
    );
    assert_eq!(reason(unbound), "unbound");
}

fn pins_file(dir: &std::path::Path, seal: &Arc<dyn Seal>, pins: &[(&str, &str, bool)]) {
    let rows: Vec<String> = pins
        .iter()
        .map(|(user, added_by, revoked)| {
            let revoked = if *revoked {
                r#","revoked_at":1900000000"#
            } else {
                ""
            };
            format!(r#"{{"user":"{user}","added_by":"{added_by}"{revoked}}}"#)
        })
        .collect();
    let body = format!(
        r#"{{"pins":[{}],"origins":[],"rp_id":"x"}}"#,
        rows.join(",")
    );
    let file = sealed_file(dir, seal, crate::PINS_FILE, &body);
    let sha = bma_approval::encoding::sha256_hex(&file);
    seal.ledger().set_anchor(crate::PINS_FILE, &sha).unwrap();
}

fn sealed_file(dir: &std::path::Path, seal: &Arc<dyn Seal>, name: &str, body: &str) -> Vec<u8> {
    let file = bma_approval::sealed::seal(seal.key(), body.as_bytes());
    std::fs::write(dir.join(name), &file).unwrap();
    file
}

#[test]
fn the_owner_comes_from_the_first_active_pairing_pin() {
    let (dir, seal) = crate::seal::test_dir();
    assert_eq!(Owner::load(dir.path()), Owner::Unknown);
    let pins = [
        (MATE, "phone-9", false),
        (OWNER, "pair", false),
        (MATE, "pair", false),
    ];
    pins_file(dir.path(), &seal, &pins);
    assert_eq!(Owner::load(dir.path()), Owner::Known(OWNER.into()));
    std::fs::write(dir.path().join(crate::PINS_FILE), "garbage").unwrap();
    assert_eq!(Owner::load(dir.path()), Owner::Unknown);
}

#[test]
fn a_revoked_owner_is_not_the_owner_after_another_person_pairs() {
    // A paired, was revoked (a tombstone is kept forever), then B paired this helper again.
    let (dir, seal) = crate::seal::test_dir();
    pins_file(
        dir.path(),
        &seal,
        &[(OWNER, "pair", true), (MATE, "pair", false)],
    );
    assert_eq!(Owner::load(dir.path()), Owner::Known(MATE.into()));
    // Revoked and nobody paired since: no owner.
    pins_file(dir.path(), &seal, &[(OWNER, "pair", true)]);
    assert_eq!(Owner::load(dir.path()), Owner::Unknown);
}

#[test]
fn the_owner_recorded_at_enrolment_wins_over_the_pins() {
    let (dir, seal) = crate::seal::test_dir();
    // A teammate's phone paired by QR after the enrolment, the enrolment's own pin revoked.
    pins_file(
        dir.path(),
        &seal,
        &[(OWNER, "pair", true), (MATE, "pair", false)],
    );
    let record = format!(r#"{{"helper_id":"h","org":"o","owner":"{OWNER}"}}"#);
    sealed_file(dir.path(), &seal, crate::owner::ENROLMENT_FILE, &record);
    assert_eq!(Owner::load(dir.path()), Owner::Known(OWNER.into()));
    // A record without an owner (written before it was recorded) falls back to the pins.
    sealed_file(
        dir.path(),
        &seal,
        crate::owner::ENROLMENT_FILE,
        r#"{"helper_id":"h"}"#,
    );
    assert_eq!(Owner::load(dir.path()), Owner::Known(MATE.into()));
}

/// A process that can write the files but not the key cannot make itself the owner.
#[test]
fn a_changed_record_or_pin_file_names_no_owner() {
    let (dir, seal) = crate::seal::test_dir();
    pins_file(dir.path(), &seal, &[(OWNER, "pair", false)]);
    let older = std::fs::read(dir.path().join(crate::PINS_FILE)).unwrap();
    pins_file(dir.path(), &seal, &[(MATE, "pair", false)]);
    assert_eq!(Owner::load(dir.path()), Owner::Known(MATE.into()));
    std::fs::write(dir.path().join(crate::PINS_FILE), older).unwrap();
    assert_eq!(Owner::load(dir.path()), Owner::Unknown, "an older copy");

    pins_file(dir.path(), &seal, &[(OWNER, "pair", false)]);
    let record = format!(r#"{{"helper_id":"h","owner":"{MATE}"}}"#);
    let forged = bma_approval::sealed::seal(
        &bma_approval::sealed::MacKey::new([8; 32]),
        record.as_bytes(),
    );
    for file in [record.as_bytes(), &forged, b"garbage"] {
        std::fs::write(dir.path().join(crate::owner::ENROLMENT_FILE), file).unwrap();
        assert_eq!(
            Owner::load(dir.path()),
            Owner::Unknown,
            "a record that is not ours does not fall back to the pins"
        );
    }
}

#[test]
fn an_unreadable_grants_file_turns_nothing_on() {
    let (dir, _seal) = crate::seal::test_dir();
    std::fs::write(dir.path().join(crate::GRANTS_FILE), format!(r#"["{A}"]"#)).unwrap();
    let grants = Grants::load(dir.path());
    assert!(grants.unreadable());
    assert!(!grants.is_on(ConnectionId::from_str(A).unwrap()));
    let id = ConnectionId::from_str(A).unwrap();
    assert!(matches!(
        crate::grants::set(dir.path(), id, true),
        Err(crate::WriteError::Unreadable)
    ));
}

#[test]
fn owner_only_work_is_the_owners_only() {
    let owner = Owner::Known(OWNER.into());
    assert!(admit_owner(&owner, Some(OWNER)).is_ok());
    assert_eq!(reason(admit_owner(&owner, Some(MATE))), "unbound");
    assert_eq!(reason(admit_owner(&owner, None)), "unbound");
    assert_eq!(
        reason(admit_owner(&Owner::Unknown, Some(OWNER))),
        "owner_unknown"
    );
}
