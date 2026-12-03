#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use super::*;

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
    let dir = tempfile::tempdir().unwrap();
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
    assert!(
        admit(
            &Owner::Unknown,
            &granted(false),
            &call(Some(MATE), false, true)
        )
        .is_ok()
    );
}

#[test]
fn the_owner_comes_from_the_first_pairing_pin_only() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Owner::load(dir.path()), Owner::Unknown);
    let body = format!(
        r#"{{"pins":[{{"user":"{MATE}","added_by":"phone-9"}},{{"user":"{OWNER}","added_by":"pair"}},{{"user":"{MATE}","added_by":"pair"}}],"origins":[],"rp_id":"x"}}"#
    );
    std::fs::write(
        dir.path().join(crate::PINS_FILE),
        format!("bma-sealed v1 {}\n{body}", "0".repeat(64)),
    )
    .unwrap();
    assert_eq!(Owner::load(dir.path()), Owner::Known(OWNER.into()));
    std::fs::write(dir.path().join(crate::PINS_FILE), "garbage").unwrap();
    assert_eq!(Owner::load(dir.path()), Owner::Unknown);
}

#[test]
fn an_unreadable_grants_file_turns_nothing_on() {
    let dir = tempfile::tempdir().unwrap();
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
