//! The key hierarchy below the root, the object names, the pointer and the gate statements.
#![cfg(test)]

mod common;
mod managed_support;

use bma_types::Code;
use bma_vault::managed::hierarchy::{WRAPPED_DATA_KEY_LEN, data_key_aad};
use bma_vault::managed::names::{
    active_object, consumed_object, data_key_object, data_key_prefix, data_key_version_prefix,
    org_key_object, parse_data_key_object,
};
use bma_vault::managed::{
    DkId, GateChange, OrgKey, Pointer, PointerState, SignedGates, rewrap_data_key, unwrap_data_key,
    wrap_data_key,
};
use managed_support::{
    ITEM, ORG, OTHER_ITEM, OTHER_ORG, at, data_key, dk_id, gates, here, org_key, stream,
};

#[test]
fn managed_data_key_wrap_opens_only_for_its_org_key_and_address() {
    let wrapped = wrap_data_key(&org_key(), &here(), &data_key(), &mut stream(1, 12)).unwrap();
    assert_eq!(wrapped.len(), WRAPPED_DATA_KEY_LEN);
    assert!(unwrap_data_key(&org_key(), &here(), &wrapped).is_ok());
    let refused = Some(Code::SecretDecryptFailed);
    for other in [
        at(OTHER_ORG, ITEM, 3),
        at(ORG, OTHER_ITEM, 3),
        at(ORG, ITEM, 4),
    ] {
        assert_eq!(unwrap_data_key(&org_key(), &other, &wrapped).err(), refused);
    }
    let other_org_key = OrgKey::from_bytes(&[0x41; 32]).unwrap();
    assert_eq!(
        unwrap_data_key(&other_org_key, &here(), &wrapped).err(),
        refused
    );
    assert_eq!(
        unwrap_data_key(&org_key(), &here(), &wrapped[1..]).err(),
        refused
    );
    let rewrapped = rewrap_data_key(
        &org_key(),
        &other_org_key,
        &here(),
        &wrapped,
        &mut stream(9, 12),
    )
    .unwrap();
    assert!(unwrap_data_key(&other_org_key, &here(), &rewrapped).is_ok());
    assert_eq!(
        unwrap_data_key(&org_key(), &here(), &rewrapped).err(),
        refused
    );
    assert_eq!(
        data_key_aad(&here()).unwrap(),
        format!(r#"{{"org":"{ORG}","secret":"{ITEM}","version":3}}"#).as_bytes()
    );
}

#[test]
fn managed_object_names_stay_in_their_segments() {
    assert_eq!(org_key_object(here().org), format!("orgkeys/{ORG}"));
    assert_eq!(
        active_object(here().org, here().secret),
        format!("active/{ORG}/{ITEM}")
    );
    assert_eq!(
        data_key_prefix(here().org, here().secret),
        format!("dk/{ORG}/{ITEM}/")
    );
    assert_eq!(
        data_key_version_prefix(&here()).unwrap(),
        format!("dk/{ORG}/{ITEM}/3/")
    );
    let name = data_key_object(&here(), &dk_id()).unwrap();
    assert_eq!(name, format!("dk/{ORG}/{ITEM}/3/{}", "33".repeat(16)));
    assert_eq!(parse_data_key_object(&name).unwrap(), (here(), dk_id()));
    for bad in [
        name.replace("/3/", "/03/"),
        name.replace("/3/", "/+3/"),
        name.replace("dk/", "dx/"),
        name.to_uppercase(),
        format!("{name}/x"),
        name.replace("/3/", "/0/"),
    ] {
        assert_eq!(
            parse_data_key_object(&bad).err(),
            Some(Code::SecretValueInvalid),
            "{bad}"
        );
    }
    assert!(consumed_object(here().org, "AAECAwQFBgcICQoLDA0ODw").is_ok());
    for nonce in ["", "a/b", "..", "a.b", "a%2f", "é", &"a".repeat(129)] {
        assert_eq!(
            consumed_object(here().org, nonce).err(),
            Some(Code::SecretValueInvalid),
            "{nonce}"
        );
    }
    assert_eq!(
        data_key_object(&at(ORG, ITEM, 0), &dk_id()).err(),
        Some(Code::SecretValueInvalid)
    );
}

#[test]
fn managed_dk_id_hex_is_strict() {
    let id = DkId::generate(&mut stream(0xa0, 16)).unwrap();
    assert_eq!(DkId::from_hex(&id.to_hex()).unwrap(), id);
    for bad in ["", "33", &"3".repeat(31), &"G".repeat(32), &"AB".repeat(16)] {
        assert_eq!(
            DkId::from_hex(bad).err(),
            Some(Code::SecretValueInvalid),
            "{bad}"
        );
    }
}

#[test]
fn managed_pointer_version_zero_is_only_the_nothing_active_pointer() {
    let bytes = Pointer::NOTHING.to_bytes().unwrap();
    assert_eq!(Pointer::from_bytes(&bytes).unwrap(), Pointer::NOTHING);
    for bad in [
        Pointer {
            dk_id: dk_id(),
            ..Pointer::NOTHING
        },
        Pointer {
            aad_sha256: [1; 32],
            ..Pointer::NOTHING
        },
        Pointer {
            state: PointerState::Destroyed,
            ..Pointer::NOTHING
        },
    ] {
        assert_eq!(bad.to_bytes().unwrap_err(), Code::SecretValueInvalid);
    }
}

#[test]
fn managed_pointer_reads_back_only_its_one_spelling() {
    let pointer = Pointer {
        version: 3,
        dk_id: dk_id(),
        aad_sha256: [0xab; 32],
        state: PointerState::Destroyed,
    };
    let bytes = pointer.to_bytes().unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"aad_sha256":"{}","dk_id":"{}","state":"destroyed","version":3}}"#,
            "ab".repeat(32),
            "33".repeat(16)
        )
    );
    assert_eq!(Pointer::from_bytes(&bytes).unwrap(), pointer);
    for bad in [
        text.replace("destroyed", "retired"),
        text.replace("\"version\":3", "\"version\":\"3\""),
        text.replace("\"version\":3", "\"version\":3.5"),
        text.replace("\"version\":3", "\"version\":0"),
        text.replace("\"version\":3", "\"version\":3,\"extra\":1"),
        text.replace(&"ab".repeat(32), &"AB".repeat(32)),
        text.replace(':', ": "),
        format!("{text}\n"),
    ] {
        assert_eq!(
            Pointer::from_bytes(bad.as_bytes()).err(),
            Some(Code::SecretFormatUnsupported),
            "{bad}"
        );
    }
    let zero = Pointer {
        version: 0,
        ..pointer
    };
    assert_eq!(zero.to_bytes().err(), Some(Code::SecretValueInvalid));
}

#[test]
fn managed_signed_gates_are_a_canonical_set() {
    let key = "a".repeat(64);
    let gates = SignedGates::new(
        vec![key.clone(), "0".repeat(64), key.clone()],
        vec!["payment".into(), "destroy_data".into(), "payment".into()],
    )
    .unwrap();
    assert_eq!(gates.approver_keys_sha256(), ["0".repeat(64), key.clone()]);
    assert_eq!(gates.classes(), ["destroy_data", "payment"]);
    let refused = Some(Code::SecretValueInvalid);
    assert_eq!(
        SignedGates::new(vec![], vec!["payment".into()]).err(),
        refused
    );
    assert_eq!(SignedGates::new(vec![key.clone()], vec![]).err(), refused);
    assert_eq!(
        SignedGates::new(vec!["A".repeat(64)], vec!["payment".into()]).err(),
        refused
    );
    assert_eq!(
        SignedGates::new(vec![key.clone()], vec!["Pay ment".into()]).err(),
        refused
    );
    let many: Vec<String> = (0..17).map(|n| format!("{n:064x}")).collect();
    assert_eq!(
        SignedGates::new(many, vec!["payment".into()]).err(),
        refused
    );
}

#[test]
fn managed_gate_change_statement_is_strict() {
    let change = GateChange {
        address: here(),
        signed_gates: Some(gates()),
        nonce: "gate-change-0001".into(),
        exp: 1_900_000_600,
    };
    let bytes = change.to_bytes().unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.starts_with(
        r#"{"ctx":"bma.managed-gate-change.v1","exp":1900000600,"nonce":"gate-change-0001","org":"#
    ));
    assert_eq!(GateChange::from_bytes(&bytes).unwrap(), change);
    let off = GateChange {
        signed_gates: None,
        ..change.clone()
    };
    let off_bytes = off.to_bytes().unwrap();
    assert!(
        String::from_utf8(off_bytes.clone())
            .unwrap()
            .contains(r#""signed_gates":null"#)
    );
    assert_eq!(GateChange::from_bytes(&off_bytes).unwrap(), off);
    let unsorted = text.replace(
        r#"["destroy_data","payment"]"#,
        r#"["payment","destroy_data"]"#,
    );
    for bad in [
        unsorted,
        text.replace("bma.managed-gate-change.v1", "bma.gate-change.v1"),
        text.replace("\"nonce\":\"gate-change-0001\"", "\"nonce\":\"a/b\""),
        text.replace("\"version\":3", "\"version\":3,\"x\":null"),
        text.replace("\"exp\":1900000600,", ""),
        text.replace("\"exp\":1900000600", "\"exp\":\"1900000600\""),
        text.replace("\"exp\":1900000600", "\"exp\":1900000600.5"),
        text.replace(
            "\"classes\":[\"destroy_data\",\"payment\"]",
            "\"classes\":[]",
        ),
    ] {
        assert_eq!(
            GateChange::from_bytes(bad.as_bytes()).err(),
            Some(Code::SecretFormatUnsupported),
            "{bad}"
        );
    }
    let bad_nonce = GateChange {
        nonce: String::new(),
        ..change
    };
    assert_eq!(bad_nonce.to_bytes().err(), Some(Code::SecretValueInvalid));
}
