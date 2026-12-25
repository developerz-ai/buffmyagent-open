//! A carry onto a version with signed gates (slice 104/25 step 18, 104/27) needs the agreement
//! of one of its approvers: a statement naming this secret, the version the carry makes, the
//! raised fields and this entry, before its expiry. And an entry that failed half way seals on
//! the next try.
#![cfg(test)]

use bma_keysvc::KeyError;
use bma_keysvc::fake::Op;
use bma_managed::testing::{
    Approver, KEY_ID, TestField, World, address, carry_statement, form, gate_change,
};
use bma_managed::{CarryOnto, GateSignature, SealForm, SealRequest, Sealed};
use bma_types::Code;
use bma_vault::managed::{EntryLink, FieldType, ManagedAddress, ManagedPlain};

const RULES: &str = r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"},
    {"kind":"path","segment":1,"template":"{{account}}"}]"#;

/// Plain words, built at run time: no literal here reads as a credential.
fn words(n: u32) -> Vec<u8> {
    format!("made-up-words-for-a-test-{n:04}").into_bytes()
}

/// The secret under the gates of `approver`: a sealed key, and the plain account a rule writes
/// into the path.
fn gated(approver: &Approver, now: u64) -> ManagedPlain {
    let key = words(1);
    let fields: [TestField<'_>; 2] = [
        ("account", "Account", FieldType::Text, None),
        ("api_key", "API key", FieldType::Token, Some(&key)),
    ];
    let mut plain = form(&fields, RULES, now);
    plain.signed_gates = Some(approver.gates(&["destroy_data"]));
    plain
}

/// The entry that raises `account` to `value`, restating everything else.
fn raising(approver: &Approver, value: &[u8], now: u64) -> ManagedPlain {
    let fields: [TestField<'_>; 1] = [("account", "Account", FieldType::Text, Some(value))];
    let mut plain = form(&fields, RULES, now);
    plain.signed_gates = Some(approver.gates(&["destroy_data"]));
    plain
}

struct Case {
    _dir: tempfile::TempDir,
    world: World,
    approver: Approver,
    old: Sealed,
    entry: Vec<u8>,
}

const V1: (u128, u128, u64) = (1, 7, 1);

fn v2() -> ManagedAddress {
    address(1, 7, 2)
}

fn case() -> Case {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let now = world.clock.now();
    let approver = Approver::new(3);
    let plain = gated(&approver, now);
    let old = world.seal_active(&world.a, address(V1.0, V1.1, V1.2), &plain);
    let entry = world.entry(v2(), &raising(&approver, &words(5), now));
    Case {
        _dir: dir,
        world,
        approver,
        old,
        entry,
    }
}

impl Case {
    fn carry(&self, statement: Option<&[u8]>, signer: Option<&Approver>) -> Result<Sealed, Code> {
        let signature = signer.map(|by| by.sign(statement.unwrap_or_default()));
        let signed = signer.zip(signature.as_deref());
        let request = SealRequest {
            address: v2(),
            key_id: KEY_ID,
            entry: &self.entry,
        };
        let form = SealForm {
            link: None,
            entered_by: None,
            carry: Some(CarryOnto {
                envelope: &self.old.envelope,
                statement,
                signature: signed.map(|(by, signature)| GateSignature {
                    signer_spki: &by.spki,
                    signature,
                }),
            }),
        };
        let sealed = self.world.b.vault.seal_from(&request, &form);
        sealed.map_err(|refused| refused.code)
    }
}

#[test]
fn a_carry_under_signed_gates_needs_an_approver_who_names_it() {
    let case = case();
    let now = case.world.clock.now();
    let (approver, entry) = (&case.approver, case.entry.as_slice());
    let statement =
        |at, fields: &[&str], entry: &[u8], exp| carry_statement(at, fields, entry, exp);
    let good = statement(v2(), &["account"], entry, now + 300);
    let refused = Err(Code::HelperGateSignature);
    // No statement, no signature, a key the set does not list.
    assert_eq!(case.carry(None, None).map(drop), refused);
    assert_eq!(case.carry(Some(&good), None).map(drop), refused);
    let stranger = Approver::new(9);
    assert_eq!(case.carry(Some(&good), Some(&stranger)).map(drop), refused);
    // Signed by the approver, for something else.
    let other_entry = words(77);
    for other in [
        statement(address(1, 7, 1), &["account"], entry, now + 300),
        statement(address(1, 7, 3), &["account"], entry, now + 300),
        statement(address(1, 8, 2), &["account"], entry, now + 300),
        statement(address(2, 7, 2), &["account"], entry, now + 300),
        statement(v2(), &["api_key"], entry, now + 300),
        statement(v2(), &["account", "api_key"], entry, now + 300),
        statement(v2(), &["account"], &other_entry, now + 300),
        statement(v2(), &["account"], entry, now + 90_000),
        gate_change(v2(), None),
        b"{}".to_vec(),
    ] {
        assert_eq!(case.carry(Some(&other), Some(approver)).map(drop), refused);
    }
    let past = statement(v2(), &["account"], entry, now);
    let expired = Err(Code::SecretExpired);
    assert_eq!(case.carry(Some(&past), Some(approver)).map(drop), expired);
    // The one it names seals, once.
    assert!(case.carry(Some(&good), Some(approver)).is_ok());
    let again = case.carry(Some(&good), Some(approver)).map(drop);
    assert_eq!(again, Err(Code::BrokerRequestReplayed));
}

#[test]
fn an_entry_whose_nonce_could_not_be_written_seals_on_the_next_try() {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    let at = address(1, 7, 1);
    let link = EntryLink {
        link: "setup-link-0001".into(),
        request: None,
    };
    let plain = gated(&Approver::new(3), world.clock.now());
    let entry = world.entry_for(at, &plain, None, Some(&link.link));
    let seal = |entry: &[u8]| {
        let request = SealRequest {
            address: at,
            key_id: KEY_ID,
            entry,
        };
        let form = SealForm {
            link: Some(&link),
            ..SealForm::default()
        };
        let sealed = world.a.vault.seal_from(&request, &form);
        sealed.map_err(|refused| refused.code)
    };
    // The link's marker is written and the store fails before the nonce's is.
    let keys = world.a.keys.clone();
    let failing = keys.clone();
    let watched = bma_managed::testing::Interposed::over(keys);
    watched.before_put("consumed/", move || {
        failing.fail_next(Op::Put, KeyError::Unavailable);
    });
    let stalled = world.vault_over(watched);
    let request = SealRequest {
        address: at,
        key_id: KEY_ID,
        entry: &entry,
    };
    let form = SealForm {
        link: Some(&link),
        ..SealForm::default()
    };
    let failed = stalled.seal_from(&request, &form).unwrap_err();
    assert_eq!(failed.code, Code::SecretSourceUnavailable);
    // The person's page sends the same entry again; the link takes no other.
    let mut second = gated(&Approver::new(3), world.clock.now());
    second.entered_at += 1;
    let other = world.entry_for(at, &second, None, Some(&link.link));
    assert_eq!(seal(&other).unwrap_err(), Code::BrokerRequestReplayed);
    assert!(seal(&entry).is_ok());
    assert_eq!(seal(&entry).unwrap_err(), Code::BrokerRequestReplayed);
}
