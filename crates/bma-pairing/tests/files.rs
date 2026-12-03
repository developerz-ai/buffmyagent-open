//! A confirmed enrolment writes its three files; `fingerprint` reads the words back.

#![cfg(test)]

mod support;

use bma_approval::GateSet;
use bma_approval::sealed::{MacKey, Opened, WriteError};
use bma_approval::store::TrustDir;
use bma_pairing::files::{EnrolmentRecord, fingerprint, read as read_record, write};
use bma_pairing::{Answer, accept};
use support::{Browser, ENROLMENT, Helper, ORG, ORIGIN, Passkey, approved};

#[test]
fn a_confirmed_enrolment_writes_pins_gates_and_its_record() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let browser = Browser {
        identity_spki: helper.key.spki(),
        vault_public: helper.vault_public.clone(),
        approvers: vec![&person],
        gates: GateSet::builtin(),
    };
    let answer = approved(
        &[&person],
        person.assert(&browser.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    let checked = accept(helper.enrolment().check(&answer).unwrap(), Answer::Yes).unwrap();

    let dir = TrustDir::new(
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("bma-pairing-{}", std::process::id())),
    );
    std::fs::create_dir_all(dir.path()).unwrap();
    let key = MacKey::new([7; 32]);
    let ledger = dir.consumed().unwrap();
    let record = EnrolmentRecord {
        helper_id: answer.helper_id.clone(),
        org: ORG.to_owned(),
        org_slug: answer.org_slug.clone(),
        enrolment_id: ENROLMENT.to_owned(),
        origin: ORIGIN.to_owned(),
        identity_key: helper.key.id(),
        pairing_digest: checked.digest.clone(),
        phrase_confirmed: checked.phrase_confirmed,
        owner: EnrolmentRecord::owner_of(&checked),
    };
    assert!(checked.phrase_confirmed);
    // The person who approved is recorded as the helper's owner.
    assert_eq!(record.owner.as_deref(), Some(support::USER));
    write(&dir, &key, &ledger, &checked, &record).unwrap();

    assert_eq!(
        dir.load_pins(&key, &ledger).unwrap(),
        Opened::Ok(checked.pins.clone())
    );
    assert_eq!(
        dir.load_gates(&key, &ledger).unwrap(),
        Opened::Ok(GateSet::builtin())
    );
    let Opened::Ok(read) = read_record(&dir, &key).unwrap() else {
        panic!("the record is not verified");
    };
    assert_eq!(read, record);
    let (words, vault) = fingerprint(&read, &helper.vault_public).unwrap();
    assert_eq!(words.join(" "), browser.words());
    assert_eq!(vault.len(), 64);
    let digest = checked.digest.clone();
    for bad in [
        "zz".to_owned(),
        digest.to_uppercase(),
        format!("+{}", &digest[1..]),
    ] {
        let record = EnrolmentRecord {
            pairing_digest: bad,
            ..read.clone()
        };
        assert!(fingerprint(&record, &[]).is_none());
    }
}

#[test]
fn a_code_file_enrolment_pins_nothing_and_records_the_words_unconfirmed() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let browser = Browser {
        identity_spki: helper.key.spki(),
        vault_public: helper.vault_public.clone(),
        approvers: vec![&person],
        gates: GateSet::builtin(),
    };
    let mut answer = approved(
        &[&person],
        person.assert(&"0".repeat(64), ORIGIN),
        GateSet::builtin(),
    );
    answer.assertion = None;
    let checked = helper.enrolment().check_preapproved(&answer).unwrap();
    assert!(checked.pins.pins.is_empty());
    assert_eq!(EnrolmentRecord::owner_of(&checked), None);
    assert!(!checked.phrase_confirmed);
    assert_eq!(checked.phrase.join(" "), browser.words());
    answer.org_slug = "../x".to_owned();
    assert!(helper.enrolment().check_preapproved(&answer).is_err());
}

#[test]
fn pairing_again_keeps_tombstones_and_a_revoked_key_cannot_return() {
    let helper = Helper::new();
    let person = Passkey::new(1, support::USER);
    let browser = Browser {
        identity_spki: helper.key.spki(),
        vault_public: helper.vault_public.clone(),
        approvers: vec![&person],
        gates: GateSet::builtin(),
    };
    let answer = approved(
        &[&person],
        person.assert(&browser.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    let checked = accept(helper.enrolment().check(&answer).unwrap(), Answer::Yes).unwrap();
    let dir = TrustDir::new(
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("bma-pairing-again-{}", std::process::id())),
    );
    let _ = std::fs::remove_dir_all(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    let key = MacKey::new([7; 32]);
    let ledger = dir.consumed().unwrap();
    let record = EnrolmentRecord {
        helper_id: answer.helper_id.clone(),
        org: ORG.to_owned(),
        org_slug: answer.org_slug.clone(),
        enrolment_id: ENROLMENT.to_owned(),
        origin: ORIGIN.to_owned(),
        identity_key: helper.key.id(),
        pairing_digest: checked.digest.clone(),
        phrase_confirmed: true,
        owner: EnrolmentRecord::owner_of(&checked),
    };
    write(&dir, &key, &ledger, &checked, &record).unwrap();
    let Opened::Ok(read) = dir.load_pins(&key, &ledger).unwrap() else {
        panic!("pins")
    };
    let mut revoked = read.clone();
    revoked.revoke(&person.device, 1);
    dir.replace_pins(&key, &ledger, &read, &revoked).unwrap();

    // The same passkey offered again: refused, the tombstone stays.
    assert!(matches!(
        write(&dir, &key, &ledger, &checked, &record),
        Err(WriteError::Revoked)
    ));
    // A new passkey pairs, and the old tombstone is kept beside it.
    let other = Passkey::new(2, support::USER);
    let browser = Browser {
        approvers: vec![&other],
        ..browser
    };
    let answer = approved(
        &[&other],
        other.assert(&browser.digest_hex(), ORIGIN),
        GateSet::builtin(),
    );
    let checked = accept(helper.enrolment().check(&answer).unwrap(), Answer::Yes).unwrap();
    write(&dir, &key, &ledger, &checked, &record).unwrap();
    let Opened::Ok(after) = dir.load_pins(&key, &ledger).unwrap() else {
        panic!("pins")
    };
    assert_eq!(after.pins.len(), 2);
    assert!(
        after
            .pins
            .iter()
            .any(|pin| pin.device == person.device && pin.revoked_at.is_some())
    );
}

#[test]
fn a_record_written_before_the_owner_was_kept_still_reads() {
    let old = r#"{"helper_id":"hlp_1","org":"o","org_slug":"acme","enrolment_id":"enr_1",
        "origin":"https://app.example.com","identity_key":"k","pairing_digest":"d",
        "phrase_confirmed":true}"#;
    let record: EnrolmentRecord = serde_json::from_str(old).unwrap();
    assert_eq!(record.owner, None);
    // And a record without an owner is written exactly as before.
    let again = serde_json::to_value(&record).unwrap();
    assert!(again.get("owner").is_none());
    let unknown = old.replace(
        "\"phrase_confirmed\":true",
        "\"phrase_confirmed\":true,\"x\":1",
    );
    assert!(serde_json::from_str::<EnrolmentRecord>(&unknown).is_err());
}
