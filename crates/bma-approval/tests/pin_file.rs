//! `pins.json` and `gates.json` are sealed and anchored: one flipped byte, a deleted file or an
//! older file copied back makes every gated call refuse until a person repairs or pairs again;
//! ungated calls keep running.

#![cfg(test)]

mod support;

use bma_approval::consumed::Consumed;
use bma_approval::local::{approvers_repair_confirm, approvers_repair_preview, gates_strict};
use bma_approval::sealed::{MacKey, Opened};
use bma_approval::store::TrustDir;
use bma_approval::{Consent, GateSet, Reason, Refusal, Tier, Verdict};
use support::{Approver, NOW, call, payment_facts, pins, post, request_proof, scratch, sql_facts};

fn flip(path: &std::path::Path, at: usize) {
    let mut bytes = std::fs::read(path).unwrap();
    let index = at.min(bytes.len() - 1);
    bytes[index] ^= 0x01;
    std::fs::write(path, bytes).unwrap();
}

struct Enrolled {
    dir: TrustDir,
    key: MacKey,
    ledger: Consumed,
    ana: Approver,
}

fn enrolled(name: &str) -> Enrolled {
    let dir = TrustDir::new(scratch(name));
    let _ = std::fs::remove_dir_all(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    let key = MacKey::new([5; 32]);
    let ledger = dir.consumed().unwrap();
    let ana = Approver::new(1, "ana");
    dir.save_pins(&key, &ledger, &pins(&[(&ana, Tier::High)]))
        .unwrap();
    dir.save_gates(&key, &ledger, &GateSet::builtin()).unwrap();
    Enrolled {
        dir,
        key,
        ledger,
        ana,
    }
}

#[test]
fn one_flipped_byte_refuses_gated_calls_and_lets_ungated_ones_run() {
    for at in [0, 20, 80, 200] {
        let e = enrolled(&format!("pin-file-flip-{at}"));
        flip(&e.dir.pins_path(), at);
        assert_eq!(
            e.dir.load_pins(&e.key, &e.ledger).unwrap(),
            Opened::Tampered,
            "byte {at}"
        );
    }
    let e = enrolled("pin-file-flip");
    let request = post(b"{}");
    let proof = request_proof(
        &request,
        vec![e.ana.p256(&request.canonical_bytes().unwrap())],
    );
    let gated = payment_facts();
    let ungated = sql_facts("read", "SELECT");
    flip(&e.dir.pins_path(), 120);
    let gate = e.dir.gate(&e.key, &e.ledger).unwrap();
    assert_eq!(
        gate.check(&call(&request, &gated, Some(&proof)), &e.ledger, NOW),
        Err(Refusal::approval(Reason::NoApprover))
    );
    assert_eq!(
        gate.check(&call(&request, &ungated, None), &e.ledger, NOW),
        Ok(Verdict::Ungated)
    );
}

#[test]
fn a_tampered_pin_file_refuses_the_consent_row_too() {
    let e = enrolled("pin-file-consent");
    flip(&e.dir.pins_path(), 120);
    let gate = e.dir.gate(&e.key, &e.ledger).unwrap();
    let request = post(b"DROP TABLE users");
    let facts = sql_facts("destructive", "DROP");
    let mut context = call(&request, &facts, None);
    context.token_kind = "client";
    context.consent = Consent {
        confirmed_by_user: true,
        attended: true,
    };
    assert_eq!(
        gate.check(&context, &e.ledger, NOW),
        Err(Refusal::approval(Reason::NoApprover))
    );
}

#[test]
fn a_deleted_trust_file_is_tampered_not_missing() {
    let e = enrolled("pin-file-deleted");
    std::fs::remove_file(e.dir.gates_path()).unwrap();
    assert_eq!(
        e.dir.load_gates(&e.key, &e.ledger).unwrap(),
        Opened::Tampered
    );
    std::fs::remove_file(e.dir.pins_path()).unwrap();
    assert_eq!(
        e.dir.load_pins(&e.key, &e.ledger).unwrap(),
        Opened::Tampered
    );
}

#[test]
fn an_older_file_copied_back_is_tampered() {
    let e = enrolled("pin-file-rollback");
    let strict_bytes = {
        e.dir
            .save_gates(&e.key, &e.ledger, &gates_strict(&GateSet::builtin(), true))
            .unwrap();
        std::fs::read(e.dir.gates_path()).unwrap()
    };
    // The person turned strict mode on; the default-set file, validly sealed, is copied back.
    e.dir
        .save_gates(&e.key, &e.ledger, &GateSet::builtin())
        .unwrap();
    let default_bytes = std::fs::read(e.dir.gates_path()).unwrap();
    e.dir
        .save_gates(&e.key, &e.ledger, &gates_strict(&GateSet::builtin(), true))
        .unwrap();
    assert_eq!(std::fs::read(e.dir.gates_path()).unwrap(), strict_bytes);
    std::fs::write(e.dir.gates_path(), default_bytes).unwrap();
    assert_eq!(
        e.dir.load_gates(&e.key, &e.ledger).unwrap(),
        Opened::Tampered
    );
}

#[test]
fn repair_seals_what_the_person_read_and_gated_calls_run_again() {
    let e = enrolled("pin-file-repair");
    // Another local user edits the file by hand: the body is still a pin store, the MAC is wrong.
    let file = std::fs::read_to_string(e.dir.pins_path()).unwrap();
    std::fs::write(
        e.dir.pins_path(),
        file.replace("ana's device", "anas device"),
    )
    .unwrap();
    assert_eq!(
        e.dir.load_pins(&e.key, &e.ledger).unwrap(),
        Opened::Tampered
    );

    let read = approvers_repair_preview(&e.dir).unwrap();
    assert_eq!(read.pins[0].name, "anas device");
    approvers_repair_confirm(&e.dir, &e.key, &e.ledger, &read).unwrap();

    let request = post(b"{}");
    let proof = request_proof(
        &request,
        vec![e.ana.p256(&request.canonical_bytes().unwrap())],
    );
    let gate = e.dir.gate(&e.key, &e.ledger).unwrap();
    assert!(
        gate.check(
            &call(&request, &payment_facts(), Some(&proof)),
            &e.ledger,
            NOW
        )
        .is_ok()
    );
}

#[test]
fn a_tampered_gate_file_gates_every_call_at_high_tier() {
    let e = enrolled("gate-file-flip");
    flip(&e.dir.gates_path(), 60);
    let gate = e.dir.gate(&e.key, &e.ledger).unwrap();
    let request = post(b"SELECT 1");
    let facts = sql_facts("read", "SELECT");
    assert_eq!(
        gate.check(&call(&request, &facts, None), &e.ledger, NOW),
        Err(Refusal::approval(Reason::Missing))
    );
    let proof = request_proof(
        &request,
        vec![e.ana.p256(&request.canonical_bytes().unwrap())],
    );
    assert!(
        gate.check(&call(&request, &facts, Some(&proof)), &e.ledger, NOW)
            .is_ok()
    );
}

#[test]
fn the_file_is_private_and_a_fresh_directory_is_missing() {
    let e = enrolled("pin-file-mode");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(e.dir.pins_path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let fresh = TrustDir::new(scratch("pin-file-fresh"));
    let _ = std::fs::remove_dir_all(fresh.path());
    std::fs::create_dir_all(fresh.path()).unwrap();
    let ledger = fresh.consumed().unwrap();
    assert_eq!(fresh.load_pins(&e.key, &ledger).unwrap(), Opened::Missing);
    assert!(approvers_repair_preview(&fresh).is_err());
    // Read with another key, the file is tampered: the key is the trust, not the path.
    assert_eq!(
        e.dir.load_gates(&MacKey::new([6; 32]), &e.ledger).unwrap(),
        Opened::Tampered
    );
}

#[test]
fn a_revoke_is_not_lost_to_a_change_computed_from_an_older_read() {
    let e = enrolled("pin-file-race");
    let Opened::Ok(read) = e.dir.load_pins(&e.key, &e.ledger).unwrap() else {
        panic!("pins")
    };
    let mut revoked = read.clone();
    assert!(revoked.revoke(&e.ana.device, NOW));
    e.dir
        .replace_pins(&e.key, &e.ledger, &read, &revoked)
        .unwrap();
    // A cloud suspend computed from the old read arrives late: refused, the revoke stays.
    let mut suspended = read.clone();
    assert!(suspended.suspend(&e.ana.device));
    assert!(matches!(
        e.dir.replace_pins(&e.key, &e.ledger, &read, &suspended),
        Err(bma_approval::sealed::WriteError::Stale)
    ));
    assert_eq!(
        e.dir.load_pins(&e.key, &e.ledger).unwrap(),
        Opened::Ok(revoked)
    );
}

/// The ledger takes a file's new anchor right after the file: were the rename not on the disk by
/// then, a power loss would leave an anchor no file has. So a folder that cannot be opened to be
/// synced is an error, before anything is replaced: the old file and its anchor stay a pair.
#[cfg(unix)]
#[test]
fn a_file_whose_folder_cannot_be_synced_is_not_anchored() {
    use std::os::unix::fs::PermissionsExt;
    let e = enrolled("pin-file-folder");
    let rights = |mode| std::fs::Permissions::from_mode(mode);
    // Files can be made and renamed in it, and it cannot be opened.
    std::fs::set_permissions(e.dir.path(), rights(0o300)).unwrap();
    let readable = std::fs::File::open(e.dir.path()).is_ok();
    let next = gates_strict(&GateSet::builtin(), true);
    let written = e
        .dir
        .replace_gates(&e.key, &e.ledger, &GateSet::builtin(), &next);
    std::fs::set_permissions(e.dir.path(), rights(0o700)).unwrap();
    // Root opens every folder: nothing to refuse there.
    assert_eq!(written.is_ok(), readable);
    let held = if readable { next } else { GateSet::builtin() };
    assert_eq!(
        e.dir.load_gates(&e.key, &e.ledger).unwrap(),
        Opened::Ok(held)
    );
}
