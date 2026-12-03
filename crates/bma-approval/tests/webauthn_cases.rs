//! Passkey evidence, checked as Ultimate checks it: derived challenge, type, origin, rp id hash,
//! user present and user verified, then the signature.

#![cfg(test)]

mod support;

use bma_approval::encoding::{b64u, sha256_hex};
use bma_approval::sealed::Opened;
use bma_approval::webauthn::{Evidence, Fault, RelyingParty, challenge, verify};
use bma_approval::{Gate, GateSet, Reason, Refusal, Tier};
use support::{
    Approver, Knobs, NOW, ORIGIN, RP_ID, call, ledger, payment_facts, pins, post, request_proof,
};

fn check(ana: &Approver, knobs: &Knobs) -> Result<bma_approval::Verdict, Refusal> {
    let gate = Gate::new(
        Opened::Ok(pins(&[(ana, Tier::High)])),
        Opened::Ok(GateSet::builtin()),
    );
    let request = post(b"{\"amount\":5000}");
    let proof = request_proof(
        &request,
        vec![ana.webauthn(&request.canonical_bytes().unwrap(), knobs)],
    );
    let facts = payment_facts();
    let (ledger, _) = ledger("webauthn");
    gate.check(&call(&request, &facts, Some(&proof)), &ledger, NOW)
}

#[test]
fn a_valid_passkey_assertion_releases_the_request() {
    assert!(check(&Approver::new(1, "ana"), &Knobs::default()).is_ok());
}

#[test]
fn each_broken_part_is_a_bad_signature() {
    let ana = Approver::new(1, "ana");
    let cases = [
        Knobs {
            origin: Some("https://evil.example.com".to_owned()),
            ..Knobs::default()
        },
        Knobs {
            rp_id: Some("evil.example.com".to_owned()),
            ..Knobs::default()
        },
        Knobs {
            flags: Some(0x01),
            ..Knobs::default()
        },
        Knobs {
            flags: Some(0x04),
            ..Knobs::default()
        },
        Knobs {
            digest: Some(sha256_hex(b"another request")),
            ..Knobs::default()
        },
        Knobs {
            user: Some("ben".to_owned()),
            ..Knobs::default()
        },
        Knobs {
            kind: Some("webauthn.create".to_owned()),
            ..Knobs::default()
        },
        Knobs {
            cross_origin: true,
            ..Knobs::default()
        },
    ];
    for (index, knobs) in cases.iter().enumerate() {
        assert_eq!(
            check(&ana, knobs),
            Err(Refusal::approval(Reason::BadSignature)),
            "case {index}"
        );
    }
}

#[test]
fn the_verifier_names_the_part_that_failed() {
    let ana = Approver::new(1, "ana");
    let message = b"the canonical bytes";
    let digest = sha256_hex(message);
    let origins = [ORIGIN.to_owned()];
    let party = RelyingParty {
        origins: &origins,
        rp_id: RP_ID,
    };
    let run = |knobs: &Knobs| {
        let signature = ana.webauthn(message, knobs);
        let decode = |text: &Option<String>| {
            bma_approval::encoding::b64u_decode(text.as_deref().unwrap()).unwrap()
        };
        let (nonce, data, client) = (
            decode(&signature.nonce32),
            decode(&signature.authenticator_data),
            decode(&signature.client_data_json),
        );
        let sig = bma_approval::encoding::b64u_decode(&signature.sig).unwrap();
        let evidence = Evidence {
            nonce32: &nonce,
            authenticator_data: &data,
            client_data_json: &client,
            sig: &sig,
        };
        verify(party, &ana.spki, evidence, digest.as_bytes(), "ana")
    };
    assert_eq!(run(&Knobs::default()), Ok(()));
    assert_eq!(
        run(&Knobs {
            origin: Some("https://evil.example.com".to_owned()),
            ..Knobs::default()
        }),
        Err(Fault::Origin)
    );
    assert_eq!(
        run(&Knobs {
            rp_id: Some("evil.example.com".to_owned()),
            ..Knobs::default()
        }),
        Err(Fault::RpId)
    );
    assert_eq!(
        run(&Knobs {
            flags: Some(0x04),
            ..Knobs::default()
        }),
        Err(Fault::UserPresent)
    );
    assert_eq!(
        run(&Knobs {
            flags: Some(0x01),
            ..Knobs::default()
        }),
        Err(Fault::UserVerified)
    );
    assert_eq!(
        run(&Knobs {
            user: Some("ben".to_owned()),
            ..Knobs::default()
        }),
        Err(Fault::Challenge)
    );
    assert_eq!(
        run(&Knobs {
            kind: Some("webauthn.create".to_owned()),
            ..Knobs::default()
        }),
        Err(Fault::Type)
    );
}

#[test]
fn the_challenge_is_ultimates_derivation() {
    // SHA-256("ultimate.passkey.step-up.v1\0" || nonce || u16be(len) || digest || user), written
    // out byte by byte so the order is checked against the words of the contract.
    let nonce = [9_u8; 32];
    let digest = b"ab";
    let mut input = b"ultimate.passkey.step-up.v1\0".to_vec();
    input.extend_from_slice(&nonce);
    input.extend_from_slice(&[0, 2]);
    input.extend_from_slice(digest);
    input.extend_from_slice(b"user-1");
    assert_eq!(
        b64u(&challenge(&nonce, digest, "user-1")),
        b64u(&bma_approval::encoding::sha256(&input))
    );
}
