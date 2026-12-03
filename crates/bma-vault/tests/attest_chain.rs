//! Trust through chains of attested users, never through a cycle that starts outside it, and
//! never again for a key this client revoked.
#![cfg(test)]

mod common;

use std::str::FromStr;

use bma_types::{ItemId, OrgId};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{RecipientKind, Skipped, TrustedSigners, UserVaultKey, attest, select_recipients};
use common::{ITEM, ORG, stream};

fn ids(org: &str, item: &str) -> (OrgId, ItemId) {
    (
        OrgId::from_str(org).unwrap(),
        ItemId::from_str(item).unwrap(),
    )
}

fn trusting(key: &UserVaultKey) -> TrustedSigners {
    let mut trusted = TrustedSigners::new();
    trusted.trust(key.public().signing);
    trusted
}

#[test]
fn trust_follows_a_chain_of_attested_users() {
    let me = UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let colleague = UserVaultKey::generate(&mut stream(3, 64)).unwrap();
    let stranger = UserVaultKey::generate(&mut stream(2, 64)).unwrap();
    let helper = KeyPair::derive(&[5; 32]).unwrap();
    let (org, item) = ids(ORG, ITEM);
    let public = colleague.public();
    // The colleague's helper comes first in the list: the chain is found whatever the order.
    let theirs = attest(
        &colleague,
        org,
        item,
        RecipientKind::Helper,
        helper.public_key(),
        None,
        2,
    )
    .unwrap();
    let colleague_row = attest(
        &me,
        org,
        item,
        RecipientKind::User,
        &public.hpke,
        Some(&public.signing),
        1,
    )
    .unwrap();
    let strangers = attest(
        &stranger,
        org,
        item,
        RecipientKind::Helper,
        helper.public_key(),
        None,
        3,
    )
    .unwrap();
    let rows = [theirs.clone(), colleague_row.clone(), strangers];
    let (accepted, skipped) = select_recipients(org, item, &rows, &trusting(&me));
    assert_eq!(accepted, [&theirs, &colleague_row]);
    assert_eq!(skipped, [(2, Skipped::UnknownSigner)]);
    // A helper row cannot extend trust: it names no signing key.
    assert!(
        attest(
            &me,
            org,
            item,
            RecipientKind::Helper,
            helper.public_key(),
            Some(&public.signing),
            1
        )
        .is_err()
    );
    assert!(attest(&me, org, item, RecipientKind::User, &public.hpke, None, 1).is_err());
}

#[test]
fn a_revoked_key_is_not_wrapped_to_when_the_cloud_serves_its_old_row() {
    let me = UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let colleague = UserVaultKey::generate(&mut stream(3, 64)).unwrap();
    let helper = KeyPair::derive(&[5; 32]).unwrap();
    let (org, item) = ids(ORG, ITEM);
    let public = colleague.public();
    let helper_row = attest(
        &me,
        org,
        item,
        RecipientKind::Helper,
        helper.public_key(),
        None,
        1,
    )
    .unwrap();
    let colleague_row = attest(
        &me,
        org,
        item,
        RecipientKind::User,
        &public.hpke,
        Some(&public.signing),
        1,
    )
    .unwrap();
    let theirs = attest(
        &colleague,
        org,
        item,
        RecipientKind::Helper,
        &KeyPair::derive(&[6; 32]).unwrap().public_key().clone(),
        None,
        2,
    )
    .unwrap();
    let mut trusted = trusting(&me);
    trusted.revoke(*helper.public_key());
    trusted.revoke(public.signing);
    // A revoked key cannot be trusted again by accident.
    trusted.trust(public.signing);
    assert!(!trusted.contains(&public.signing));
    let rows = [helper_row, colleague_row, theirs];
    let (accepted, skipped) = select_recipients(org, item, &rows, &trusted);
    assert!(accepted.is_empty());
    assert_eq!(
        skipped,
        [
            (0, Skipped::Revoked),
            (1, Skipped::Revoked),
            (2, Skipped::UnknownSigner)
        ]
    );
}

#[test]
fn a_cycle_not_rooted_in_trust_is_never_accepted() {
    let me = UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let a = UserVaultKey::generate(&mut stream(7, 64)).unwrap();
    let b = UserVaultKey::generate(&mut stream(9, 64)).unwrap();
    let (org, item) = ids(ORG, ITEM);
    let (pa, pb) = (a.public(), b.public());
    let a_vouches_b = attest(
        &a,
        org,
        item,
        RecipientKind::User,
        &pb.hpke,
        Some(&pb.signing),
        1,
    )
    .unwrap();
    let b_vouches_a = attest(
        &b,
        org,
        item,
        RecipientKind::User,
        &pa.hpke,
        Some(&pa.signing),
        1,
    )
    .unwrap();
    let rows = [a_vouches_b, b_vouches_a];
    let (accepted, skipped) = select_recipients(org, item, &rows, &trusting(&me));
    assert!(accepted.is_empty());
    assert_eq!(
        skipped,
        [(0, Skipped::UnknownSigner), (1, Skipped::UnknownSigner)]
    );
}
