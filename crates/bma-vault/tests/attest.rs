//! Re-wrap only to attested recipients: a row with no signature, or signed by a key this client
//! does not trust, or signed for another item, org or key, is skipped and reported. Trust follows
//! a chain through user rows, and nowhere else.
#![cfg(test)]

mod common;

use std::str::FromStr;

use bma_types::{ItemId, OrgId};
use bma_vault::attest::check_recipient;
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{RecipientKind, Skipped, TrustedSigners, UserVaultKey, attest, select_recipients};
use common::{ITEM, ORG, OTHER_ITEM, OTHER_ORG, stream};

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
fn only_rows_attested_by_a_trusted_key_are_selected() {
    let me = UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let stranger = UserVaultKey::generate(&mut stream(2, 64)).unwrap();
    let helper = KeyPair::derive(&[5; 32]).unwrap();
    let planted = KeyPair::derive(&[6; 32]).unwrap();
    let (org, item) = ids(ORG, ITEM);
    let trusted = trusting(&me);

    let good = attest(
        &me,
        org,
        item,
        RecipientKind::Helper,
        helper.public_key(),
        None,
        100,
    )
    .unwrap();
    // The cloud invents a row: no signature.
    let mut unattested = good.clone();
    unattested.public_key = *planted.public_key();
    unattested.signature.clear();
    // The cloud signs with a key of its own.
    let foreign = attest(
        &stranger,
        org,
        item,
        RecipientKind::Helper,
        planted.public_key(),
        None,
        100,
    )
    .unwrap();
    // The cloud moves my signature onto its own key, or changes the kind or the time.
    let mut swapped = good.clone();
    swapped.public_key = *planted.public_key();
    let mut rekinded = good.clone();
    rekinded.kind = RecipientKind::User;
    let mut retimed = good.clone();
    retimed.added_at = 101;
    let mut garbage = good.clone();
    garbage.signature = vec![0x30, 0x00];
    let mut with_signing = good.clone();
    with_signing.signing_key = Some(*planted.public_key());

    let rows = [
        unattested,
        good.clone(),
        foreign,
        swapped,
        rekinded,
        retimed,
        garbage,
        with_signing,
    ];
    let (accepted, skipped) = select_recipients(org, item, &rows, &trusted);
    assert_eq!(accepted, [&good]);
    assert_eq!(
        skipped,
        [
            (0, Skipped::Unattested),
            (2, Skipped::UnknownSigner),
            (3, Skipped::BadSignature),
            (4, Skipped::BadSignature),
            (5, Skipped::BadSignature),
            (6, Skipped::BadSignature),
            (7, Skipped::BadSignature),
        ]
    );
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
fn an_attestation_is_for_one_item_in_one_org() {
    let me = UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let helper = KeyPair::derive(&[5; 32]).unwrap();
    let (org, item) = ids(ORG, ITEM);
    let trusted = trusting(&me);
    let row = attest(
        &me,
        org,
        item,
        RecipientKind::Helper,
        helper.public_key(),
        None,
        100,
    )
    .unwrap();
    assert_eq!(check_recipient(org, item, &row, &trusted), Ok(()));
    let (other_org, other_item) = ids(OTHER_ORG, OTHER_ITEM);
    assert_eq!(
        check_recipient(org, other_item, &row, &trusted),
        Err(Skipped::BadSignature)
    );
    assert_eq!(
        check_recipient(other_org, item, &row, &trusted),
        Err(Skipped::BadSignature)
    );
    assert_eq!(
        check_recipient(org, item, &row, &TrustedSigners::new()),
        Err(Skipped::UnknownSigner)
    );
}

#[test]
fn a_recipient_key_off_the_curve_cannot_be_attested() {
    let me = UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let (org, item) = ids(ORG, ITEM);
    let mut bad = [0u8; 65];
    bad[0] = 4;
    let signing = me.public().signing;
    assert!(attest(&me, org, item, RecipientKind::User, &bad, Some(&signing), 1).is_err());
    assert!(
        attest(
            &me,
            org,
            item,
            RecipientKind::User,
            &me.public().hpke,
            Some(&bad),
            1
        )
        .is_err()
    );
    assert!(
        attest(
            &me,
            org,
            item,
            RecipientKind::User,
            &me.public().hpke,
            Some(&signing),
            1 << 53
        )
        .is_err()
    );
}
