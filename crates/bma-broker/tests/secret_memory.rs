//! `SecretBytes`: the value is kept whole, read only through `expose`, and an empty value is
//! never locked.

#![allow(clippy::disallowed_methods)]

use bma_broker::SecretBytes;

#[test]
fn a_value_with_spare_capacity_is_kept_whole() {
    let mut value = Vec::with_capacity(64);
    value.extend_from_slice(b"canary-value");
    let secret = SecretBytes::new(value);
    assert_eq!(secret.expose(), b"canary-value");
    assert_eq!(secret.len(), 12);
    assert!(!secret.is_empty());
}

#[test]
fn an_exact_value_is_kept_whole() {
    let secret = SecretBytes::new(b"exact".to_vec().into_boxed_slice().into_vec());
    assert_eq!(secret.expose(), b"exact");
}

#[test]
fn an_empty_value_is_not_locked() {
    let secret = SecretBytes::new(Vec::new());
    assert!(secret.is_empty());
    assert!(!secret.is_locked());
}
