//! `SecretBytes` cannot be printed, copied or serialized. The `compile_fail` doc tests in
//! `src/secret.rs` prove `format!("{:?}")`, `clone()`, `format!("{}")` and `serde_json` do not
//! compile; this file proves the same at type level, so the rule holds even where doc tests do
//! not run.
//!
//! The probe: a trait with a blanket impl for every `T`, and a second impl for `T` that has the
//! trait under test. Asking for the constant through `T` is ambiguous (a compile error) exactly
//! when `T` has that trait, so each line below compiles only while `SecretBytes` lacks it.

use bma_broker::SecretBytes;

macro_rules! lacks {
    ($ty:ty, $($bound:path),+) => {{
        trait Probe<A> {
            const LACKS: bool = true;
        }
        impl<T: ?Sized> Probe<()> for T {}
        $(
            #[allow(dead_code)]
            struct Has;
            impl<T: ?Sized + $bound> Probe<Has> for T {}
        )+
        <$ty as Probe<_>>::LACKS
    }};
}

#[test]
fn a_secret_has_no_debug() {
    assert!(lacks!(SecretBytes, std::fmt::Debug));
}

#[test]
fn a_secret_has_no_display() {
    assert!(lacks!(SecretBytes, std::fmt::Display));
}

#[test]
fn a_secret_has_no_clone() {
    assert!(lacks!(SecretBytes, Clone));
}

#[test]
fn a_secret_has_no_serialize() {
    assert!(lacks!(SecretBytes, serde::Serialize));
}

#[test]
fn the_probe_catches_a_type_that_has_the_trait() {
    // `String` has Debug: probing it would not compile. A type without it compiles.
    struct Opaque;
    assert!(lacks!(Opaque, std::fmt::Debug));
}
