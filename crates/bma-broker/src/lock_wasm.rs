//! Memory locking in the WebAssembly build: there is none. Linear memory is one buffer the
//! browser owns and never swaps through `mlock`; a secret there is zeroed on drop, and that is
//! all the build can promise (`SecretBytes::is_locked` answers false).

/// Nothing is held.
pub(crate) struct Pinned;

/// Never locks: see the module comment.
pub(crate) fn pin(_bytes: &[u8]) -> Option<Pinned> {
    None
}
