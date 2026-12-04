//! Path containment: the only writer under `.claude` (`105/13`).
//!
//! The helper writes only into `.claude/skills/` and `.claude/agents/`, never settings,
//! `.mcp.json`, `CLAUDE.md`, `AGENTS.md`, `commands`, `hooks` or `rules` (repo security rules).
//! Every write the helper makes under `.claude` goes through [`ContainedRoot`], so the rule is
//! enforced in one place; `tests/workspace_policy.rs` refuses a file-creating call under a
//! `.claude` path in any other crate.
//!
//! | Item | What |
//! |---|---|
//! | [`ContainedRoot`] | `open(base, class)`, then `write`, `remove`, `list` with relative paths only |
//! | [`PathClass`] | `Skills`, `Agents`, `RunContext`: the root and the shapes allowed under it |
//! | [`scan()`] | Zero-width and bidi controls, HTML comments, `data:`/`base64,` blobs over 1 KiB |
//! | [`replace_block`] | The marked-block replace. Pure, tested, and called by nothing (see below) |
//!
//! The threat model is a hostile control plane that chooses every relative path and every byte,
//! and a local attacker that swaps directories for symlinks between two system calls. So:
//!
//! - A relative path is checked whole before any file is touched ([`Rule`] names each refusal,
//!   as `meta.rule` of an `X_HELPER_PATH_REFUSED`). A refused path is never echoed back.
//! - Every component, `.claude` included, is opened from its parent's descriptor with
//!   `O_NOFOLLOW | O_DIRECTORY`, and every call re-walks the chain from the base's descriptor: no
//!   path string is resolved again after it was checked. A symlink anywhere is refused.
//! - A write goes to a fresh temp file in the same directory (`O_CREAT | O_EXCL | O_NOFOLLOW`,
//!   mode `0600`; directories `0700`), is synced, then renamed over the target. The executable
//!   bit is never set. Writes in one process take turns, so two never pass a cap together.
//!
//! There is no class for prompt files (`CLAUDE.md`, `AGENTS.md`): no code path can write one.
//! The idea doc's marked-block delivery conflicts with the security rule, which wins until an
//! owner decision says otherwise; `block.rs` is ready for that decision and has no caller.
//!
//! Windows needs a reparse-point check on every component; until it exists, `open` answers
//! `X_HELPER_UNSUPPORTED` there rather than write without it.

mod block;
mod classes;
mod root;
mod scan;

#[cfg(unix)]
mod atomic;
#[cfg(unix)]
mod bounds;
#[cfg(unix)]
mod nofollow;
#[cfg(unix)]
mod tree;

pub use block::{BlockError, END_MARKER, START_MARKER, replace_block};
pub use bma_capability::Refusal;
pub use classes::{MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_FILES, PathClass, Rule};
pub use root::{ContainedRoot, Flagged, Written};
pub use scan::{BLOB_BYTES, Finding, FindingKind, MAX_FINDINGS, scan};

use bma_types::Code;

// No message type of its own: library sync (`107/13`) and skill delivery (`107/15`) call this
// crate directly. The registration keeps the crate linked and answers `X_HELPER_UNSUPPORTED`.
bma_capability::unsupported!("bma-paths", []);

/// An `X_HELPER_PATH_REFUSED` naming the rule and the level (`base`, `.claude`, `class`, `path`)
/// where it was refused.
pub(crate) fn refused(rule: Rule, at: &'static str) -> Refusal {
    Refusal::from(Code::HelperPathRefused)
        .with_meta("rule", rule.as_str())
        .with_meta("at", at)
}

/// The rule an `X_HELPER_PATH_REFUSED` names, for a caller that reports or counts them.
#[must_use]
pub fn rule_of(refusal: &Refusal) -> Option<&str> {
    refusal
        .meta
        .iter()
        .find(|(name, _)| *name == "rule")
        .map(|(_, value)| value.as_str())
}
