//! Bytes as a secret reference (`bma://`, `op://`, `bw://`), through `Reference::from_str`.
//!
//! Asserts: no panic. Every accepted part is 1 to 128 characters with no `/`, `?`, `#`, `%`,
//! backslash, NUL or other control character, and is not `.` or `..`; a `bma` name is
//! `[a-z0-9][a-z0-9-]{0,62}`. A part may start with `-` (slice 104/07's grammar allows it): the
//! `op` reference is passed whole after `op://`, and `bws` gets its ids after `--`.

#![no_main]

use bma_resolve::Reference;
use libfuzzer_sys::fuzz_target;

fn part_ok(part: &str) -> bool {
    let count = part.chars().count();
    (1..=128).contains(&count)
        && part != "."
        && part != ".."
        && !part
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '?' | '#' | '%' | '\\'))
}

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(reference) = text.parse::<Reference>() else {
        return;
    };
    match reference {
        Reference::Bma { name } => {
            assert!((1..=63).contains(&name.len()) && !name.starts_with('-'));
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            );
        }
        Reference::Op {
            vault,
            item,
            section,
            field,
        } => {
            for part in [Some(&vault), Some(&item), section.as_ref(), Some(&field)]
                .into_iter()
                .flatten()
            {
                assert!(part_ok(part), "op part");
            }
        }
        Reference::Bw {
            project, secret, ..
        } => {
            assert!(part_ok(&project) && part_ok(&secret), "bw part");
        }
    }
});
