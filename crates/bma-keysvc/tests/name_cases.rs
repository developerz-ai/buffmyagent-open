//! Which object names are valid.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_keysvc::{KeyError, MAX_NAME_BYTES, ObjectName};

#[test]
fn object_names_follow_the_table() {
    let long_ok = "a".repeat(MAX_NAME_BYTES);
    let too_long = "a".repeat(MAX_NAME_BYTES + 1);
    let table: &[(&str, bool)] = &[
        ("orgkeys/org-1", true),
        ("dk/org-1/sec_2/3/AbC.d-e_f", true),
        ("active/org/secret", true),
        ("a", true),
        ("a.b", true),
        ("...", true),
        (&long_ok, true),
        ("", false),
        (&too_long, false),
        ("/a", false),
        ("a/", false),
        ("a//b", false),
        ("a/./b", false),
        ("a/../b", false),
        (".", false),
        ("..", false),
        ("a b", false),
        ("a\\b", false),
        ("a%2Fb", false),
        ("a?b", false),
        ("a#b", false),
        ("ä", false),
        ("a\nb", false),
        ("a\0b", false),
    ];
    for (name, valid) in table {
        let parsed = ObjectName::new(name);
        if *valid {
            assert_eq!(
                parsed.map(|n| n.as_str().to_owned()),
                Ok((*name).to_owned())
            );
        } else {
            assert_eq!(parsed, Err(KeyError::Invalid), "{name:?}");
        }
    }
}

#[test]
fn a_name_prints_and_splits_as_written() {
    let name = ObjectName::new("dk/org/secret/1/id").unwrap();
    assert_eq!(name.to_string(), "dk/org/secret/1/id");
    assert_eq!(
        name.segments().collect::<Vec<_>>(),
        ["dk", "org", "secret", "1", "id"]
    );
}
