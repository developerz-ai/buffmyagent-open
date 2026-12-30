//! A trust file and its anchor in the ledger change together.

#![cfg(test)]

mod support;

use bma_approval::store::TrustDir;
use support::scratch;

/// A write that replaced the file and then failed, as a disk that refuses to sync the folder makes
/// it: the old file is put back beside its anchor, and the next write finds one it can replace.
#[test]
fn a_write_that_is_not_finished_leaves_the_file_and_its_anchor_a_pair() {
    let dir = scratch("unfinished");
    std::fs::create_dir_all(&dir).unwrap();
    let ledger = TrustDir::new(&dir).consumed().unwrap();
    let path = dir.join("marks.json");
    let put = |text: &str| std::fs::write(&path, text).unwrap();
    let fails = |expected: Option<&str>| {
        let write = || {
            put("next");
            None
        };
        ledger.replace_anchored("marks.json", &path, expected, write)
    };
    // The first one: nothing lay there.
    assert_eq!(fails(None), Ok(false));
    assert!(!path.exists());
    let write = || {
        put("first");
        Some("a1".to_owned())
    };
    assert_eq!(
        ledger.replace_anchored("marks.json", &path, None, write),
        Ok(true)
    );
    assert_eq!(fails(Some("a1")), Ok(false));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
    assert_eq!(ledger.anchor("marks.json"), Ok(Some("a1".to_owned())));
    // Computed from another anchor than the one there: nothing is written.
    assert_eq!(fails(None), Ok(false));
    assert_eq!(fails(Some("b2")), Ok(false));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "first");
}
