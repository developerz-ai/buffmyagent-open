//! A trust file and its anchor in the ledger change together.

#![cfg(test)]

mod support;

use bma_approval::encoding::sha256_hex;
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
    let held = || std::fs::read_to_string(&path).unwrap();
    let put = |text: &str| {
        std::fs::write(&path, text).unwrap();
        Some(sha256_hex(text.as_bytes()))
    };
    let fails = |expected: Option<&str>| {
        let write = || put("next").and(None);
        ledger.replace_anchored("marks.json", &path, expected, write)
    };
    // The first one: nothing lay there.
    assert_eq!(fails(None), Ok(false));
    assert!(!path.exists());
    let first = || put("first");
    assert_eq!(
        ledger.replace_anchored("marks.json", &path, None, first),
        Ok(true)
    );
    let anchor = sha256_hex(b"first");
    assert_eq!(fails(Some(&anchor)), Ok(false));
    assert_eq!(held(), "first");
    assert_eq!(ledger.anchor("marks.json"), Ok(Some(anchor.clone())));

    let never = |expected: Option<&str>| {
        let write = || panic!("written over a file that is not the expected one");
        ledger.replace_anchored("marks.json", &path, expected, write)
    };
    // Computed from another anchor than the one there.
    assert_eq!(never(None), Ok(false));
    assert_eq!(never(Some(&sha256_hex(b"other"))), Ok(false));
    // The anchor is the expected one, and the file is not: somebody else wrote it.
    put("theirs");
    assert_eq!(never(Some(&anchor)), Ok(false));
    assert_eq!(held(), "theirs");
    // Far larger than any of ours: not even read.
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(5 * 1024 * 1024).unwrap();
    assert!(never(Some(&anchor)).is_err());
}
