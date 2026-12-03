//! Directories open to others are refused; one daemon per state directory.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;

use bma_daemon::Layout;
use bma_daemon::state::{DirError, private_dir};
use bma_types::Code;

#[test]
fn a_directory_open_to_others_or_a_link_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let made = dir.path().join("made");
    private_dir(&made).unwrap();
    assert_eq!(
        std::fs::metadata(&made).unwrap().permissions().mode() & 0o777,
        0o700
    );
    std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(private_dir(&made), Err(DirError::Open(_))));
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(dir.path(), &link).unwrap();
    assert!(matches!(
        private_dir(&link),
        Err(DirError::NotADirectory(_))
    ));
}

#[test]
fn a_slug_that_could_leave_the_directory_has_no_directories() {
    let layout = Layout::new("/c", "/s");
    for slug in ["../x", "a/b", "", "-a", "A"] {
        assert!(layout.dirs(slug).is_none(), "{slug}");
    }
    assert!(layout.dirs("acme-2").is_some());
}

#[test]
fn a_second_daemon_on_one_state_directory_is_busy() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::new(dir.path().join("c"), dir.path().join("s"));
    let held = layout.lock().unwrap();
    assert_eq!(layout.lock().err(), Some(Code::HelperBusy));
    drop(held);
    assert!(layout.lock().is_ok());
}

#[test]
fn a_state_root_overlapping_the_enrolments_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("Config");
    for state in [
        config.clone(),
        config.join("enrolments"),
        config.join("enrolments/acme"),
        dir.path().join("config"),
        dir.path().to_path_buf(),
        config.join("ENROLMENTS/x"),
    ] {
        let layout = Layout::new(&config, &state);
        assert!(
            matches!(layout.check(), Err(DirError::Overlap(_))),
            "{}",
            state.display()
        );
        assert!(layout.prepare("acme").is_err());
        assert!(layout.lock().is_err());
    }
    // The macOS default, `<config>/state`, is fine.
    let layout = Layout::new(&config, config.join("state"));
    assert!(layout.check().is_ok());
    assert!(layout.prepare("acme").is_ok());
}

#[test]
fn a_root_with_a_parent_component_or_a_link_to_the_config_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    std::fs::create_dir(&config).unwrap();
    let dotted = Layout::new(&config, config.join("x/../state"));
    assert!(matches!(dotted.check(), Err(DirError::Overlap(_))));
    // A link that resolves to the config folder is the config folder.
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&config, &link).unwrap();
    assert!(matches!(
        Layout::new(&config, &link).check(),
        Err(DirError::Overlap(_))
    ));
    assert!(Layout::new(&config, &link).enrolled().is_err());
}
