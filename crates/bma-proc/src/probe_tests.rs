//! The probe: names, locations and who could have changed them.

use super::*;

#[test]
fn a_name_with_a_path_in_it_is_refused() {
    let dirs = [PathBuf::from("/bin"), PathBuf::from("/usr/bin")];
    for name in ["", ".", "..", "../sh", "/bin/sh", "a/b", "sh\0x"] {
        assert_eq!(find(name, &dirs), Err(Code::HelperPathRefused), "{name:?}");
    }
}

#[test]
fn a_relative_location_is_refused_and_a_missing_one_unsupported() {
    assert_eq!(at(Path::new("bin/sh")), Err(Code::HelperPathRefused));
    assert_eq!(
        at(&std::env::temp_dir().join("nonexistent/example/tool")),
        Err(Code::HelperUnsupported)
    );
    assert_eq!(
        find("sh", &[PathBuf::from("relative/bin")]),
        Err(Code::HelperUnsupported)
    );
}

#[cfg(unix)]
#[test]
fn a_directory_or_a_plain_file_is_not_a_program() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(at(dir.path()), Err(Code::HelperUnsupported));
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, "plain").unwrap();
    assert_eq!(at(&file), Err(Code::HelperUnsupported));
}

/// A directory under the worktree's `tmp/` (never `/tmp`, which is others-writable).
#[cfg(unix)]
fn private_dir() -> tempfile::TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tmp/11");
    std::fs::create_dir_all(&root).unwrap();
    tempfile::Builder::new()
        .prefix("probe-")
        .tempdir_in(std::fs::canonicalize(root).unwrap())
        .unwrap()
}

#[cfg(unix)]
#[test]
fn a_program_another_user_could_change_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let dir = private_dir();
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let tool = bin.join("tool");
    std::fs::write(&tool, "#!/bin/sh\n").unwrap();
    mode(&tool, 0o755);
    mode(&bin, 0o755);
    assert!(at(&tool).is_ok());
    for (file, dir, why) in [
        (0o757, 0o755, "file writable by others"),
        (0o755, 0o757, "directory writable by others"),
        (0o755, 0o1777, "sticky directory writable by others"),
    ] {
        mode(&tool, file);
        mode(&bin, dir);
        assert_eq!(at(&tool), Err(Code::HelperPathRefused), "{why}");
        assert_eq!(
            find("tool", std::slice::from_ref(&bin)),
            Err(Code::HelperPathRefused),
            "{why}"
        );
    }
    mode(&bin, 0o775);
    mode(&tool, 0o755);
    // Group-writable by the user's own primary group (umask 002) is fine when no one else is in
    // that group (macOS: `staff` is shared, and the directory takes its parent's group); by
    // another group of theirs it is not, when there is one to test with.
    let me = rustix::process::getgid().as_raw();
    let own_private = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&bin).unwrap().gid() == me && private_group()
    };
    assert_eq!(at(&tool).is_ok(), own_private);
    if let Some(other) = rustix::process::getgroups()
        .unwrap_or_default()
        .into_iter()
        .map(|gid| gid.as_raw())
        .find(|gid| *gid != me)
    {
        std::os::unix::fs::chown(&bin, None, Some(other)).unwrap();
        assert_eq!(at(&tool), Err(Code::HelperPathRefused), "group {other}");
    }
    mode(&bin, 0o755);
    // Anything under the shared `/tmp` is refused as well.
    assert!(trusted(Path::new("/tmp")).is_err());
    // Root's system directories are fine.
    assert!(trusted(Path::new("/usr/bin")).is_ok());
}

#[cfg(unix)]
#[test]
fn sh_is_found_on_the_listed_dirs() {
    let program = find("sh", &[PathBuf::from("/bin"), PathBuf::from("/usr/bin")]).unwrap();
    assert!(program.path().is_absolute());
}

#[cfg(unix)]
#[test]
fn a_link_in_a_directory_others_can_write_is_refused_even_to_a_good_file() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = private_dir();
    let open = dir.path().join("open");
    let fine = dir.path().join("fine");
    std::fs::create_dir(&open).unwrap();
    std::fs::create_dir(&fine).unwrap();
    std::fs::set_permissions(&fine, std::fs::Permissions::from_mode(0o755)).unwrap();
    let real = std::fs::canonicalize("/bin/sh").unwrap();
    symlink(&real, fine.join("sh")).unwrap();
    symlink(&real, open.join("sh")).unwrap();
    // Through the writable directory, by a second link.
    symlink(open.join("sh"), fine.join("via")).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(find("sh", std::slice::from_ref(&fine)).is_ok());
    assert_eq!(
        find("sh", std::slice::from_ref(&open)),
        Err(Code::HelperPathRefused)
    );
    assert_eq!(at(&fine.join("via")), Err(Code::HelperPathRefused));
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(at(&fine.join("via")).is_ok());
}

#[cfg(unix)]
#[test]
fn a_primary_group_is_ours_only_when_no_other_user_is_in_it() {
    let passwd = "root:x:0:0::/root:/bin/sh\nme:x:1000:1000::/home/me:/bin/sh\n";
    let group = "root:x:0:\nme:x:1000:\nstaff:x:50:me,other\n";
    assert!(
        group_is_private(1000, 1000, group, passwd),
        "a private group"
    );
    // Another member listed in /etc/group, or another account with it as primary group.
    assert!(!group_is_private(1000, 1000, "me:x:1000:other\n", passwd));
    assert!(!group_is_private(
        1000,
        1000,
        "me:x:1000:me,other\n",
        passwd
    ));
    let shared = format!("{passwd}other:x:1001:1000::/home/other:/bin/sh\n");
    assert!(!group_is_private(1000, 1000, group, &shared));
    // Listing only ourselves is still private; a group or a user that cannot be found is not.
    assert!(group_is_private(1000, 1000, "me:x:1000:me\n", passwd));
    assert!(!group_is_private(1000, 1000, "staff:x:50:\n", passwd));
    assert!(!group_is_private(
        1000,
        1000,
        group,
        "root:x:0:0::/root:/bin/sh\n"
    ));
    assert!(!group_is_private(1000, 1000, "", ""));
}
