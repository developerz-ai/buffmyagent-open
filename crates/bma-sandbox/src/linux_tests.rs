use super::*;

/// What each version of Landlock added, as the kernel's documentation lists it: written out here,
/// so that the rights asked for are compared with something else than themselves.
fn added(version: Version) -> BitFlags<AccessFs> {
    match version {
        Version::One => {
            AccessFs::Execute
                | AccessFs::WriteFile
                | AccessFs::ReadFile
                | AccessFs::ReadDir
                | AccessFs::RemoveDir
                | AccessFs::RemoveFile
                | AccessFs::MakeChar
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::MakeSock
                | AccessFs::MakeFifo
                | AccessFs::MakeBlock
                | AccessFs::MakeSym
        }
        Version::Two => AccessFs::Refer.into(),
        Version::Three => AccessFs::Truncate.into(),
        Version::Five => AccessFs::IoctlDev.into(),
        Version::Six => BitFlags::EMPTY,
        Version::Nine => AccessFs::ResolveUnix.into(),
    }
}

fn has(version: Version) -> BitFlags<AccessFs> {
    Version::ALL
        .into_iter()
        .filter(|each| *each <= version)
        .fold(BitFlags::EMPTY, |all, each| all | added(each))
}

#[test]
fn no_right_is_asked_for_that_the_version_lacks_and_none_it_has_is_left_out() {
    for version in Version::ALL {
        assert_eq!(
            AccessFs::from_all(abi(version)),
            has(version),
            "{version:?}"
        );
        for access in [Access::Closed, Access::Read, Access::Write, Access::Own] {
            for folder in [true, false] {
                let asked = rights(version, access, folder);
                assert!(has(version).contains(asked), "{version:?} {access:?}");
            }
        }
    }
}

#[test]
fn a_socket_is_reached_only_in_the_servers_own_folders() {
    for version in Version::ALL {
        let socket = has(version) & AccessFs::ResolveUnix;
        for access in [Access::Closed, Access::Read, Access::Write] {
            assert!(
                !rights(version, access, true).contains(AccessFs::ResolveUnix),
                "{version:?} {access:?}"
            );
        }
        assert!(
            rights(version, Access::Own, true).contains(socket),
            "{version:?}"
        );
    }
}

#[test]
fn what_a_version_lacks_is_closed_another_way_or_named() {
    for version in Version::ALL {
        for socket in [true, false] {
            let lacks = has(Version::Nine) & !has(version);
            let (closing, open) = (closing(version, socket), version.open(socket));
            assert_eq!(
                lacks.contains(AccessFs::Truncate),
                closing.emptying,
                "{version:?}"
            );
            // Sockets by path, and before 6 those with a name of their own.
            assert_eq!(
                lacks.contains(AccessFs::ResolveUnix),
                closing.sockets || open.contains(&Open::Sockets),
                "{version:?}"
            );
            assert!(!(closing.sockets && open.contains(&Open::Sockets)));
            assert_eq!(version < Version::Six, open.contains(&Open::Signals));
            assert!(!open.contains(&Open::Sockets) || socket);
        }
    }
}

#[test]
fn the_kernel_is_asked_and_an_older_one_is_used_for_what_it_has() {
    let (running, _) = newest(Version::Nine).unwrap();
    for most in Version::ALL {
        assert_eq!(newest(most).unwrap().0, most.min(running));
    }
}

#[test]
fn an_allowed_socket_is_opened_where_it_lies_and_never_through_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().canonicalize().unwrap();
    std::fs::create_dir(at.join("run")).unwrap();
    let _listener = std::os::unix::net::UnixListener::bind(at.join("run/app.sock")).unwrap();
    std::fs::write(at.join("run/file"), "").unwrap();
    std::os::unix::fs::symlink("run", at.join("link")).unwrap();
    std::os::unix::fs::symlink("run/app.sock", at.join("app.sock")).unwrap();
    assert!(socket_at(&at.join("run/app.sock")).is_some());
    // Nor a folder: that would open every socket in it.
    for through in [
        "link/app.sock",
        "app.sock",
        "run/gone.sock",
        "run",
        "run/file",
    ] {
        assert!(socket_at(&at.join(through)).is_none(), "{through}");
    }
}
