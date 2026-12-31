use std::path::Path;

use super::*;
use crate::Exception;
use crate::rules::Access;
use crate::rules::tests::{Disk, disk};

fn kept() -> Disk {
    let mut disk = disk();
    disk.reach.mode = Mode::Fs;
    disk
}

#[test]
fn a_mode_is_read_by_its_name_alone_and_each_closes_more_than_the_one_before() {
    for mode in Mode::ALL {
        assert_eq!(Mode::from_name(mode.name()), Some(mode));
    }
    for other in ["", "FS", "fs-nonet", "strict"] {
        assert_eq!(Mode::from_name(other), None, "{other}");
    }
    assert!(Mode::ALL.is_sorted());
}

#[test]
fn only_the_system_the_programs_and_its_own_folders_are_open() {
    let disk = kept();
    for (path, access) in [
        ("", Access::Closed),
        ("code/app/main.rs", Access::Closed),
        ("made-later", Access::Closed),
        ("dots/readme", Access::Closed),
        (".ssh/id", Access::Closed),
        (".helper/keys/bin", Access::Closed),
        (".helper/work/two", Access::Closed),
        (".local/bin/ls", Access::Read),
        ("bin/ls", Access::Closed),
        (".helper/installs/x/bin/server", Access::Read),
        (".helper/work/one/tmp", Access::Own),
    ] {
        assert_eq!(disk.of(path), access, "{path}");
    }
    let rules = disk.under("");
    for (path, access) in [
        ("/usr/bin/env", Access::Read),
        ("/etc/passwd", Access::Read),
        ("/proc/self/status", Access::Read),
        ("/dev/null", Access::Write),
        // What is open without a mode.
        ("/dev/shm/x", Access::Closed),
        ("/srv/x", Access::Closed),
        ("/mnt/x", Access::Closed),
        ("/media/x", Access::Closed),
        ("/run/secrets/x", Access::Closed),
        ("/var/lib/x", Access::Closed),
        // A place nobody thought of.
        ("/data/x", Access::Closed),
    ] {
        assert_eq!(rules.of(&crate::leads(Path::new(path))), access, "{path}");
    }
}

#[test]
fn the_persons_exceptions_count_in_a_mode_and_open_nothing_that_is_never_open() {
    let mut disk = kept();
    disk.reach.exceptions = vec![
        Exception::Read(disk.home("dots")),
        Exception::Write(disk.home("code")),
        Exception::Write(disk.home(".helper")),
        Exception::Write("/dev/shm".into()),
    ];
    for (path, access) in [
        ("code/app/main.rs", Access::Write),
        ("dots/readme", Access::Read),
        // Where `~/.zshrc` leads: closed by its name, inside the opened folder too.
        ("dots/zshrc", Access::Closed),
        (".helper/keys/bin", Access::Closed),
    ] {
        assert_eq!(disk.of(path), access, "{path}");
    }
    assert_eq!(disk.under("").of(Path::new("/dev/shm/x")), Access::Write);
}

/// Homebrew keeps the data and the settings of its services beside its programs.
#[test]
fn of_homebrew_the_programs_are_read_and_not_what_its_services_keep() {
    let disk = kept();
    let rules = disk.under("");
    let brew = Path::new("/home/linuxbrew/.linuxbrew");
    for (path, access) in [
        ("bin/node", Access::Read),
        ("Cellar/node/22/bin/node", Access::Read),
        ("opt/openssl@3/lib/libssl.so", Access::Read),
        ("lib/node_modules/npm/index.js", Access::Read),
        ("etc/ca-certificates/cert.pem", Access::Read),
        ("etc/openssl@3/openssl.cnf", Access::Read),
        ("etc/openssl@3/private/own.key", Access::Closed),
        ("etc/redis.conf", Access::Closed),
        ("var/postgresql@16/base", Access::Closed),
        ("made-later", Access::Closed),
    ] {
        assert_eq!(rules.of(&brew.join(path)), access, "{path}");
    }
}

/// As without a mode: the folder with the programs, never the one above it.
#[test]
fn a_folder_on_the_path_is_read_and_what_lies_beside_it_is_closed() {
    use std::os::unix::fs::PermissionsExt;

    let mut disk = kept();
    let run = disk.home("tools/x/bin/run");
    std::fs::create_dir_all(run.parent().unwrap()).unwrap();
    std::fs::write(&run, "x").unwrap();
    std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(disk.of("tools/x/bin/run"), Access::Closed);
    disk.reach.path = vec![disk.home("tools/x/bin"), disk.home("code/app")];
    assert_eq!(disk.of("tools/x/bin/run"), Access::Read);
    assert_eq!(disk.of("tools/x/data"), Access::Closed);
    // On `PATH` and without a program in it.
    assert_eq!(disk.of("code/app/main.rs"), Access::Closed);
}

/// The home, or a part of it, mounted inside a folder of the system: a rule belongs to the file.
#[test]
fn the_home_stays_closed_where_the_system_has_a_second_view_of_it() {
    let disk = kept();
    let mounts = format!(
        "1 0 8:1 / / rw\n2 1 8:1 {}/code /opt/code rw\n",
        disk.reach.home.display()
    );
    let rules = disk.under(&mounts);
    assert_eq!(rules.of(Path::new("/opt/tool")), Access::Read);
    assert_eq!(rules.of(Path::new("/opt/code/app")), Access::Closed);
}
