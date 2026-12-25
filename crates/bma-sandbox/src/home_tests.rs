use std::fs::{create_dir_all, write};
use std::os::unix::fs::symlink;
use std::path::Path;

use crate::Exception;
use crate::rules::Access;
use crate::rules::tests::{Disk, disk};

impl Disk {
    /// Makes each link, its folders first.
    fn link(&self, links: &[(&str, &str)]) {
        for (link, to) in links {
            let link = self.home(link);
            create_dir_all(link.parent().unwrap()).unwrap();
            symlink(to, link).unwrap();
        }
    }

    fn plant(&self, files: &[&str]) {
        for file in files {
            let file = self.home(file);
            create_dir_all(file.parent().unwrap()).unwrap();
            write(file, "x").unwrap();
        }
    }
}

#[test]
fn an_exception_with_a_link_in_its_way_opens_nothing() {
    let mut disk = disk();
    disk.plant(&[".config/tool/x"]);
    disk.link(&[("code/cfg", "../.config/tool"), ("code/keys", "../.ssh")]);
    disk.reach.exceptions = vec![
        Exception::Read(disk.home(".config/tool")),
        Exception::Write(disk.home("code/keys")),
    ];
    assert_eq!(disk.of(".config/tool/x"), Access::Read);
    assert_eq!(disk.of(".ssh/id"), Access::Closed);
    // The same place by way of the link: whoever replaces the link would choose what is opened.
    disk.reach.exceptions = vec![Exception::Read(disk.home("code/cfg"))];
    assert_eq!(disk.of(".config/tool/x"), Access::Closed);
}

#[test]
fn every_link_on_the_way_to_what_the_person_runs_is_held() {
    let mut disk = disk();
    disk.plant(&[
        "real/profile",
        "real/inputrc",
        "real/sshconfig",
        "real/gitconfig",
        "code/tool/run",
        "tools/v1/bin/run",
    ]);
    disk.link(&[
        // Two in a row, and one that is a folder on the way.
        (".profile", "dots/profile"),
        ("dots/profile", "../real/profile"),
        (".inputrc", "dots/bash/inputrc"),
        ("dots/bash", "../real"),
        (".ssh/config", "../dots/sshconfig"),
        ("dots/sshconfig", "../real/sshconfig"),
        (".config/git/config", "../../real/gitconfig"),
        // On `PATH`: a link in the way of the folder, and one in it to a program.
        ("tools/current", "v1"),
        ("tools/v1/bin/tool", "../../../dots/tool"),
        ("dots/tool", "../code/tool/run"),
    ]);
    // The home on `PATH`: the link in it to a folder is no program.
    symlink("code", disk.home("projects")).unwrap();
    disk.reach.path = vec![disk.home("tools/current/bin"), disk.home("")];
    for (place, access) in [
        ("dots/profile", Access::Read),
        ("real/profile", Access::Closed),
        ("dots/bash", Access::Read),
        ("real/inputrc", Access::Closed),
        ("dots/sshconfig", Access::Closed),
        ("real/sshconfig", Access::Closed),
        ("real/gitconfig", Access::Closed),
        ("tools/current", Access::Read),
        ("tools/v1/bin/run", Access::Read),
        ("dots/tool", Access::Read),
        ("code/tool/run", Access::Read),
        ("code/tool/readme", Access::Write),
        ("code/app/main.rs", Access::Write),
    ] {
        assert_eq!(disk.of(place), access, "{place}");
    }
}

#[test]
fn a_place_behind_a_hidden_link_is_closed_like_the_place_and_its_programs_are_read() {
    let mut disk = disk();
    std::fs::remove_dir_all(disk.home(".config")).unwrap();
    disk.plant(&[
        "dots/config/new-tool/session",
        "dots/nvm/versions/node/v1/bin/node",
        "dots/nvm/settings",
        "dots/gh/hosts",
    ]);
    disk.link(&[
        (".config", "dots/config"),
        ("dots/config/gh", "../gh"),
        (".nvm", "dots/nvm"),
        // Above the home, the home itself, and what is the system's.
        (".up", ".."),
        (".all", "."),
        (".profile-of-the-system", "/usr"),
    ]);
    // The helper keeps this server's folder behind such a link too.
    disk.reach.own.push(disk.home("dots/config/helper/work"));
    for (place, access) in [
        ("dots/config/new-tool/session", Access::Closed),
        ("dots/config/made-later", Access::Closed),
        ("dots/gh/hosts", Access::Closed),
        ("dots/nvm/settings", Access::Closed),
        ("dots/nvm/versions/node/v1/bin/node", Access::Read),
        ("dots/config/helper/work/x", Access::Own),
        ("dots/readme", Access::Write),
        ("code/app/main.rs", Access::Write),
    ] {
        assert_eq!(disk.of(place), access, "{place}");
    }
    let rules = disk.under("");
    assert_eq!(rules.of(Path::new("/usr/bin/env")), Access::Read);
}

#[test]
fn a_drive_of_windows_is_closed_but_for_an_exception() {
    let mut disk = disk();
    let mounts = "1 0 8:1 / / rw - ext4 /dev/sdc rw\n\
        2 1 0:45 / /mnt/c rw,noatime - 9p C:\\134 rw,dirsync,aname=drvfs;path=C:\\;uid=1000\n";
    disk.reach.exceptions = vec![Exception::Write("/mnt/c/work".into())];
    let rules = disk.under(mounts);
    for (path, access) in [
        ("/mnt/c/Users/ana/.ssh/id", Access::Closed),
        ("/mnt/c/Users/ana/AppData", Access::Closed),
        ("/mnt/c/work/app", Access::Write),
        ("/mnt/usb", Access::Write),
    ] {
        assert_eq!(rules.of(Path::new(path)), access, "{path}");
    }
}

#[test]
fn a_history_sent_to_dev_null_leaves_dev_null_to_every_program() {
    let disk = disk();
    for (link, to) in [
        (".bash_history", "/dev/null"),
        (".lesshst", "/dev/null"),
        (".ssh/known_hosts", "/dev/null"),
    ] {
        let _ = std::fs::remove_file(disk.home(link));
        symlink(to, disk.home(link)).unwrap();
    }
    let rules = disk.under("");
    assert_eq!(rules.of(Path::new("/dev/null")), Access::Write);
    assert_eq!(rules.of(Path::new("/dev/kmsg")), Access::Closed);
}

#[test]
fn the_sessions_of_a_home_on_a_drive_of_windows_are_closed() {
    let disk = disk();
    disk.plant(&["AppData/Local/browser/cookies"]);
    assert_eq!(disk.of("AppData/Local/browser/cookies"), Access::Closed);
}
