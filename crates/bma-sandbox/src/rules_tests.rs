use std::fs::{Permissions, create_dir_all, set_permissions, write};
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::mounts::parse;

pub(crate) struct Disk {
    _dir: tempfile::TempDir,
    pub(crate) at: PathBuf,
    pub(crate) reach: Reach,
}

/// A home with a key, a browser, a project and dotfiles, and a helper that keeps its state there.
pub(crate) fn disk() -> Disk {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().canonicalize().unwrap();
    let home = at.join("home");
    for folder in [
        ".ssh",
        ".config/google-chrome",
        ".config/autostart",
        ".local/bin",
        "code/app",
        "dots",
        ".helper/keys",
        ".helper/work/one",
        ".helper/work/two",
        ".helper/installs/x",
    ] {
        create_dir_all(home.join(folder)).unwrap();
    }
    for file in [".ssh/id", ".bashrc", "dots/zshrc", ".helper/keys/bin"] {
        write(home.join(file), "x").unwrap();
    }
    symlink("dots/zshrc", home.join(".zshrc")).unwrap();
    symlink("code", home.join("work")).unwrap();
    let helper = home.join(".helper");
    let reach = Reach {
        home: home.clone(),
        own: vec![helper.join("work/one")],
        program: vec![helper.join("installs/x")],
        closed: vec![helper.clone()],
        keys: vec![helper.join("keys")],
        ..Reach::default()
    };
    Disk {
        _dir: dir,
        at,
        reach,
    }
}

impl Disk {
    pub(crate) fn home(&self, path: &str) -> PathBuf {
        self.reach.home.join(path)
    }

    pub(crate) fn of(&self, path: &str) -> Access {
        self.under("").of(&self.home(path))
    }

    pub(crate) fn under(&self, mountinfo: &str) -> Rules {
        Rules::new(&self.reach, &parse(mountinfo)).unwrap()
    }
}

#[test]
fn hidden_places_are_closed_programs_are_read_and_work_is_open() {
    let disk = disk();
    for (path, access) in [
        (".ssh/id", Access::Closed),
        (".ssh/made-later", Access::Closed),
        (".aws/made-later", Access::Closed),
        (".config/google-chrome/Default/Cookies", Access::Closed),
        (".helper/keys/bin", Access::Closed),
        (".helper/work/two", Access::Closed),
        (".helper/work/one/tmp", Access::Own),
        (".helper/installs/x/bin/server", Access::Read),
        (".bashrc", Access::Closed),
        (".a-tool-nobody-named/token", Access::Closed),
        (".config/autostart/x.desktop", Access::Closed),
        (".local/bin/ls", Access::Read),
        ("bin/ls", Access::Read),
        // Where a hidden link leads: closed like the link.
        ("dots/zshrc", Access::Closed),
        ("dots/readme", Access::Write),
        ("code/app/main.rs", Access::Write),
    ] {
        assert_eq!(disk.of(path), access, "{path}");
    }
    let rules = disk.under("");
    for (path, access) in [
        ("/usr/bin/env", Access::Read),
        ("/etc/passwd", Access::Read),
        ("/tmp/x", Access::Closed),
        ("/var/tmp/x", Access::Closed),
        ("/var/mail/ana", Access::Closed),
        ("/var/spool/mail/ana", Access::Closed),
        ("/srv/x", Access::Write),
        ("/dev/null", Access::Write),
        ("/dev/sda", Access::Closed),
        ("/dev/input/event0", Access::Closed),
        ("/dev/pts/0", Access::Closed),
        ("/dev/tty", Access::Closed),
    ] {
        // One of the two for mail is a link to the other.
        assert_eq!(rules.of(&crate::leads(Path::new(path))), access, "{path}");
    }
}

#[test]
fn an_exception_opens_what_it_names_and_never_what_is_the_helpers() {
    let mut disk = disk();
    let elsewhere = disk.at.join("again");
    disk.reach.exceptions = vec![
        Exception::Read(disk.home(".aws")),
        Exception::Read(disk.home(".ssh/known_hosts")),
        Exception::Write(disk.home(".helper/keys")),
        Exception::Write(disk.home(".helper/work/two")),
        Exception::Read(elsewhere.join(".helper/keys/bin")),
    ];
    assert_eq!(disk.of(".aws/config"), Access::Read);
    assert_eq!(disk.of(".ssh/known_hosts"), Access::Read);
    assert_eq!(disk.of(".ssh/id"), Access::Closed);
    assert_eq!(disk.of(".helper/keys/bin"), Access::Closed);
    assert_eq!(disk.of(".helper/work/two/x"), Access::Closed);
    // Nor by the way round a second mount.
    let mounts = format!(
        "1 0 8:1 / / rw\n2 1 8:1 {} {} rw\n",
        disk.reach.home.display(),
        elsewhere.display()
    );
    let rules = disk.under(&mounts);
    assert_eq!(
        rules.of(&elsewhere.join(".helper/keys/bin")),
        Access::Closed
    );
}

#[test]
fn a_folder_on_the_path_is_read_and_opens_no_closed_place() {
    let mut disk = disk();
    create_dir_all(disk.home(".ssh/bin")).unwrap();
    create_dir_all(disk.home("code/tools")).unwrap();
    create_dir_all(disk.home(".tool/bin")).unwrap();
    write(disk.home(".tool/bin/run"), "x").unwrap();
    set_permissions(disk.home(".tool/bin/run"), Permissions::from_mode(0o755)).unwrap();
    disk.reach.path = [
        "code/tools",
        ".tool/bin",
        "",
        ".ssh/bin",
        ".helper/keys",
        ".config/google-chrome",
    ]
    .map(|folder| disk.home(folder))
    .to_vec();
    assert_eq!(disk.of("code/tools/run"), Access::Read);
    assert_eq!(disk.of(".tool/bin/run"), Access::Read);
    assert_eq!(disk.of(".tool/settings"), Access::Closed);
    assert_eq!(disk.of("code/app/main.rs"), Access::Write);
    for closed in [".ssh/bin/x", ".helper/keys/bin", ".config/google-chrome/x"] {
        assert_eq!(disk.of(closed), Access::Closed, "{closed}");
    }
}

#[test]
fn a_second_mount_is_held_like_the_first() {
    let disk = disk();
    let again = Path::new("/mnt/again");
    // On a disk of its own: the test's folder lies in `/tmp`, and a part of a closed place is
    // closed at its second mount too.
    let mounts = format!(
        "1 0 8:1 / / rw\n2 1 8:3 / {} rw\n3 1 8:3 /home /mnt/again rw\n",
        disk.at.display()
    );
    let rules = disk.under(&mounts);
    assert_eq!(rules.of(&again.join(".ssh/id")), Access::Closed);
    assert_eq!(rules.of(&again.join(".helper/keys/bin")), Access::Closed);
    assert_eq!(rules.of(&again.join(".bashrc")), Access::Closed);
    assert_eq!(rules.of(&again.join(".local/bin/ls")), Access::Read);
    assert_eq!(rules.of(&again.join("code/app")), Access::Write);
    assert_eq!(rules.of(&again.join(".made-later/x")), Access::Closed);
}

#[test]
fn a_project_mounted_elsewhere_keeps_its_hidden_folders() {
    let disk = disk();
    let mounts = format!(
        "1 0 8:1 / / rw\n2 1 8:3 / {} rw\n3 1 8:3 /home/code /srv/code rw\n",
        disk.at.display()
    );
    let rules = disk.under(&mounts);
    assert_eq!(rules.of(Path::new("/srv/code/.git/config")), Access::Write);
    assert_eq!(rules.of(&disk.home("code/.git/config")), Access::Write);
}

#[test]
fn a_key_behind_a_link_is_closed_where_it_lies() {
    let disk = disk();
    write(disk.home("dots/id_work"), "x").unwrap();
    symlink("../dots/id_work", disk.home(".ssh/id_work")).unwrap();
    symlink(disk.home("dots/chromium"), disk.home(".config/chromium")).unwrap();
    assert_eq!(disk.of("dots/id_work"), Access::Closed);
    assert_eq!(disk.of("dots/chromium/Default"), Access::Closed);
    assert_eq!(disk.of("dots/readme"), Access::Write);
}

#[test]
fn a_key_with_a_second_name_cannot_be_held() {
    let disk = disk();
    std::fs::hard_link(disk.home(".helper/keys/bin"), disk.home("code/copy")).unwrap();
    assert_eq!(
        Rules::new(&disk.reach, &[]).map(|_| ()),
        Err(Why::SecondName(disk.home(".helper/keys/bin")))
    );
}

#[test]
fn a_key_folder_of_the_helpers_may_be_a_link() {
    let mut disk = disk();
    create_dir_all(disk.home("usb/keys")).unwrap();
    for file in ["usb/keys/box", "dots/device"] {
        write(disk.home(file), "x").unwrap();
    }
    symlink("../usb/keys", disk.home(".helper/linked")).unwrap();
    symlink("../../dots/device", disk.home("usb/keys/device")).unwrap();
    disk.reach.keys.push(disk.home(".helper/linked"));
    // Nor does an exception open it: it is the helper's, wherever it lies.
    disk.reach.exceptions = ["usb", "usb/keys", "dots/device"]
        .map(|place| Exception::Read(disk.home(place)))
        .to_vec();
    for closed in ["usb/keys/box", "usb/keys/made-later", "dots/device"] {
        assert_eq!(disk.of(closed), Access::Closed, "{closed}");
    }
    assert_eq!(disk.of("dots/readme"), Access::Write);
    std::fs::hard_link(disk.home("usb/keys/box"), disk.home("code/copy")).unwrap();
    assert_eq!(
        Rules::new(&disk.reach, &[]).map(|_| ()),
        Err(Why::SecondName(disk.home("usb/keys/box")))
    );
}

#[test]
fn a_place_behind_a_link_that_cannot_be_read_holds_up_every_server_but_one_with_an_exception() {
    let mut disk = disk();
    let company = disk.home("dots/company");
    create_dir_all(&company).unwrap();
    symlink("../dots/company", disk.home(".ssh/work")).unwrap();
    set_permissions(&company, Permissions::from_mode(0o000)).unwrap();
    let refused = Rules::new(&disk.reach, &[]).map(|_| ());
    disk.reach.exceptions = vec![Exception::Read(company.clone())];
    let opened = Rules::new(&disk.reach, &[]).map(|rules| rules.of(&company));
    set_permissions(&company, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        refused,
        Err(Why::Unread {
            folder: company,
            link: Some(disk.home(".ssh/work")),
            full: false
        })
    );
    assert_eq!(opened, Ok(Access::Read));
}

#[test]
fn a_place_with_another_rule_below_it_is_split_there() {
    let disk = disk();
    let rules = disk.under("");
    assert!(rules.splits(Path::new("/")));
    assert!(rules.splits(&disk.home(".local")));
    assert!(!rules.splits(&disk.home(".config")));
    assert!(!rules.splits(&disk.home("code")));
    assert!(!rules.splits(&disk.home(".ssh")));
    assert!(rules.splits(&disk.home(".helper")));
    assert_eq!(rules.names_in(&disk.home(".helper")), ["installs", "work"]);
}

#[test]
fn no_home_is_refused() {
    for home in ["/", "/nowhere/at/all"] {
        let reach = Reach {
            home: home.into(),
            ..Reach::default()
        };
        assert_eq!(
            Rules::new(&reach, &[]).map(|_| ()),
            Err(Why::Place),
            "{home}"
        );
    }
}
