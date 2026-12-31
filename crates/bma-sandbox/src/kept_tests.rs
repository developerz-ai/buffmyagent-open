use std::collections::BTreeSet;
use std::fs::{Permissions, create_dir_all, set_permissions, write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use crate::rules::tests::{Disk, disk};
use crate::rules::{Access, Rules};
use crate::{Exception, Mode};

/// A home with everything in it that a rule looks at: links in a row, programs behind links, and
/// folders on `PATH` with a program, with none, with a token, and hidden ones.
fn full() -> Disk {
    let mut disk = disk();
    for file in [
        "code/tool/run",
        "code/tool/readme",
        "code/bin/run",
        "code/bin/data/notes",
        "code/leaky/run",
        "code/leaky/.env",
        ".tool/bin/run",
        ".tool/settings",
        "real/bashrc",
    ] {
        let file = disk.home(file);
        create_dir_all(file.parent().unwrap()).unwrap();
        write(&file, "x").unwrap();
        if file.ends_with("run") {
            set_permissions(&file, Permissions::from_mode(0o755)).unwrap();
        }
    }
    create_dir_all(disk.home("code/empty")).unwrap();
    std::fs::remove_file(disk.home(".bashrc")).unwrap();
    for (link, to) in [
        (".local/bin/tool", "../../code/tool/run"),
        (".bashrc", "dots/bashrc"),
        ("dots/bashrc", "../real/bashrc"),
        (".config/app", "../dots/app"),
    ] {
        symlink(to, disk.home(link)).unwrap();
    }
    disk.reach.path = ["code/bin", "code/empty", "code/leaky", ".tool/bin"]
        .map(|folder| disk.home(folder))
        .to_vec();
    disk
}

/// Every file and folder of `disk`.
fn there(disk: &Disk) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut open = vec![disk.at.clone()];
    while let Some(folder) = open.pop() {
        for entry in std::fs::read_dir(&folder).unwrap().flatten() {
            if entry.file_type().unwrap().is_dir() {
                open.push(entry.path());
            }
            found.push(entry.path());
        }
    }
    found
}

/// Every place with a rule in one of the two, what is `there`, and what may be made there later.
fn places(there: &[PathBuf], both: [&Rules; 2]) -> BTreeSet<PathBuf> {
    let ruled = both.into_iter().flat_map(|rules| rules.places.keys());
    ruled
        .chain(there)
        .flat_map(|path| ["", "made-later", ".made-later"].map(|below| path.join(below)))
        .collect()
}

#[test]
fn a_mode_allows_nowhere_what_no_mode_refuses() {
    let mut disk = full();
    let named = [
        "",
        "code",
        "code/tool",
        "code/tool/run",
        "code/empty",
        "code/leaky",
        "code/bin",
        "code/bin/data",
        "dots",
        "dots/bashrc",
        "real",
        ".config",
        ".local/bin",
        ".tool",
        ".ssh",
        ".helper",
    ]
    .map(|place| disk.home(place));
    let outside = ["/", "/usr", "/srv", "/mnt", "/dev/shm", "/proc", "/opt"].map(PathBuf::from);
    let mut tries: Vec<Vec<Exception>> = vec![Vec::new()];
    for place in named.iter().chain(&outside) {
        tries.push(vec![Exception::Write(place.clone())]);
        tries.push(vec![Exception::Read(place.clone())]);
        // One place to write, and one in it or above it to read.
        for other in ["code", "code/tool/run", "dots"] {
            tries.push(vec![
                Exception::Write(place.clone()),
                Exception::Read(disk.home(other)),
            ]);
        }
    }
    let home = disk.reach.home.display().to_string();
    let twice =
        format!("1 0 8:1 / / rw\n2 1 8:1 {home} /srv/again rw\n3 1 8:1 {home}/code /opt/code rw\n");
    let there = there(&disk);
    let mut compared = 0;
    for mounts in ["", &twice] {
        for exceptions in &tries {
            disk.reach.exceptions.clone_from(exceptions);
            disk.reach.mode = Mode::None;
            let open = disk.under(mounts);
            for mode in [Mode::Fs, Mode::FsNonet] {
                disk.reach.mode = mode;
                let kept = disk.under(mounts);
                for place in places(&there, [&open, &kept]) {
                    let (is, may) = (kept.of(&place), open.of(&place));
                    let at = place.display();
                    assert!(
                        is <= may,
                        "{mode:?} {exceptions:?}\n{at}: {is:?}, and {may:?} without"
                    );
                    compared += 1;
                }
            }
        }
    }
    assert!(compared > 10_000, "{compared}");
}

#[test]
fn what_the_person_starts_is_not_written_where_a_folder_above_it_was_opened() {
    let mut disk = full();
    disk.reach.mode = Mode::Fs;
    disk.reach.exceptions = ["code", "dots"]
        .map(|place| Exception::Write(disk.home(place)))
        .to_vec();
    for (place, access) in [
        ("code/tool/run", Access::Read),
        ("code/bin/new", Access::Read),
        ("code/empty/new", Access::Read),
        ("code/leaky/new", Access::Read),
        ("dots/bashrc", Access::Read),
        ("code/app/main.rs", Access::Write),
        ("code/tool/readme", Access::Write),
        ("dots/readme", Access::Write),
        ("real/bashrc", Access::Closed),
    ] {
        assert_eq!(disk.of(place), access, "{place}");
    }
    // Named itself, it is what the person wants.
    disk.reach
        .exceptions
        .push(Exception::Write(disk.home("code/tool/run")));
    assert_eq!(disk.of("code/tool/run"), Access::Write);
    assert_eq!(disk.under("").of(Path::new("/usr/bin/env")), Access::Read);
}

/// Without a mode it is read whole, like all the person's work. In one only for what is in it to
/// start, unless the person opened it.
#[test]
fn of_a_folder_on_the_path_a_mode_leaves_the_programs_and_no_folder_in_it() {
    let mut disk = full();
    let notes = "code/bin/data/notes";
    assert_eq!(disk.of(notes), Access::Read);
    disk.reach.mode = Mode::Fs;
    assert_eq!(disk.of("code/bin/run"), Access::Read);
    assert_eq!(disk.of(notes), Access::Closed);
    for opened in ["code", "code/bin", "code/bin/data"] {
        disk.reach.exceptions = vec![Exception::Read(disk.home(opened))];
        assert_eq!(disk.of(notes), Access::Read, "{opened}");
    }
    // A folder known for its programs is read whole: a runtime keeps its libraries there.
    let lib = disk.home(".nvm/versions/node/v1/bin/lib");
    create_dir_all(&lib).unwrap();
    std::fs::copy(disk.home("code/bin/run"), lib.with_file_name("node")).unwrap();
    disk.reach.path = vec![disk.home(".nvm/versions/node/v1/bin")];
    assert_eq!(disk.under("").of(&lib), Access::Read);
}
