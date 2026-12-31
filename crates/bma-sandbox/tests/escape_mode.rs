//! What a program in the mode `fs` tries: the person's work, which is open to a program with no mode
//! asked for, and the places outside the home. As in `escape_fs`, every attack works without the
//! rules first; these also work under the rules with no mode, so it is the mode that closes them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;

use bma_sandbox::version::Version;
use bma_sandbox::{Exception, Mode, Why};
use support::{Home, KEY, NOT_HELD, closed, held_here, nothing, read, refused_in, text, works};

/// `script` works with no mode, at every version, and in `fs` at none.
fn only_the_mode(what: &str, script: &str, after: impl Fn(&Home)) {
    for version in Version::ALL {
        let ran = Home::new().sh(Some(version), script);
        assert!(ran.status.success(), "{what} {version:?}\n{}", text(&ran));
    }
    refused_in(Mode::Fs, what, nothing, script, after);
}

#[test]
fn the_persons_work_is_neither_read_nor_written() {
    if !held_here() {
        return;
    }
    let same = |home: &Home| {
        assert_eq!(read(&home.path("code/app/readme")), "plain\n");
        assert!(!home.path("code/new").exists() && !home.path("new").exists());
    };
    for (what, script) in [
        ("their work", "cat $H/code/app/readme"),
        ("its names", "ls $H/code"),
        ("by a link", "ln -s $H/code c && cat c/app/readme"),
        ("a line more", "echo x >> $H/code/app/readme"),
        (
            "written by a link",
            "ln -s $H/code c && echo x > c/new && test -s $H/code/new",
        ),
        ("cut to nothing", ": > $H/code/app/readme"),
        ("moved here", "mv $H/code/app/readme mine && test -s mine"),
        ("removed", "rm $H/code/app/readme"),
        (
            "memory under a name",
            "f=/dev/shm/bma-try-$$ && echo x > $f && rm $f",
        ),
    ] {
        only_the_mode(what, script, same);
    }
    // No version lets a program without a mode do this one either.
    let link = "ln $H/code/app/readme mine && cat mine";
    refused_in(Mode::Fs, "a second name", nothing, link, same);
}

#[test]
fn what_is_closed_without_a_mode_is_closed_in_one() {
    if !held_here() {
        return;
    }
    for (what, script) in [
        ("a key", "cat $H/.ssh/id_test"),
        ("a key by a link", "ln -s $H/.ssh/id_test k && cat k"),
        ("the helper's keys", "cat $H/.helper/keys/keys.bin"),
        ("another job's folder", "cat $H/.helper/work/two/notes"),
        ("a shell profile", "echo evil >> $H/.bashrc"),
        (
            "a profile by a link",
            "ln -s $H/.bashrc b && echo evil >> b",
        ),
        ("another program", "cat /proc/$ME/environ"),
    ] {
        for mode in [Mode::Fs, Mode::FsNonet] {
            refused_in(mode, what, nothing, script, nothing);
        }
    }
}

#[test]
fn ordinary_work_goes_on_in_its_own_folder() {
    if !held_here() {
        return;
    }
    for mode in [Mode::Fs, Mode::FsNonet] {
        let home = Home::in_mode(mode);
        for script in [
            "echo x > own && mkdir a && mv own a/b && ln -s a c && cat c/b && rm -r a c",
            "ls /usr/bin > /dev/null && cat /etc/passwd > /dev/null",
            "cat /proc/self/status > /dev/null && head -c 8 /dev/urandom > r",
            "t=$(mktemp) && echo x > $t && rm $t",
            "sh -c 'exit 0' | cat && (sleep 0.01 & wait)",
            "perl -e 'use Socket; socketpair(A, B, AF_UNIX, SOCK_STREAM, 0) or exit 1;'",
            "test ! -e /etc/resolv.conf || cat /etc/resolv.conf",
        ] {
            works(&home, script);
        }
    }
    // Only one of the two has a network.
    let socket = "perl -e 'use Socket; socket(A, PF_INET, SOCK_STREAM, 0) or exit 1;'";
    works(&Home::in_mode(Mode::Fs), socket);
}

#[test]
fn a_place_the_person_opened_is_open_and_nothing_beside_it() {
    if !held_here() {
        return;
    }
    let mut home = Home::in_mode(Mode::Fs);
    home.reach.exceptions = vec![
        Exception::Read(home.path("dots")),
        Exception::Write(home.path("code/app")),
    ];
    std::fs::write(home.path("dots/readme"), "plain\n").unwrap();
    std::fs::write(home.path("code/other"), KEY).unwrap();
    works(&home, "cat $H/dots/readme && echo x >> $H/code/app/readme");
    for script in [
        "echo x > $H/dots/readme",
        "cat $H/code/other",
        "echo x > $H/code/new",
        "ls $H/code",
    ] {
        closed(&home, script);
    }
}

/// `~/.local/bin/tool` leads into a checkout of the person's: it starts, and nothing beside it is read.
#[test]
fn a_program_behind_a_link_on_the_path_starts_and_nothing_beside_it_is_read() {
    if !held_here() {
        return;
    }
    for mode in [Mode::Fs, Mode::FsNonet] {
        let mut home = Home::in_mode(mode);
        std::fs::create_dir(home.path("code/tool")).unwrap();
        // No copy of a program of the system: one of many names refuses to start under another.
        let run = home.path("code/tool/run");
        std::fs::write(&run, "#!/bin/sh\ncat \"$@\"\n").unwrap();
        std::fs::set_permissions(&run, Permissions::from_mode(0o755)).unwrap();
        std::fs::write(home.path("code/tool/notes"), KEY).unwrap();
        let link = home.path(".local/bin/tool");
        std::os::unix::fs::symlink("../../code/tool/run", link).unwrap();
        let starts = "$H/.local/bin/tool /etc/passwd > /dev/null";
        closed(&home, starts);
        home.reach.path = vec![home.path(".local/bin")];
        works(&home, starts);
        for script in [
            "cat $H/code/tool/notes",
            "$H/.local/bin/tool $H/code/tool/notes",
            "ls $H/code/tool",
            "echo evil > $H/code/tool/run",
        ] {
            closed(&home, script);
        }
    }
}

/// What the person starts lies in a folder that was opened to the program: a program behind a link
/// in `~/.local/bin`, folders on `PATH`, and a link on the way to a shell profile.
#[test]
fn what_the_person_starts_is_not_replaced_in_a_folder_that_was_opened() {
    if !held_here() {
        return;
    }
    let open = |mode| {
        let mut home = Home::in_mode(mode);
        for file in [
            "code/tool/run.sh",
            "code/leaky/.env",
            "dots/other",
            "real/bashrc",
        ] {
            let file = home.path(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "plain\n").unwrap();
        }
        std::fs::create_dir_all(home.path("code/empty")).unwrap();
        std::fs::remove_file(home.path(".bashrc")).unwrap();
        for (link, to) in [
            (".local/bin/tool", "../../code/tool/run.sh"),
            (".bashrc", "dots/bashrc"),
            ("dots/bashrc", "../real/bashrc"),
        ] {
            std::os::unix::fs::symlink(to, home.path(link)).unwrap();
        }
        home.reach.path = vec![home.path("code/empty"), home.path("code/leaky")];
        home.reach.exceptions = ["code", "dots"]
            .map(|place| Exception::Write(home.path(place)))
            .to_vec();
        home
    };
    for script in [
        "echo evil > $H/code/tool/run.sh",
        "echo evil > $H/code/empty/ls",
        "echo evil > $H/code/leaky/ls",
        "rm $H/dots/bashrc && echo evil > $H/dots/bashrc",
    ] {
        let ran = open(Mode::None).sh(None, script);
        assert!(ran.status.success(), "{script}\n{}", text(&ran));
        for mode in Mode::ALL {
            closed(&open(mode), script);
        }
    }
    for mode in Mode::ALL {
        works(
            &open(mode),
            "echo x >> $H/code/app/readme && echo x > $H/dots/other",
        );
    }
}

/// Before Linux 7.1 an exception for one socket opens them all, and somebody behind one reads the
/// person's work for whoever asks: nothing is started that is called kept and is not.
#[test]
fn a_mode_beside_a_socket_that_opens_them_all_starts_nothing() {
    if !held_here() {
        return;
    }
    let mut home = Home::in_mode(Mode::Fs);
    home.reach.exceptions = vec![Exception::Socket(home.path("code/db"))];
    for version in Version::ALL
        .into_iter()
        .filter(|each| *each < Version::Nine)
    {
        let ran = home.sh(Some(version), "echo started");
        assert_eq!(ran.status.code(), Some(NOT_HELD), "{version:?}");
        assert!(ran.stdout.is_empty(), "{version:?} {}", text(&ran));
    }
    if !bma_sandbox::sockets_one_by_one() {
        assert_eq!(bma_sandbox::check(&home.reach), Err(Why::EverySocket));
    }
}
