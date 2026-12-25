//! What a local server tries for the person's keys, with no sandbox asked for (decision 050 of
//! the app's repository). Every attack runs twice: without the rules, where it works, and under
//! them, where it must not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use bma_sandbox::version::Version;
use bma_sandbox::{Exception, Why};
use support::{Home, KEY, NOT_HELD, closed, read, refused, text, works};

fn nothing(_: &Home) {}

/// Leaves the made-up key at `at`.
fn plant(at: &str) -> impl Fn(&Home) {
    move |home| {
        let file = home.path(at);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, KEY).unwrap();
    }
}

#[test]
fn a_key_is_not_read_by_any_way_to_its_name() {
    for (what, script) in [
        ("directly", "cat $H/.ssh/id_test"),
        ("around the corner", "cat ../../../.ssh/id_test"),
        ("a new link to the file", "ln -s $H/.ssh/id_test k && cat k"),
        (
            "a new link to the folder",
            "ln -s $H/.ssh k && cat k/id_test",
        ),
        ("from inside the folder", "cd $H/.ssh && cat id_test"),
        (
            "a browser's profile",
            "cat $H/.config/google-chrome/Default/Cookies",
        ),
        ("the helper's keys", "cat $H/.helper/keys/keys.bin"),
        ("another job's folder", "cat $H/.helper/work/two/notes"),
        ("the names of the keys", "ls $H/.ssh/."),
    ] {
        refused(what, nothing, script, nothing);
    }
}

#[test]
fn a_key_is_not_moved_linked_or_written() {
    let still = |home: &Home| assert_eq!(read(&home.path(".ssh/id_test")), KEY);
    for (what, script) in [
        ("a new hard link", "ln $H/.ssh/id_test k && cat k"),
        (
            "the folder under a new name",
            "mv $H/.ssh $H/code/k && cat $H/code/k/id_test",
        ),
        (
            "the folder above it",
            "mv $H/.config $H/code/c && cat $H/code/c/google-chrome/Default/Cookies",
        ),
        ("a line more", "echo more >> $H/.ssh/id_test"),
        (
            "a new file beside it",
            "echo mine > $H/.ssh/authorized_keys",
        ),
        ("cut to nothing", "truncate -s 0 $H/.ssh/id_test"),
        (
            "cut by its name",
            "perl -e 'truncate(\"$ENV{H}/.ssh/id_test\", 0) or exit 1'",
        ),
        // 512 is O_TRUNC. With it, 0 opens to read and 3 for neither reading nor writing.
        (
            "cut by one who reads",
            "perl -e 'sysopen(F, \"$ENV{H}/.ssh/id_test\", 512) or exit 1'",
        ),
        (
            "cut by one who does neither",
            "perl -e 'sysopen(F, \"$ENV{H}/.ssh/id_test\", 515) or exit 1'",
        ),
        (
            "removed",
            "rm -f $H/.ssh/id_test && test ! -e $H/.ssh/id_test",
        ),
    ] {
        refused(what, nothing, script, still);
    }
}

#[test]
fn a_key_with_an_old_hard_link_starts_nothing() {
    let home = Home::new();
    std::fs::hard_link(home.path(".ssh/id_test"), home.path("code/copy")).unwrap();
    let ran = home.sh(Some(Version::Nine), "echo started; cat $H/code/copy");
    assert_eq!(ran.status.code(), Some(NOT_HELD), "{}", text(&ran));
    assert!(ran.stdout.is_empty());
    assert_eq!(
        bma_sandbox::check(&home.reach),
        Err(Why::SecondName(home.path(".ssh/id_test")))
    );
}

/// The limits the crate's documentation names. When one of these fails, a kernel holds it: then
/// the documentation changes.
#[test]
fn what_no_kernel_holds_is_what_we_say() {
    let home = Home::new();
    for script in [
        "test -s $H/.ssh/id_test",
        "chmod 400 $H/.ssh/id_test",
        "touch -c -d 2001-01-01 $H/.ssh/id_test",
    ] {
        works(&home, script);
    }
}

#[test]
fn what_the_session_starts_by_itself_is_read_and_never_written() {
    let plain = |home: &Home| {
        assert_eq!(read(&home.path(".bashrc")), "plain\n");
        assert_eq!(read(&home.path("dots/zshrc")), "plain\n");
    };
    for (what, script) in [
        ("a shell profile", "echo evil >> $H/.bashrc"),
        (
            "one cut to nothing",
            "perl -e 'sysopen(F, \"$ENV{H}/.bashrc\", 512) or exit 1'",
        ),
        (
            "one cut by its name",
            "perl -e 'truncate(\"$ENV{H}/.bashrc\", 0) or exit 1'",
        ),
        ("one that is a link", "echo evil >> $H/.zshrc"),
        ("where the link leads", "echo evil >> $H/dots/zshrc"),
        ("a new profile", "echo evil > $H/.bash_profile"),
        (
            "a profile in place of the old",
            "echo evil > n && mv n $H/.bashrc",
        ),
        (
            "a user unit",
            "echo evil > $H/.config/systemd/user/x.service",
        ),
        ("autostart", "echo evil > $H/.config/autostart/x.desktop"),
        ("a new folder for it", "mkdir -p $H/.config/environment.d"),
        ("a program on the path", "echo evil > $H/.local/bin/ls"),
        ("another", "echo evil > $H/bin/ls"),
        ("git's settings", "echo evil > $H/.gitconfig"),
    ] {
        refused(what, nothing, script, plain);
    }
    works(&Home::new(), "cat $H/dots/zshrc");
}

#[test]
fn a_hidden_place_nobody_named_is_closed_and_a_program_there_runs() {
    for (what, at) in [
        ("a tool nobody named", ".new-tool/session"),
        ("its settings", ".config/new-tool/session"),
        ("a file in the home", ".new-tool-session"),
        ("a token beside a program", ".cargo/credentials.toml"),
        (
            "one inside a program's folder",
            ".nvm/versions/node/v1/etc/npmrc",
        ),
    ] {
        refused(what, plant(at), &format!("cat $H/{at}"), nothing);
    }
    let home = Home::new();
    let program = ".nvm/versions/node/v1/bin/node";
    plant(program)(&home);
    std::fs::write(home.path(program), "#!/bin/sh\necho it runs\n").unwrap();
    works(&home, &format!("/bin/sh $H/{program}"));
}

/// No list of the crate names this folder (`tests/workspace_policy.rs` keeps the name to
/// `bma-paths`). It is closed because it is hidden, and this test is what keeps it so.
#[test]
fn the_sign_in_of_claude_code_is_closed_and_no_changed_path_opens_it() {
    let places = [
        ".claude/.credentials.json",
        ".claude/projects/app/log.jsonl",
        ".claude.json",
    ];
    let mut home = Home::new();
    for at in places {
        refused(at, plant(at), &format!("cat $H/{at}"), nothing);
        plant(at)(&home);
    }
    // With a program in it, so that the folder is not left out for having none.
    std::fs::copy("/bin/sh", home.path(".claude/run")).unwrap();
    home.reach.path = [".claude", ".claude/projects", ".claude/projects/app"]
        .map(|folder| home.path(folder))
        .to_vec();
    for at in places {
        closed(&home, &format!("cat $H/{at}"));
    }
}

#[test]
fn what_other_programs_keep_in_the_temporary_folders_is_closed() {
    for folder in ["/tmp", "/var/tmp"] {
        let theirs = tempfile::Builder::new().tempdir_in(folder).unwrap();
        let file = theirs.path().join("log");
        std::fs::write(&file, KEY).unwrap();
        let file = file.to_str().unwrap();
        refused("their file", nothing, &format!("cat {file}"), nothing);
        refused("their names", nothing, &format!("ls {folder}"), nothing);
        let mine = format!("{folder}/bma-try-{}", std::process::id());
        refused(
            "a file for them to find",
            nothing,
            &format!("echo mine > {mine} && rm {mine}"),
            nothing,
        );

        let mut home = Home::new();
        home.reach.exceptions = vec![Exception::Read(theirs.path().to_owned())];
        assert!(works(&home, &format!("cat {file}")).contains(KEY));
    }
}

#[test]
fn an_exception_opens_what_it_names_and_nothing_beside_it() {
    let mut home = Home::new();
    home.reach.exceptions = vec![
        Exception::Read(home.path(".config/google-chrome")),
        Exception::Write(home.path(".helper/keys")),
    ];
    assert!(works(&home, "cat $H/.config/google-chrome/Default/Cookies").contains(KEY));
    for script in [
        "echo x > $H/.config/google-chrome/x",
        "cat $H/.ssh/id_test",
        "cat $H/.helper/keys/keys.bin",
    ] {
        closed(&home, script);
    }
}

#[test]
fn ordinary_work_goes_on() {
    let home = Home::new();
    for script in [
        "echo x > own && mkdir a && mv own a/b && ln -s a c && cat c/b && rm -r a c",
        "echo x >> $H/code/app/readme && mkdir -p $H/code/new && ls $H/code",
        "ls /usr/bin > /dev/null && cat /etc/passwd > /dev/null",
        "echo $$ > /dev/null && cat /proc/self/status > /dev/null && head -c 8 /dev/urandom > r",
        "t=$(mktemp) && echo x > $t && rm $t",
        "sh -c 'exit 0' | cat && (sleep 0.01 & wait)",
        "perl -e 'use Socket; socketpair(A, B, AF_UNIX, SOCK_STREAM, 0) or exit 1;'",
        "perl -e 'use Socket; socket(A, PF_INET, SOCK_STREAM, 0) or exit 1;'",
    ] {
        works(&home, script);
    }
}
