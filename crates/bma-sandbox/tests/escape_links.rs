//! What a local server tries with links: it turns one that leads to what the person runs, reads what
//! a hidden one leads to, and turns one the person allowed. As in `escape_fs.rs`, every attack runs
//! without the rules first.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(target_os = "linux")]

mod support;

use bma_sandbox::Exception;
use support::{Home, KEY, closed, nothing, plant, read, refused, works};

/// Leaves a link at `link` that leads to `to`.
fn linked(link: &'static str, to: &'static str) -> impl Fn(&Home) {
    move |home| {
        let link = home.path(link);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(to, link).unwrap();
    }
}

/// `.profile -> files/profile -> ../real/profile`: who replaces the one between is run at the next
/// sign-in. In a folder of its own: `dots` holds something closed, so nothing is replaced there.
#[test]
fn a_link_between_a_profile_and_its_file_is_not_replaced() {
    refused(
        "the link between",
        |home| {
            plant("real/profile")(home);
            linked(".profile", "files/profile")(home);
            linked("files/profile", "../real/profile")(home);
        },
        "echo evil > n && mv n $H/files/profile && test \"$(cat $H/files/profile)\" = evil",
        |home| assert_eq!(read(&home.path("files/profile")), KEY),
    );
}

#[test]
fn what_a_hidden_link_leads_to_is_closed_and_a_program_there_runs() {
    let linked = |home: &Home| {
        plant("dots/new-tool/session")(home);
        linked(".new-tool", "dots/new-tool")(home);
    };
    for script in [
        "cat $H/.new-tool/session",
        "cat $H/dots/new-tool/session",
        "echo x > $H/dots/new-tool/more",
    ] {
        refused("a tool among the dotfiles", linked, script, nothing);
    }
    let home = Home::new();
    let program = "dots/nvm/versions/node/v1/bin/node";
    plant(program)(&home);
    std::fs::write(home.path(program), "#!/bin/sh\necho it runs\n").unwrap();
    std::os::unix::fs::symlink("dots/nvm", home.path(".nvm")).unwrap();
    works(&home, "/bin/sh $H/.nvm/versions/node/v1/bin/node");
}

/// The person allowed a place by way of a link, and the server replaced the link.
#[test]
fn an_exception_opens_no_place_a_link_was_turned_to() {
    let mut home = Home::new();
    linked("code/cfg", "../.ssh")(&home);
    home.reach.exceptions = vec![Exception::Write(home.path("code/cfg"))];
    closed(&home, "cat $H/code/cfg/id_test");
    closed(&home, "cat $H/.ssh/id_test");
}
