//! Whatever a definition says, the flags of `docker run` are the helper's own closed list. A flag
//! that would give the container this machine's folders, devices, sockets or processes goes to the
//! program inside it when it stands among the arguments, and is refused in every other place.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// As `runners.rs`: servers are counted and cleaned up through `/proc`.
#![cfg(target_os = "linux")]

mod support;

use bma_mcphost::env::allowed_name;
use bma_mcphost::pin::{Pin, Runner};
use serde_json::json;
use support::*;

/// Each in the short and the long form, apart and joined.
const FLAGS: &[&[&str]] = &[
    &["-v", "/:/host"],
    &["-v/:/host"],
    &["-v=/:/host"],
    &["--volume", "/:/host"],
    &["--volume=/:/host"],
    &["-v", "/run/docker.sock:/run/docker.sock"],
    &["--volume=/run/docker.sock:/run/docker.sock"],
    &["--mount", "type=bind,source=/,target=/host"],
    &["--mount=type=bind,source=/,target=/host"],
    &["--volumes-from", "other"],
    &["--volumes-from=other"],
    &["--privileged"],
    &["--privileged=true"],
    &["--pid", "host"],
    &["--pid=host"],
    &["--network", "host"],
    &["--network=host"],
    &["--net", "host"],
    &["--net=host"],
    &["--device", "/dev/kmsg"],
    &["--device=/dev/kmsg"],
    &["--ipc=host"],
    &["--cap-add=ALL"],
    &["--security-opt=seccomp=unconfined"],
    &["--env-file=/etc/environment"],
    &["-H", "unix:///run/docker.sock"],
    &["--host=unix:///run/docker.sock"],
    &["--"],
];

#[tokio::test(flavor = "multi_thread")]
async fn a_flag_among_the_arguments_goes_to_the_program_in_the_container() {
    let mut world = World::new();
    let log = world.dir.path().join("docker.log");
    let digest = "ab".repeat(32);
    let docker = support::fake::DOCKER
        // One line per word: where one ends is what this is about.
        .replace("\"$*\" >>", "\"$@\" >>")
        .replace("@LOG@", log.to_str().unwrap())
        .replace("@SERVER@", world.server.to_str().unwrap())
        .replace("@DIGEST@", &digest);
    support::fake::script(&world.fakebin.join("docker"), &docker);
    let image = format!("example/server@sha256:{digest}");
    let mut args = vec!["normal"];
    args.extend(FLAGS.iter().copied().flatten());
    let server = json!({
        "runner": "docker", "package": image, "version": "1.0", "args": args,
        "env": [{ "name": "MODE", "value": "--privileged" }],
    });
    world.warm(&server).await;
    let calls = std::fs::read_to_string(&log).unwrap();
    let words: Vec<&str> = calls.lines().skip_while(|word| *word != "run").collect();
    let name = words[5];
    assert!(name.starts_with("bma-mcp-"), "{name}");
    let ours = [
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--name",
        name,
        "-e",
        "MODE",
        &image,
    ];
    let (before, after) = words.split_at(ours.len());
    assert_eq!(before, ours);
    assert_eq!(&after[..args.len()], args);
}

#[test]
fn a_flag_is_no_image_no_digest_and_no_variable() {
    let digest = format!("sha256:{}", "ab".repeat(32));
    let image_of = |package: &str| Pin::parse(Runner::Docker, package, "1", &digest, &[], false);
    assert!(image_of("example/server").is_ok());
    for words in FLAGS {
        let flag = words.join(" ");
        for package in [
            flag.clone(),
            words[0].to_owned(),
            format!("{flag} example/server"),
            format!("example/server {flag}"),
            format!("{flag} example/server@{digest}"),
            format!("example/server@{digest} {flag}"),
        ] {
            assert!(image_of(&package).is_err(), "{package}");
        }
        let integrity = format!("{digest} {flag}");
        let pinned = Pin::parse(
            Runner::Docker,
            "example/server",
            "1",
            &integrity,
            &[],
            false,
        );
        assert!(pinned.is_err(), "{integrity}");
        for name in [flag.as_str(), words[0], &format!("MODE {flag}")] {
            assert!(!allowed_name(name), "{name}");
        }
    }
}
