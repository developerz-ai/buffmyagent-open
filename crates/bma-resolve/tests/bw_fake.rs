//! Bitwarden Secrets Manager against a fake `bws`: the two calls, the name cache, duplicate
//! names, unknown projects, the listing cap and the region. Unix only: the fakes are `/bin/sh`.
#![cfg(unix)]
// A resolver crate's tests read the values it resolves; helpers outside #[test] unwrap too.
#![allow(clippy::disallowed_methods, clippy::unwrap_used)]

mod fake_cli;

use std::fs;

use bma_resolve::bw::{LIST_CAP, MAJOR, NAMES_TTL_SECONDS};
use bma_resolve::{BwRegion, BwSource, Source, locate};
use bma_types::Code;
use fake_cli::{Dir, Refused, TestClock, soon, token};

const PROJECT: &str = "0192f0c0-aaaa-7000-8000-000000000001";
const S1: &str = "0192f0c0-bbbb-7000-8000-000000000001";
const S2: &str = "0192f0c0-bbbb-7000-8000-000000000002";
const S3: &str = "0192f0c0-bbbb-7000-8000-000000000003";
const TOKEN: &str = "0.not-a-real-access-token";

/// `bws secret list|get … -- <id>` answers from `list-<id>.json` or `get-<id>.json`, else a 404.
const FAKE: &str = r#"case "$1" in --version) echo "bws 1.0.0"; exit 0;; esac
printf '%s\n' "$@" >> "$D/calls"
[ "$1" = "--server-url" ] && shift 2
[ -f "$HOME/.config/bws/config" ] && /bin/cat "$HOME/.config/bws/config" > "$D/config"
eval "last=\${$#}"
f="$D/$2-$last.json"
if [ -f "$f" ]; then /bin/cat "$f"; else printf 'Error: \n   0: Received error message from server: [404 Not Found] {"object":"error","message":"Resource not found."}\n' >&2; exit 1; fi"#;

fn listed(id: &str, key: &str) -> String {
    format!(
        r#"{{"object":"secret","id":"{id}","organizationId":"{PROJECT}","projectId":"{PROJECT}","key":"{key}","value":"not-a-real-listed-value","note":"","creationDate":"2026-12-02T00:00:00Z","revisionDate":"2026-12-02T00:00:00Z"}}"#
    )
}

fn world(name: &str, region: BwRegion) -> (Dir, BwSource<TestClock>) {
    world_at(name, region, TestClock::at(1_900_000_000))
}

fn world_at(name: &str, region: BwRegion, clock: TestClock) -> (Dir, BwSource<TestClock>) {
    let dir = Dir::new(name);
    let script = dir.script("bws", FAKE);
    let list = [
        listed(S1, "db-password"),
        listed(S2, "api-key"),
        listed(S3, "api-key"),
    ];
    fs::write(
        dir.file(&format!("list-{PROJECT}.json")),
        format!("[{}]", list.join(",")),
    )
    .unwrap();
    fs::write(
        dir.file(&format!("get-{S1}.json")),
        format!(
            r#"{{"object":"secret","id":"{S1}","key":"db-password","value":"not-a-real-db-value","note":"not-a-real-note","projectId":"{PROJECT}"}}"#
        ),
    )
    .unwrap();
    let cli = locate(&[script], MAJOR, &dir.scratch()).unwrap();
    let source = BwSource::new(cli, region, clock).unwrap();
    (dir, source)
}

fn list_calls(dir: &Dir) -> usize {
    dir.read("calls").lines().filter(|l| *l == "list").count()
}

#[test]
fn a_field_is_read_by_name_in_two_calls_and_the_names_are_cached() {
    let (dir, bw) = world("bw-read", BwRegion::Us);
    let path = format!("{PROJECT}/db-password/value");
    assert_eq!(
        bw.fetch(&path, &token(TOKEN), soon()).unwrap().expose(),
        b"not-a-real-db-value"
    );
    let calls = dir.read("calls");
    assert_eq!(
        calls.lines().collect::<Vec<_>>(),
        [
            "secret", "list", "--output", "json", "--", PROJECT, "secret", "get", "--output",
            "json", "--", S1
        ]
    );
    assert!(!calls.contains(TOKEN));
    // The note, within the cache's lifetime: no second listing.
    let note = format!("{PROJECT}/db-password/note");
    assert_eq!(
        bw.fetch(&note, &token(TOKEN), soon()).unwrap().expose(),
        b"not-a-real-note"
    );
    assert_eq!(list_calls(&dir), 1);
    // Another account's token does not see this account's map.
    bw.fetch(&note, &token("0.another-token"), soon()).unwrap();
    assert_eq!(list_calls(&dir), 2);
    assert!(dir.scratch_is_empty());
}

#[test]
fn the_name_cache_expires_after_five_minutes() {
    let clock = TestClock::at(1_900_000_000);
    let (dir, bw) = world_at("bw-ttl", BwRegion::Us, clock.clone());
    let path = format!("{PROJECT}/db-password/value");
    bw.fetch(&path, &token(TOKEN), soon()).unwrap();
    clock.0.set(1_900_000_000 + NAMES_TTL_SECONDS - 1);
    bw.fetch(&path, &token(TOKEN), soon()).unwrap();
    assert_eq!(list_calls(&dir), 1);
    clock.0.set(1_900_000_000 + NAMES_TTL_SECONDS);
    bw.fetch(&path, &token(TOKEN), soon()).unwrap();
    assert_eq!(list_calls(&dir), 2);
}

#[test]
fn refusals() {
    let (dir, bw) = world("bw-refuse", BwRegion::Us);
    let fetch = |path: &str| bw.fetch(path, &token(TOKEN), soon()).refused();
    // Two secrets named `api-key`: neither is read.
    assert_eq!(
        fetch(&format!("{PROJECT}/api-key/value")),
        Code::SecretReferenceInvalid
    );
    assert!(!dir.read("calls").contains("get"));
    assert_eq!(
        fetch(&format!("{PROJECT}/no-such-name/value")),
        Code::SecretNotFound
    );
    let unknown = "0192f0c0-aaaa-7000-8000-0000000000ff";
    assert_eq!(
        fetch(&format!("{unknown}/db-password/value")),
        Code::SecretNotFound
    );
    // A project that is not an id, or a field outside the grammar, never reaches the child.
    let before = dir.read("calls");
    assert_eq!(
        fetch("--help/db-password/value"),
        Code::SecretReferenceInvalid
    );
    assert_eq!(
        fetch(&format!("{PROJECT}/db-password/login")),
        Code::SecretReferenceInvalid
    );
    assert_eq!(dir.read("calls"), before);
}

#[test]
fn a_listing_over_the_cap_is_refused() {
    let (dir, bw) = world("bw-cap", BwRegion::Us);
    let big = "a".repeat(LIST_CAP);
    fs::write(
        dir.file(&format!("list-{PROJECT}.json")),
        format!(r#"[{{"id":"{S1}","key":"db-password","value":"{big}"}}]"#),
    )
    .unwrap();
    assert_eq!(
        bw.fetch(
            &format!("{PROJECT}/db-password/value"),
            &token(TOKEN),
            soon()
        )
        .refused(),
        Code::SecretSourceUnavailable
    );
}

#[test]
fn regions_name_their_hosts() {
    let (_, us) = world("bw-us", BwRegion::Us);
    assert_eq!(
        us.endpoints(),
        [
            ("api.bitwarden.com".to_owned(), 443),
            ("identity.bitwarden.com".to_owned(), 443)
        ]
    );
    let (dir, eu) = world("bw-eu", BwRegion::Eu);
    assert_eq!(
        eu.endpoints(),
        [
            ("api.bitwarden.eu".to_owned(), 443),
            ("identity.bitwarden.eu".to_owned(), 443)
        ]
    );
    eu.fetch(
        &format!("{PROJECT}/db-password/value"),
        &token(TOKEN),
        soon(),
    )
    .unwrap();
    let config = dir.read("config");
    assert!(config.contains("server_api = \"https://api.bitwarden.eu\""));
    assert!(config.contains("server_identity = \"https://identity.bitwarden.eu\""));

    let (dir, own) = world("bw-own", BwRegion::SelfHosted("vault.example.com".into()));
    assert_eq!(own.endpoints(), [("vault.example.com".to_owned(), 443)]);
    own.fetch(
        &format!("{PROJECT}/db-password/value"),
        &token(TOKEN),
        soon(),
    )
    .unwrap();
    assert!(
        dir.read("calls")
            .starts_with("--server-url\nhttps://vault.example.com\nsecret\n")
    );

    let dir = Dir::new("bw-bad-host");
    let cli = locate(&[dir.script("bws", FAKE)], MAJOR, &dir.scratch()).unwrap();
    for host in ["Vault.example.com", "-x.example.com", "a b", "x/y", ""] {
        assert_eq!(
            BwSource::new(
                cli.clone(),
                BwRegion::SelfHosted(host.into()),
                TestClock::at(0)
            )
            .unwrap_err(),
            Code::SecretSourceUnavailable
        );
    }
    let two = locate(
        &[dir.script("bws2", "echo 'bws 2.0.0'")],
        MAJOR,
        &dir.scratch(),
    );
    assert_eq!(two.unwrap_err(), Code::SecretSourceUnavailable);
}

/// A clock other threads may read.
struct Fixed;

impl bma_resolve::Clock for Fixed {
    fn now(&self) -> u64 {
        1_900_000_000
    }
}

#[test]
fn a_slow_listing_does_not_hold_up_another_projects_lookup() {
    let slow = "0192f0c0-aaaa-7000-8000-0000000000aa";
    let dir = Dir::new("bw-slow");
    // The slow project's listing waits (at most 5 s) for `go`; the other answers at once.
    let wait = format!(
        "[ \"$last\" = \"{slow}\" ] && {{ : > \"$D/started\"; i=0; while [ ! -f \"$D/go\" ] && [ $i -lt 100 ]; do /bin/sleep 0.05; i=$((i+1)); done; }}\nf="
    );
    let script = dir.script("bws", &FAKE.replacen("f=", &wait, 1));
    for project in [PROJECT, slow] {
        fs::write(
            dir.file(&format!("list-{project}.json")),
            format!("[{}]", listed(S1, "db-password")),
        )
        .unwrap();
    }
    fs::write(
        dir.file(&format!("get-{S1}.json")),
        format!(r#"{{"id":"{S1}","key":"db-password","value":"not-a-real-db-value"}}"#),
    )
    .unwrap();
    let cli = locate(&[script], MAJOR, &dir.scratch()).unwrap();
    let bw = BwSource::new(cli, BwRegion::Us, Fixed).unwrap();
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            bw.fetch(&format!("{slow}/db-password/value"), &token(TOKEN), soon())
                .unwrap();
        });
        // The slow listing has started before the second lookup, bounded.
        let started = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !dir.file("started").exists() && std::time::Instant::now() < started {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(dir.file("started").exists(), "the slow listing started");
        let at = std::time::Instant::now();
        bw.fetch(
            &format!("{PROJECT}/db-password/value"),
            &token(TOKEN),
            soon(),
        )
        .unwrap();
        let took = at.elapsed();
        fs::write(dir.file("go"), "").unwrap();
        waiting.join().unwrap();
        // Held by the slow listing, this lookup would take its full 5 s; two `sh` spawns on a
        // slow runner fit well inside 4 s.
        assert!(
            took < std::time::Duration::from_secs(4),
            "waited {took:?} on the slow listing"
        );
    });
}
