//! Rules over the whole workspace that no single crate can check for itself.
//!
//! - No crate in the dependency graph is `reqwest`, `openssl`, `native-tls` or a reader of the
//!   system certificate store: one HTTP client (the broker's) and one TLS stack (rustls with
//!   bundled roots). `Cargo.lock` is the graph, with every optional and platform-specific
//!   dependency in it.
//! - Every crate of the graph that is not in this repository comes from crates.io with its
//!   checksum, and no manifest replaces one (`[patch]`, `[replace]`). A release is built with
//!   `--locked`, so no crate of it, the list of trusted authorities among them, is another one.
//! - `bin/check` runs `cargo deny` over the whole workspace: from the root package alone it reads a
//!   graph with no dependency and passes whatever the lockfile holds. The toolchain is a stable
//!   release, which the one ignored advisory in `deny.toml` rests on.
//! - No HTTP client but the broker's: none of the client crates above is in the graph, and no
//!   manifest but `bma-broker`'s turns on a `hyper` or `hyper-util` client feature.
//! - A secret's bytes and the URL parser stay where they belong: `#[allow(clippy::disallowed_methods)]`
//!   appears in library code only in the files `clippy.toml` names, and `clippy.toml` still names
//!   the methods.
//! - No file under `crates/` is longer than 300 lines.
//! - `README.md` has one row per crate: it is what a reader who came to check the code sees first.
//! - Every action a workflow uses is pinned by a full commit id. A tag or a branch can be moved to
//!   new code after it was reviewed.
//! - The release image builds the sidecar alone (`-p bma-sidecar`) with no cargo feature, the
//!   sidecar has no default feature, and the fake key service is a module `bma-keysvc` compiles
//!   only with its `fake` feature, which only the sidecar's `fake-keys` turns on: the fake is
//!   never in the binary that ships. `bin/sidecar-smoke` looks for the fake's own sentence in that
//!   binary, so the sentence stands in the source under that feature and nowhere else.
//! - No crate but `bma-paths` both names a `.claude` path and calls a file-creating API
//!   (105/13): the helper writes only `.claude/skills/` and `.claude/agents/`, through that one
//!   crate. A text check: it finds a `.claude` literal, `claude` in any string literal (a path
//!   built by `concat!` or `format!`) and the listed APIs, not a path assembled from bytes or
//!   read from input. Review covers the rest.
//! - No library code under `crates/` names `std::env` (but `std::env::consts`), however it is
//!   imported: the binaries under `bins/` read the environment and the arguments and pass
//!   values in. Test items (`#[cfg(test)]`, anywhere in a file) are exempt; the test
//!   trampolines are listed.
//!
//! The text rules read source through `tests/support/lex.rs`: literals apart from code (a `'"'`
//! never flips them), comments dropped.
//!
//! Each rule is a function, tested on a planted case before it is run on the workspace: a rule
//! that stopped matching would otherwise pass everything.

#[path = "support/lex.rs"]
mod lex;

use std::fs;
use std::path::{Path, PathBuf};

const BANNED: &[&str] = &[
    "reqwest",
    "openssl",
    "openssl-sys",
    "native-tls",
    "rustls-platform-verifier",
    "rustls-native-certs",
    "hyper-tls",
    "hyper-rustls",
    "ureq",
    "isahc",
    "surf",
    "attohttpc",
    "curl",
    "curl-sys",
    "awc",
    "minreq",
];
const MAX_LINES: usize = 300;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The package names in a `Cargo.lock`.
fn locked_packages(lock: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut in_package = false;
    for line in lock.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[[package]]";
        } else if in_package && let Some(rest) = line.strip_prefix("name = \"") {
            names.push(rest.trim_end_matches('"'));
        }
    }
    names
}

/// The banned crates a `Cargo.lock` holds.
fn banned_in(lock: &str) -> Vec<&str> {
    locked_packages(lock)
        .into_iter()
        .filter(|name| BANNED.contains(name))
        .collect()
}

/// The packages of a `Cargo.lock` that are neither `ours` nor taken from crates.io with a checksum.
fn from_elsewhere<'a>(lock: &'a str, ours: &[String]) -> Vec<&'a str> {
    let locked = |package: &str| {
        package.contains("\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
            && package.contains("\nchecksum = \"")
    };
    lock.split("[[package]]")
        .skip(1)
        .filter(|package| !locked(package))
        .flat_map(|package| {
            package
                .lines()
                .find_map(|line| line.strip_prefix("name = \""))
        })
        .map(|name| name.trim_end_matches('"'))
        .filter(|name| !ours.iter().any(|own| own == name))
        .collect()
}

/// The packages of the workspace: the root's and one for each folder right under `crates/` and
/// `bins/`, as `members` in the root manifest has it. A copy of a crate deeper down is none.
fn members(root: &Path) -> Vec<String> {
    let folders = ["crates", "bins"]
        .into_iter()
        .flat_map(|dir| fs::read_dir(root.join(dir)).unwrap())
        .map(|entry| entry.unwrap().path());
    std::iter::once(root.to_owned())
        .chain(folders)
        .filter_map(|folder| {
            let manifest = fs::read_to_string(folder.join("Cargo.toml")).ok()?;
            let name = manifest
                .lines()
                .find_map(|line| line.strip_prefix("name = \""))?;
            Some(name.trim_end_matches('"').to_owned())
        })
        .collect()
}

/// The lines of a manifest, or of cargo's own config, that put another crate in a crate's place.
fn replacements(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .filter(|line| {
            let key = line.trim_start().trim_start_matches('[').trim_start();
            let end = key.find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_');
            matches!(&key[..end.unwrap_or(key.len())], "patch" | "replace")
        })
        .collect()
}

/// Every file under `dir`, skipping build output.
fn files_under(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
            .path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name != "target") {
                files_under(&path, found);
            }
        } else {
            found.push(path);
        }
    }
}

/// The files under `dir` that are longer than `max` lines, with their line counts.
fn too_long(dir: &Path, max: usize) -> Vec<(PathBuf, usize)> {
    let mut files = Vec::new();
    files_under(dir, &mut files);
    files.sort();
    files
        .into_iter()
        .filter_map(|path| {
            // A file that is not UTF-8 text has no lines to count.
            let lines = fs::read_to_string(&path).ok()?.lines().count();
            (lines > max).then_some((path, lines))
        })
        .collect()
}

/// True for `<owner>/<repo>[/path]@<40 lowercase hex digits>`.
fn is_pinned(reference: &str) -> bool {
    reference.rsplit_once('@').is_some_and(|(action, commit)| {
        action.contains('/')
            && commit.len() == 40
            && commit
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The action references in a workflow that are not pinned by a full commit id. A local action
/// (`./path`) is this repository's own code.
///
/// A `uses` key is found wherever YAML lets a key start: at the start of a line, after the `-` of
/// a list item, and inside a flow mapping after `{` or `,`. With or without quotes.
fn unpinned_actions(workflow: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for line in workflow
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
    {
        let mut rest = line;
        while let Some(at) = rest.find("uses") {
            let before = rest[..at]
                .trim_end()
                .trim_end_matches(['"', '\''])
                .trim_end();
            let after = rest[at + 4..].trim_start_matches(['"', '\'']).trim_start();
            rest = &rest[at + 4..];
            let starts_a_key = before.is_empty() || before.ends_with(['-', '{', ',']);
            let Some(value) = after.strip_prefix(':').filter(|_| starts_a_key) else {
                continue;
            };
            let value = value.trim_start().trim_start_matches(['"', '\'']);
            let end = value.find(|c: char| c.is_whitespace() || "\"',}]#".contains(c));
            let reference = &value[..end.unwrap_or(value.len())];
            if !reference.starts_with("./") && !is_pinned(reference) {
                found.push(reference);
            }
        }
    }
    found
}

#[test]
fn a_planted_unpinned_action_is_found() {
    let pin = "3d3c42e5aac5ba805825da76410c181273ba90b1";
    let workflow = format!(
        "jobs:\n  a:\n    steps:\n      \
        - uses: actions/checkout@{pin} # v7.0.1\n      \
        - uses: actions/cache@v6\n      \
        - name: named\n        uses: \"owner/repo/path@main\"\n      \
        - uses: ./local/action\n      \
        - uses: owner/repo@3D3C42E5AAC5BA805825DA76410C181273BA90B1\n      \
        - uses: owner/repo@3d3c42e\n      \
        - uses: docker://alpine:3\n      \
        - {{ uses: flow/style@v1 }}\n      \
        - {{ name: second key, uses: flow/second@v2, with: {{}} }}\n      \
        - {{ \"uses\": 'flow/quoted@v3' }}\n      \
        - {{ uses: flow/pinned@{pin} }}\n      \
        - uses:\n      \
        # - uses: commented/out@v9\n      \
        - run: echo uses: nothing\n      \
        - run: echo this step uses a tool\n"
    );
    assert_eq!(
        unpinned_actions(&workflow),
        [
            "actions/cache@v6",
            "owner/repo/path@main",
            "owner/repo@3D3C42E5AAC5BA805825DA76410C181273BA90B1",
            "owner/repo@3d3c42e",
            "docker://alpine:3",
            "flow/style@v1",
            "flow/second@v2",
            "flow/quoted@v3",
            "",
        ]
    );
    assert_eq!(
        unpinned_actions("steps: [{uses: a/b@v1}, {uses: c/d@v2}]"),
        ["a/b@v1", "c/d@v2"]
    );
}

#[test]
fn every_workflow_action_is_pinned_by_commit() {
    let mut files = Vec::new();
    files_under(&root().join(".github/workflows"), &mut files);
    // The read is not empty: the gate's own workflow is in it.
    assert!(files.iter().any(|path| path.ends_with("ci.yml")));
    for path in files {
        let workflow = fs::read_to_string(&path).unwrap();
        assert_eq!(unpinned_actions(&workflow), [""; 0], "{}", path.display());
    }
}

#[test]
fn a_planted_banned_crate_is_found() {
    let lock = "version = 4\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n\n\
                [[package]]\nname = \"reqwest\"\nversion = \"0.13.0\"\ndependencies = [\n \"native-tls\",\n]\n\n\
                [[package]]\nname = \"native-tls\"\nversion = \"0.2.0\"\n\n\
                [[package]]\nname = \"openssl-sys\"\nversion = \"0.9.0\"\n\n\
                [metadata]\nname = \"openssl\"\n";
    assert_eq!(banned_in(lock), ["reqwest", "native-tls", "openssl-sys"]);
    for name in BANNED {
        assert_eq!(
            banned_in(&format!("[[package]]\nname = \"{name}\"\n")),
            [*name]
        );
    }
    // A crate whose name only contains a banned one is a different crate.
    assert_eq!(
        banned_in("[[package]]\nname = \"reqwest-middleware-types\"\n"),
        [""; 0]
    );
    assert_eq!(banned_in("[[package]]\nname = \"openssl\"\n"), ["openssl"]);
}

#[test]
fn a_planted_crate_from_elsewhere_is_found() {
    let registry = "source = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    let sum = "checksum = \"00\"\n";
    let package = |name: &str, rest: &str| {
        format!("[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n{rest}\n")
    };
    let lock = [
        package("bma-types", ""),
        package("serde", &format!("{registry}{sum}")),
        // By a path, from a git repository, from another registry, and with no checksum.
        package("webpki-roots", ""),
        package("tokio", "source = \"git+https://example.com/tokio#00\"\n"),
        package(
            "hyper",
            &format!("source = \"registry+https://example.com/index\"\n{sum}"),
        ),
        package("axum", registry),
    ]
    .concat();
    assert_eq!(
        from_elsewhere(&lock, &["bma-types".into()]),
        ["webpki-roots", "tokio", "hyper", "axum"]
    );
}

#[test]
fn a_planted_replacement_of_a_crate_is_found() {
    for (manifest, found) in [
        ("[patch.crates-io]\nwebpki-roots = { path = \"x\" }\n", 1),
        ("[patch.\"https://example.com/index\"]\n", 1),
        (" [ patch . crates-io . webpki-roots ]\npath = \"x\"\n", 1),
        ("[replace]\n\"webpki-roots:1.0.0\" = { path = \"x\" }\n", 1),
        ("patch.crates-io.webpki-roots.path = \"x\"\n", 1),
        (
            "[workspace]\nmembers = []\n# [patch.crates-io]\n[dependencies]\npatchwork = \"1\"\n",
            0,
        ),
    ] {
        assert_eq!(replacements(manifest).len(), found, "{manifest}");
    }
}

#[test]
fn every_crate_is_of_this_repository_or_locked_from_crates_io() {
    let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
    let ours = members(&root());
    assert!(ours.len() > 20 && lock.contains("name = \"webpki-roots\""));
    assert_eq!(from_elsewhere(&lock, &ours), [""; 0]);
    // The two places cargo reads a replacement from. The second is not there today.
    for file in ["Cargo.toml", ".cargo/config.toml", ".cargo/config"] {
        let manifest = fs::read_to_string(root().join(file)).unwrap_or_default();
        assert!(file != "Cargo.toml" || manifest.contains("[workspace]"));
        assert_eq!(replacements(&manifest), [""; 0], "{file} replaces a crate");
    }
}

#[test]
fn no_crate_depends_on_reqwest_openssl_or_native_tls() {
    let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
    let packages = locked_packages(&lock);
    // The read is not empty: the workspace's own crates are in it.
    assert!(
        packages.contains(&"bma-types"),
        "Cargo.lock lists no workspace crate"
    );
    assert_eq!(banned_in(&lock), [""; 0], "banned crates in Cargo.lock");
}

/// Whether every `cargo deny` command of a script reads the whole workspace, and there is one. A
/// command is read wherever it stands on its line, up to what ends it, and a comment is no command.
fn denies_the_workspace(script: &str) -> bool {
    let commands: Vec<&str> = script
        .lines()
        .filter_map(|line| line.split('#').next())
        .flat_map(|code| code.split([';', '&', '|', '(', ')', '`']))
        .filter_map(|command| command.split_once("cargo deny").map(|(_, rest)| rest))
        .collect();
    !commands.is_empty()
        && commands
            .iter()
            .all(|rest| rest.split_whitespace().any(|word| word == "--workspace"))
}

/// Whether a `rust-toolchain.toml` pins a stable release by its exact version.
fn pins_a_stable_release(toolchain: &str) -> bool {
    toolchain
        .lines()
        .find_map(|line| line.trim().strip_prefix("channel = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .is_some_and(|channel| {
            let parts: Vec<&str> = channel.split('.').collect();
            parts.len() == 3 && parts.iter().all(|part| part.parse::<u32>().is_ok())
        })
}

#[test]
fn a_planted_narrow_deny_or_nightly_toolchain_is_found() {
    for whole in [
        "cargo deny --workspace check\n",
        "  cargo deny --workspace check # cargo deny check\n",
    ] {
        assert!(denies_the_workspace(whole), "{whole}");
    }
    for planted in [
        "",
        "# cargo deny --workspace check\n",
        "cargo deny check\n",
        "cargo deny --workspace check bans\ncargo deny check advisories\n",
        "cargo deny --workspace check bans && cargo deny check advisories\n",
        "cargo deny --workspace check\n(cargo deny check)\n",
        "cargo deny check # --workspace\n",
    ] {
        assert!(!denies_the_workspace(planted), "{planted}");
    }
    assert!(pins_a_stable_release("channel = \"1.100.0\"\n"));
    for planted in ["stable", "nightly-2026-11-15", "1.101.0-beta.2", "1.100"] {
        let planted = format!("channel = \"{planted}\"\n");
        assert!(!pins_a_stable_release(&planted), "{planted}");
    }
}

#[test]
fn the_gate_reads_the_whole_graph_on_a_stable_toolchain() {
    let read = |file: &str| fs::read_to_string(root().join(file)).unwrap();
    assert!(denies_the_workspace(&read("bin/check")));
    assert!(pins_a_stable_release(&read("rust-toolchain.toml")));
}

/// The gate formats one package at a time, by the globs the workspace takes its members from: a
/// member under another glob would go unread.
#[test]
fn the_gate_formats_every_member_of_the_workspace() {
    let read = |file: &str| fs::read_to_string(root().join(file)).unwrap();
    let (cargo, check) = (read("Cargo.toml"), read("bin/check"));
    assert!(cargo.contains("\nmembers = [\"crates/*\", \"bins/*\"]\n"));
    assert!(cargo.contains("\nname = \"bma-workspace\"\n"));
    for line in [
        "\ncargo fmt -p bma-workspace -- --check || unformatted=1\n",
        "\nfor manifest in crates/*/Cargo.toml bins/*/Cargo.toml; do\n",
        "\n  cargo fmt --manifest-path \"$manifest\" -- --check || unformatted=1\n",
        "\n[ \"$unformatted\" -eq 0 ] || exit 1\n",
    ] {
        assert!(check.contains(line), "{line}");
    }
}

#[test]
fn a_planted_long_file_is_found() {
    let dir = std::env::temp_dir().join(format!("bma-policy-{}", std::process::id()));
    fs::create_dir_all(dir.join("nested/target")).unwrap();
    fs::write(
        dir.join("nested/long.rs"),
        "// line\n".repeat(MAX_LINES + 1),
    )
    .unwrap();
    fs::write(dir.join("nested/edge.rs"), "// line\n".repeat(MAX_LINES)).unwrap();
    fs::write(
        dir.join("nested/target/built.rs"),
        "// line\n".repeat(MAX_LINES * 2),
    )
    .unwrap();
    let found = too_long(&dir, MAX_LINES);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(found, [(dir.join("nested/long.rs"), MAX_LINES + 1)]);
}

#[test]
fn no_file_under_crates_is_longer_than_300_lines() {
    let crates = root().join("crates");
    let mut files = Vec::new();
    files_under(&crates, &mut files);
    // The read is not empty: the walk found the crate this workspace starts with.
    assert!(files.contains(&crates.join("bma-types/src/lib.rs")));
    assert_eq!(
        too_long(&crates, MAX_LINES),
        [],
        "files over {MAX_LINES} lines"
    );
}

/// The crates whose table row is missing from `readme`, or is there more than once.
fn without_one_row(readme: &str, crates: &[String]) -> Vec<String> {
    let rows = |name: &str| {
        let row = format!("| `crates/{name}` |");
        readme.lines().filter(|line| line.starts_with(&row)).count()
    };
    let odd = crates.iter().filter(|name| rows(name) != 1);
    odd.cloned().collect()
}

#[test]
fn a_planted_missing_or_doubled_readme_row_is_found() {
    let crates = ["bma-one", "bma-two", "bma-three"].map(String::from);
    let readme = "| `crates/bma-one` | a |\n| `crates/bma-three` | b |\n| `crates/bma-three` | c |\n\
                  See `crates/bma-two`.\n";
    assert_eq!(without_one_row(readme, &crates), ["bma-two", "bma-three"]);
}

#[test]
fn the_readme_has_one_row_per_crate() {
    let readme = fs::read_to_string(root().join("README.md")).unwrap();
    let entries = fs::read_dir(root().join("crates")).unwrap();
    let mut crates: Vec<String> = entries
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.path().join("Cargo.toml").is_file())
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect();
    crates.sort();
    // The read is not empty: it found the crate this workspace starts with.
    assert!(crates.contains(&"bma-types".to_owned()));
    assert_eq!(without_one_row(&readme, &crates), Vec::<String>::new());
}

/// The library files that may read a secret's bytes or parse a URL. A resolver crate may too.
const DISALLOWED_ALLOWED: &[&str] = &[
    "crates/bma-broker/src/url.rs",
    "crates/bma-broker/src/inject.rs",
    "crates/bma-broker/src/redact.rs",
    // A proxy's login: the `Proxy-Authorization` line and the SOCKS5 password message, written
    // only to the proxy, over verified TLS (slice 104/20).
    "crates/bma-broker/src/proxy/login.rs",
    // Sealed fields rendered into the position a sealed inject rule names (slice 104/27).
    "crates/bma-broker/src/inject_plan/render.rs",
    // The helper's control-plane origin, parsed once there. It never carries a credential for
    // an upstream: that goes through bma-broker.
    "crates/bma-tunnel/src/dial.rs",
    // An upstream OAuth token set: the refresh form for the token endpoint, the access token as
    // its own credential, the sealed value (slice 104/11).
    "crates/bma-exec/src/oauth/token.rs",
    // A confidential client's secret: form-encoded for HTTP Basic or the form body, to the token
    // endpoint only (slice 104/11, step 9).
    "crates/bma-exec/src/oauth/client.rs",
    // A token set's sealed value: both tokens written into the JCS object (slice 104/11).
    "crates/bma-exec/src/oauth/sealed.rs",
    // The `sql` kind's login: the driver takes the database password as text (slice 104/10).
    "crates/bma-exec/src/sql/credential.rs",
    // A stdio MCP server's declared variable: the resolved secret becomes that one child's
    // environment value, never its argv or a log (slice 105/09).
    "crates/bma-mcphost/src/secret_env.rs",
];
/// The crates that may depend on `url`, and the one file in each that may name its type.
const URL_CRATES: &[(&str, &str)] = &[
    ("crates/bma-broker", "src/url.rs"),
    ("crates/bma-tunnel", "src/dial.rs"),
];
const RESOLVER_CRATES: &[&str] = &["crates/bma-resolve/"];

/// True when a manifest depends on the `url` crate. Only the crates in `URL_CRATES` may: each
/// parses in one listed file, and clippy cannot see a parse through `str::parse` or `TryFrom`.
fn depends_on_url(manifest: &str) -> bool {
    manifest.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("url ") || line.starts_with("url=") || line.starts_with("url.")
    })
}

/// True when source text names the `url` crate (`url::Url`, `use url::`, `parse::<url::Url>`),
/// not this crate's own `url` module (`crate::url::`, `self::url::`, `super::url::`).
fn names_url_crate(text: &str) -> bool {
    text.match_indices("url::").any(|(at, _)| {
        let before = &text[..at];
        let joined = before.ends_with(|c: char| c.is_alphanumeric() || c == '_');
        let own = ["crate::", "self::", "super::"]
            .iter()
            .any(|p| before.ends_with(p));
        !joined && !own
    })
}

/// True when a manifest turns on a `hyper` or `hyper-util` client feature.
fn enables_hyper_client(manifest: &str) -> bool {
    manifest.lines().any(|line| {
        let line = line.trim_start();
        (line.starts_with("hyper ") || line.starts_with("hyper=") || line.starts_with("hyper-util"))
            && ["\"client\"", "\"client-legacy\""]
                .iter()
                .any(|feature| line.contains(feature))
    })
}

/// The lines of a manifest that ask for a feature of `serde_json` that gives a key of its own a
/// meaning in every JSON text of the build (`support/json_objects.rs`): an object must stay an
/// object whatever its keys are called. Text that must stay as written is read with
/// `bma_broker::json_walk`.
fn keyed_json(manifest: &str) -> Vec<&str> {
    manifest
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .filter(|line| line.contains("raw_value") || line.contains("arbitrary_precision"))
        .collect()
}

/// The library files under `root` (relative paths, `/`-separated) that allow
/// `clippy::disallowed_methods` without being listed. Test code is exempt.
fn unlisted_allows(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    for top in ["crates", "bins"] {
        if root.join(top).is_dir() {
            files_under(&root.join(top), &mut files);
        }
    }
    let mut found: Vec<String> = files
        .into_iter()
        .filter_map(|path| {
            let relative = path
                .strip_prefix(root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            let library = relative.contains("/src/") && relative.ends_with(".rs");
            let text = fs::read_to_string(&path).ok()?;
            let listed = DISALLOWED_ALLOWED.contains(&relative.as_str())
                || RESOLVER_CRATES.iter().any(|dir| relative.starts_with(dir));
            (library && !listed && text.contains("clippy::disallowed_methods")).then_some(relative)
        })
        .collect();
    found.sort();
    found
}

#[test]
fn a_planted_hyper_client_is_found() {
    assert!(enables_hyper_client(
        "hyper = { workspace = true, features = [\"client\", \"http1\"] }"
    ));
    assert!(enables_hyper_client(
        "  hyper-util = { version = \"0.1\", features = [\"client-legacy\"] }"
    ));
    assert!(!enables_hyper_client(
        "hyper = { workspace = true, features = [\"server\", \"http2\"] }"
    ));
    assert!(!enables_hyper_client(
        "hyperloop = { features = [\"client\"] }"
    ));
}

#[test]
fn a_planted_json_feature_is_found() {
    for planted in [
        "serde_json = { workspace = true, features = [\"raw_value\"] }",
        "features = [\n  \"std\",\n  \"arbitrary_precision\",\n]",
        "[features]\nexact = [\"serde_json/arbitrary_precision\"]",
    ] {
        assert_eq!(keyed_json(planted).len(), 1, "{planted}");
    }
    assert!(keyed_json("# no raw_value\nserde_json = { workspace = true }").is_empty());
}

#[test]
fn no_manifest_asks_for_a_keyed_json_feature() {
    let mut manifests = vec![root().join("Cargo.toml"), root().join("fuzz/Cargo.toml")];
    for top in ["crates", "bins"] {
        files_under(&root().join(top), &mut manifests);
    }
    manifests.retain(|path| path.ends_with("Cargo.toml"));
    assert!(manifests.len() > 20, "the read is not empty");
    for path in manifests {
        let manifest = fs::read_to_string(&path).unwrap();
        assert_eq!(keyed_json(&manifest), [] as [&str; 0], "{}", path.display());
    }
}

#[test]
fn a_planted_url_dependency_is_found() {
    assert!(depends_on_url("url = { workspace = true }"));
    assert!(depends_on_url("  url.workspace = true"));
    assert!(!depends_on_url("urlencoding = \"2\""));
    assert!(!depends_on_url("repository = \"https://example.com\""));
}

#[test]
fn a_planted_url_crate_use_is_found() {
    assert!(names_url_crate("use url::Url;"));
    assert!(names_url_crate("let u = text.parse::<url::Url>();"));
    assert!(names_url_crate("fn f(u: &::url::Url) {}"));
    assert!(!names_url_crate("use crate::url::{BoundUrl, Host};"));
    assert!(!names_url_crate("pub use self::url::BoundUrl;"));
    assert!(!names_url_crate("let u = BoundUrl::parse(text);"));
    assert!(!names_url_crate("bound_url::parse"));
}

#[test]
fn only_listed_crates_parse_urls() {
    let mut manifests = Vec::new();
    for top in ["crates", "bins"] {
        files_under(&root().join(top), &mut manifests);
    }
    let broker = root().join("crates/bma-broker/Cargo.toml");
    assert!(depends_on_url(&fs::read_to_string(&broker).unwrap()));
    let listed: Vec<PathBuf> = URL_CRATES
        .iter()
        .map(|(dir, _)| root().join(dir).join("Cargo.toml"))
        .collect();
    let others: Vec<PathBuf> = manifests
        .into_iter()
        .filter(|path| path.ends_with("Cargo.toml") && !listed.contains(path))
        .filter(|path| depends_on_url(&fs::read_to_string(path).unwrap()))
        .collect();
    assert_eq!(
        others,
        [] as [PathBuf; 0],
        "a crate outside URL_CRATES depends on url"
    );
    // Inside each listed crate, only its one file names the parser's type.
    for (dir, file) in URL_CRATES {
        let mut sources = Vec::new();
        files_under(&root().join(dir).join("src"), &mut sources);
        let own = root().join(dir).join(file);
        assert!(
            sources.contains(&own),
            "{dir}/{file} is gone: update URL_CRATES"
        );
        for path in sources.iter().filter(|path| **path != own) {
            let text = fs::read_to_string(path).unwrap();
            assert!(!names_url_crate(&text), "{}", path.display());
        }
    }
}

#[test]
fn only_the_broker_enables_an_http_client() {
    let mut manifests = Vec::new();
    for top in ["crates", "bins"] {
        files_under(&root().join(top), &mut manifests);
    }
    let manifests: Vec<PathBuf> = manifests
        .into_iter()
        .filter(|p| p.ends_with("Cargo.toml"))
        .collect();
    let broker = root().join("crates/bma-broker/Cargo.toml");
    // The read is not empty, and the rule matches the broker's own manifest.
    assert!(enables_hyper_client(&fs::read_to_string(&broker).unwrap()));
    let others: Vec<&PathBuf> = manifests
        .iter()
        .filter(|path| **path != broker && enables_hyper_client(&fs::read_to_string(path).unwrap()))
        .collect();
    assert_eq!(
        others,
        [] as [&PathBuf; 0],
        "an HTTP client outside bma-broker"
    );
}

#[test]
fn a_planted_disallowed_methods_allow_is_found() {
    let dir = std::env::temp_dir().join(format!("bma-allow-{}", std::process::id()));
    let allow = "#![allow(clippy::disallowed_methods)]\n";
    for (file, text) in [
        ("crates/bma-broker/src/url.rs", allow),
        ("crates/bma-broker/src/fetch.rs", allow),
        ("crates/bma-broker/src/body.rs", "// no allow\n"),
        ("crates/bma-broker/tests/reads.rs", allow),
        ("crates/bma-resolve/src/op.rs", allow),
        ("bins/bma-sidecar/src/main.rs", allow),
    ] {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let found = unlisted_allows(&dir);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        found,
        [
            "bins/bma-sidecar/src/main.rs",
            "crates/bma-broker/src/fetch.rs"
        ]
    );
}

#[test]
fn secret_bytes_and_url_parsing_stay_in_their_files() {
    assert_eq!(
        unlisted_allows(&root()),
        [""; 0],
        "allow(clippy::disallowed_methods) outside its files"
    );
    let clippy = fs::read_to_string(root().join("clippy.toml")).unwrap();
    for method in [
        "url::Url::parse",
        "url::Url::join",
        "url::Url::options",
        "url::ParseOptions::parse",
        "bma_broker::SecretBytes::expose",
    ] {
        assert!(
            clippy.contains(&format!("path = \"{method}\"")),
            "clippy.toml no longer names {method}"
        );
    }
}

/// The cargo commands of a Dockerfile that turn a feature on. A command continued over several
/// lines is read as one.
fn feature_builds(dockerfile: &str) -> Vec<String> {
    dockerfile
        .replace("\\\n", " ")
        .lines()
        .filter(|line| line.contains("cargo "))
        .filter(|line| {
            line.split_whitespace().any(|word| {
                word == "-F" || word.starts_with("--features") || word == "--all-features"
            })
        })
        .map(str::to_owned)
        .collect()
}

/// The `cargo build` commands of a Dockerfile that do not build exactly the sidecar's package.
/// Cargo unifies features over everything one command builds: a build of the whole workspace
/// (no `-p`, `--workspace`, `--all`) or of a second package beside it builds the sidecar with
/// what `bma-redteam` asks of it, `testing`, and with that the fake key service.
fn unscoped_builds(dockerfile: &str) -> Vec<String> {
    dockerfile
        .replace("\\\n", " ")
        .lines()
        .filter(|line| line.contains("cargo build"))
        .filter(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let packages: Vec<&str> = words
                .windows(2)
                .filter(|pair| pair[0] == "-p" || pair[0] == "--package")
                .map(|pair| pair[1])
                .collect();
            let whole = words
                .iter()
                .any(|word| *word == "--workspace" || *word == "--all");
            whole || packages != ["bma-sidecar"]
        })
        .map(str::to_owned)
        .collect()
}

/// True when a manifest's `[features]` table has a `default` list with something in it.
fn has_default_features(manifest: &str) -> bool {
    let features = manifest.split("[features]").nth(1).unwrap_or_default();
    let table = features.split("\n[").next().unwrap_or_default();
    table
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().replace(' ', ""))
        .any(|line| line.starts_with("default=") && line != "default=[]")
}

#[test]
fn a_planted_feature_flag_or_default_feature_is_found() {
    let planted = "FROM rust AS build\nRUN cargo build --release --locked -p bma-sidecar \\\n --features fake-keys \\\n && cp a b\nRUN cargo build -p x --all-features\nRUN cargo test -F testing\nRUN cargo build --release --locked -p bma-sidecar\n";
    assert_eq!(feature_builds(planted).len(), 3);
    // Review round 2 (B12): a build that is not of the sidecar alone unifies `fake-keys` in.
    let unscoped = "RUN cargo build --release --locked\nRUN cargo build --release --workspace -p bma-sidecar\nRUN cargo build --release -p bma-sidecar -p bma-redteam\nRUN cargo build --release --locked -p bma-sidecar \\\n && cp a b\nRUN cargo build --release --package bma-sidecar\n";
    assert_eq!(unscoped_builds(unscoped).len(), 3);
    assert!(has_default_features(
        "[features]\ndefault = [\"fake-keys\"]\nfake-keys = []\n"
    ));
    assert!(!has_default_features(
        "[features]\ndefault = []\nfake-keys = []\n"
    ));
    assert!(!has_default_features(
        "[features]\n# default = [\"x\"]\nfake-keys = []\n[lints]\n"
    ));
}

/// What `bin/sidecar-smoke` looks for to know the fake key service in a binary.
fn mark_of_the_fake(smoke: &str) -> Option<&str> {
    let (_, after) = smoke.split_once("if holds '")?;
    Some(after.split_once("'; then")?.0)
}

#[test]
fn the_smoke_looks_for_what_only_a_build_with_the_fake_holds() {
    let smoke = fs::read_to_string(root().join("bin/sidecar-smoke")).unwrap();
    let mark = mark_of_the_fake(&smoke).expect("the smoke looks for the fake key service");
    assert!(mark.len() > 20, "{mark}");
    let main = fs::read_to_string(root().join("bins/bma-sidecar/src/main.rs")).unwrap();
    let (_, arm) = main
        .split_once("#[cfg(feature = \"fake-keys\")]\n        KeyServiceConfig::Fake(dir) => {")
        .unwrap();
    let (arm, _) = arm
        .split_once("#[cfg(not(feature = \"fake-keys\"))]")
        .unwrap();
    assert!(
        arm.contains(mark),
        "a build with the fake no longer says: {mark}"
    );
    // Said anywhere else, a release would hold it too.
    let mut sources = Vec::new();
    for dir in ["crates", "bins"] {
        files_under(&root().join(dir), &mut sources);
    }
    let holding: Vec<_> = sources
        .into_iter()
        .filter(|path| fs::read_to_string(path).is_ok_and(|text| text.contains(mark)))
        .collect();
    assert_eq!(holding, [root().join("bins/bma-sidecar/src/main.rs")]);
    assert_eq!(main.matches(mark).count(), 1);
}

#[test]
fn the_release_image_has_no_fake_key_service() {
    let dockerfile = fs::read_to_string(root().join("Dockerfile.sidecar")).unwrap();
    // The read is not empty: this is the build of the binary that ships.
    assert!(dockerfile.contains("cargo build --release --locked -p bma-sidecar"));
    assert_eq!(
        feature_builds(&dockerfile),
        [""; 0],
        "the image is built with a cargo feature"
    );
    assert_eq!(
        unscoped_builds(&dockerfile),
        [""; 0],
        "the image builds more than the sidecar's package: features unify across what one \
         command builds, and the red-team crate turns the sidecar's fake key service on"
    );
    let manifest = fs::read_to_string(root().join("bins/bma-sidecar/Cargo.toml")).unwrap();
    assert!(manifest.contains("fake-keys = [\"bma-keysvc/fake\"]"));
    // The fake is not in `bma-keysvc` at all without its feature, which is off by default and
    // which no dependency line of the sidecar turns on (review round 2, A11).
    let keysvc = fs::read_to_string(root().join("crates/bma-keysvc/Cargo.toml")).unwrap();
    assert!(keysvc.contains("fake = [\"dep:aes-gcm\"]") && !has_default_features(&keysvc));
    let lib = fs::read_to_string(root().join("crates/bma-keysvc/src/lib.rs")).unwrap();
    assert!(lib.contains("#[cfg(feature = \"fake\")]\npub mod fake;"));
    let dependency = manifest
        .lines()
        .find(|line| line.starts_with("bma-keysvc ="))
        .unwrap();
    assert!(!dependency.contains("features"), "{dependency}");
    assert!(
        !has_default_features(&manifest),
        "a default feature of bma-sidecar reaches the image"
    );
}

/// The crates that may create files under a `.claude` directory: the containment library alone
/// (slice 105/13). Every other crate writes there through `bma_paths::ContainedRoot`.
const CLAUDE_WRITERS: &[&str] = &["crates/bma-paths"];
/// Calls that create, replace or link a file or a directory.
const CREATE_APIS: &[&str] = &[
    "fs::write",
    "File::create",
    "File::options",
    "OpenOptions",
    "create_new",
    "create_dir",
    "fs::rename",
    "fs::copy",
    "hard_link",
    "symlink",
    "openat",
    "mkdirat",
    "renameat",
    "linkat",
    "tempfile",
    "persist",
    "DirBuilder",
    "mkdir",
    "fs::open(",
    "OFlags::CREATE",
];

/// True when source names a `.claude` path: `.claude` in code not followed by an identifier
/// character or `(` (so `self.claude()` and `.claude_dir` are not paths), or a string literal
/// holding `claude` in any case (`concat!(".", "claude")`, `format!(".{}", "Claude")`).
fn names_claude_path(source: &lex::Split) -> bool {
    let code = &source.code;
    let dotted = code.match_indices(".claude").any(|(at, word)| {
        let next = code[at + word.len()..].chars().next();
        !next.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '(')
    });
    let in_literal = source
        .literals
        .iter()
        .any(|literal| literal.to_ascii_lowercase().contains("claude"));
    dotted || in_literal
}

/// The crates under `root` (`crates/*`, `bins/*`) whose library sources, taken together, both
/// name a `.claude` path and call a file-creating API. The crate is the unit, so a path built in
/// one file and written in another is found. Tests are exempt: they plant fixtures.
fn claude_writers(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for top in ["crates", "bins"] {
        let Ok(entries) = fs::read_dir(root.join(top)) else {
            continue;
        };
        for entry in entries {
            let dir = entry.unwrap().path();
            if !dir.join("src").is_dir() {
                continue;
            }
            let mut sources = Vec::new();
            files_under(&dir.join("src"), &mut sources);
            let mut source = lex::Split {
                code: String::new(),
                literals: Vec::new(),
            };
            for path in sources
                .iter()
                .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
            {
                let one = lex::split(&fs::read_to_string(path).unwrap());
                source.code.push_str(&one.code);
                source.code.push('\n');
                source.literals.extend(one.literals);
            }
            let code = &source.code;
            if names_claude_path(&source) && CREATE_APIS.iter().any(|api| code.contains(api)) {
                let name = dir.file_name().unwrap().to_string_lossy();
                found.push(format!("{top}/{name}"));
            }
        }
    }
    found.sort();
    found
}

#[test]
fn a_planted_claude_writer_is_found() {
    let dir = std::env::temp_dir().join(format!("bma-claude-{}", std::process::id()));
    for (file, text) in [
        (
            "crates/direct/src/lib.rs",
            "fn f(h: &Path) { fs::write(h.join(\".claude/settings.json\"), b\"{}\"); }\n",
        ),
        (
            "crates/split/src/lib.rs",
            "const DIR: &str = \".claude\";\n",
        ),
        ("crates/split/src/w.rs", "fn w() { File::create(p); }\n"),
        (
            "bins/tool/src/main.rs",
            "fn m() { OpenOptions::new().open(\"~/.claude/agents/x.md\"); }\n",
        ),
        (
            "crates/doc/src/lib.rs",
            "//! Writes nothing under .claude.\n/// Not .claude either.\nfn d() { fs::write(p, b\"\"); }\n",
        ),
        (
            "crates/read/src/lib.rs",
            "fn r() { fs::read(\".claude/x\"); }\n",
        ),
        (
            "crates/method/src/lib.rs",
            "fn m() { fs::write(self.claude(), b\"\"); }\n",
        ),
        (
            "crates/tests-only/tests/t.rs",
            "fn t() { fs::write(\".claude/x\", b\"\"); }\n",
        ),
        ("crates/tests-only/src/lib.rs", "fn n() {}\n"),
        (
            "crates/builder/src/lib.rs",
            "fn b(h: &Path) { DirBuilder::new().create(h.join(\".claude/agents\")); }\n",
        ),
        (
            "crates/concat/src/lib.rs",
            "const D: &str = concat!(\".\", \"claude\");\nfn c() { fs::write(D, b\"\"); }\n",
        ),
        (
            "crates/formatted/src/lib.rs",
            "fn f() { rustix::fs::open(format!(\".{}\", \"Claude\"), OFlags::CREATE, m); }\n",
        ),
        (
            "crates/mkdir/src/lib.rs",
            "fn k() { rustix::fs::mkdir(\"/h/.claude/skills\", m); }\n",
        ),
        // A `'"'` before the path: a naive split by quotes pairs them wrongly and misses it.
        (
            "crates/quote/src/lib.rs",
            "fn q(d: &Path) { let c = '\"'; fs::write(d.join(concat!(\".\", \"claude\")), b\"\"); }\n",
        ),
        // ... and the same split would flag this one, which names no such path.
        (
            "crates/unquoted/src/lib.rs",
            "fn u() { let c = '\"'; fs::write(p, b\"x\"); let claude = 1; }\n",
        ),
        (
            "crates/raw/src/lib.rs",
            "fn r() { fs::write(r#\"/h/.claude/agents/a.md\"#, b\"\"); }\n",
        ),
    ] {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let found = claude_writers(&dir);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        found,
        [
            "bins/tool",
            "crates/builder",
            "crates/concat",
            "crates/direct",
            "crates/formatted",
            "crates/mkdir",
            "crates/quote",
            "crates/raw",
            "crates/split",
        ]
    );
}

#[test]
fn only_bma_paths_creates_files_under_dot_claude() {
    // The rule matches the one allowed writer, so it is not vacuous on this tree.
    assert_eq!(
        claude_writers(&root()),
        CLAUDE_WRITERS,
        "a crate other than bma-paths creates files under .claude: use bma_paths::ContainedRoot"
    );
}

/// Library files that read the environment or the arguments although under `crates/`, each
/// with why: the trampolines built only for a crate's own tests (the helper binary routes the
/// same function).
const ENV_READERS: &[&str] = &[
    "crates/bma-control/src/bin/bma-control-trampoline.rs",
    "crates/bma-mcphost/src/bin/bma-mcphost-trampoline.rs",
    "crates/bma-proc/src/bin/bma-proc-trampoline.rs",
    "crates/bma-sandbox/src/bin/bma-sandbox-try.rs",
];
/// True when `code` (test items removed) names `std::env` but its constants: a path, a `use`
/// (an alias included) or a `std::{..., env, ...}` group.
fn reads_env(code: &str) -> bool {
    let code = code.replace("std::env::consts", "");
    if code.contains("std::env") {
        return true;
    }
    code.match_indices("std::{").any(|(at, open)| {
        let group = &code[at + open.len()..];
        let group = &group[..group.find('}').unwrap_or(group.len())];
        group
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| word == "env")
    })
}

/// Files under `root/crates/*/src` (relative, `/`-separated) that read the environment outside
/// their test items and are not listed. A file named `*_tests.rs` is test code.
fn env_readers(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    files_under(&root.join("crates"), &mut files);
    let mut found: Vec<String> = files
        .into_iter()
        .filter_map(|path| {
            let relative = path
                .strip_prefix(root)
                .ok()?
                .to_string_lossy()
                .replace('\\', "/");
            let library = relative.contains("/src/")
                && relative.ends_with(".rs")
                && !relative.ends_with("_tests.rs");
            let text = fs::read_to_string(&path).ok()?;
            let code = lex::without_tests(&lex::split(&text).code);
            let listed = ENV_READERS.contains(&relative.as_str());
            (library && reads_env(&code) && !listed).then_some(relative)
        })
        .collect();
    found.sort();
    found
}

#[test]
fn a_planted_env_reader_is_found() {
    let dir = std::env::temp_dir().join(format!("bma-env-{}", std::process::id()));
    for (file, text) in [
        ("crates/a/src/lib.rs", "fn a() { std::env::var(\"X\"); }\n"),
        (
            "crates/b/src/lib.rs",
            "fn b() {}\n#[cfg(test)]\nmod t { fn t() { std::env::var(\"X\"); } }\n",
        ),
        (
            "crates/c/src/x_tests.rs",
            "fn c() { std::env::var(\"X\"); }\n",
        ),
        ("crates/d/tests/t.rs", "fn d() { std::env::args_os(); }\n"),
        (
            "crates/e/src/bin/tool.rs",
            "fn main() { std::env::args_os(); }\n",
        ),
        // A test module first does not exempt what follows it.
        (
            "crates/f/src/lib.rs",
            "#[cfg(test)]\nmod t { fn t() {} }\nfn f() { std::env::var(\"X\"); }\n",
        ),
        (
            "crates/g/src/lib.rs",
            "use std::env as e;\nfn g() { e::var(\"X\"); }\n",
        ),
        (
            "crates/h/src/lib.rs",
            "use std::{env, fs};\nfn h() { env::var(\"X\"); }\n",
        ),
        // Constants, a literal, a comment: not reads.
        (
            "crates/i/src/lib.rs",
            "// std::env::var\nfn i() { let _ = (std::env::consts::OS, \"std::env::var\"); }\n",
        ),
        // Only `cfg(test)` and `cfg(all(test, ...))` are test code: these items are built.
        (
            "crates/j/src/lib.rs",
            "#[cfg(not(any(test, windows)))]\nfn j() { std::env::var(\"X\"); }\n",
        ),
        (
            "crates/k/src/lib.rs",
            "#[cfg(any(test, feature = \"x\"))]\nfn k() { std::env::var(\"X\"); }\n",
        ),
        // ... and these are test code.
        (
            "crates/l/src/lib.rs",
            "#[cfg( all( test, unix ) )]\nmod t { fn t() { std::env::var(\"X\"); } }\n",
        ),
    ] {
        let path = dir.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    let found = env_readers(&dir);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        found,
        [
            "crates/a/src/lib.rs",
            "crates/e/src/bin/tool.rs",
            "crates/f/src/lib.rs",
            "crates/g/src/lib.rs",
            "crates/h/src/lib.rs",
            "crates/j/src/lib.rs",
            "crates/k/src/lib.rs",
        ]
    );
}

#[test]
fn no_library_code_reads_the_environment() {
    assert_eq!(
        env_readers(&root()),
        Vec::<String>::new(),
        "read the environment in bins/ and pass the value in"
    );
}
