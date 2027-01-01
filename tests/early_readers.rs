//! `producer | grep -q x` under pipefail: grep goes at the first hit, the producer that still
//! writes dies of it, and the pipeline is false although x was there. "Found means fail" then
//! passes a fault, "found means ok" is red now and then. The same for `| head` and `| grep -m 1`.
//! A variable is no way round it: from about 4 kB on, `printf` writes in pieces too.
//!
//! The way out: read it whole first, `out="$(producer)"`, and search that (`case "$out" in`,
//! `grep -q x <<<"$out"`).

use std::fs;
use std::path::Path;

/// Where this repository keeps shell. A file counts when it runs under pipefail, which `shell:
/// bash` in a workflow turns on.
const FOLDERS: &[&str] = &[
    "bin",
    "install/tests",
    ".githooks",
    ".claude/hooks",
    ".github/workflows",
];

/// Pipes that may stay, by how their line starts, each with its reason.
const KNOWN: &[(&str, &str)] = &[
    (
        "port=\"$(docker port ",
        "one line: the port is published once",
    ),
    (
        "metrics=\"$(docker port ",
        "one line: the port is published once",
    ),
    (
        "file=$(sed -nE ",
        "no `set -e` there: the text counts, not the status",
    ),
    (
        "edition=$(sed -nE ",
        "no `set -e` there: the text counts, not the status",
    ),
];

/// Whether `command` can go before whoever writes to it is done.
fn goes_first(command: &str) -> bool {
    let mut words = command.split_whitespace();
    match words.next() {
        Some("head") => true,
        Some("grep" | "egrep" | "fgrep") => {
            words.take_while(|word| word.starts_with('-')).any(|flag| {
                match flag.strip_prefix("--") {
                    Some(long) => ["quiet", "silent", "max-count"]
                        .iter()
                        .any(|name| long.starts_with(name)),
                    None => flag.contains(['q', 'm']),
                }
            })
        }
        _ => false,
    }
}

/// The lines of `script` that pipe into a reader that can go first, continued lines as one.
fn early_readers(script: &str) -> Vec<String> {
    let mut lines = vec![String::new()];
    for line in script.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        let open = lines.last_mut().expect("there is always one");
        open.push_str(line.strip_suffix('\\').unwrap_or(line));
        if line.ends_with('\\') || line.ends_with('|') {
            open.push(' ');
        } else {
            lines.push(String::new());
        }
    }
    // The next line may open with the pipe itself, after a `\`: joined above, so one split finds it.
    lines.retain(|line| {
        line.replace("||", ";")
            .split('|')
            .skip(1)
            .any(|command| goes_first(command.trim_start_matches('&')))
    });
    lines
}

#[test]
fn a_reader_that_can_go_first_is_found_however_the_line_is_cut() {
    for reader in [
        "grep -q x",
        "grep -Fqx x",
        "grep -E -q x",
        "grep -m 1 x",
        "head -n 1",
    ] {
        for pipe in ["| ", "|& ", "|\n  ", "\\\n  | "] {
            let script = format!("if docker logs web 2>&1 {pipe}{reader}; then");
            assert_eq!(early_readers(&script).len(), 1, "{script}");
        }
    }
}

#[test]
fn a_reader_that_reads_to_the_end_a_file_and_a_comment_are_left() {
    for line in [
        "docker logs web | grep x >/dev/null",
        "docker logs web | tail -n 5",
        "docker top web | awk 'NR == 2 { print $2 }'",
        "grep -q x \"$file\" || grep -q y \"$file\"",
        "grep -q x <<<\"$log\"",
        "# never docker logs web | grep -q x",
    ] {
        assert!(early_readers(line).is_empty(), "{line}");
    }
}

#[test]
fn no_shell_of_this_repository_ends_its_producer_early() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let (mut read, mut found, mut used) = (0, Vec::new(), Vec::new());
    for folder in FOLDERS {
        for entry in fs::read_dir(root.join(folder)).unwrap() {
            let path = entry.unwrap().path();
            let text = fs::read_to_string(&path).unwrap();
            if !text.contains("pipefail") && !text.contains("shell: bash") {
                continue;
            }
            read += 1;
            for line in early_readers(&text) {
                match KNOWN.iter().find(|(start, _)| line.starts_with(start)) {
                    Some((start, _)) => used.push(*start),
                    None => found.push(format!("{}: {line}", path.display())),
                }
            }
        }
    }
    assert!(read > 10, "only {read} scripts were read");
    assert!(
        found.is_empty(),
        "read the output whole before searching it, see the top of tests/early_readers.rs:\n{}",
        found.join("\n")
    );
    let unused: Vec<_> = KNOWN
        .iter()
        .filter(|(start, _)| !used.contains(start))
        .collect();
    assert!(unused.is_empty(), "no line starts so any more: {unused:?}");
}
