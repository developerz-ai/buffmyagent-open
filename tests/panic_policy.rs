//! What a panic ends, held over the whole workspace (`crates/bma-types/src/contain.rs`).
//!
//! - The release profile unwinds. A test profile always does, so no other test would notice.
//! - Both programs install the hook that ends the process, in `main`, and nobody else sets a panic
//!   hook or catches a panic.
//! - Work a panic may end alone stands in [`MARKED`], and its files name nothing two calls share:
//!   no lock, no `static`, no atomic, no `Arc`, no task.
//!
//! Text rules, over the source without its comments and its tests. They find a name, not a lock
//! behind a function of another file: review covers that.

#[path = "support/lex.rs"]
mod lex;

use std::fs;
use std::path::{Path, PathBuf};

/// Each file that marks work, and the files with the code that work runs.
const MARKED: &[(&str, &[&str])] = &[
    (
        "crates/bma-broker/src/pipe.rs",
        &[
            "crates/bma-broker/src/decode.rs",
            "crates/bma-broker/src/redact.rs",
        ],
    ),
    (
        "crates/bma-exec/src/sql/classify.rs",
        &[
            "crates/bma-exec/src/sql/calls.rs",
            "crates/bma-exec/src/sql/lex.rs",
            "crates/bma-exec/src/sql/statement.rs",
        ],
    ),
];
/// Every program's `main`, which installs the hook.
const HOOKED: &[&str] = &["bins/bma-sidecar/src/main.rs", "bins/helper/src/main.rs"];
/// Catches a handler's panic in a host with no hook, as its comment says.
const CATCHES: &str = "crates/bma-tunnel/src/session.rs";
const OWN: &str = "crates/bma-types/src/contain.rs";
/// What two calls could share.
const SHARED: &[&str] = &[
    "Mutex",
    "RwLock",
    "Condvar",
    "OnceLock",
    "LazyLock",
    "OnceCell",
    "RefCell",
    "Arc",
    "Rc",
    "static",
    "thread_local",
    "lock",
    "async",
    "await",
    "tokio",
    "spawn",
    "channel",
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The code of a file: no comment, no literal, no test.
fn code_of(text: &str) -> String {
    lex::without_tests(&lex::split(text).code)
}

fn read(file: &str) -> String {
    code_of(&fs::read_to_string(root().join(file)).unwrap_or_else(|_| panic!("{file} is gone")))
}

/// The words of `code`, without lifetimes: `'static` is no `static`.
fn words(code: &str) -> Vec<&str> {
    let part = |c: char| c.is_alphanumeric() || c == '_';
    code.match_indices(part)
        .filter(|(at, _)| !code[..*at].ends_with(|c: char| part(c) || c == '\''))
        .map(|(at, _)| {
            let rest = &code[at..];
            &rest[..rest.find(|c| !part(c)).unwrap_or(rest.len())]
        })
        .collect()
}

/// What `code` names that two calls could share.
fn shared_in(code: &str) -> Vec<&str> {
    let mut found = words(code);
    found.retain(|word| SHARED.contains(word) || word.starts_with("Atomic"));
    found
}

/// The `panic` of the release profile, and of every profile that names one.
fn panics_of(manifest: &str) -> Vec<(&str, &str)> {
    let mut section = "";
    let mut found = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line;
        } else if let Some((key, value)) = line.split_once('=')
            && key.trim() == "panic"
            && section.starts_with("[profile.")
        {
            found.push((section, value.trim()));
        }
    }
    found
}

/// Every source file of the workspace's libraries and programs, without tests' own files.
fn sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    let mut files = Vec::new();
    for top in ["crates", "bins"] {
        for member in fs::read_dir(root().join(top)).unwrap() {
            let src = member.unwrap().path().join("src");
            if src.is_dir() {
                walk(&src, &mut files);
            }
        }
    }
    files
        .into_iter()
        .map(|path| {
            let name = path.strip_prefix(root()).unwrap().to_string_lossy();
            (
                name.replace('\\', "/"),
                code_of(&fs::read_to_string(&path).unwrap()),
            )
        })
        .collect()
}

/// The files whose code names one of `names`, sorted.
fn naming(names: &[&str]) -> Vec<String> {
    let mut files: Vec<String> = sources()
        .into_iter()
        .filter(|(_, code)| words(code).iter().any(|word| names.contains(word)))
        .map(|(name, _)| name)
        .collect();
    files.sort();
    files
}

#[test]
fn a_planted_shared_thing_or_aborting_profile_is_found() {
    let shared = "use std::sync::{Arc, Mutex};\nstatic SEEN: AtomicU64 = AtomicU64::new(0);\n";
    let found = ["Arc", "Mutex", "static", "AtomicU64", "AtomicU64"];
    assert_eq!(shared_in(shared), found);
    assert_eq!(shared_in("fn f() { let held = table.lock(); }"), ["lock"]);
    let own = "// a Mutex\nfn name() -> &'static str { \"lock\" }\nstruct Blocked;";
    // The word stands in a comment and in a literal, and nowhere in the code.
    assert_eq!(lex::split(own).literals, ["lock"]);
    assert_eq!(shared_in(&code_of(own)), [] as [&str; 0]);

    let manifest =
        "[profile.dev]\ndebug = 1\n[profile.release]\n# panic = \"unwind\"\npanic = \"abort\"\n";
    assert_eq!(panics_of(manifest), [("[profile.release]", "\"abort\"")]);
    assert_eq!(panics_of("[lints.clippy]\npanic = \"deny\"\n"), []);
}

#[test]
fn a_release_unwinds() {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).unwrap();
    assert_eq!(panics_of(&manifest), [("[profile.release]", "\"unwind\"")]);
}

#[test]
fn both_programs_install_the_hook_and_nobody_else_touches_panics() {
    assert_eq!(naming(&["set_hook", "take_hook"]), [OWN]);
    assert_eq!(naming(&["catch_unwind"]), [CATCHES, OWN]);
    let mut mains = naming(&["main"]);
    mains.retain(|file| file.ends_with("/main.rs"));
    assert_eq!(mains, HOOKED, "a program that is not in HOOKED");
    for file in HOOKED {
        let code = read(file);
        let main = &code[code.find("fn main()").expect("it has a main")..];
        assert!(main.contains("contain::install("), "{file}");
    }
}

#[test]
fn marked_work_shares_nothing_between_calls() {
    let mut marking = naming(&["contained", "Alone"]);
    marking.retain(|file| file != OWN);
    let listed: Vec<&str> = MARKED.iter().map(|(file, _)| *file).collect();
    assert_eq!(marking, listed, "a marked place that is not in MARKED");
    for (file, runs) in MARKED {
        for each in [file].into_iter().chain(*runs) {
            let code = read(each);
            assert_eq!(shared_in(&code), [] as [&str; 0], "{each}");
        }
    }
}
