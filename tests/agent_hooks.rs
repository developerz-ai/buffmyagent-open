//! `.claude/hooks/format-edited.sh`, run as Claude Code runs it after an edit: the event on stdin,
//! exit 2 to show the agent what is wrong. Unix alone: the hook is for a person's own machine, and
//! `bin/check` formats on every system.
#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const UGLY: &str = "mod child;\nfn  main( ){let x=1;child::a(x)}\n";
const NEAT: &str = "mod child;\nfn main() {\n    let x = 1;\n    child::a(x)\n}\n";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// A checkout with this repository's toolchain and edition, removed when the test ends.
struct Checkout(PathBuf);

impl Checkout {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("bma-hook-{name}-{}", std::process::id()));
        fs::create_dir_all(dir.join("src")).unwrap();
        for file in ["rust-toolchain.toml", "Cargo.toml"] {
            fs::copy(root().join(file), dir.join(file)).unwrap();
        }
        let init = Command::new("git")
            .args(["init", "-q"])
            .current_dir(&dir)
            .status();
        assert!(init.unwrap().success());
        Self(dir)
    }

    fn write(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join("src").join(name);
        fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The hook after an edit of `path`.
fn edited(path: &Path) -> Output {
    let mut hook = Command::new(root().join(".claude/hooks/format-edited.sh"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let event = format!(
        r#"{{"tool_name":"Edit","tool_input":{{"file_path":"{}","new_string":"\"file_path\": \"/etc/x.rs\""}}}}"#,
        path.display()
    );
    hook.stdin
        .take()
        .unwrap()
        .write_all(event.as_bytes())
        .unwrap();
    hook.wait_with_output().unwrap()
}

#[test]
fn an_edited_file_is_formatted_and_the_modules_it_declares_are_left_alone() {
    let checkout = Checkout::new("neat");
    let child = checkout.write("child.rs", "pub fn  a( _x: i32){}\n");
    let main = checkout.write("main.rs", UGLY);
    let ran = edited(&main);
    assert!(ran.status.success(), "{ran:?}");
    assert_eq!(fs::read_to_string(&main).unwrap(), NEAT);
    assert_eq!(
        fs::read_to_string(&child).unwrap(),
        "pub fn  a( _x: i32){}\n"
    );
    // Neat already: not written again, so nothing that watches the file starts over.
    let before = fs::metadata(&main).unwrap().modified().unwrap();
    assert!(edited(&main).status.success());
    assert_eq!(fs::metadata(&main).unwrap().modified().unwrap(), before);
}

#[test]
fn a_file_that_does_not_parse_is_shown_and_kept() {
    let checkout = Checkout::new("broken");
    let broken = checkout.write("main.rs", "fn main( {\n");
    let ran = edited(&broken);
    assert_eq!(ran.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&ran.stderr).contains("does not parse"));
    assert_eq!(fs::read_to_string(&broken).unwrap(), "fn main( {\n");
}

#[test]
fn a_file_of_another_kind_or_another_repository_is_no_business_of_the_hook() {
    let checkout = Checkout::new("other");
    let notes = checkout.write("notes.md", "fn  main( ){}\n");
    fs::remove_file(checkout.0.join("rust-toolchain.toml")).unwrap();
    let theirs = checkout.write("main.rs", UGLY);
    for path in [&notes, &theirs, &checkout.0.join("src/gone.rs")] {
        let ran = edited(path);
        assert!(ran.status.success() && ran.stderr.is_empty(), "{ran:?}");
    }
    assert_eq!(fs::read_to_string(&notes).unwrap(), "fn  main( ){}\n");
    assert_eq!(fs::read_to_string(&theirs).unwrap(), UGLY);
}
