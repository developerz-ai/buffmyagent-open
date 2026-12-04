//! The digest of a full lock: every package a server installs, transitive ones included, as
//! `mcp.resolve` answers it and `buffmyagent stdio pins add --lock` approves it. An install whose
//! own lock hashes to anything else is refused (`X_HELPER_MCP_UNPINNED`, cause `lock_changed`).
//!
//! | Runner | Lines, sorted, one per package, then SHA-256 of their text joined by `\n` |
//! |---|---|
//! | `npx` | `<path in package-lock.json> <version> <integrity>`, the root package excluded |
//! | `uvx` | `<name>==<version> <hash> <hash> ...` from `uv pip compile --generate-hashes`, names normalized (PEP 503), hashes sorted |
//!
//! `docker` and `binary` pins are content-addressed already and carry no lock.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// 64 lower-case hex digits.
#[must_use]
pub fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn digest(mut lines: Vec<String>) -> String {
    lines.sort();
    hex::encode(Sha256::digest(lines.join("\n").as_bytes()))
}

/// The digest of an npm `package-lock.json` (v2 or v3 `packages`); `None` when it is not one.
#[must_use]
pub fn npm(lock: &Value) -> Option<String> {
    let packages = lock.get("packages")?.as_object()?;
    let mut lines = Vec::new();
    for (path, entry) in packages {
        if path.is_empty() {
            continue;
        }
        let field = |name: &str| entry.get(name).and_then(Value::as_str).unwrap_or("");
        lines.push(format!(
            "{path} {} {}",
            field("version"),
            field("integrity")
        ));
    }
    Some(digest(lines))
}

/// The digest of `uv pip compile --generate-hashes` output.
#[must_use]
pub fn uv(lock: &str) -> String {
    let mut lines = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    for line in lock.lines() {
        let trimmed = line.trim().trim_end_matches('\\').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            if let Some((head, hashes)) = current.take() {
                lines.push(entry(&head, hashes));
            }
            let head = trimmed.split_whitespace().next().unwrap_or("");
            let normalized = match head.split_once("==") {
                Some((name, version)) => format!(
                    "{}=={version}",
                    name.to_ascii_lowercase().replace(['_', '.'], "-")
                ),
                None => head.to_owned(),
            };
            current = Some((normalized, Vec::new()));
        }
        if let Some((_, hashes)) = current.as_mut() {
            hashes.extend(
                trimmed
                    .split_whitespace()
                    .filter_map(|word| word.strip_prefix("--hash="))
                    .map(str::to_ascii_lowercase),
            );
        }
    }
    if let Some((head, hashes)) = current {
        lines.push(entry(&head, hashes));
    }
    digest(lines)
}

fn entry(head: &str, mut hashes: Vec<String>) -> String {
    hashes.sort();
    hashes.dedup();
    format!("{head} {}", hashes.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transitive_change_changes_the_digest_and_layout_does_not() {
        let one =
            "a==1.0 \\\n    --hash=sha256:AA \\\n    --hash=sha256:bb\nb==2.0 --hash=sha256:cc\n";
        let same = "# header\nB==2.0 --hash=sha256:cc\na==1.0 --hash=sha256:bb --hash=sha256:aa\n";
        let other = "a==1.0 --hash=sha256:aa --hash=sha256:bb\nb==2.1 --hash=sha256:cc\n";
        assert_eq!(uv(one), uv(same));
        assert_ne!(uv(one), uv(other));
        let lock = serde_json::json!({ "packages": {
            "": {}, "node_modules/a": { "version": "1.0.0", "integrity": "sha512-x" },
            "node_modules/b": { "version": "2.0.0", "integrity": "sha512-y" } } });
        let mut changed = lock.clone();
        changed["packages"]["node_modules/b"]["version"] = "2.0.1".into();
        assert_ne!(npm(&lock), npm(&changed));
        assert!(is_digest(&npm(&lock).unwrap()));
    }
}
