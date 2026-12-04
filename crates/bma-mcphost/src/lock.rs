//! The digest of a full lock: every package a server installs, transitive ones included, as
//! `mcp.resolve` answers it and `buffmyagent stdio pins add --lock` approves it. An install whose
//! own lock hashes to anything else is refused (`X_HELPER_MCP_UNPINNED`, cause `lock_changed`).
//!
//! | Runner | Lines, sorted, one per package, then SHA-256 of their text joined by `\n` |
//! |---|---|
//! | `npx` | `<path in package-lock.json> <version> <resolved> <integrity>`, the root package excluded |
//! | `uvx` | `<name>==<version> <hash> <hash> ...` from `uv pip compile --generate-hashes`, names normalized (PEP 503), hashes sorted |
//!
//! A lock the digest cannot bind is refused (`None`; the caller answers `X_HELPER_MCP_UNPINNED`,
//! cause `lock_source`): an npm entry with no `integrity` (a git dependency: its commit is only
//! in `resolved`, and a moved branch would install other code), or whose `resolved` is not an
//! `https` tarball on the registry host the server's own package came from (git, `file:`, plain
//! http, another host, a link). An entry bundled inside its parent's tarball is bound by the
//! parent. A uv entry that is a direct URL, has no hash, or a line naming another index, find
//! links or an editable install.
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

fn field<'a>(entry: &'a Value, name: &str) -> Option<&'a str> {
    entry.get(name).and_then(Value::as_str)
}

/// The host of an `https://host/...` URL, with no user part; `None` for anything else.
fn https_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let host = rest.split('/').next()?;
    (!host.is_empty() && !host.contains(['@', '\\', '?', '#'])).then_some(host)
}

/// The digest of an npm `package-lock.json` (v2 or v3 `packages`) whose server package is `root`
/// (`node_modules/<name>`); `None` when it is not one or an entry cannot be bound.
#[must_use]
pub fn npm(lock: &Value, root: &str) -> Option<String> {
    let packages = lock.get("packages")?.as_object()?;
    let registry = https_host(field(packages.get(root)?, "resolved")?)?.to_owned();
    let mut lines = Vec::new();
    for (path, entry) in packages {
        if path.is_empty() {
            continue;
        }
        if entry.get("inBundle").and_then(Value::as_bool) == Some(true) {
            lines.push(format!(
                "{path} {} bundled",
                field(entry, "version").unwrap_or("")
            ));
            continue;
        }
        let resolved = field(entry, "resolved")?;
        let integrity = field(entry, "integrity").filter(|i| !i.is_empty())?;
        if entry.get("link").is_some() || https_host(resolved) != Some(registry.as_str()) {
            return None;
        }
        lines.push(format!(
            "{path} {} {resolved} {integrity}",
            field(entry, "version").unwrap_or("")
        ));
    }
    Some(digest(lines))
}

/// The digest of `uv pip compile --generate-hashes` output; `None` when an entry cannot be
/// bound (a direct URL, no hash) or a line names another index, find links or an editable.
#[must_use]
pub fn uv(lock: &str) -> Option<String> {
    let mut lines = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    for line in lock.lines() {
        let trimmed = line.trim().trim_end_matches('\\').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with([' ', '\t']) {
            if trimmed.starts_with('-') || trimmed.contains(" @ ") || trimmed.contains("://") {
                return None;
            }
            if let Some((head, hashes)) = current.take() {
                lines.push(entry(&head, hashes)?);
            }
            let head = trimmed.split_whitespace().next().unwrap_or("");
            let (name, version) = head.split_once("==")?;
            let normalized = format!(
                "{}=={version}",
                name.to_ascii_lowercase().replace(['_', '.'], "-")
            );
            current = Some((normalized, Vec::new()));
        }
        for word in trimmed
            .split_whitespace()
            .skip_while(|w| !w.starts_with("--"))
        {
            // Any option but a hash (an index, find links) makes the lock unbindable.
            let hash = word.strip_prefix("--hash=")?;
            if let Some((_, hashes)) = current.as_mut() {
                hashes.push(hash.to_ascii_lowercase());
            }
        }
    }
    if let Some((head, hashes)) = current {
        lines.push(entry(&head, hashes)?);
    }
    Some(digest(lines))
}

fn entry(head: &str, mut hashes: Vec<String>) -> Option<String> {
    if hashes.is_empty() {
        return None;
    }
    hashes.sort();
    hashes.dedup();
    Some(format!("{head} {}", hashes.join(" ")))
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
        let tgz = |name: &str| format!("https://registry.npmjs.org/{name}/-/{name}.tgz");
        let lock = serde_json::json!({ "packages": {
            "": {},
            "node_modules/a": { "version": "1.0.0", "resolved": tgz("a"), "integrity": "sha512-x" },
            "node_modules/b": { "version": "2.0.0", "resolved": tgz("b"), "integrity": "sha512-y" } } });
        let mut changed = lock.clone();
        changed["packages"]["node_modules/b"]["version"] = "2.0.1".into();
        assert_ne!(
            npm(&lock, "node_modules/a"),
            npm(&changed, "node_modules/a")
        );
        assert!(is_digest(&npm(&lock, "node_modules/a").unwrap()));
    }

    #[test]
    fn a_lock_the_digest_cannot_bind_is_refused() {
        for bad in [
            "a @ https://example.com/a.whl --hash=sha256:aa\n",
            "a==1.0\n",
            "--extra-index-url https://example.com/simple\na==1.0 --hash=sha256:aa\n",
            "--find-links /tmp\na==1.0 --hash=sha256:aa\n",
            "-e ./a\n",
        ] {
            assert_eq!(uv(bad), None, "{bad}");
        }
        let root = serde_json::json!({ "version": "1.0.0", "integrity": "sha512-x",
            "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz" });
        for dep in [
            serde_json::json!({ "version": "1.0.0", "resolved": "git+https://example.com/b.git#main" }),
            serde_json::json!({ "version": "1.0.0", "resolved": "https://registry.npmjs.org/b.tgz" }),
            serde_json::json!({ "version": "1.0.0", "integrity": "sha512-y",
                "resolved": "https://user@registry.npmjs.org/b.tgz" }),
            serde_json::json!({ "version": "1.0.0", "integrity": "sha512-y",
                "resolved": "https://registry.example.com/b.tgz" }),
            serde_json::json!({ "version": "1.0.0", "integrity": "sha512-y", "link": true,
                "resolved": "https://registry.npmjs.org/b.tgz" }),
        ] {
            let lock = serde_json::json!({ "packages": { "": {}, "node_modules/a": root,
                "node_modules/b": dep } });
            assert_eq!(npm(&lock, "node_modules/a"), None, "{dep}");
        }
    }
}
