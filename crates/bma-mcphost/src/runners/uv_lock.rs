//! What `uv pip compile` writes, read: the hashes of a version, its wheels that fit this machine, and
//! the same lock with one file left of it.

fn normalize(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', '.'], "-")
}

/// True when a lock line's head (`name==version`) is `name` at `version`, names compared
/// normalized (PEP 503).
fn is_entry(head: &str, name: &str, version: &str) -> bool {
    head.split_once("==")
        .is_some_and(|(n, v)| normalize(n) == normalize(name) && v == version)
}

fn sha256(hex: &str) -> Option<String> {
    let whole = hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit());
    whole.then(|| format!("sha256:{}", hex.to_ascii_lowercase()))
}

/// The wheels of `name==version` in a `pylock.toml` of `uv`, which lists those that fit the machine
/// it was made on: each an indented line, or the only one beside the key.
#[must_use]
pub(crate) fn wheels_of(lock: &str, name: &str, version: &str) -> Vec<String> {
    let of_it = |package: &&str| {
        let field = |key: &str| {
            let mut lines = package.lines();
            lines.find_map(|line| line.strip_prefix(key)?.strip_suffix('"'))
        };
        field("version = \"") == Some(version)
            && field("name = \"").is_some_and(|its| normalize(its) == normalize(name))
    };
    let packages = lock.split("[[packages]]").filter(of_it);
    let wheels = packages.flat_map(|package| {
        let mut lines = package.lines();
        let first = lines.find(|line| line.starts_with("wheels = "));
        first
            .into_iter()
            .chain(lines.take_while(|line| line.starts_with(' ')))
    });
    wheels
        .flat_map(|line| line.split("sha256 = \"").skip(1))
        .filter_map(|rest| sha256(rest.split('"').next()?))
        .collect()
}

/// The `sha256:<hex>` hashes `lock` lists for `name==version`.
#[must_use]
pub(crate) fn hashes_of(lock: &str, name: &str, version: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut inside = false;
    for line in lock.lines() {
        let trimmed = line.trim().trim_end_matches('\\').trim();
        if !line.starts_with([' ', '\t']) {
            inside = is_entry(
                trimmed.split_whitespace().next().unwrap_or(""),
                name,
                version,
            );
        }
        if inside {
            for word in trimmed.split_whitespace() {
                found.extend(word.strip_prefix("--hash=sha256:").and_then(sha256));
            }
        }
    }
    found
}

/// `lock` with the hashes of `name==version` cut to `keep`.
#[must_use]
pub(crate) fn narrowed(lock: &str, name: &str, version: &str, keep: &str) -> String {
    let keep = format!("--hash={keep}");
    let mut out = String::new();
    let mut inside = false;
    for line in lock.lines() {
        if !line.starts_with([' ', '\t']) {
            let head = line.split_whitespace().next().unwrap_or("");
            inside = is_entry(head, name, version);
            if inside {
                out.push_str(&format!("{head} {keep}\n"));
                continue;
            }
        }
        if inside {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As uv 0.14 writes it: one wheel beside the key, several on a line each, the archive apart.
    #[test]
    fn the_wheels_of_one_package_are_read_and_no_other_file() {
        let hash = |pair: &str| pair.repeat(32);
        let file =
            |of: &str| format!("{{ url = \"https://x\", hashes = {{ sha256 = \"{of}\" }} }}");
        let (one, two, other, archive) = (hash("ab"), hash("CD"), hash("ef"), hash("01"));
        let lock = format!(
            "lock-version = \"1.0\"\n\n\
             [[packages]]\nname = \"helper-lib\"\nversion = \"1.0\"\nwheels = [{}]\n\n\
             [[packages]]\nname = \"example-server\"\nversion = \"1.0\"\nsdist = {}\n\
             wheels = [\n    {},\n    {},\n]\n\n",
            file(&other),
            file(&archive),
            file(&one),
            file(&two)
        );
        let of = |name, version| wheels_of(&lock, name, version);
        let both = [one, two].map(|hex| format!("sha256:{}", hex.to_lowercase()));
        assert_eq!(of("Example_Server", "1.0"), both);
        assert_eq!(of("helper-lib", "1.0"), [format!("sha256:{other}")]);
        assert!(of("example-server", "2.0").is_empty());
        assert!(of("absent", "1.0").is_empty());
    }
}
