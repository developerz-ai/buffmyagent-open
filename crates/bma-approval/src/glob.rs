//! The two pattern forms of match language v1. No regular expressions: a metacharacter in a
//! pattern is a literal.

/// Host glob: labels compared case-insensitively, `*` stands for exactly one label. So
/// `*.stripe.com` matches `api.stripe.com` and never `stripe.com.evil.test` or `stripe.com`.
#[must_use]
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('.').collect();
    let host: Vec<&str> = host.split('.').collect();
    pattern.len() == host.len()
        && pattern
            .iter()
            .zip(&host)
            .all(|(want, have)| *want == "*" || want.eq_ignore_ascii_case(have))
}

/// Path template: segments compared exactly, `*` stands for one non-empty segment, `**` (last
/// only) for the rest, one segment or more.
#[must_use]
pub fn path_matches(template: &str, path: &str) -> bool {
    let template: Vec<&str> = template.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    for (index, want) in template.iter().enumerate() {
        if *want == "**" && index + 1 == template.len() {
            return path.len() > index && path[index..].iter().any(|part| !part.is_empty());
        }
        let Some(have) = path.get(index) else {
            return false;
        };
        if !(*want == "*" && !have.is_empty() || want == have) {
            return false;
        }
    }
    template.len() == path.len()
}

/// The words of a tool name: split on `_`, `-`, `.` and at a lowercase-to-uppercase step,
/// lowercased. `refundPayment` is `refund`, `payment`.
#[must_use]
pub fn words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for character in name.chars() {
        if matches!(character, '_' | '-' | '.') {
            words.push(std::mem::take(&mut current));
            previous_lower = false;
            continue;
        }
        if character.is_uppercase() && previous_lower {
            words.push(std::mem::take(&mut current));
        }
        previous_lower = character.is_lowercase() || character.is_ascii_digit();
        current.extend(character.to_lowercase());
    }
    words.push(current);
    words.retain(|word| !word.is_empty());
    words
}

/// `true` when `wanted`, split into words the same way, appears as a run in `name`'s words. So
/// `transfer_funds` matches `transferFunds` and `bank.transfer_funds`, never `transfer`.
#[must_use]
pub fn has_word(name: &str, wanted: &str) -> bool {
    let have = words(name);
    let want = words(wanted);
    !want.is_empty() && have.windows(want.len()).any(|run| run == want.as_slice())
}

/// A host in one spelling: lowercase, without a trailing dot.
#[must_use]
pub fn normal_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// A path in one spelling: percent-escapes of unreserved characters decoded (RFC 3986 2.3, so
/// `%79` is `y` and `%2F` stays escaped), and no trailing slash except the root.
#[must_use]
pub fn normal_path(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(path.len());
    let mut index = 0;
    while index < bytes.len() {
        let decoded = (bytes[index] == b'%')
            .then(|| path.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .filter(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(byte));
        match decoded {
            Some(byte) => {
                out.push(byte);
                index += 3;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    while out.len() > 1 && out.ends_with(b"/") {
        out.pop();
    }
    // Only ASCII bytes were decoded, so a valid UTF-8 path stays valid.
    String::from_utf8_lossy(&out).into_owned()
}

/// The spellings of a path a rule is tested against: [`normal_path`] with dot segments removed
/// (RFC 3986 5.2.4), the same with `%2F` decoded as a separator, and the same with `;` parameters
/// cut from each segment. Servers differ on the last two, so a rule matching any of them gates.
#[must_use]
pub fn spellings(path: &str) -> Vec<String> {
    let base = without_dots(&normal_path(path));
    let slashed = without_dots(&normal_path(&base.replace("%2F", "/").replace("%2f", "/")));
    let unparam: Vec<&str> = base
        .split('/')
        .map(|segment| segment.split(';').next().unwrap_or(""))
        .collect();
    let unparam = without_dots(&normal_path(&unparam.join("/")));
    let mut all = vec![base, slashed, unparam];
    all.dedup();
    all
}

/// Removes `.` and `..` segments, as RFC 3986 5.2.4 does for an absolute path.
fn without_dots(path: &str) -> String {
    if !path.starts_with('/') {
        return path.to_owned();
    }
    let mut kept: Vec<&str> = Vec::new();
    for segment in path.split('/').skip(1) {
        match segment {
            "." => {}
            ".." => {
                kept.pop();
            }
            other => kept.push(other),
        }
    }
    let joined = format!("/{}", kept.join("/"));
    if joined.len() > 1 && joined.ends_with('/') {
        joined.trim_end_matches('/').to_owned()
    } else {
        joined
    }
}
