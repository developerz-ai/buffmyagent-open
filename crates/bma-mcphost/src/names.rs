//! The grammars a pin's names and versions must match. Each is a plain byte check, narrower
//! than what the registries accept where they differ: refusing an odd name is always safe.

fn clean(text: &str) -> bool {
    !text.is_empty()
        && !text.starts_with('-')
        && !text.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// An npm package name: `name` or `@scope/name`, lowercase `a-z 0-9 - . _ ~`, not starting with
/// `.` or `_`, at most 214 bytes. A git, URL, file or `user/repo` spec has a `:` or a second `/`
/// and is refused.
#[must_use]
pub fn is_npm_name(name: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && !p.starts_with(['.', '_'])
            && p.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'-' | b'.' | b'_' | b'~')
            })
    };
    if !clean(name) || name.len() > 214 {
        return false;
    }
    match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, rest)| part(scope) && part(rest)),
        None => part(name),
    }
}

fn number(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 16
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
}

fn identifiers(text: &str) -> bool {
    text.split('.').all(|id| {
        !id.is_empty()
            && id.len() <= 64
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// An exact semantic version, `1.2.3`, `1.2.3-rc.1`, `1.2.3+build.5`. No range, tag or `v`.
#[must_use]
pub fn is_semver(version: &str) -> bool {
    if !clean(version) || version.len() > 128 {
        return false;
    }
    let (rest, build) = match version.split_once('+') {
        Some((rest, build)) => (rest, Some(build)),
        None => (version, None),
    };
    let (core, pre) = match rest.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (rest, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| number(p))
        && pre.is_none_or(identifiers)
        && build.is_none_or(identifiers)
}

/// A Python distribution name (PEP 508): ASCII letters and digits, with `.`, `_`, `-` inside.
#[must_use]
pub fn is_py_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    clean(name)
        && name.len() <= 128
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// An exact PEP 440 version: a release `1.2.3`, optionally `aN`, `bN`, `rcN`, `.postN`, `.devN`.
/// No operator, wildcard, comma or local label.
#[must_use]
pub fn is_pep440(version: &str) -> bool {
    if !clean(version) || version.len() > 64 {
        return false;
    }
    let mut rest = version;
    for suffix in [".dev", ".post"] {
        if let Some((head, n)) = rest.rsplit_once(suffix) {
            if !number(n) {
                return false;
            }
            rest = head;
        }
    }
    for pre in ["rc", "a", "b"] {
        if let Some(at) = rest.find(pre) {
            if !number(&rest[at + pre.len()..]) {
                return false;
            }
            rest = &rest[..at];
            break;
        }
    }
    !rest.is_empty() && rest.split('.').all(number)
}

/// A label: a docker tag or a version label, `[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}`.
#[must_use]
pub fn is_label(label: &str) -> bool {
    clean(label)
        && label.len() <= 128
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'+'))
}

fn image_part(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 128
        && part.as_bytes()[0].is_ascii_alphanumeric()
        && part
            .bytes()
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && part.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn registry(part: &str) -> bool {
    let (host, port) = match part.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (part, None),
    };
    (host.contains('.') || host == "localhost" || port.is_some())
        && image_part(host)
        && port.is_none_or(number)
}

/// A docker image name with no tag and no digest: `[registry[:port]/]path/name`, lowercase. A
/// tag (`:x` on the last part), an `@`, a flag or whitespace is refused.
#[must_use]
pub fn is_docker_image(image: &str) -> bool {
    if !clean(image) || image.len() > 255 || image.contains('@') {
        return false;
    }
    let parts: Vec<&str> = image.split('/').collect();
    let (first, rest) = match parts.split_first() {
        Some(split) => split,
        None => return false,
    };
    let first_ok = if rest.is_empty() {
        image_part(first)
    } else {
        image_part(first) || registry(first)
    };
    first_ok && rest.iter().all(|part| image_part(part))
}

/// The registry part of a docker image (`host[:port]` before the first `/`), as docker reads it:
/// a first part with a `.` or a `:`, or `localhost`. `None` for Docker Hub.
#[must_use]
pub fn docker_registry(image: &str) -> Option<&str> {
    let (first, _) = image.split_once('/')?;
    let host = first.split_once(':').map_or(first, |(host, _)| host);
    (first.contains(['.', ':']) || host == "localhost").then_some(first)
}

/// A registry on the person's own network: `localhost`, an IP literal, a single label, or a
/// `.local`, `.internal`, `.localhost`, `.lan` or `.home.arpa` name. Docker would dial it from
/// this machine, so only a registry the person listed here may be named.
#[must_use]
pub fn is_private_registry(registry: &str) -> bool {
    let host = registry.trim_start_matches('[');
    let host = match host.split_once(']') {
        Some((literal, _)) => literal,
        None => host.split_once(':').map_or(host, |(host, _)| host),
    };
    let host = host.to_ascii_lowercase();
    host.parse::<std::net::IpAddr>().is_ok()
        || host == "localhost"
        || !host.contains('.')
        || [".local", ".internal", ".localhost", ".lan", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
}
