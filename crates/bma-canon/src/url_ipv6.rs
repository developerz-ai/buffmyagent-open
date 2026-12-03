//! The IPv6 host rule of the canonical URL: bracketed, lowercase, compressed per RFC 5952.

/// Lowercase hex digit.
fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// `^[0-9a-f]{1,4}$`, as a number.
fn ipv6_group(group: &str) -> Option<u16> {
    let hex = (1..=4).contains(&group.len()) && group.bytes().all(lower_hex);
    hex.then(|| u16::from_str_radix(group, 16).ok()).flatten()
}

fn ipv6_half(half: &str) -> Option<Vec<u16>> {
    if half.is_empty() {
        return Some(Vec::new());
    }
    half.split(':').map(ipv6_group).collect()
}

/// The eight groups of an IPv6 address in hex text form. No zone, no dotted tail.
fn ipv6_groups(text: &str) -> Option<Vec<u16>> {
    let halves: Vec<&str> = text.split("::").collect();
    let (head, tail) = match halves.as_slice() {
        [whole] => {
            let groups = ipv6_half(whole)?;
            return (groups.len() == 8).then_some(groups);
        }
        [head, tail] => (ipv6_half(head)?, ipv6_half(tail)?),
        _ => return None,
    };
    let present = head.len() + tail.len();
    if present > 7 {
        return None;
    }
    let mut groups = head;
    groups.resize(8 - tail.len(), 0);
    groups.extend(tail);
    Some(groups)
}

/// RFC 5952: lowercase, no leading zeros, the longest run of two or more zero groups as `::`.
fn format_ipv6(groups: &[u16]) -> String {
    let (mut best_start, mut best_length, mut run_start) = (None, 1, None);
    for (index, &group) in groups.iter().enumerate() {
        if group != 0 {
            run_start = None;
            continue;
        }
        let start = *run_start.get_or_insert(index);
        if index - start + 1 > best_length {
            best_start = Some(start);
            best_length = index - start + 1;
        }
    }
    let hex = |slice: &[u16]| {
        let parts: Vec<String> = slice.iter().map(|group| format!("{group:x}")).collect();
        parts.join(":")
    };
    match best_start {
        None => hex(groups),
        Some(start) => {
            let (head, rest) = groups.split_at(start);
            format!(
                "{}::{}",
                hex(head),
                hex(rest.get(best_length..).unwrap_or_default())
            )
        }
    }
}

pub(crate) fn ipv6_rule(bracketed: &str) -> Option<&'static str> {
    let Some(text) = bracketed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    else {
        return Some("IPv6 host is not closed by a bracket");
    };
    let Some(groups) = ipv6_groups(text) else {
        return Some("IPv6 host is not lowercase hex groups");
    };
    (format_ipv6(&groups) != text).then_some("IPv6 host is not compressed per RFC 5952")
}
