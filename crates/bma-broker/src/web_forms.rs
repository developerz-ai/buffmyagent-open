//! The spellings of a secret in a web page and in a URL or a form body, beside the plain and JSON
//! ones of `forms.rs` and `escape_forms.rs`. One table each, a row per encoder: what a bound
//! host's framework writes when it echoes a value.
//!
//! | URL encoder ([`URL_ENCODERS`]) | Written as it is, beside letters and digits | Space |
//! |---|---|---|
//! | `encodeURIComponent` | `-_.!~*'()` | `%20` |
//! | `encodeURI` | those and `;/?:@&=+$,#` | `%20` |
//! | a path segment by Go's `PathEscape` | `-_.~$&+=:@` | `%20` |
//! | Python's `quote` | `-_.~/` | `%20` |
//! | a form field by the URL standard, Java | `*-._` | `+` |
//! | Python's `quote_plus`, Go's `QueryEscape`, Ruby | `-_.~` | `+` |
//! | PHP's `urlencode` | `-_.` | `+` |
//! | .NET | `-_.!*()` | `+` |
//!
//! Each in upper and lower case hex. (RFC 3986's own set, and every byte escaped, are in
//! `forms.rs`.)
//!
//! | HTML encoder ([`HTML_ENCODERS`]) | Beside `&`, `<` and `>` |
//! |---|---|
//! | text content | nothing |
//! | an attribute by the HTML standard | `"`, with `<` and `>` as they are |
//! | PHP before 8.1 | `"` as `&quot;` |
//! | Ruby, Rails, .NET, most JavaScript | and `'` as `&#39;` |
//! | Python, React | and `'` as `&#x27;` |
//! | PHP 8.1 | and `'` as `&#039;` |
//! | XML | and `'` as `&apos;` |
//! | Go, Jinja | `"` as `&#34;`, `'` as `&#39;` |
//! | Go's templates | and `+` as `&#43;` |
//! | Handlebars | `"` as `&quot;`, `'` as `&#x27;`, a backtick and `=` as `&#x60;`, `&#x3D;` |
//! | Mustache | `'` as `&#39;`, and `/` as `&#x2F;` |
//! | OWASP's rule | `'` as `&#x27;`, `/` as `&#x2F;` |
//!
//! A value with none of these characters is one form for all of them. Buffers are sized before
//! they are written and wipe themselves, as in `escape_forms.rs`.

use zeroize::Zeroizing;

use crate::escape_forms::{Form, push_percent};

/// What a URL encoder leaves as it is beside letters and digits, and whether a space is `+`.
const URL_ENCODERS: [(&[u8], bool); 8] = [
    (b"-_.!~*'()", false),
    (b"-_.!~*'();/?:@&=+$,#", false),
    (b"-_.~$&+=:@", false),
    (b"-_.~/", false),
    (b"*-._", true),
    (b"-_.~", true),
    (b"-_.", true),
    (b"-_.!*()", true),
];

/// What an HTML encoder writes for a character.
type Replaced = &'static [(u8, &'static [u8])];

const HTML_ENCODERS: [Replaced; 12] = [
    &[(b'&', b"&amp;"), (b'<', b"&lt;"), (b'>', b"&gt;")],
    &[(b'&', b"&amp;"), (b'"', b"&quot;")],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&quot;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&quot;"),
        (b'\'', b"&#39;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&quot;"),
        (b'\'', b"&#x27;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&quot;"),
        (b'\'', b"&#039;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&quot;"),
        (b'\'', b"&apos;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&#34;"),
        (b'\'', b"&#39;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&#34;"),
        (b'\'', b"&#39;"),
        (b'+', b"&#43;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&quot;"),
        (b'\'', b"&#x27;"),
        (b'`', b"&#x60;"),
        (b'=', b"&#x3D;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&quot;"),
        (b'\'', b"&#39;"),
        (b'/', b"&#x2F;"),
        (b'`', b"&#x60;"),
        (b'=', b"&#x3D;"),
    ],
    &[
        (b'&', b"&amp;"),
        (b'<', b"&lt;"),
        (b'>', b"&gt;"),
        (b'"', b"&quot;"),
        (b'\'', b"&#x27;"),
        (b'/', b"&#x2F;"),
    ],
];

/// The longest a character is written: `&quot;`, `&#x27;`.
const LONGEST: usize = 6;

/// `value` as each encoder of the two tables writes it. Duplicates are the caller's to drop.
pub(crate) fn web_forms(value: &[u8]) -> Vec<Form> {
    let mut forms = Vec::with_capacity(2 * URL_ENCODERS.len() + HTML_ENCODERS.len());
    for (kept, plus) in URL_ENCODERS {
        for upper in [false, true] {
            forms.push(url_encoded(value, kept, plus, upper));
        }
    }
    forms.extend(HTML_ENCODERS.map(|replaced| html_encoded(value, replaced)));
    forms
}

fn url_encoded(value: &[u8], kept: &[u8], plus: bool, upper: bool) -> Form {
    let mut out = Zeroizing::new(Vec::with_capacity(value.len() * 3));
    for byte in value {
        match byte {
            b' ' if plus => out.push(b'+'),
            _ if byte.is_ascii_alphanumeric() || kept.contains(byte) => out.push(*byte),
            _ => push_percent(&mut out, *byte, upper),
        }
    }
    out
}

fn html_encoded(value: &[u8], replaced: Replaced) -> Form {
    let mut out = Zeroizing::new(Vec::with_capacity(value.len() * LONGEST));
    for byte in value {
        match replaced.iter().find(|(from, _)| from == byte) {
            Some((_, to)) => out.extend_from_slice(to),
            None => out.push(*byte),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_encoder_writes_more_than_the_buffer_was_sized_for() {
        for (_, to) in HTML_ENCODERS.into_iter().flatten() {
            assert!(to.len() <= LONGEST);
        }
        let every: Vec<u8> = (0..=255).collect();
        for form in web_forms(&every) {
            assert!(form.len() <= every.len() * LONGEST);
        }
    }
}
