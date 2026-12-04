//! Just enough of Rust's lexer for the policy rules: string literals apart from code (a `'"'`
//! char literal, escapes and raw strings included), comments dropped, and `#[cfg(test)]` items
//! removed by their braces, wherever they are in a file.

/// A source file: its code, every literal replaced by `""`, and the literals' contents.
pub struct Split {
    pub code: String,
    pub literals: Vec<String>,
}

fn ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Splits `text` into code and literals, dropping comments.
pub fn split(text: &str) -> Split {
    let chars: Vec<char> = text.chars().collect();
    let (mut code, mut literals) = (String::new(), Vec::new());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let prev_ident = i > 0 && ident(chars[i - 1]);
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let mut depth = 0;
            while i < chars.len() {
                if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
        } else if c == 'r' && !prev_ident && matches!(next, Some('"' | '#')) {
            let mut hashes = 0;
            let mut j = i + 1;
            while chars.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if chars.get(j) != Some(&'"') {
                code.push(c);
                i += 1;
                continue;
            }
            let start = j + 1;
            let mut end = start;
            while end < chars.len() {
                let closes =
                    chars[end] == '"' && (1..=hashes).all(|k| chars.get(end + k) == Some(&'#'));
                if closes {
                    break;
                }
                end += 1;
            }
            literals.push(chars[start..end.min(chars.len())].iter().collect());
            code.push_str("\"\"");
            i = end + 1 + hashes;
        } else if c == '"' {
            let mut j = i + 1;
            let mut text = String::new();
            while j < chars.len() && chars[j] != '"' {
                if chars[j] == '\\' {
                    j += 1;
                }
                if let Some(ch) = chars.get(j) {
                    text.push(*ch);
                }
                j += 1;
            }
            literals.push(text);
            code.push_str("\"\"");
            i = j + 1;
        } else if c == '\'' {
            // A char literal (`'x'`, `'\''`, `'"'`), else a lifetime or a label.
            let close = if next == Some('\\') {
                (i + 2..chars.len()).find(|j| chars[*j] == '\'')
            } else {
                (chars.get(i + 2) == Some(&'\'')).then_some(i + 2)
            };
            match close {
                Some(end) => {
                    code.push_str("' '");
                    i = end + 1;
                }
                None => {
                    code.push(c);
                    i += 1;
                }
            }
        } else {
            code.push(c);
            i += 1;
        }
    }
    Split { code, literals }
}

/// `code` (from [`split`]) without its test items: each item under `#[cfg(test)]` or
/// `#[cfg(all(test, ...))]`, to its `;` or the end of its braces.
pub fn without_tests(code: &str) -> String {
    let mut out = String::new();
    let mut rest = code;
    while let Some(at) = rest.find("#[cfg(") {
        let after = &rest[at..];
        let Some(close) = after.find(']') else {
            break;
        };
        let attribute = &after[..=close];
        // Only `cfg(test)` and `cfg(all(test, ...))` mark test code: `any(test, x)` or
        // `not(any(test, x))` are built outside tests too.
        let inner: String = attribute
            .trim_start_matches("#[cfg(")
            .trim_end_matches(")]")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let test = inner == "test" || inner.starts_with("all(test,");
        if !test {
            out.push_str(&rest[..at + close + 1]);
            rest = &rest[at + close + 1..];
            continue;
        }
        out.push_str(&rest[..at]);
        let item = &after[close + 1..];
        let mut depth = 0usize;
        let mut end = item.len();
        for (index, ch) in item.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = index + 1;
                        break;
                    }
                }
                ';' if depth == 0 => {
                    end = index + 1;
                    break;
                }
                _ => {}
            }
        }
        rest = &item[end..];
    }
    out.push_str(rest);
    out
}
