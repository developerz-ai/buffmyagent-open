//! Text from a file or the cloud made safe to print on a terminal: no control character (below
//! 0x20, DEL, the C1 range) and no escape sequence survives, so a name cannot move the cursor,
//! rewrite a line already shown or change the terminal's state. Every line the commands print
//! goes through it ([`crate::cmd::local::out`], [`crate::cmd::local::refused`], [`say`]).

/// `text` with every escape sequence and control character removed. A line break inside it is
/// removed too: one field never spans two lines.
#[must_use]
pub fn printable(text: &str) -> String {
    let mut kept = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            match chars.peek() {
                // CSI: parameters and intermediates up to a final byte 0x40..=0x7e.
                Some('[') => {
                    chars.next();
                    for next in chars.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&next) {
                            break;
                        }
                    }
                }
                // OSC, DCS, PM, APC, SOS: up to BEL or ESC \.
                Some(']' | 'P' | '^' | '_' | 'X') => {
                    chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\u{7}'
                            || (next == '\u{1b}' && chars.next_if_eq(&'\\').is_some())
                        {
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if !c.is_control() {
            kept.push(c);
        }
    }
    kept
}

/// Each line of `text` made [`printable`], the line breaks kept.
#[must_use]
pub fn printable_lines(text: &str) -> String {
    text.split('\n')
        .map(printable)
        .collect::<Vec<_>>()
        .join("\n")
}

/// One line on stderr, made printable.
pub fn say(text: &str) {
    eprintln!("{}", printable_lines(text));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_and_escape_sequences_are_removed() {
        assert_eq!(printable("a phone"), "a phone");
        assert_eq!(printable("ev\u{1b}[2K\u{1b}[1Ail"), "evil");
        assert_eq!(printable("x\u{1b}]0;title\u{7}y"), "xy");
        assert_eq!(printable("x\u{1b}]8;;u\u{1b}\\y"), "xy");
        assert_eq!(printable("a\rb\nc\td\u{7f}e\u{9b}f\u{0}"), "abcdef");
        assert_eq!(printable("é ü 日本"), "é ü 日本");
        assert_eq!(printable_lines("a\u{1b}[31m\nb"), "a\nb");
    }
}
