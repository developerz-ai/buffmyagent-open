//! Text from a file or the cloud made safe to print on a terminal: no control character (below
//! 0x20, DEL, the C1 range), no escape sequence and no bidi or zero-width format character
//! survives, so a name cannot move the cursor,
//! rewrite a line already shown or change the terminal's state. Every line the commands print
//! goes through it ([`crate::cmd::common::out`], [`crate::cmd::common::refused`], [`say`]).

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
        if !c.is_control() && !is_format(c) {
            kept.push(c);
        }
    }
    kept
}

/// An invisible format character that can reorder or hide what is shown: bidi controls and
/// isolates, zero-width characters, the byte order mark, soft hyphen, interlinear annotation.
fn is_format(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
    )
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

    #[test]
    fn bidi_and_zero_width_characters_are_removed() {
        let hidden =
            "a\u{202e}b\u{2066}c\u{2069}d\u{200b}e\u{200d}f\u{feff}g\u{61c}h\u{2060}i\u{ad}j";
        assert_eq!(printable(hidden), "abcdefghij");
        assert_eq!(printable("\u{200e}phone\u{200f}"), "phone");
    }
}
