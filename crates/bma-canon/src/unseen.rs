//! Which characters a person cannot see in a text they are shown. One rule for every such text:
//! a plain value in a canonical request, a label of a credential form.

use icu_properties::CodePointSetData;
use icu_properties::props::DefaultIgnorableCodePoint;
use unicode_general_category::{GeneralCategory, get_general_category};

/// U+2800, a braille cell with no dot: a symbol that shows nothing.
const BLANK_SYMBOL: char = '\u{2800}';

/// U+0020, and the no-break spaces typography puts before a colon: U+00A0, U+202F.
#[must_use]
pub fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\u{a0}' | '\u{202f}')
}

/// Shows nothing, changes how its neighbours show, or is a white space other than
/// [`is_space`]: a control, format, unassigned or private use character, a line or paragraph
/// separator, any other space separator, a default-ignorable character, U+2800.
#[must_use]
pub fn is_unseen(c: char) -> bool {
    let hidden = matches!(
        get_general_category(c),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::Surrogate
            | GeneralCategory::PrivateUse
            | GeneralCategory::Unassigned
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
            | GeneralCategory::SpaceSeparator
    );
    (hidden && !is_space(c))
        || c == BLANK_SYMBOL
        || CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_shows_and_what_hides_or_reorders_does_not() {
        for c in "Zürich 😀 ação\u{301} 東京 a\u{a0}b\u{202f}c".chars() {
            assert!(!is_unseen(c), "{c:?}");
        }
        for c in [
            '\0',
            '\n',
            '\t',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{200b}',
            '\u{200f}',
            '\u{202e}',
            '\u{2028}',
            '\u{2029}',
            '\u{2060}',
            '\u{2066}',
            '\u{2800}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e000}',
            '\u{378}',
            '\u{e0041}',
        ] {
            assert!(is_unseen(c), "{c:?}");
        }
    }
}
