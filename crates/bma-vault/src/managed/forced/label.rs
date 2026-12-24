//! Whether a label reads as it looks: the person who types a value sees the label, the rule reads
//! its characters, and the two must be one.

use icu_properties::props::{DefaultIgnorableCodePoint, Script};
use icu_properties::{CodePointMapData, CodePointSetData};
use unicode_general_category::{GeneralCategory, get_general_category};

/// U+2800, a braille cell with no dot: a symbol that shows nothing.
const BLANK_SYMBOL: char = '\u{2800}';

/// Shows nothing, or is a white space that is not the space.
fn is_unseen(c: char) -> bool {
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
    (hidden && c != ' ')
        || c == BLANK_SYMBOL
        || CodePointSetData::new::<DefaultIgnorableCodePoint>().contains(c)
}

/// Whether a label reads as it looks: every character shows, the only white space is U+0020, and
/// its letters are of one script, apart from the combinations East Asian text really uses (Han
/// with Hiragana and Katakana, with Bopomofo, or with Hangul, each also with Latin).
#[must_use]
pub fn is_plain_label(label: &str) -> bool {
    let map = CodePointMapData::<Script>::new();
    let mut found: Vec<Script> = Vec::new();
    for c in label.chars() {
        if is_unseen(c) {
            return false;
        }
        let script = map.get(c);
        if script != Script::Common && script != Script::Inherited && !found.contains(&script) {
            found.push(script);
        }
    }
    let within = |allowed: &[Script]| found.iter().all(|script| allowed.contains(script));
    found.len() <= 1
        || within(&[
            Script::Latin,
            Script::Han,
            Script::Hiragana,
            Script::Katakana,
        ])
        || within(&[Script::Latin, Script::Han, Script::Bopomofo])
        || within(&[Script::Latin, Script::Han, Script::Hangul])
}
