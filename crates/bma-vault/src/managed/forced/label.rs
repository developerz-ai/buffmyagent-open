//! Whether a label reads as it looks: the person who types a value sees the label, the rule reads
//! its characters, and the two must be one.

use bma_canon::is_unseen;
use icu_properties::CodePointMapData;
use icu_properties::props::Script;
use unicode_general_category::{GeneralCategory, get_general_category};

use super::lookalike::has_drawn_letter;
use super::{is_letter, is_mark};

/// Part of a word: a letter, or a mark on one.
fn in_word(c: char) -> bool {
    is_letter(c) || is_mark(c) || get_general_category(c) == GeneralCategory::SpacingMark
}

/// Whether the letters of `word` are of one script, or of a combination East Asian text really
/// uses (Han with Hiragana and Katakana, with Bopomofo, or with Hangul, each also with Latin).
fn is_one_script(word: &str) -> bool {
    let map = CodePointMapData::<Script>::new();
    let mut found: Vec<Script> = Vec::new();
    for script in word.chars().map(|c| map.get(c)) {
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

/// Whether a label reads as it looks: every character shows (`bma_canon::is_unseen`; a no-break
/// space is a space), no letter is enclosed or a small capital, and each word, a run of letters,
/// is of one script: `Ключ API` is, `Pаssword` with a Cyrillic `а` is not.
#[must_use]
pub fn is_plain_label(label: &str) -> bool {
    !label.chars().any(is_unseen)
        && !has_drawn_letter(label)
        && label.split(|c| !in_word(c)).all(is_one_script)
}
