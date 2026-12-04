//! The forced-secret rule (plan 104 slice 27, point 3; the app's `forms/visibility.ts`): a field
//! of a type that holds a secret, or whose name or label holds a secret word, is sealed whatever
//! the form says. The page applies it when it builds the entry; the sidecar applies it again
//! where the entry is opened, so a form cannot lower visibility.
//!
//! The same rule in both places: the types and the words are `vectors/credential-forms/
//! forced-secret.json`, and its cases run here and in the app.

use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;

/// The words that make a field secret, matched whole (or with a plural `s`) in its name or label.
pub const FORCED_SECRET_WORDS: [&str; 11] = [
    "password",
    "pass",
    "passwd",
    "secret",
    "token",
    "key",
    "pin",
    "cvv",
    "seed",
    "private",
    "credential",
];

/// Why a field is forced secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forced {
    /// Its type holds a secret.
    Type,
    /// A word of its name or label is a secret word.
    Name,
}

fn is_upper(c: char) -> bool {
    get_general_category(c) == GeneralCategory::UppercaseLetter
}

fn is_lower(c: char) -> bool {
    get_general_category(c) == GeneralCategory::LowercaseLetter
}

fn is_letter(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
    )
}

fn is_number(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber
    )
}

/// The words of a name or label, case-folded: NFKC (a full-width spelling folds too), split at
/// camel case, then on anything that is not a letter or a digit. A plural acronym (`PINs`) stays
/// one word: its `s` is not a camel-case start.
#[must_use]
pub fn words_of(text: &str) -> Vec<String> {
    let mut chars: Vec<char> = text.nfkc().collect();
    // `(\p{Lu}{2,})s(?!\p{L})` becomes `$1S`.
    let mut at = 0;
    while at < chars.len() {
        let run = chars[at..].iter().take_while(|c| is_upper(**c)).count();
        let after = at + run;
        let plural = run >= 2
            && chars.get(after) == Some(&'s')
            && !chars.get(after + 1).is_some_and(|c| is_letter(*c));
        if plural {
            chars[after] = 'S';
        }
        at = after.max(at + 1);
    }
    // `(\p{Ll})(\p{Lu})` becomes `$1 $2`.
    let mut split = Vec::with_capacity(chars.len() + 8);
    for (index, c) in chars.iter().enumerate() {
        if index > 0 && is_lower(chars[index - 1]) && is_upper(*c) {
            split.push(' ');
        }
        split.push(*c);
    }
    // `(\p{Lu})(\p{Lu}\p{Ll})` becomes `$1 $2`.
    let mut spaced = String::with_capacity(split.len() + 8);
    for (index, c) in split.iter().enumerate() {
        spaced.push(*c);
        let acronym_end = is_upper(*c)
            && split.get(index + 1).is_some_and(|next| is_upper(*next))
            && split.get(index + 2).is_some_and(|after| is_lower(*after));
        if acronym_end {
            spaced.push(' ');
        }
    }
    spaced
        .to_lowercase()
        .split(|c: char| !(is_letter(c) || is_number(c)))
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

fn is_secret_word(word: &str) -> bool {
    FORCED_SECRET_WORDS.contains(&word)
        || word
            .strip_suffix('s')
            .is_some_and(|single| FORCED_SECRET_WORDS.contains(&single))
}

/// Whether a word of `name` or `label` is a secret word.
#[must_use]
pub fn forced_by_name(name: &str, label: &str) -> bool {
    words_of(name)
        .iter()
        .chain(words_of(label).iter())
        .any(|word| is_secret_word(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_split_at_camel_case_and_fold_full_width() {
        assert_eq!(words_of("myAPIKey_value"), ["my", "api", "key", "value"]);
        assert_eq!(words_of("PINs"), ["pins"]);
        assert_eq!(words_of("ＰＡＳＳＷＯＲＤ"), ["password"]);
        assert_eq!(words_of("Pin-code"), ["pin", "code"]);
        assert_eq!(words_of("Your API Key:"), ["your", "api", "key"]);
    }

    #[test]
    fn a_lookalike_word_is_not_a_secret_word() {
        for (name, label) in [("keyboard", "Layout"), ("passenger", "Passenger name")] {
            assert!(!forced_by_name(name, label), "{name}");
        }
        for (name, label) in [("api_key", "API"), ("x", "APIKey"), ("client_secrets", "C")] {
            assert!(forced_by_name(name, label), "{name} {label}");
        }
    }
}
