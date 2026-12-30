//! The forced-secret rule (plan 104 slice 27, point 3; the app's `forms/visibility.ts`): a field
//! of a type that holds a secret, or whose name or label holds a secret word, is sealed whatever
//! the form says. The page applies it when it builds the entry; the sidecar applies it again
//! where the entry is opened, so a form cannot lower visibility.
//!
//! The same rule in both places: the types, the words and the joined forms are
//! `vectors/credential-forms/forced-secret.json`, and its cases run here and in the app.
//!
//! | Step | What |
//! |---|---|
//! | 0 | A `switch`, a `select` and a `date` are picked, not typed: only the type speaks for them. A `number` is typed (a PIN is one) |
//! | 1 | The label reads as it looks ([`is_plain_label`]), else the form is refused: no character that shows nothing, no enclosed letter or small capital, no word of two scripts |
//! | 2 | Folded: NFKD (full-width letters, ligatures), marks dropped (`Contraseña` is `contrasena`), a lookalike read as the letter it looks like (`ɑ` is `a`, `КЕУ` in Cyrillic is `KEY`), lower case |
//! | 3 | Split into runs of letters and of numbers, three ways: as they stand, at camel case (`oauth2Token` is `oauth`, `2`, `token`), and after an acronym (`SMTPpassword` is `smtp`, `password`) |
//! | 4 | A run is secret when it is one of [`FORCED_SECRET_WORDS`], or ends with one of [`FORCED_SECRET_ENDINGS`], each also with a plural `s`: `smtppassword`, `apikey`, and never `monkey` or `keyboard` |
//! | 5 | So are the words of one of [`FORCED_SECRET_PHRASES`] side by side: `Database URL` |
//!
//! What it does not catch: a word the lists do not have, in another language or made up, one
//! with a digit or a symbol for a letter (`pa$$word`), and a word of a script other than Latin,
//! Cyrillic and Greek that resembles a Latin one. The setup page shows the label to the person
//! who types the value.

mod key_id;
mod label;
mod lookalike;
mod words;

use unicode_general_category::{GeneralCategory, get_general_category};

pub use key_id::names_key_id;
pub use label::is_plain_label;
pub use lookalike::{ENCLOSED_LETTERS, LATIN_LOOKALIKES, OTHER_LOOKALIKES, SMALL_CAPITALS};
use lookalike::{folded, unmarked};
pub use words::{FORCED_SECRET_ENDINGS, FORCED_SECRET_PHRASES, FORCED_SECRET_WORDS};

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

fn is_mark(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::NonspacingMark | GeneralCategory::EnclosingMark
    )
}

/// The words of a name or label: folded, split at camel case, then between letters, numbers and
/// anything else. A plural acronym (`PINs`) stays one word: its `s` is not a camel-case start.
#[must_use]
pub fn words_of(text: &str) -> Vec<String> {
    runs(&camel(&folded(text)))
}

/// The words of a name or label with an acronym split from the lower case after it:
/// `SMTPpassword` is `smtp`, `password`. Lower case before a capital splits as in [`words_of`].
#[must_use]
pub fn acronym_words_of(text: &str) -> Vec<String> {
    // `(\p{Lu}{2,})(\p{Ll})` becomes `$1 $2`.
    runs(&spaced(&folded(text), |at, chars| {
        at > 0 && is_upper(chars[at - 1]) && is_upper(chars[at]) && next_is(chars, at, is_lower)
    }))
}

fn next_is(chars: &[char], at: usize, is: fn(char) -> bool) -> bool {
    chars.get(at + 1).is_some_and(|c| is(*c))
}

/// `chars` with a space between lower case and a capital, and after each index `ends` names.
fn spaced(chars: &[char], ends: impl Fn(usize, &[char]) -> bool) -> Vec<char> {
    let mut out = Vec::with_capacity(chars.len() + 8);
    for (at, c) in chars.iter().enumerate() {
        out.push(*c);
        // `(\p{Ll})(\p{Lu})` becomes `$1 $2`.
        if (is_lower(*c) && next_is(chars, at, is_upper)) || ends(at, chars) {
            out.push(' ');
        }
    }
    out
}

fn camel(chars: &[char]) -> Vec<char> {
    let mut chars = chars.to_vec();
    // `(\p{Lu}{2,})s(?!\p{L})` becomes `$1S`.
    let mut at = 0;
    while at < chars.len() {
        let run = chars[at..].iter().take_while(|c| is_upper(**c)).count();
        let after = at + run;
        let plural =
            run >= 2 && chars.get(after) == Some(&'s') && !next_is(&chars, after, is_letter);
        if plural {
            chars[after] = 'S';
        }
        at = after.max(at + 1);
    }
    // `(\p{Lu})(\p{Lu}\p{Ll})` becomes `$1 $2`.
    spaced(&chars, |at, chars| {
        is_upper(chars[at]) && next_is(chars, at, is_upper) && next_is(chars, at + 1, is_lower)
    })
}

/// Maximal runs of letters and of numbers, lower case.
fn runs(chars: &[char]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    let mut last = None;
    for c in chars {
        let kind = match (is_letter(*c), is_number(*c)) {
            (true, _) => Some('L'),
            (_, true) => Some('N'),
            _ => None,
        };
        match found.last_mut() {
            Some(word) if kind.is_some() && kind == last => word.push(*c),
            _ if kind.is_some() => found.push(c.to_string()),
            _ => {}
        }
        last = kind;
    }
    // Lower case may write a mark (`İ`), which is dropped as any other.
    let lower = |word: String| unmarked(&word.to_lowercase()).collect();
    found.into_iter().map(lower).collect()
}

/// `is` holds for `word`, or for it without a plural `s`.
fn single_or_plural(word: &str, is: impl Fn(&str) -> bool) -> bool {
    is(word) || word.strip_suffix('s').is_some_and(is)
}

fn is_secret_word(word: &str) -> bool {
    single_or_plural(word, |word| {
        FORCED_SECRET_WORDS.contains(&word)
            || FORCED_SECRET_ENDINGS.iter().any(|end| word.ends_with(end))
    })
}

/// `words` side by side are `phrase`.
fn is_phrase(words: &[String], phrase: &[&str]) -> bool {
    let (Some((last, first)), Some((end, start))) = (words.split_last(), phrase.split_last())
    else {
        return false;
    };
    first == start && single_or_plural(last, |word| word == *end)
}

/// The words of `text`, split in each of the three ways.
fn splits(text: &str) -> [Vec<String>; 3] {
    let whole = runs(&folded(text));
    [words_of(text), acronym_words_of(text), whole]
}

fn holds_secret(words: &[String]) -> bool {
    let phrases = FORCED_SECRET_PHRASES.iter();
    words.iter().any(|word| is_secret_word(word))
        || phrases.into_iter().any(|phrase| {
            let mut at = words.windows(phrase.len());
            at.any(|words| is_phrase(words, phrase))
        })
}

fn is_secret_text(text: &str) -> bool {
    splits(text).iter().any(|words| holds_secret(words))
}

/// Whether a word of `name` or `label` is a secret word.
#[must_use]
pub fn forced_by_name(name: &str, label: &str) -> bool {
    is_secret_text(name) || is_secret_text(label)
}

/// Whether a request carries a credential under this name (of a header, a query parameter, a
/// form field or a JSON member): `authorization`, a cookie, or a name with a secret word
/// (`x-api-key`, `access_token`).
#[must_use]
pub fn is_credential_name(name: &str) -> bool {
    let known = ["authorization", "proxy-authorization", "cookie", "cookie2"];
    known.iter().any(|known| name.eq_ignore_ascii_case(known)) || is_secret_text(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_split_at_camel_case_and_digits_and_fold() {
        assert_eq!(words_of("myAPIKey_value"), ["my", "api", "key", "value"]);
        assert_eq!(words_of("PINs"), ["pins"]);
        assert_eq!(words_of("ＰＡＳＳＷＯＲＤ"), ["password"]);
        assert_eq!(words_of("oauth2Token"), ["oauth", "2", "token"]);
        assert_eq!(words_of("Contraseña"), ["contrasena"]);
        assert_eq!(words_of("İpin"), ["ipin"]);
        assert_eq!(words_of("APIkey"), ["ap", "ikey"]);
        assert_eq!(acronym_words_of("myAPIkey"), ["my", "api", "key"]);
        assert_eq!(words_of("Toĸen Straße"), ["token", "strasse"]);
        // Cyrillic letters that look Latin, and a word with one that does not.
        assert_eq!(words_of("КЕУ Ключ"), ["key", "ключ"]);
    }

    #[test]
    fn the_lists_are_written_as_they_are_matched() {
        let mut all: Vec<&str> = FORCED_SECRET_WORDS.to_vec();
        all.extend(FORCED_SECRET_ENDINGS);
        for word in &all {
            assert_eq!(words_of(word), [*word], "{word}");
        }
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count, "a word is listed twice");
    }

    #[test]
    fn a_credential_is_known_by_its_name() {
        for name in [
            "Authorization",
            "cookie",
            "x-api-key",
            "X-Auth-Token",
            "apikey",
        ] {
            assert!(is_credential_name(name), "{name}");
        }
        for name in ["accept", "x-tenant", "x-request-id", "x-keyboard"] {
            assert!(!is_credential_name(name), "{name}");
        }
    }
}
