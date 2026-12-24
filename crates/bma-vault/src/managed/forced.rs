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
//! | 1 | The label reads as it looks ([`is_plain_label`]), else the form is refused: no character that shows nothing, no white space but the space, no mix of scripts |
//! | 2 | Folded: NFKD (full-width letters, ligatures), marks dropped (`Contraseña` is `contrasena`), lower case |
//! | 3 | Split at camel case, and between letters and anything else, digits too: `oauth2Token` is `oauth`, `2`, `token` |
//! | 4 | A word is secret when it is one of [`FORCED_SECRET_WORDS`], whole or with a plural `s` |
//! | 5 | So is a run of letters that is one of [`FORCED_SECRET_JOINED`], camel case or not: `apikey`, `APIkey`. A listed form, never a part of a word: `monkey` and `keyboard` are plain |
//!
//! What it does not catch: a word this list does not have, in another language or made up, and a
//! label wholly in one script that resembles a Latin word. The setup page shows the label to the
//! person who types the value.

use icu_properties::props::{DefaultIgnorableCodePoint, Script};
use icu_properties::{CodePointMapData, CodePointSetData};
use unicode_general_category::{GeneralCategory, get_general_category};
use unicode_normalization::UnicodeNormalization;

/// The words that make a field secret, matched whole (or with a plural `s`) in its name or
/// label: English, then Spanish, then the word for a password in a few more languages. Folded:
/// lower case, without marks.
pub const FORCED_SECRET_WORDS: [&str; 39] = [
    "password",
    "pass",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
    "secret",
    "token",
    "key",
    "pin",
    "cvv",
    "cvc",
    "seed",
    "private",
    "credential",
    "cred",
    "mnemonic",
    "otp",
    "jwt",
    "bearer",
    "contrasena",
    "contrasenia",
    "clave",
    "llave",
    "secreto",
    "secreta",
    "credencial",
    "credenciales",
    "semilla",
    "privado",
    "privada",
    "passwort",
    "kennwort",
    "schlussel",
    "passe",
    "senha",
    "chave",
    "parola",
    "chiave",
];

/// Secret names written as one word, matched whole (or with a plural `s`) in a run of letters.
pub const FORCED_SECRET_JOINED: [&str; 58] = [
    "accesskey",
    "accesstoken",
    "adminpass",
    "adminpassword",
    "apikey",
    "apipassword",
    "apisecret",
    "apitoken",
    "appkey",
    "apppassword",
    "appsecret",
    "authkey",
    "authtoken",
    "bearertoken",
    "bottoken",
    "clientkey",
    "clientsecret",
    "dbpass",
    "dbpassword",
    "dbpwd",
    "deploykey",
    "deploytoken",
    "encryptionkey",
    "idtoken",
    "licensekey",
    "masterkey",
    "masterpassword",
    "mypassword",
    "newpassword",
    "oauthtoken",
    "oldpassword",
    "passkey",
    "pincode",
    "privatekey",
    "refreshtoken",
    "rootpassword",
    "secretkey",
    "secrettoken",
    "securitykey",
    "servicekey",
    "sessionkey",
    "sessiontoken",
    "sharedkey",
    "sharedsecret",
    "signingkey",
    "signingsecret",
    "sshkey",
    "sshpass",
    "tlskey",
    "userpass",
    "userpassword",
    "userpwd",
    "webhooksecret",
    "wifipassword",
    "claveacceso",
    "claveapi",
    "claveprivada",
    "clavesecreta",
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

fn is_mark(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::NonspacingMark | GeneralCategory::EnclosingMark
    )
}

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

/// NFKD without marks: `ñ` is `n`, a full-width letter the letter, `ﬁ` two letters.
fn unmarked(text: &str) -> Vec<char> {
    text.nfkd().filter(|c| !is_mark(*c)).collect()
}

/// The words of a name or label: folded, split at camel case, then between letters, numbers and
/// anything else. A plural acronym (`PINs`) stays one word: its `s` is not a camel-case start.
#[must_use]
pub fn words_of(text: &str) -> Vec<String> {
    let mut chars = unmarked(text);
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
    let mut spaced = Vec::with_capacity(split.len() + 8);
    for (index, c) in split.iter().enumerate() {
        spaced.push(*c);
        let acronym_end = is_upper(*c)
            && split.get(index + 1).is_some_and(|next| is_upper(*next))
            && split.get(index + 2).is_some_and(|after| is_lower(*after));
        if acronym_end {
            spaced.push(' ');
        }
    }
    runs(&spaced)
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
    let lower = |word: String| unmarked(&word.to_lowercase()).into_iter().collect();
    found.into_iter().map(lower).collect()
}

/// `word` is in `list`, whole or with a plural `s`.
fn listed(list: &[&str], word: &str) -> bool {
    list.contains(&word)
        || word
            .strip_suffix('s')
            .is_some_and(|single| list.contains(&single))
}

fn is_secret_text(text: &str) -> bool {
    words_of(text)
        .iter()
        .any(|word| listed(&FORCED_SECRET_WORDS, word))
        || runs(&unmarked(text))
            .iter()
            .any(|run| listed(&FORCED_SECRET_WORDS, run) || listed(&FORCED_SECRET_JOINED, run))
}

/// Whether a word of `name` or `label` is a secret word.
#[must_use]
pub fn forced_by_name(name: &str, label: &str) -> bool {
    is_secret_text(name) || is_secret_text(label)
}

/// Whether a request header by this name carries a credential: `authorization`, a cookie, or a
/// name with a secret word (`x-api-key`, `x-auth-token`).
#[must_use]
pub fn is_credential_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "cookie2"
    ) || is_secret_text(&name)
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
    }

    #[test]
    fn the_lists_are_written_as_they_are_matched() {
        let mut all: Vec<&str> = FORCED_SECRET_WORDS.to_vec();
        all.extend(FORCED_SECRET_JOINED);
        for word in &all {
            assert_eq!(words_of(word), [*word], "{word}");
        }
        let count = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), count, "a word is listed twice");
    }

    #[test]
    fn a_credential_header_is_known_by_its_name() {
        for name in [
            "Authorization",
            "cookie",
            "x-api-key",
            "X-Auth-Token",
            "apikey",
        ] {
            assert!(is_credential_header(name), "{name}");
        }
        for name in ["accept", "x-tenant", "x-request-id", "x-keyboard"] {
            assert!(!is_credential_header(name), "{name}");
        }
    }
}
