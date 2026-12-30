//! The id of a key, told from the key by what the person read. `Access key ID` holds the secret word
//! `key`, so the field is sealed; what is typed there is no secret, and a presigned link shows it.

use super::{holds_secret, splits};

/// What a label says that asks for the id of a key and not for the key: `Access key ID`, `keyID`,
/// `ID de clave de acceso`.
const KEY_ID_PHRASES: [&[&str]; 3] = [
    &["key", "id"],
    &["id", "de", "clave"],
    &["id", "de", "la", "clave"],
];

/// `words` without each of [`KEY_ID_PHRASES`], and whether one was there.
fn without_key_id(words: &[String]) -> (Vec<String>, bool) {
    let (mut left, mut rest) = (Vec::new(), words);
    while let [first, after @ ..] = rest {
        let mut phrases = KEY_ID_PHRASES.iter();
        let found = phrases.find(|phrase| {
            rest.len() >= phrase.len() && rest.iter().zip(**phrase).all(|(word, want)| word == want)
        });
        match found {
            Some(phrase) => rest = &rest[phrase.len()..],
            None => {
                left.push(first.clone());
                rest = after;
            }
        }
    }
    let found = left.len() < words.len();
    (left, found)
}

/// Whether whoever typed the field read that it is the id of a key: its label says so, and with
/// that taken out neither the label nor the name holds a secret word. A form may call any field
/// what it likes, so a label that says less is not enough to show a sealed value.
#[must_use]
pub fn names_key_id(name: &str, label: &str) -> bool {
    let clean = |text: &str| {
        let splits = splits(text);
        !splits
            .iter()
            .any(|words| holds_secret(&without_key_id(words).0))
    };
    let says = splits(label).iter().any(|words| without_key_id(words).1);
    says && clean(label) && clean(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_id_of_a_key_is_known_by_its_label_and_never_beside_a_secret_word() {
        let id = "access_key_id";
        for label in [
            "Access key ID",
            "keyID",
            "AWS KEY ID",
            "ID de la clave",
            "ID de clave de acceso",
        ] {
            assert!(names_key_id(id, label), "{label}");
            assert!(names_key_id("login", label), "{label}");
            assert!(!names_key_id("password", label), "{label}");
        }
        for label in [
            "Access key",
            "Key",
            "ID",
            "Login",
            "",
            "Clave de acceso",
            "Secret key ID",
            "Access key ID or password",
            "Access key ID / access key",
            "API key",
            "Monkey ID",
        ] {
            assert!(!names_key_id(id, label), "{label}");
        }
    }
}
