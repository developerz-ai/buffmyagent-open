//! The id of a key, told from the key by what the person read. `Access key ID` holds the secret word
//! `key`, so the field is sealed; what is typed there is no secret, and a presigned link shows it.

use super::{holds_secret, splits};

/// The labels that ask for the id of a key, whole and in the words they are read as. A list, and no
/// phrase looked for in a text: "Mother's maiden name (this is no access key ID)" holds the phrase,
/// and asks for something else. A form with another label signs no link.
const KEY_ID_LABELS: [&str; 11] = [
    "access key id",
    "application key id",
    "aws access key id",
    "aws key id",
    "id de clave",
    "id de clave de acceso",
    "id de la clave",
    "id de la clave de acceso",
    "key id",
    "s3 access key id",
    "s3 key id",
];

/// What a field's name says of the id of a key: `access_key_id`, `id_de_clave`.
const KEY_ID_PHRASES: [&[&str]; 3] = [
    &["key", "id"],
    &["id", "de", "clave"],
    &["id", "de", "la", "clave"],
];

/// `words` without each of [`KEY_ID_PHRASES`].
fn without_key_id(words: &[String]) -> Vec<String> {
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
    left
}

/// Whether whoever typed the field read that it is the id of a key: its whole label is one of
/// [`KEY_ID_LABELS`], and its name holds no secret word but for that. A form may call any field what
/// it likes, so a label that says less, or more, is not enough to show a sealed value.
#[must_use]
pub fn names_key_id(name: &str, label: &str) -> bool {
    let is_listed = |words: &Vec<String>| KEY_ID_LABELS.contains(&words.join(" ").as_str());
    let is_clean = |words: &Vec<String>| !holds_secret(&without_key_id(words));
    splits(label).iter().any(is_listed) && splits(name).iter().all(is_clean)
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
            "AccessKeyId",
            "Access key ID:",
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
            // The phrase is there, and what is asked for is something else.
            "Mother's maiden name (this is no access key ID)",
            "Not an access key ID",
            "Access key ID of your bank",
            "Your date of birth, access key ID",
            "Esto no es el ID de la clave",
        ] {
            assert!(!names_key_id(id, label), "{label}");
        }
    }
}
