//! The forced-secret rule and the label rule on labels a setup form really has (104/27, point
//! 3): what reads as a secret is sealed or the label is refused, and a label in any script is
//! taken. `form_fixtures.rs` holds the lists and verdicts the app mirrors.
#![cfg(test)]
#![allow(clippy::unwrap_used)]

use bma_vault::managed::forced::{Forced, is_plain_label};
use bma_vault::managed::{FieldType, FormField};

fn forced_as(label: &str, kind: FieldType) -> Option<Forced> {
    let field = FormField {
        name: "x".to_owned(),
        label: label.to_owned(),
        kind,
    };
    field.forced()
}

fn is_forced(label: &str) -> bool {
    forced_as(label, FieldType::Text) == Some(Forced::Name)
}

#[test]
fn a_label_that_reads_as_a_secret_is_forced() {
    for label in [
        "P\u{251}ssword",
        "To\u{138}en",
        "Pa\u{df}wort",
        "P\u{e5}ssw\u{f8}rd",
        "AP\u{131} \u{199}ey",
        "SMTPpassword",
        "AWSsecret",
        "VPNkey",
        "myAPIkeys",
        "smtppassword",
        "consumersecret",
        "secretaccesskey",
        "awssecretaccesskeys",
        "stripeapikey",
        "jwtsecret",
        "vpnkey",
        "Session cookie",
        "Connection string",
        "ConnectionStrings",
        "Database URL",
        "databaseurl",
        "Recovery codes",
        "TOTP code",
        "Cadena de conexi\u{f3}n",
        // Cyrillic and Greek letters that show a Latin word.
        "\u{41a}\u{415}\u{423}",
        "API \u{43a}\u{435}\u{443}",
        "\u{39a}\u{395}\u{3a5} file",
    ] {
        assert!(is_plain_label(label), "{label}");
        assert!(is_forced(label), "{label}");
    }
}

#[test]
fn a_label_of_drawn_letters_is_refused() {
    for label in [
        "\u{1d18}\u{1d00}\u{a731}\u{a731}\u{1d21}\u{1d0f}\u{280}\u{1d05}",
        "\u{1f15f}\u{1f150}\u{1f162}\u{1f162}",
        "\u{24c5}assword",
        "\u{1f13f}in",
        "\u{1f17f}assword",
        "\u{1f1f5}\u{1f1ee}\u{1f1f3}",
        "\u{249e}lave",
        // The superscript of a small capital.
        "K\u{1da6}",
    ] {
        assert!(!is_plain_label(label), "{label}");
    }
}

#[test]
fn a_label_in_any_script_is_taken_beside_a_latin_word() {
    for label in [
        "\u{41a}\u{43b}\u{44e}\u{447} API",
        "API-\u{43a}\u{43b}\u{44e}\u{447}",
        "URL \u{441}\u{435}\u{440}\u{432}\u{435}\u{440}\u{430}",
        "\u{645}\u{641}\u{62a}\u{627}\u{62d} API",
        "Mot de passe\u{a0}:",
        "Mot de passe\u{202f}:",
        "\u{39a}\u{3bb}\u{3b5}\u{3b9}\u{3b4}\u{3af} API",
        "API\u{30ad}\u{30fc}",
        "\u{6f22}\u{5b57} \u{41a}\u{43b}\u{44e}\u{447}",
    ] {
        assert!(is_plain_label(label), "{label}");
    }
    // One word of two scripts.
    for label in [
        "P\u{430}ssword",
        "\u{391}PI key",
        "\u{421}ookie file",
        "API\u{43a}\u{43b}\u{44e}\u{447}",
    ] {
        assert!(!is_plain_label(label), "{label}");
    }
}

#[test]
fn an_ordinary_word_is_not_a_secret() {
    for label in [
        "Monkey",
        "Keyboard layout",
        "Passport number",
        "Compass",
        "Tokenizer",
        "Secretary",
        "Whiskey",
        "Spin",
        "Enclave",
        "Database",
        "Server URL",
        "URL",
        "Webhook address",
        "Zip code",
        "Country code",
        "Connection name",
        "\u{421}\u{41c}\u{421}",
        "OAuth app",
        "GitHub org",
        "Stra\u{df}e",
    ] {
        assert!(is_plain_label(label), "{label}");
        assert!(!is_forced(label), "{label}");
    }
}

/// A person picks a switch, a choice and a date from what the page offers. A number is typed,
/// and a PIN is one.
#[test]
fn a_picked_value_is_not_forced_and_a_typed_one_is() {
    for (label, kind) in [
        ("Private repository", FieldType::Switch),
        ("Key type", FieldType::Select),
        ("Token expiry", FieldType::Date),
    ] {
        assert_eq!(forced_as(label, kind), None, "{label}");
        for typed in [
            FieldType::Text,
            FieldType::Number,
            FieldType::Url,
            FieldType::Username,
        ] {
            assert_eq!(forced_as(label, typed), Some(Forced::Name), "{label}");
        }
    }
    assert_eq!(forced_as("X", FieldType::Password), Some(Forced::Type));
}
