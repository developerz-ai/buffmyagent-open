//! The credential form fixtures (`vectors/credential-forms/`, plan 104 slice 27): the rule the
//! sealing page applies is the rule this crate applies. Every case of `forced-secret.json` gives
//! the verdict it states, the file's types and words are this crate's, and each of the
//! application's form fixtures seals with its `inject/` rule list exactly when the fields the
//! fixture says are sealed are sealed.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use bma_vault::SecretValue;
use bma_vault::managed::forced::{
    ENCLOSED_LETTERS, FORCED_SECRET_ENDINGS, FORCED_SECRET_PHRASES, FORCED_SECRET_WORDS, Forced,
    LATIN_LOOKALIKES, OTHER_LOOKALIKES, SMALL_CAPITALS, acronym_words_of, is_credential_name,
    is_plain_label, words_of,
};
use bma_vault::managed::{AskedField, FieldType, FormField, InjectRules, SealedFields, check_form};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/credential-forms")
        .join(name)
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(path(name)).unwrap()).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is missing"))
}

fn field(value: &Value) -> FormField {
    FormField {
        name: text(value, "name").into(),
        label: text(value, "label").into(),
        kind: FieldType::parse(text(value, "type")).unwrap(),
    }
}

/// A made-up value for a sealed field: a base32 seed where a rule may read one, words otherwise.
fn stand_in(kind: FieldType) -> SecretValue {
    let words = match kind {
        FieldType::TotpSeed => "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U",
        _ => "made-up-words-for-a-test",
    };
    SecretValue::new(Zeroizing::new(words.as_bytes().to_vec())).unwrap()
}

/// `forced-secret.json` with every list and verdict as this crate gives it, for the texts the
/// file has.
fn forced_secret_verdicts() -> Value {
    let mut file = fixture("forced-secret.json");
    for (key, value) in lists() {
        file[key] = value;
    }
    let mut each = |list: &str, verdict: &str, give: &dyn Fn(&Value) -> Value| {
        for case in file[list].as_array_mut().unwrap() {
            case[verdict] = give(case);
        }
    };
    each("words_of", "words", &|case| {
        json!(words_of(text(case, "text")))
    });
    each("words_of", "acronym_words", &|case| {
        json!(acronym_words_of(text(case, "text")))
    });
    each("cases", "forced", &|case| match field(case).forced() {
        Some(Forced::Type) => json!("type"),
        Some(Forced::Name) => json!("name"),
        None => Value::Null,
    });
    each("labels", "plain", &|case| {
        json!(is_plain_label(text(case, "label")))
    });
    each("credential_names", "credential", &|case| {
        json!(is_credential_name(text(case, "name")))
    });
    each("made", "fault", &|case| {
        let asked = AskedField {
            field: field(case),
            secret: text(case, "visibility") == "secret",
        };
        json!(check_form(&[asked]).err().map(|fault| fault.to_string()))
    });
    file
}

/// The lists of the file, by their member.
fn lists() -> Vec<(&'static str, Value)> {
    let types = |of: fn(FieldType) -> bool| -> Value {
        let of = FieldType::ALL.iter().filter(|(kind, _)| of(*kind));
        of.map(|(_, name)| json!(name)).collect()
    };
    let table = |rows: &[(&str, &str)]| -> Value {
        let rows = rows
            .iter()
            .map(|(letter, looks)| ((*letter).to_owned(), json!(looks)));
        Value::Object(rows.collect())
    };
    let enclosed = ENCLOSED_LETTERS.map(|(first, last)| [u32::from(first), u32::from(last)]);
    vec![
        ("types", types(FieldType::is_secret)),
        ("picked_types", types(FieldType::is_picked)),
        ("words", json!(FORCED_SECRET_WORDS.as_slice())),
        ("endings", json!(FORCED_SECRET_ENDINGS.as_slice())),
        ("phrases", json!(FORCED_SECRET_PHRASES.as_slice())),
        ("latin_lookalikes", table(&LATIN_LOOKALIKES)),
        ("other_lookalikes", table(&OTHER_LOOKALIKES)),
        ("small_capitals", json!(SMALL_CAPITALS)),
        ("enclosed_letters", json!(enclosed)),
    ]
}

#[test]
fn the_forced_secret_file_states_this_crates_lists_and_verdicts() {
    let (file, ours) = (fixture("forced-secret.json"), forced_secret_verdicts());
    for (list, of_this_crate) in lists() {
        assert_eq!(file[list], of_this_crate, "{list}");
    }
    for (list, least) in [
        ("words_of", 150),
        ("cases", 100),
        ("labels", 30),
        ("credential_names", 30),
        ("made", 15),
    ] {
        let (theirs, ours) = (
            file[list].as_array().unwrap(),
            ours[list].as_array().unwrap(),
        );
        assert!(theirs.len() >= least, "{list}");
        for (stated, given) in theirs.iter().zip(ours) {
            assert_eq!(stated, given, "{list}");
        }
    }
}

/// Rewrites the lists and verdicts after a deliberate change to the rule; then
/// `bin/vectors --pin-forms`.
#[test]
#[ignore = "rewrites vectors/credential-forms/forced-secret.json"]
fn the_forced_secret_file_is_written() {
    let mut text = serde_json::to_string_pretty(&forced_secret_verdicts()).unwrap();
    text.push('\n');
    fs::write(path("forced-secret.json"), text).unwrap();
}

/// The classes a form must not get past the rule, read here as a person would list them.
#[test]
fn a_secret_name_is_forced_however_it_is_written_and_a_lookalike_word_is_not() {
    let forced = |name: &str, label: &str| {
        let listed = json!({ "name": name, "label": label, "type": "text" });
        field(&listed).forced().is_some()
    };
    for (name, label) in [
        ("apikey", "API"),
        ("x", "APIkey"),
        ("x", "API key1"),
        ("password1", "Login"),
        ("accesstoken", "Access"),
        ("x", "oauth2Token"),
        ("x", "Key2"),
        ("x", "Passphrase"),
        ("pwd", "Login"),
        ("x", "Contraseña"),
        ("x", "Clave secreta"),
        ("x", "Passwort"),
    ] {
        assert!(forced(name, label), "{name} {label}");
    }
    for word in ["keyboard", "monkey", "passport", "compass", "tokenize"] {
        assert!(!forced(word, word), "{word}");
    }
}

#[test]
fn each_form_fixture_seals_with_its_rules_and_only_with_its_forced_fields_sealed() {
    for name in ["api-key-header", "mail", "postgres", "s3", "web-login"] {
        let rules = fixture(&format!("inject/{name}.json"));
        let form = fixture(text(&rules, "form"));
        assert_eq!(form["form_version"], 1, "{name}");
        let listed: Vec<FormField> = form["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(field)
            .collect();
        let sealed: Vec<&str> = rules["sealed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap())
            .collect();
        // The fixture's sealed set is exactly the fields the rule forces, or the form marks secret.
        for (listed, raw) in listed.iter().zip(form["fields"].as_array().unwrap()) {
            let secret = listed.forced().is_some() || raw["visibility"] == "secret";
            assert_eq!(
                sealed.contains(&listed.name.as_str()),
                secret,
                "{name}: {}",
                listed.name
            );
        }
        let inject = InjectRules::from_text(&rules["inject"].to_string()).unwrap();
        let values = |names: &[&str]| -> Vec<(String, SecretValue)> {
            let kind = |name: &str| listed.iter().find(|f| f.name == name).unwrap().kind;
            names
                .iter()
                .map(|n| ((*n).to_owned(), stand_in(kind(n))))
                .collect()
        };
        let whole = SealedFields::new(values(&sealed), listed.clone(), inject.clone(), None);
        assert!(whole.is_ok(), "{name}: the fixture does not seal");
        // With any one forced field left out, the same form is refused.
        for left_out in listed.iter().filter(|f| f.forced().is_some()) {
            let rest: Vec<&str> = sealed
                .iter()
                .copied()
                .filter(|n| *n != left_out.name)
                .collect();
            let refused = SealedFields::new(values(&rest), listed.clone(), inject.clone(), None);
            assert!(refused.is_err(), "{name}: sealed without {}", left_out.name);
        }
    }
}

/// The one sealed value a presigned link may show: the key id of the app's own S3 form, and no other
/// field of any fixture.
#[test]
fn only_the_s3_forms_access_key_id_is_the_id_of_a_key() {
    let mut found = Vec::new();
    for name in ["api-key-header", "mail", "postgres", "s3", "web-login"] {
        let form = fixture(&format!("forms/{name}.json"));
        let fields = form["fields"].as_array().unwrap().iter().map(field);
        let ids = fields.filter(FormField::is_key_id);
        found.extend(ids.map(|id| format!("{name}.{}", id.name)));
    }
    assert_eq!(found, ["s3.access_key_id"]);
}

#[test]
fn a_rule_list_that_does_not_read_is_refused_and_one_that_reads_keeps_its_text() {
    let rejects = fixture("inject/rejects.json");
    for case in rejects["cases"].as_array().unwrap() {
        let read = InjectRules::from_text(&case["inject"].to_string());
        assert_eq!(
            read.is_err(),
            case["where"] == "shape",
            "{}",
            text(case, "name")
        );
    }
    for name in ["api-key-header", "mail", "postgres", "s3", "web-login"] {
        let rules = fixture(&format!("inject/{name}.json"));
        let read = InjectRules::from_text(&rules["inject"].to_string()).unwrap();
        let again: Vec<Value> = read
            .texts()
            .unwrap()
            .iter()
            .map(|t| serde_json::from_str(t).unwrap())
            .collect();
        assert_eq!(Value::Array(again), rules["inject"], "{name}");
    }
}
