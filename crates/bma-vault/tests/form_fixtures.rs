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
use bma_vault::managed::forced::{FORCED_SECRET_WORDS, Forced, words_of};
use bma_vault::managed::{FieldType, FormField, InjectRules, SealedFields};
use serde_json::Value;
use zeroize::Zeroizing;

fn fixture(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/credential-forms")
        .join(name);
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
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

#[test]
fn the_forced_secret_file_states_this_crates_types_and_words() {
    let file = fixture("forced-secret.json");
    let words: Vec<&str> = file["words"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect();
    assert_eq!(words, FORCED_SECRET_WORDS);
    let types: Vec<&str> = file["types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    let ours: Vec<&str> = FieldType::ALL
        .iter()
        .filter(|(kind, _)| kind.is_secret())
        .map(|(_, name)| *name)
        .collect();
    assert_eq!(types, ours);
}

#[test]
fn every_forced_secret_case_gives_its_verdict() {
    let file = fixture("forced-secret.json");
    for case in file["words_of"].as_array().unwrap() {
        let expected: Vec<&str> = case["words"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap())
            .collect();
        assert_eq!(words_of(text(case, "text")), expected, "{case}");
    }
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let expected = match case["forced"].as_str() {
            Some("type") => Some(Forced::Type),
            Some("name") => Some(Forced::Name),
            None => None,
            other => panic!("unknown verdict {other:?}"),
        };
        assert_eq!(field(case).forced(), expected, "{case}");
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
