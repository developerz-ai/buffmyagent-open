//! `vectors/pairing-v1.json`, copied by hash from the application: the same digest, the same four
//! words and the same signed bytes on both sides.

#![cfg(test)]

use bma_approval::encoding::sha256_hex;
use bma_pairing::phrase::{
    PairingInput, WORDLIST, approver_keys_sha256, digest, digested_bytes, phrase,
};
use bma_pairing::signed::{parse, signed_bytes};
use serde_json::Value;

fn file() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/pairing-v1.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}

fn keys(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|key| text(&key["sha256"]))
        .collect()
}

#[test]
fn the_word_list_is_the_same_list() {
    let file = file();
    let ours: Vec<&str> = WORDLIST.split_whitespace().collect();
    assert_eq!(ours.len(), 1024);
    assert_eq!(file["words_count"], 1024);
    assert_eq!(
        sha256_hex(ours.join("\n").as_bytes()),
        text(&file["wordlist_sha256"])
    );
    let mut prefixes: Vec<&str> = ours.iter().map(|word| &word[..4.min(word.len())]).collect();
    prefixes.dedup();
    assert_eq!(
        prefixes.len(),
        1024,
        "sorted, and no two words share four letters"
    );
}

#[test]
fn phrases() {
    let file = file();
    let cases = file["phrases"].as_array().unwrap();
    assert!(cases.len() >= 8);
    for case in cases {
        let input: Value = case["input"].clone();
        let input = PairingInput {
            enrolment_id: text(&input["enrolment_id"]),
            org: text(&input["org"]),
            identity_public_sha256: text(&input["identity_public_sha256"]),
            vault_public_sha256: text(&input["vault_public_sha256"]),
            approver_keys_sha256: text(&input["approver_keys_sha256"]),
            gate_set_sha256: text(&input["gate_set_sha256"]),
            origin: text(&input["origin"]),
        };
        let name = text(&case["name"]);
        assert_eq!(
            String::from_utf8(digested_bytes(&input)).unwrap(),
            text(&case["digested"]),
            "{name}"
        );
        let ours = digest(&input);
        assert_eq!(
            sha256_hex(&digested_bytes(&input)),
            text(&case["digest"]),
            "{name}"
        );
        assert_eq!(phrase(&ours).join(" "), text(&case["phrase"]), "{name}");
    }
}

#[test]
fn words_of_a_digest() {
    for case in file()["words"].as_array().unwrap() {
        let hex = text(&case["digest"]);
        let mut bytes = [0_u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).unwrap();
        }
        assert_eq!(
            phrase(&bytes).join(" "),
            text(&case["phrase"]),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn approver_key_lists() {
    for case in file()["approver_keys"].as_array().unwrap() {
        assert_eq!(
            approver_keys_sha256(&keys(&case["keys"])),
            text(&case["sha256"]),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn signed_requests_and_headers() {
    let file = file();
    for case in file["signed_requests"].as_array().unwrap() {
        let bytes = signed_bytes(
            case["method"].as_str().unwrap(),
            case["path"].as_str().unwrap(),
            case["body_utf8"].as_str().unwrap().as_bytes(),
            case["ts"].as_u64().unwrap(),
            case["nonce"].as_str().unwrap(),
        );
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            text(&case["signed"]),
            "{}",
            case["name"]
        );
    }
    for case in file["headers"].as_array().unwrap() {
        assert_eq!(
            parse(case["value"].as_str().unwrap()).is_some(),
            case["valid"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
}
