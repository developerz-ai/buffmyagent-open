//! Sealed credential forms in the vault service (slice 104/27), continued: a carry adds one
//! field and moves nothing else, a candidate opens only for the test call, and every reject
//! fixture of `vectors/credential-forms/inject/rejects.json` is refused where it says.
#![cfg(test)]

use bma_managed::testing::{KEY_ID, TestField, World, activation, address, form, item};
use bma_managed::{CarryOnto, SealForm, SealRequest, Sealed, UNUSABLE_RULES};
use bma_resolve::ManagedKeys;
use bma_types::Code;
use bma_vault::Content;
use bma_vault::managed::{FieldType, ManagedAddress, ManagedPlain};

const RULES: &str = r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"},
    {"kind":"basic","username":"username","password":"password"}]"#;

/// Plain words, built at run time: no literal here reads as a credential.
fn words(n: u32) -> Vec<u8> {
    format!("made-up-words-for-a-test-{n:04}").into_bytes()
}

fn sample(now: u64) -> ManagedPlain {
    let (key, pass) = (words(1), words(2));
    let fields: [TestField<'_>; 3] = [
        ("api_key", "API key", FieldType::Token, Some(&key)),
        ("password", "Password", FieldType::Password, Some(&pass)),
        ("username", "User", FieldType::Username, None),
    ];
    form(&fields, RULES, now)
}

/// Onto `envelope`, with no approver's statement.
fn onto(envelope: &[u8]) -> CarryOnto<'_> {
    CarryOnto {
        envelope,
        statement: None,
        signature: None,
    }
}

fn world() -> (tempfile::TempDir, World) {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    (dir, world)
}

fn seal(world: &World, at: ManagedAddress, plain: &ManagedPlain) -> Result<Sealed, Code> {
    let entry = world.entry(at, plain);
    let request = SealRequest {
        address: at,
        key_id: KEY_ID,
        entry: &entry,
    };
    world.a.vault.seal(&request).map_err(|refused| refused.code)
}

#[test]
fn a_carry_adds_one_field_and_keeps_the_rest() {
    let (_dir, world) = world();
    let now = world.clock.now();
    let (v1, v2) = (address(1, 7, 1), address(1, 7, 2));
    let old = world.seal_active(&world.a, v1, &sample(now));
    let raised = |rules: &str, host: &str| {
        let note = words(9);
        let fields: [TestField<'_>; 1] = [("username", "User", FieldType::Username, Some(&note))];
        let mut plain = form(&fields, rules, now);
        plain.binding.hosts = vec![host.to_owned()];
        plain
    };
    let carry = |plain: &ManagedPlain, envelope: &[u8]| {
        let entry = world.entry(v2, plain);
        let request = SealRequest {
            address: v2,
            key_id: KEY_ID,
            entry: &entry,
        };
        let form = SealForm {
            link: None,
            carry: Some(onto(envelope)),
        };
        world
            .b
            .vault
            .seal_from(&request, &form)
            .map_err(|refused| refused.code)
    };
    let moved_rule = RULES.replace("x-api-key", "x-other");
    for (plain, code) in [
        (
            raised(&moved_rule, "api.example.com"),
            Code::SecretBindingMismatch,
        ),
        (
            raised(RULES, "api.example.net"),
            Code::SecretBindingMismatch,
        ),
    ] {
        assert_eq!(carry(&plain, &old.envelope).unwrap_err(), code);
    }
    // Only plain fields of the old form, as it lists them: not one that is sealed already, not
    // one it never had, no other label or type, and nothing listed beside the raised field.
    let key = words(8);
    let raise = (
        "username",
        "User",
        FieldType::Username,
        Some(key.as_slice()),
    );
    let not_raised: [&[TestField<'_>]; 5] = [
        &[("api_key", "API key", FieldType::Token, Some(&key))],
        &[("username", "Account", FieldType::Username, Some(&key))],
        &[("username", "User", FieldType::Token, Some(&key))],
        &[
            ("notes", "Notes", FieldType::Text, Some(&key)),
            ("username", "User", FieldType::Username, Some(&key)),
        ],
        &[("notes", "Notes", FieldType::Text, None), raise],
    ];
    for fields in not_raised {
        assert_eq!(
            carry(&form(fields, RULES, now), &old.envelope).unwrap_err(),
            Code::SecretValueInvalid
        );
    }
    let new = carry(&raised(RULES, "api.example.com"), &old.envelope).unwrap();
    world.b.vault.activate(&activation(v2, &new)).unwrap();
    let opened = world
        .a
        .vault
        .open_managed(&item(v2, &new.envelope))
        .unwrap();
    let Content::Fields(fields) = &opened.plain.content else {
        panic!("a form opens as fields");
    };
    assert_eq!(fields.names(), ["api_key", "password", "username"]);
    assert_eq!(fields.value("api_key").unwrap().expose(), words(1));
    assert_eq!(opened.plain.binding.hosts, ["api.example.com"]);
    // The old version opens nowhere, and cannot be carried from again.
    assert_eq!(
        world
            .a
            .vault
            .open_managed(&item(v1, &old.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
    let v3 = address(1, 7, 3);
    let entry = world.entry(v3, &raised(RULES, "api.example.com"));
    let request = SealRequest {
        address: v3,
        key_id: KEY_ID,
        entry: &entry,
    };
    let stale = SealForm {
        link: None,
        carry: Some(onto(&old.envelope)),
    };
    assert!(world.a.vault.seal_from(&request, &stale).is_err());
}

#[test]
fn a_candidate_opens_for_the_test_call_only() {
    let (_dir, world) = world();
    let now = world.clock.now();
    let (v1, v2, v3) = (address(1, 7, 1), address(1, 7, 2), address(1, 7, 3));
    let first = seal(&world, v1, &sample(now)).unwrap();
    // Not activated: the use path refuses it, the test path opens it.
    assert_eq!(
        world
            .b
            .vault
            .open_managed(&item(v1, &first.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
    assert!(
        world
            .b
            .vault
            .open_for_test(&item(v1, &first.envelope))
            .is_ok()
    );
    world.a.vault.activate(&activation(v1, &first)).unwrap();
    assert!(
        world
            .b
            .vault
            .open_for_test(&item(v1, &first.envelope))
            .is_ok()
    );
    let second = seal(&world, v2, &sample(now)).unwrap();
    assert!(
        world
            .b
            .vault
            .open_for_test(&item(v2, &second.envelope))
            .is_ok()
    );
    // A version further ahead, an abandoned candidate, and a retired version: refused.
    let far = item(v3, &second.envelope);
    assert!(world.b.vault.open_for_test(&far).is_err());
    world.a.vault.abandon(&v2, &second.dk_id).unwrap();
    assert_eq!(
        world
            .b
            .vault
            .open_for_test(&item(v2, &second.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
    let third = seal(&world, v2, &sample(now)).unwrap();
    world.a.vault.activate(&activation(v2, &third)).unwrap();
    assert_eq!(
        world
            .b
            .vault
            .open_for_test(&item(v1, &first.envelope))
            .unwrap_err(),
        Code::SecretRevoked
    );
}

/// `vectors/credential-forms/inject/rejects.json`: each case sealed as a page that skips the
/// vault's own checks would seal it, and refused where the file says.
#[test]
fn every_reject_fixture_is_refused_by_the_check_it_names() {
    use base64::Engine as _;
    use serde_json::{Value, json};
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/credential-forms/inject/rejects.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        let (_dir, world) = world();
        let at = address(1, 7, 1);
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let kind_of = |name: &str| {
            let listed = case["form"].as_array().unwrap();
            let field = listed.iter().find(|field| field["name"] == name).unwrap();
            field["type"].as_str().unwrap().to_owned()
        };
        // A base32 seed where a rule may read one, plain words otherwise.
        let value = |name: &str| match kind_of(name).as_str() {
            "totp_seed" => b64(b"MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"),
            _ => b64(&words(1)),
        };
        let sealed: serde_json::Map<String, Value> = case["sealed"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| {
                (
                    name.as_str().unwrap().to_owned(),
                    json!(value(name.as_str().unwrap())),
                )
            })
            .collect();
        let plaintext = json!({
            "binding": { "allow_private": false, "hosts": ["api.example.com"], "ports": [443] },
            "entered_at": world.clock.now(),
            "entered_by": bma_managed::testing::USER,
            "entry_nonce": b64(&[7u8; 16]),
            "extension_keys_sha256": [],
            "fields": sealed,
            "form": case["form"],
            "inject": case["inject"],
            "request": null,
            "signed_gates": null,
            "tags": [],
        });
        let entry = world.raw_entry(at, plaintext.to_string().as_bytes());
        let request = SealRequest {
            address: at,
            key_id: KEY_ID,
            entry: &entry,
        };
        let refused = world.a.vault.seal(&request).unwrap_err();
        let name = case["name"].as_str().unwrap();
        let expected = match case["where"].as_str().unwrap() {
            "shape" => (Code::SecretFormatUnsupported, None),
            "forced" => (Code::SecretValueInvalid, None),
            "reference" => (Code::SecretValueInvalid, Some(UNUSABLE_RULES)),
            other => panic!("{name}: unknown check {other}"),
        };
        assert_eq!((refused.code, refused.cause), expected, "{name}");
    }
}
