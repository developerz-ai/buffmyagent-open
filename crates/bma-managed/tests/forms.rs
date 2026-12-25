//! Sealed credential forms in the vault service (slice 104/27): a form seals and opens with its
//! fields, rules no call could use do not seal, a setup link takes one entry, and the display
//! text shows only the last 4 characters of a long token. `forms_carry.rs` goes on.
#![cfg(test)]

use bma_managed::testing::{
    KEY_ID, TestField, World, activation, address, form, form_plain, item, plain, sealed_fields,
};
use bma_managed::{SealForm, SealRequest, UNUSABLE_RULES};
use bma_resolve::ManagedKeys;
use bma_types::Code;
use bma_vault::Content;
use bma_vault::managed::{EntryLink, FieldType, ManagedPlain};

const RULES: &str = r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"},
    {"kind":"basic","username":"username","password":"password"}]"#;
const REQUEST: &str = "0192f0c0-9999-7000-8000-000000000009";
const LINK: &str = "0192f0c0-aaaa-7000-8000-00000000000a";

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

fn world() -> (tempfile::TempDir, World) {
    let dir = tempfile::tempdir().unwrap();
    let world = World::open(dir.path());
    (dir, world)
}

#[test]
fn a_form_seals_and_opens_with_its_fields_and_rules() {
    let (_dir, world) = world();
    let at = address(1, 7, 1);
    let sealed = world.seal_active(&world.a, at, &sample(world.clock.now()));
    assert!(sealed.display.is_some());
    let opened = world
        .b
        .vault
        .open_managed(&item(at, &sealed.envelope))
        .unwrap();
    let Content::Fields(fields) = &opened.plain.content else {
        panic!("a form opens as fields");
    };
    assert_eq!(fields.names(), ["api_key", "password"]);
    assert_eq!(fields.value("api_key").unwrap().expose(), words(1));
    assert_eq!(fields.rules.0.len(), 2);
    assert!(!format!("{opened:?}").contains("made-up"));
    // A single value still seals with no display text.
    let single = world.seal_active(
        &world.a,
        address(1, 8, 1),
        &plain(&words(3), world.clock.now()),
    );
    assert_eq!(single.display, None);
}

#[test]
fn rules_no_call_could_use_do_not_seal() {
    let (_dir, world) = world();
    let now = world.clock.now();
    let key = words(1);
    let fields: [TestField<'_>; 2] = [
        ("api_key", "API key", FieldType::Token, Some(&key)),
        ("region", "Region", FieldType::Text, None),
    ];
    let unusable = [
        // A field the entry does not hold.
        r#"[{"kind":"header","name":"x-api-key","template":"{{other}}"}]"#,
        // A password slot that names a plain field.
        r#"[{"kind":"basic","username":"region","password":"region"}]"#,
        // Two rules on one header.
        r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"},
            {"kind":"header","name":"X-Api-Key","template":"{{api_key}}"}]"#,
        // A header no rule may write.
        r#"[{"kind":"header","name":"host","template":"{{api_key}}"}]"#,
        // A one-time code nothing reads, from a field that is no seed.
        r#"[{"kind":"totp","seed":"api_key","into":"code","digits":6,"period":30,"algorithm":"SHA1"}]"#,
    ];
    for rules in unusable {
        let entry = world.entry(address(1, 7, 1), &form(&fields, rules, now));
        let request = SealRequest {
            address: address(1, 7, 1),
            key_id: KEY_ID,
            entry: &entry,
        };
        let refused = world.a.vault.seal(&request).unwrap_err();
        assert_eq!(
            (refused.code, refused.cause),
            (Code::SecretValueInvalid, Some(UNUSABLE_RULES))
        );
    }
    let listed = bma_keysvc::KeyService::list(world.a.keys.as_ref(), "dk/").unwrap();
    assert!(listed.is_empty(), "a refused form left a candidate key");
}

#[test]
fn a_setup_link_takes_one_entry_and_binds_its_request() {
    let (_dir, world) = world();
    let at = address(1, 7, 1);
    let now = world.clock.now();
    let linked = |n: u32| {
        let key = words(n);
        let fields: [TestField<'_>; 1] = [("api_key", "API key", FieldType::Token, Some(&key))];
        let rules = r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"}]"#;
        form_plain(sealed_fields(&fields, rules, Some(REQUEST)).unwrap(), now)
    };
    let from = EntryLink {
        link: LINK.into(),
        request: Some(REQUEST.into()),
    };
    let seal = |entry: &[u8], link: Option<&EntryLink>| {
        let request = SealRequest {
            address: at,
            key_id: KEY_ID,
            entry,
        };
        let form = SealForm {
            link,
            ..SealForm::default()
        };
        world
            .b
            .vault
            .seal_from(&request, &form)
            .map_err(|refused| refused.code)
    };
    let first = world.entry_for(at, &linked(1), Some(REQUEST), Some(LINK));
    // Forwarded with another link, another request, or none: it does not open.
    let other_link = EntryLink {
        link: REQUEST.into(),
        ..from.clone()
    };
    let other_request = EntryLink {
        request: Some(LINK.into()),
        ..from.clone()
    };
    let no_request = EntryLink {
        request: None,
        ..from.clone()
    };
    for moved in [
        Some(&other_link),
        Some(&other_request),
        Some(&no_request),
        None,
    ] {
        assert_eq!(seal(&first, moved).unwrap_err(), Code::SecretDecryptFailed);
    }
    let sealed = seal(&first, Some(&from)).unwrap();
    assert_eq!(
        seal(&first, Some(&from)).unwrap_err(),
        Code::BrokerRequestReplayed
    );
    // A second entry for the same link, on either replica.
    let second = world.entry_for(at, &linked(2), Some(REQUEST), Some(LINK));
    assert_eq!(
        seal(&second, Some(&from)).unwrap_err(),
        Code::BrokerRequestReplayed
    );
    let listed = bma_keysvc::KeyService::list(world.a.keys.as_ref(), "dk/").unwrap();
    assert_eq!(listed.len(), 1, "a refused entry left a candidate key");
    // A form that states another request than its entry's link.
    let third_link = EntryLink {
        link: "another-link-0001".into(),
        request: Some(LINK.into()),
    };
    let third = world.entry_for(at, &linked(3), Some(LINK), Some("another-link-0001"));
    assert_eq!(
        seal(&third, Some(&third_link)).unwrap_err(),
        Code::SecretBindingMismatch
    );
    world.a.vault.activate(&activation(at, &sealed)).unwrap();
    // The link's marker is swept with the entry's: once no entry that old could still seal.
    world.clock.advance(40 * 86_400);
    world.a.vault.sweep(None).unwrap();
    let left = bma_keysvc::KeyService::list(world.a.keys.as_ref(), "requests/").unwrap();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn the_display_text_is_the_last_four_of_a_long_token_of_the_active_version() {
    let (_dir, world) = world();
    let now = world.clock.now();
    let show = |secret: u128, token: &[u8]| {
        let at = address(1, secret, 1);
        let fields: [TestField<'_>; 2] = [
            ("api_key", "API key", FieldType::Token, Some(token)),
            ("password", "Password", FieldType::Password, Some(token)),
        ];
        let sealed = world.seal_active(&world.a, at, &form(&fields, RULES_KEY_ONLY, now));
        let display = sealed.display.clone().unwrap();
        (
            at,
            display.clone(),
            world.b.vault.display(&at, &display).unwrap(),
        )
    };
    let (at, long, shown) = show(10, b"plainwordsonly-abcd-wxyz");
    assert_eq!(shown, [("api_key".to_owned(), Some("wxyz".to_owned()))]);
    let (_, short, hidden) = show(11, b"plainwords-wxyz");
    assert_eq!(hidden, [("api_key".to_owned(), None)]);
    assert_eq!(
        long.len(),
        short.len(),
        "the display envelope's size follows the value"
    );
    // Another org, secret or version: nothing.
    for other in [address(2, 10, 1), address(1, 11, 1), address(1, 10, 2)] {
        assert!(world.a.vault.display(&other, &long).is_err());
    }
    // Retired: nothing, from the swap.
    let next = address(1, 10, 2);
    let fields: [TestField<'_>; 1] = [(
        "api_key",
        "API key",
        FieldType::Token,
        Some(b"plainwordsonly-abcd-mnop"),
    )];
    world.seal_active(&world.b, next, &form(&fields, RULES_KEY_ONLY, now));
    assert_eq!(
        world.a.vault.display(&at, &long).unwrap_err(),
        Code::SecretRevoked
    );
}

const RULES_KEY_ONLY: &str = r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"}]"#;
