//! A sealed credential form in the hands of a hostile app (plan 104 slice 27, the `form_`
//! family): the forms the cases seal, an entry forwarded with whatever outer fields the attack
//! needs, an entry a page should never have built, and a call through a sealed form.

// Test support compiled as a library module: it panics on a broken fixture, as a test does.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use bma_sidecar::testing::{Sidecar, TwoReplicas, b64, managed_exec};
use bma_vault::managed::{FieldType, ManagedAddress, ManagedPlain};
use serde_json::{Value, json};

pub use bma_managed::testing::{TestField, form, form_plain, sealed_fields};

/// A value made of plain words at run time, so no literal in this repository reads as a
/// credential: `words` joined by `-`, then `-<n>` padded to four digits.
#[must_use]
pub fn made_up(words: &[&str], n: u32) -> Vec<u8> {
    format!("{}-{n:04}", words.join("-")).into_bytes()
}

/// The header rule of [`api_form`]: the key as a bearer.
pub const BEARER_RULE: &str =
    r#"[{"kind":"header","name":"authorization","template":"Bearer {{api_key}}"}]"#;

/// A form with one sealed `token` field `api_key` (sent as a bearer) and one plain field
/// `account`.
#[must_use]
pub fn api_form(value: &[u8], now: u64) -> ManagedPlain {
    let fields: [TestField<'_>; 2] = [
        ("account", "Account", FieldType::Text, None),
        ("api_key", "API key", FieldType::Token, Some(value)),
    ];
    form(&fields, BEARER_RULE, now)
}

/// The body of `POST /v1/vault/seal` for `plain` at `at`, as a page that came from the setup
/// link `link` of `request` seals it. `outer` overrides what the app forwards beside the entry.
#[must_use]
pub fn seal_body(
    two: &TwoReplicas,
    at: ManagedAddress,
    plain: &ManagedPlain,
    request: Option<&str>,
    link: Option<&str>,
) -> Value {
    let entry = two.world.entry_for(at, plain, request, link);
    let mut body = json!({
        "org": at.org, "secret": at.secret, "version": at.version,
        "key_id": bma_managed::testing::KEY_ID, "entry": b64(&entry),
    });
    if let Some(request) = request {
        body["request"] = json!(request);
    }
    if let Some(link) = link {
        body["link"] = json!(link);
    }
    body
}

/// Seals `plain` on `on` with no setup link: the answer (`envelope`, `dk_id`, `display_sealed`,
/// ...), or the refusal's code.
///
/// # Errors
///
/// The refusal's code.
pub async fn seal(
    two: &TwoReplicas,
    on: &Sidecar,
    at: ManagedAddress,
    plain: &ManagedPlain,
) -> Result<Value, String> {
    on.outcome("/v1/vault/seal", &seal_body(two, at, plain, None, None))
        .await
}

/// Seals and activates `plain` on `on`: the seal's answer.
pub async fn seal_active(
    two: &TwoReplicas,
    on: &Sidecar,
    at: ManagedAddress,
    plain: &ManagedPlain,
) -> Value {
    let sealed = seal(two, on, at, plain).await.expect("the form seals");
    activate(on, at, &sealed).await;
    sealed
}

/// Activates the candidate a seal answered.
pub async fn activate(on: &Sidecar, at: ManagedAddress, sealed: &Value) {
    let body = json!({
        "org": at.org, "secret": at.secret, "version": at.version,
        "dk_id": sealed["dk_id"], "envelope": sealed["envelope"],
        "expected": at.version.checked_sub(1).filter(|before| *before > 0),
    });
    let answer = on
        .outcome("/v1/vault/activate", &body)
        .await
        .expect("activates");
    assert_eq!(answer["active"], true, "{answer}");
}

/// The envelope bytes of a seal answer.
#[must_use]
pub fn envelope_of(sealed: &Value) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(sealed["envelope"].as_str().expect("an envelope"))
        .expect("base64url")
}

/// An `http` call through the sealed form at `at`, with the connection row's plain `fields`.
#[must_use]
pub fn form_call(
    n: u64,
    now: u64,
    at: ManagedAddress,
    sealed: &Value,
    (method, url): (&str, &str),
    fields: &Value,
) -> Value {
    let mut call = managed_exec(n, now, at, &envelope_of(sealed), method, url);
    call["connection"]["fields"] = fields.clone();
    call
}

/// An entry as a page must never build one: `plaintext` (the JSON of a sealed form's plaintext,
/// in any shape the attack wants) sealed to the real entry key for `at`.
#[must_use]
pub fn raw_seal_body(two: &TwoReplicas, at: ManagedAddress, plaintext: &Value) -> Value {
    let entry = two.world.raw_entry(at, plaintext.to_string().as_bytes());
    json!({
        "org": at.org, "secret": at.secret, "version": at.version,
        "key_id": bma_managed::testing::KEY_ID, "entry": b64(&entry),
    })
}

/// The plaintext JSON of a sealed form with `fields` (name to value) and `form` (the listed
/// fields), bound to `api.example.com`, with `inject`: what [`raw_seal_body`] seals. Keys are
/// sorted and the text is compact, which is the canonical form for these values.
#[must_use]
pub fn raw_plaintext(now: u64, fields: &[(&str, &[u8])], form: &Value, inject: &Value) -> Value {
    let sealed: serde_json::Map<String, Value> = fields
        .iter()
        .map(|(name, value)| ((*name).to_owned(), json!(b64(value))))
        .collect();
    let nonce: [u8; 16] = rand_bytes();
    json!({
        "binding": { "allow_private": false, "hosts": ["api.example.com"], "ports": [443] },
        "entered_at": now,
        "entered_by": bma_managed::testing::USER,
        "entry_nonce": b64(&nonce),
        "extension_keys_sha256": [],
        "fields": sealed,
        "form": form,
        "inject": inject,
        "request": null,
        "signed_gates": null,
        "tags": ["billing-api"],
    })
}

fn rand_bytes() -> [u8; 16] {
    use bma_vault::Random as _;
    let mut out = [0u8; 16];
    bma_vault::OsRandom.fill(&mut out).expect("random bytes");
    out
}
