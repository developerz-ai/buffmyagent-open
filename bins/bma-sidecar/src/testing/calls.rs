//! The messages a test sends: an `ExecRequest` through a managed secret, the bodies of the vault
//! routes, and an approval proof as a phone signs one.

use bma_approval::ApprovalProof;
use bma_approval::approvers::{Format, Signature};
use bma_approval::proof::ProofKind;
use bma_canon::{CanonicalRequest, RequestContext, SecretRole, SecretUse};
use bma_managed::Sealed;
use bma_managed::testing::Approver;
use bma_vault::managed::{DkId, ManagedAddress};
use serde_json::{Value, json};

use super::{AGENT, CONNECTION, PROJECT, b64};

/// A request id unique to `n`: a ULID of digits.
fn ulid(n: u64) -> String {
    format!("01{n:024}")
}

/// 16 bytes, base64url, unique to `n`.
fn nonce(n: u64) -> String {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&n.to_be_bytes());
    b64(&bytes)
}

/// A secretless `method` call of `url` for `org`, bound to the URL's host by the row, valid for
/// five minutes from `now`. `n` makes its id and nonce.
#[must_use]
pub fn exec_request(n: u64, now: u64, org: bma_types::OrgId, method: &str, url: &str) -> Value {
    let host = bma_approval::proof::host_of(url).unwrap_or_default();
    json!({
        "v": 1,
        "id": ulid(n),
        "org": org,
        "project": { "id": PROJECT, "ref": "acme/web" },
        "actor": {
            "person": null, "agent": AGENT, "client": null, "run": null, "token_kind": "agent"
        },
        "connection": { "id": CONNECTION, "kind": "http", "hosts": [host] },
        "request": { "method": method, "url": url },
        "nonce": nonce(n),
        "exp": now + 300
    })
}

/// The `items` entry of a managed secret: its envelope and nothing else.
#[must_use]
pub fn managed_item(address: ManagedAddress, envelope: &[u8]) -> Value {
    json!({
        "item_id": address.secret, "version": address.version, "vault": "managed",
        "ciphertext": b64(envelope),
    })
}

/// [`exec_request`] through the managed secret at `address`, carried as `envelope`.
#[must_use]
pub fn managed_exec(
    n: u64,
    now: u64,
    address: ManagedAddress,
    envelope: &[u8],
    method: &str,
    url: &str,
) -> Value {
    let mut request = exec_request(n, now, address.org, method, url);
    request["connection"]["secret"] = json!({ "reference": "bma://key", "item": address.secret });
    request["items"] = json!([managed_item(address, envelope)]);
    request
}

/// `request` with `body` as its HTTP body.
#[must_use]
pub fn with_body(mut request: Value, body: &[u8]) -> Value {
    request["request"]["body_b64"] = json!(b64(body));
    request
}

/// The body of `POST /v1/vault/activate` for a sealed candidate.
#[must_use]
pub fn activate_body(address: ManagedAddress, sealed: &Sealed) -> Value {
    json!({
        "org": address.org, "secret": address.secret, "version": address.version,
        "dk_id": sealed.dk_id.to_hex(), "envelope": b64(&sealed.envelope),
        "expected": address.version.checked_sub(1).filter(|before| *before > 0),
    })
}

/// A seal or regate answer as the library's [`Sealed`].
#[must_use]
pub fn sealed_of(answer: &Value) -> Sealed {
    use base64::Engine;
    let text = |name: &str| answer[name].as_str().unwrap();
    let envelope = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text("envelope"))
        .unwrap();
    let mut aad_sha256 = [0u8; 32];
    for (byte, pair) in aad_sha256
        .iter_mut()
        .zip(text("aad_sha256").as_bytes().chunks(2))
    {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    let display = answer["display_sealed"].as_str().map(|text| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(text)
            .unwrap()
    });
    Sealed {
        envelope,
        dk_id: DkId::from_hex(text("dk_id")).unwrap(),
        aad_sha256,
        display,
    }
}

/// The canonical request's context of an exec `request`, as the app builds it: the connection's
/// secret by item and version, when it has one. A call through a sealed form names in `covered`
/// the plain values of its row (`connection.fields`) that it uses.
#[must_use]
pub fn context_of(request: &Value, covered: Option<&[&str]>) -> RequestContext {
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    RequestContext {
        org: text(&request["org"]),
        project: text(&request["project"]["id"]),
        connection: text(&request["connection"]["id"]),
        actor: match request["actor"]["agent"].as_str() {
            Some(agent) => format!("agent:{agent}"),
            None => format!("user:{}", text(&request["actor"]["person"])),
        },
        run: None,
        nonce: text(&request["nonce"]),
        exp: request["exp"].as_u64().unwrap(),
        secrets: request["items"]
            .as_array()
            .and_then(|items| items.first())
            .map(|item| {
                let version = item["version"].as_u64().unwrap();
                let role = SecretRole::Connection;
                let value = |name: &&str| {
                    let value = &request["connection"]["fields"][*name];
                    ((*name).to_owned(), text(value))
                };
                // An upstream sign-in: the item is the connector's binding item.
                let reference = request["connection"]["secret"]["reference"].as_str();
                let name = reference.and_then(|reference| reference.strip_prefix("bma://"));
                let token_set = name.filter(|name| name.starts_with("oauth-"));
                SecretUse {
                    token_set: token_set.map(str::to_owned),
                    fields: covered.map(|names| names.iter().map(value).collect()),
                    ..SecretUse::new(role, text(&item["item_id"]), version)
                }
            })
            .into_iter()
            .collect(),
    }
}

/// The `approval` of an `http` exec `request` (as the builders above make it: no headers), a
/// request proof signed by `approver` with its public key beside it, as the sidecar takes one.
#[must_use]
pub fn request_proof(approver: &Approver, request: &Value) -> Value {
    proof_with(approver, request, None)
}

/// [`request_proof`] of a call through a sealed form that uses the `covered` plain values.
#[must_use]
pub fn form_proof(approver: &Approver, request: &Value, covered: &[&str]) -> Value {
    proof_with(approver, request, Some(covered))
}

fn proof_with(approver: &Approver, request: &Value, covered: Option<&[&str]>) -> Value {
    use base64::Engine;
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let body = request["request"]["body_b64"]
        .as_str()
        .map_or_else(Vec::new, |body| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(body)
                .unwrap()
        });
    let method = text(&request["request"]["method"]);
    let url = text(&request["request"]["url"]);
    let context = context_of(request, covered);
    let canonical = bma_canon::http_request(&context, &method, &url, &[], &body).unwrap();
    proof_of(approver, &canonical)
}

/// The `approval` that releases `canonical`, signed by `approver`.
#[must_use]
pub fn proof_of(approver: &Approver, canonical: &CanonicalRequest) -> Value {
    let bytes = canonical.canonical_bytes().unwrap();
    let proof = ApprovalProof {
        v: 1,
        kind: ProofKind::Request,
        signatures: vec![Signature {
            fmt: Format::P256,
            user: "person-1".to_owned(),
            key: approver.key_sha256(),
            nonce32: None,
            authenticator_data: None,
            client_data_json: None,
            sig: b64(&approver.sign(&bytes)),
        }],
        canonical: String::from_utf8(bytes).unwrap(),
        statement: None,
        quorum: 1,
    };
    let mut approval = serde_json::to_value(proof).unwrap();
    approval["keys"] = json!([b64(&approver.spki)]);
    approval
}
