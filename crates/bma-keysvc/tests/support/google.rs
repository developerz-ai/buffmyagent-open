//! A fake of the four Google APIs the adapter calls, faithful to what the adapter relies on: the
//! token exchange, impersonation, KMS encrypt and decrypt with additional data, and Cloud Storage
//! objects with generation preconditions, conditional metadata reads (304), media reads and paged
//! listings. Every request is recorded. No network: a transport hands it requests.

use std::collections::BTreeMap;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

pub const KEY: &str = "projects/p/locations/l/keyRings/r/cryptoKeys/k";
pub const SUBJECT: &str = "subject-jwt";

/// One request as the fake saw it.
#[derive(Clone, Debug)]
pub struct Seen {
    pub method: String,
    pub host: String,
    pub target: String,
    pub bearer: Option<String>,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
}

#[derive(Default)]
pub struct State {
    pub seen: Vec<Seen>,
    /// Objects by full name: generation, bytes.
    pub objects: BTreeMap<String, (u64, Vec<u8>)>,
    pub generation: u64,
    pub primary: u32,
    /// Access tokens the APIs accept; the exchange hands out `access-<n>`.
    pub minted: u32,
    pub page_size: usize,
}

pub struct Google(pub Mutex<State>);

impl Google {
    pub fn new() -> Self {
        Self(Mutex::new(State {
            primary: 3,
            page_size: 2,
            generation: 1_700_000_000_000_000,
            ..State::default()
        }))
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.0.lock().unwrap().seen.clone()
    }

    pub fn answer(&self, seen: Seen) -> (u16, Vec<u8>) {
        let mut state = self.0.lock().unwrap();
        state.seen.push(seen.clone());
        let (path, query) = seen.target.split_once('?').unwrap_or((&seen.target, ""));
        let query: BTreeMap<String, String> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (k.to_owned(), decode(v)))
            .collect();
        let (status, body) = match seen.host.as_str() {
            "sts.googleapis.com" => sts(&mut state, &seen),
            "iamcredentials.googleapis.com" => iam(&seen),
            host if !authorized(&state, &seen) => (401, json!({ "host": host })),
            "cloudkms.googleapis.com" => kms(&state, path, &seen),
            "storage.googleapis.com" => {
                return storage(&mut state, &seen.method, path, &query, &seen.body);
            }
            _ => (404, Value::Null),
        };
        (status, serde_json::to_vec(&body).unwrap())
    }
}

fn authorized(state: &State, seen: &Seen) -> bool {
    let bearer = seen.bearer.as_deref().unwrap_or("");
    bearer
        .strip_prefix("access-")
        .and_then(|n| n.parse::<u32>().ok())
        .is_some_and(|n| n >= 1 && n <= state.minted)
        || bearer == "impersonated-token"
}

pub fn decode(text: &str) -> String {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            out.push(u8::from_str_radix(&text[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

fn sts(state: &mut State, seen: &Seen) -> (u16, Value) {
    let body = seen.json();
    if body["subjectToken"] != SUBJECT
        || body["grantType"] != "urn:ietf:params:oauth:grant-type:token-exchange"
    {
        return (400, json!({ "error": "invalid_grant" }));
    }
    state.minted += 1;
    (
        200,
        json!({ "access_token": format!("access-{}", state.minted), "expires_in": 3600, "token_type": "Bearer" }),
    )
}

fn iam(seen: &Seen) -> (u16, Value) {
    if seen
        .bearer
        .as_deref()
        .is_none_or(|b| !b.starts_with("access-"))
    {
        return (401, Value::Null);
    }
    (
        200,
        json!({ "accessToken": "impersonated-token", "expireTime": "2030-01-01T00:00:00Z" }),
    )
}

fn kms(state: &State, path: &str, seen: &Seen) -> (u16, Value) {
    let body = seen.json();
    let aad = body["additionalAuthenticatedData"]
        .as_str()
        .unwrap_or("")
        .to_owned();
    if path == format!("/v1/{KEY}:encrypt") {
        let plain = STANDARD
            .decode(body["plaintext"].as_str().unwrap())
            .unwrap();
        // Not encryption: a record the decrypt can check. The plaintext is reversed so a test
        // that looks for it in a ciphertext does not find it by accident.
        let sealed = json!({ "v": state.primary, "aad": aad, "p": STANDARD.encode(plain.iter().rev().copied().collect::<Vec<_>>()) });
        let name = format!("{KEY}/cryptoKeyVersions/{}", state.primary);
        return (
            200,
            json!({ "name": name, "ciphertext": STANDARD.encode(sealed.to_string()) }),
        );
    }
    if path == format!("/v1/{KEY}:decrypt") {
        let raw = STANDARD
            .decode(body["ciphertext"].as_str().unwrap_or(""))
            .unwrap_or_default();
        let Ok(sealed) = serde_json::from_slice::<Value>(&raw) else {
            return (400, json!({ "error": "Decryption failed" }));
        };
        if sealed["aad"] != aad.as_str() {
            return (400, json!({ "error": "Decryption failed" }));
        }
        let plain: Vec<u8> = STANDARD
            .decode(sealed["p"].as_str().unwrap())
            .unwrap()
            .into_iter()
            .rev()
            .collect();
        return (
            200,
            json!({ "plaintext": STANDARD.encode(plain), "usedPrimary": true }),
        );
    }
    (404, Value::Null)
}

fn meta(name: &str, generation: u64) -> Value {
    json!({ "name": name, "generation": generation.to_string(), "timeCreated": "2026-11-23T10:11:12.345Z" })
}

fn json_answer(status: u16, body: Value) -> (u16, Vec<u8>) {
    (status, serde_json::to_vec(&body).unwrap())
}

fn storage(
    state: &mut State,
    method: &str,
    path: &str,
    query: &BTreeMap<String, String>,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let precondition = |found: Option<u64>| -> bool {
        query
            .get("ifGenerationMatch")
            .is_none_or(|g| match g.parse::<u64>().unwrap() {
                0 => found.is_none(),
                g => found == Some(g),
            })
    };
    if let Some(rest) = path.strip_prefix("/upload/storage/v1/b/bucket/o") {
        assert!(rest.is_empty() && method == "POST" && query["uploadType"] == "media");
        let name = query["name"].clone();
        if !precondition(state.objects.get(&name).map(|o| o.0)) {
            return json_answer(412, json!({ "error": "conditionNotMet" }));
        }
        state.generation += 1;
        let generation = state.generation;
        state
            .objects
            .insert(name.clone(), (generation, body.to_vec()));
        return json_answer(200, meta(&name, generation));
    }
    if path == "/storage/v1/b/bucket/o" && method == "GET" {
        let prefix = query.get("prefix").cloned().unwrap_or_default();
        let after = query.get("pageToken").cloned();
        let mut matching = state.objects.iter().filter(|(n, _)| n.starts_with(&prefix));
        let page: Vec<_> = match &after {
            Some(token) => matching
                .by_ref()
                .filter(|(n, _)| n.as_str() > token.as_str())
                .take(state.page_size)
                .collect(),
            None => matching.by_ref().take(state.page_size).collect(),
        };
        let items: Vec<Value> = page.iter().map(|(n, (g, _))| meta(n, *g)).collect();
        let more = page.len() == state.page_size
            && state
                .objects
                .keys()
                .any(|n| n.starts_with(&prefix) && n.as_str() > page.last().unwrap().0.as_str());
        let mut answer = json!({ "kind": "storage#objects", "items": items });
        if more {
            answer["nextPageToken"] = json!(page.last().unwrap().0);
        }
        return json_answer(200, answer);
    }
    let Some(encoded) = path.strip_prefix("/storage/v1/b/bucket/o/") else {
        return json_answer(404, Value::Null);
    };
    let name = decode(encoded);
    let found = state.objects.get(&name).cloned();
    match (method, found) {
        ("DELETE", Some(_)) => {
            state.objects.remove(&name);
            (204, Vec::new())
        }
        (_, None) => json_answer(404, json!({ "error": "notFound" })),
        ("GET", Some((generation, bytes))) => {
            if !precondition(Some(generation)) {
                return json_answer(412, json!({ "error": "conditionNotMet" }));
            }
            if query
                .get("ifGenerationNotMatch")
                .is_some_and(|g| g.parse::<u64>().unwrap() == generation)
            {
                return (304, Vec::new());
            }
            if query.get("alt").is_some_and(|alt| alt == "media") {
                return (200, bytes);
            }
            json_answer(200, meta(&name, generation))
        }
        _ => json_answer(405, Value::Null),
    }
}
