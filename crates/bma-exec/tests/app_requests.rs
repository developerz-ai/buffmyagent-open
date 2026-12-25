//! Every shape of `ExecRequest` the application builds, through the whole executor up to the
//! first address it would dial. The application's own tests talk to a stand-in, which cannot know
//! what this executor refuses.
//!
//! `vectors/exec-requests.json` is the application's: written there by the functions that build
//! its calls, copied here with `bin/vectors <checkout>`. `vectors/exec-answers.json` is what
//! became of each here, with the hash of the file it answers, and the application copies it back.
//! So a request that changes there, or a check that changes here, turns a test red until the
//! other side has seen it.
//!
//! `cargo test -p bma-exec --test app_requests -- --ignored` rewrites the answers; then
//! `bin/vectors --pin-exec-answers`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod exec_support;

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Broker, Direct, Lookup, Profile, Resolve, Trust};
use bma_exec::message::{Connection, ExecRequest, Kind};
use bma_exec::{AllowAll, Executor, MemoryApprovals, MemoryHandles, Parts, check};
use bma_resolve::{Keyring, Opened, SealedItem};
use bma_types::{Code, ItemId};
use bma_vault::format::sha256_hex;
use bma_vault::managed::{FieldType, FormField, InjectRules, SealedFields};
use bma_vault::{Content, Injection, ItemBinding, ItemPlain, SecretValue};
use exec_support::{FixedClock, PERSON, bytes};
use serde_json::{Value, json};
use zeroize::Zeroizing;

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors")
        .join(name)
}

/// A public address. Nothing dials it: only the target of a proxied call resolves to it, and that
/// call goes on to the proxy's name, which never resolves.
const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(23, 0, 0, 1));

/// Keeps each name asked for: a request that got here passed every check before it.
struct Names {
    proxy: Option<String>,
    asked: Mutex<Vec<String>>,
}

impl Resolve for Names {
    fn lookup<'a>(&'a self, name: &'a str) -> Lookup<'a> {
        self.asked.lock().unwrap().push(name.to_owned());
        let behind_a_proxy = self.proxy.as_ref().is_some_and(|proxy| proxy != name);
        Box::pin(async move {
            if behind_a_proxy {
                Ok(vec![PUBLIC])
            } else {
                Err(Code::HostDns)
            }
        })
    }
}

/// Where one item is bound, and how it is attached.
struct Seal {
    hosts: Vec<String>,
    ports: Vec<u16>,
    database: Option<String>,
    inject: Injection,
    value: &'static [u8],
    /// The credential form the item holds in place of `value`, as the entry of the file tells it.
    form: Option<Value>,
}

/// Opens each item of a request as sealed for exactly the place the request names: the ciphertext
/// in the file is made up.
struct SealedForTheCall(HashMap<ItemId, Seal>);

impl SealedForTheCall {
    fn of(request: &ExecRequest, form: Option<&Value>) -> Self {
        let mut seals = HashMap::new();
        if let Some(secret) = &request.connection.secret {
            let mut seal = connection_seal(&request.connection);
            if let Some(form) = form {
                seal.inject = Injection::Rules;
                seal.form = Some(form.clone());
            }
            seals.insert(secret.item, seal);
        }
        if let Some(proxy) = &request.proxy
            && let Some(secret) = &proxy.secret
        {
            let username = "account".to_owned();
            let seal = Seal {
                hosts: vec![proxy.host.clone()],
                ports: vec![proxy.port],
                database: None,
                inject: Injection::ProxyBasic { username },
                value: b"a made-up proxy password",
                form: None,
            };
            seals.insert(secret.item, seal);
        }
        Self(seals)
    }
}

fn connection_seal(connection: &Connection) -> Seal {
    let hosts = connection.hosts.clone();
    match connection.kind {
        Kind::Sql => Seal {
            hosts,
            ports: connection.ports.clone(),
            database: Some("app".into()),
            inject: Injection::SqlPassword,
            value: br#"{"user":"app","password":"a made-up password"}"#,
            form: None,
        },
        _ => Seal {
            hosts,
            ports: vec![443],
            database: None,
            inject: Injection::Bearer,
            value: b"a made-up token",
            form: None,
        },
    }
}

/// A credential form as a page seals it: the fields a person read, a made-up value for each sealed
/// one, and the application's own rules. The vault's checks of an entry run here too.
fn sealed_form(form: &Value) -> SealedFields {
    let text = |value: &Value| value.as_str().unwrap().to_owned();
    let fields = form["fields"].as_array().unwrap().iter();
    let fields = fields.map(|field| FormField {
        name: text(&field["name"]),
        label: text(&field["label"]),
        kind: FieldType::parse(field["type"].as_str().unwrap()).unwrap(),
    });
    let made_up = || SecretValue::new(Zeroizing::new(b"a made-up value".to_vec())).unwrap();
    let sealed = form["sealed"].as_array().unwrap().iter();
    let values = sealed.map(|name| (text(name), made_up()));
    let rules = InjectRules::from_text(&form["rules"].to_string()).unwrap();
    SealedFields::new(values.collect(), fields.collect(), rules, None).unwrap()
}

impl Keyring for SealedForTheCall {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        let seal = self.0.get(&item.address.item).ok_or(Code::SecretNotFound)?;
        let content = match &seal.form {
            Some(form) => Content::Fields(sealed_form(form)),
            None => Content::Value(SecretValue::new(Zeroizing::new(seal.value.to_vec()))?),
        };
        Ok(Opened {
            plain: ItemPlain {
                content,
                binding: ItemBinding {
                    hosts: seal.hosts.clone(),
                    ports: seal.ports.clone(),
                    allow_private: false,
                    database: seal.database.clone(),
                },
                inject: seal.inject.clone(),
                tags: Vec::new(),
                created_by: PERSON.into(),
                created_at: 1_893_456_000,
            },
            signed_gates: None,
            extension_keys_sha256: Vec::new(),
        })
    }
}

/// What became of one request of the file, at the file's own clock.
async fn answer(entry: &Value, now: u64) -> Value {
    let name = &entry["name"];
    let mut message = entry["request"].clone();
    // A body stands beside its request as text.
    if let Some(body) = entry["body"].as_str() {
        message["request"]["body_b64"] = json!(URL_SAFE_NO_PAD.encode(body));
    }
    let message = bytes(&message);
    let request =
        check::parse(&message).unwrap_or_else(|(_, refusal)| panic!("{name}: {refusal:?}"));
    let profile = match entry["executor"].as_str() {
        Some("cloud") => Profile::Cloud { deny: Vec::new() },
        Some("helper") => {
            // The helper asks this before the executor runs.
            check::exp_within_ceiling(request.exp, now).unwrap();
            Profile::Helper {
                local_marked: false,
            }
        }
        other => panic!("{name}: no executor {other:?}"),
    };
    let names = Arc::new(Names {
        proxy: request.proxy.as_ref().map(|proxy| proxy.host.clone()),
        asked: Mutex::default(),
    });
    let executor = Executor::new(Parts {
        broker: Broker {
            resolver: names.clone(),
            connect: Arc::new(Direct),
            trust: Trust::bundled().unwrap(),
            profile,
        },
        keyring: Arc::new(SealedForTheCall::of(&request, entry.get("form"))),
        op: None,
        bw: None,
        clock: Arc::new(FixedClock(now)),
        handles: Arc::new(MemoryHandles::new()),
        gate: Arc::new(AllowAll),
        approvals: Arc::new(MemoryApprovals::default()),
        replica: "replica-a".into(),
    });
    let result = executor.run_json(&message).await;
    let asked = names.asked.lock().unwrap().clone();
    let actor = check::context(&request, Vec::new()).map(|context| context.actor);
    let mut answer = json!({ "name": name, "actor": actor.ok() });
    if asked.is_empty() {
        answer["refused"] = json!(result.code);
        answer["cause"] = json!(result.cause);
    } else {
        answer["looked_up"] = json!(asked);
    }
    answer
}

async fn answers() -> Value {
    let text = fs::read(path("exec-requests.json")).unwrap();
    let file: Value = serde_json::from_slice(&text).unwrap();
    let now = file["now"].as_u64().unwrap();
    let mut answers = Vec::new();
    for entry in file["requests"].as_array().unwrap() {
        answers.push(answer(entry, now).await);
    }
    json!({ "schema": 1, "requests_sha256": sha256_hex(&text), "answers": answers })
}

#[tokio::test]
#[ignore = "writes vectors/exec-answers.json"]
async fn write_the_answers() {
    let text = serde_json::to_string_pretty(&answers().await).unwrap();
    fs::write(path("exec-answers.json"), text + "\n").unwrap();
}

#[tokio::test]
async fn the_answers_are_what_this_executor_says_to_the_applications_requests() {
    let file: Value =
        serde_json::from_slice(&fs::read(path("exec-answers.json")).unwrap()).unwrap();
    let ours = answers().await;
    assert_eq!(file["requests_sha256"], ours["requests_sha256"]);
    let (theirs, ours) = (file["answers"].as_array(), ours["answers"].as_array());
    let (theirs, ours) = (theirs.unwrap(), ours.unwrap());
    assert_eq!(theirs.len(), ours.len());
    let changed = theirs
        .iter()
        .zip(ours)
        .filter(|(theirs, ours)| theirs != ours);
    let changed: Vec<String> = changed
        .map(|(theirs, ours)| format!("written {theirs}\n    now {ours}"))
        .collect();
    assert!(changed.is_empty(), "{}", changed.join("\n"));
}

/// A form is filled in by its own rules, never sent as one token, which would look up the same
/// name: one more rule, for a field the request does not give, and the request is refused.
#[tokio::test]
async fn a_form_goes_out_by_its_own_rules() {
    let text = fs::read(path("exec-requests.json")).unwrap();
    let file: Value = serde_json::from_slice(&text).unwrap();
    let now = file["now"].as_u64().unwrap();
    let requests = file["requests"].as_array().unwrap().iter();
    let forms: Vec<&Value> = requests
        .filter(|entry| entry.get("form").is_some())
        .collect();
    assert!(!forms.is_empty());
    for entry in forms {
        let mut entry = entry.clone();
        let form = &mut entry["form"];
        form["fields"].as_array_mut().unwrap().push(json!({
            "name": "workspace", "label": "Workspace", "type": "text",
        }));
        form["rules"].as_array_mut().unwrap().push(json!({
            "kind": "header", "name": "x-workspace", "template": "{{workspace}}",
        }));
        let answer = answer(&entry, now).await;
        let refused = json!(Code::SecretFormatUnsupported);
        assert_eq!(answer["refused"], refused, "{answer}");
    }
}
