//! An executor with the helper's keyring and no network, sealed private-vault items bound to a
//! stdio connector's marker, and a gate a test can turn to refuse. Made-up values only.

use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Broker, Direct, Lookup, Profile, Refusal, Resolve, Trust};
use bma_canon::SecretUse;
use bma_exec::message::TokenKind;
use bma_exec::{
    Executor, GateCheck, GateInput, GateOutcome, MemoryApprovals, MemoryHandles, Parts,
};
use bma_resolve::{Clock, HelperKeyring, Keyring, Opened, SealedItem, VaultKind};
use bma_types::{Code, ItemId, OrgId};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{
    Content, Injection, ItemAddress, ItemBinding, ItemPlain, Random, SecretValue, TrustedSigners,
    UserVaultKey, write_version,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const ORG: &str = "0192f0c0-1111-7000-8000-000000000001";
pub const PROJECT: &str = "0192f0c0-2222-7000-8000-000000000002";
pub const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";
pub const OTHER_CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000004";
pub const PERSON: &str = "0192f0c0-4444-7000-8000-000000000004";
/// A teammate of [`PERSON`] in the same org.
pub const MATE: &str = "0192f0c0-4444-7000-8000-000000000009";
pub const NOW: u64 = 1_900_000_000;
pub const NONCE: &str = "AAAAAAAAAAAAAAAAAAAAAA";

static NEXT_NONCE: AtomicUsize = AtomicUsize::new(1);

/// A nonce no other call of this process used: a call is admitted once by its nonce.
pub fn fresh_nonce() -> String {
    let n = NEXT_NONCE.fetch_add(1, Ordering::SeqCst) as u128;
    URL_SAFE_NO_PAD.encode(n.to_be_bytes())
}

pub struct Counter(pub u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Code> {
        for byte in out {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

static WRITER: LazyLock<UserVaultKey> =
    LazyLock::new(|| UserVaultKey::generate(&mut Counter(0x33)).unwrap());
static WRITERS: LazyLock<TrustedSigners> = LazyLock::new(|| {
    let mut writers = TrustedSigners::new();
    writers.trust(WRITER.public().signing);
    writers
});
static HELPER: LazyLock<KeyPair> = LazyLock::new(|| KeyPair::derive(&[0x61; 32]).unwrap());

/// The executor's clock: [`NOW`] until a test moves it ([`set_exec_now`]), in its own binary.
static EXEC_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(NOW);

/// Moves the executor's clock of every world of this test binary.
pub fn set_exec_now(now: u64) {
    EXEC_NOW.store(now, Ordering::SeqCst);
}

struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> u64 {
        EXEC_NOW.load(Ordering::SeqCst)
    }
}

struct TestKeyring;

impl Keyring for TestKeyring {
    fn open(&self, item: &SealedItem) -> Result<Opened, Code> {
        HelperKeyring::new(&*HELPER as &dyn Decapsulator, &WRITERS).open(item)
    }
}

/// No name resolves: a stdio test never dials.
struct NoNet;

impl Resolve for NoNet {
    fn lookup<'a>(&'a self, _name: &'a str) -> Lookup<'a> {
        Box::pin(async { Err(Code::HostDns) })
    }
}

/// A gate that records what it saw and refuses while told to.
#[derive(Default)]
pub struct TestGate {
    pub refuse: AtomicBool,
    pub seen: AtomicUsize,
    pub urls: Mutex<Vec<String>>,
    /// The digest of the arguments of each call it saw.
    pub arguments: Mutex<Vec<String>>,
    /// The sealed tags of each call it saw.
    pub tags: Mutex<Vec<Vec<String>>>,
    /// The secrets each call it saw names.
    pub secrets: Mutex<Vec<Vec<SecretUse>>>,
    /// Who each call it saw is by, and the kind of token it came in with.
    pub actors: Mutex<Vec<(String, TokenKind)>>,
}

impl GateCheck for TestGate {
    fn check(&self, input: &GateInput<'_>) -> Result<GateOutcome, Refusal> {
        self.seen.fetch_add(1, Ordering::SeqCst);
        assert_eq!(input.canonical.method, "MCP");
        self.urls.lock().unwrap().push(input.canonical.url.clone());
        let digest = input.canonical.body_sha256.clone();
        self.arguments.lock().unwrap().push(digest);
        self.tags.lock().unwrap().push(input.tags.to_vec());
        let named = input.canonical.secrets.clone();
        self.secrets.lock().unwrap().push(named);
        let who = (
            input.canonical.actor.clone(),
            input.request.actor.token_kind,
        );
        self.actors.lock().unwrap().push(who);
        if self.refuse.load(Ordering::SeqCst) {
            return Err(Code::HelperApprovalRefused.into());
        }
        Ok(GateOutcome::default())
    }
}

/// An executor over `gate` and `handles`.
pub fn executor(gate: Arc<TestGate>, handles: Arc<MemoryHandles>) -> Executor {
    Executor::new(Parts {
        broker: Broker {
            resolver: Arc::new(NoNet),
            connect: Arc::new(Direct),
            trust: Trust::bundled().unwrap(),
            profile: Profile::Cloud { deny: Vec::new() },
        },
        keyring: Arc::new(TestKeyring),
        op: None,
        bw: None,
        clock: Arc::new(FixedClock),
        handles,
        gate,
        approvals: Arc::new(MemoryApprovals::default()),
        replica: "helper-test".into(),
    })
}

pub fn org() -> OrgId {
    OrgId::from_str(ORG).unwrap()
}

pub fn item_id(n: u8) -> ItemId {
    ItemId::from_str(&format!("0192f0c0-7777-7000-8000-0000000000{n:02x}")).unwrap()
}

/// A private-vault value bound to `hosts`, injected as `inject`, as a frame's `items` entry.
pub fn sealed(item: ItemId, value: &[u8], hosts: &[&str], inject: Injection) -> Value {
    sealed_tagged(item, value, hosts, inject, &[])
}

/// As [`sealed`], with the sealed `tags`.
pub fn sealed_tagged(
    item: ItemId,
    value: &[u8],
    hosts: &[&str],
    inject: Injection,
    tags: &[&str],
) -> Value {
    let plain = ItemPlain {
        content: Content::Value(SecretValue::new(Zeroizing::new(value.to_vec())).unwrap()),
        binding: ItemBinding {
            hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject,
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        created_by: PERSON.into(),
        created_at: 1_893_456_000,
    };
    let address = ItemAddress {
        org: org(),
        item,
        version: 1,
    };
    let version = write_version(
        &WRITER,
        &address,
        &plain,
        &[*HELPER.public_key()],
        &mut Counter(item.as_u128() as u8),
    )
    .unwrap();
    let sealed = SealedItem {
        address,
        vault: VaultKind::Private,
        ciphertext: version.ciphertext,
        wrap: version.wraps[0].clone(),
        signer: version.signer,
        signature: version.signature,
    };
    json!({
        "item_id": item.to_string(),
        "version": 1,
        "vault": "private",
        "ciphertext": URL_SAFE_NO_PAD.encode(&sealed.ciphertext),
        "wrap": URL_SAFE_NO_PAD.encode(&sealed.wrap),
        "signer": URL_SAFE_NO_PAD.encode(sealed.signer),
        "signature": URL_SAFE_NO_PAD.encode(&sealed.signature),
    })
}

/// A secret value drawn for this run: never a literal in the source.
pub fn canary() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("canary{}x{nanos}y", std::process::id())
}

/// The `actor` of a frame: `person` with an api token.
pub fn actor(person: &str) -> Value {
    json!({ "person": person, "agent": null, "client": null, "run": null, "token_kind": "api" })
}

/// An `mcp.resolve` body, asked by [`PERSON`].
pub fn resolve_body(runner: &str, package: &str, version: Option<&str>) -> Value {
    let mut body = json!({ "runner": runner, "package": package, "actor": actor(PERSON) });
    if let Some(version) = version {
        body["version"] = json!(version);
    }
    body
}

/// Pins [`PERSON`] as the helper's owner in `enrolment`, as pairing does (`bma_egress::Owner`):
/// sealed and anchored with `seal`.
pub fn seed_owner(enrolment: &std::path::Path, seal: &std::sync::Arc<dyn bma_egress::seal::Seal>) {
    let pins = format!(
        r#"{{"pins":[{{"device":"pk","user":"{PERSON}","name":"a passkey","keys":[],"added_by":"pair"}}],"origins":[],"rp_id":"x"}}"#
    );
    let file = bma_approval::sealed::seal(seal.key(), pins.as_bytes());
    std::fs::write(enrolment.join("pins.json"), &file).unwrap();
    let sha = bma_approval::encoding::sha256_hex(&file);
    seal.ledger().set_anchor("pins.json", &sha).unwrap();
}
