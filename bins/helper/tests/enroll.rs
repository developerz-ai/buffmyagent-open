//! `buffmyagent enroll`, the real binary against a fake enrolment cloud: what a whole enrolment
//! leaves on this machine, and that a step that fails after the files were written leaves nothing
//! and says what it cannot know.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Keys go to `keys.bin` because no OS keystore answers a cleared environment: Linux only.
#![cfg(target_os = "linux")]

mod support;

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use bma_approval::GateSet;
use bma_approval::approvers::{Format, Signature};
use bma_approval::encoding::{b64u, b64u_decode, sha256, sha256_hex};
use bma_approval::sig::key_id;
use bma_approval::webauthn::challenge;
use bma_pairing::enrol::{CONFIRM_PATH, DENY_PATH, POLL_PATH, START_PATH, TOKEN_PATH};
use bma_pairing::phrase::{PairingInput, approver_keys_sha256, digested_bytes};
use bma_pairing::wire::REFUSALS;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature as Ecdsa, SigningKey};
use p256::pkcs8::EncodePublicKey;
use serde_json::{Value, json};
use support::exec::PERSON;
use support::pki::{Answer, Handler, Pki, Recorded, serve};
use support::{ORG_A, scratch};
use tokio::process::Command;

const ENROLMENT: &str = "enr_01jabcdefghjkmnpqrstvwxyz0";
const HELPER: &str = "hlp_01jabcdefghjkmnpqrstvwxyz0";

/// A cloud that approves the enrolment at the first poll, and one machine to enrol.
struct Cloud {
    dir: PathBuf,
    origin: String,
    /// The path of every call, each verified against the identity key `enrol-start` carried.
    calls: Arc<Mutex<Vec<String>>>,
}

fn answer(status: u16, body: &Value) -> Answer {
    let headers = vec![("content-type".into(), "application/json".into())];
    (status, headers, body.to_string().into_bytes())
}

/// The person's passkey approves the digest of `start`'s keys, as the browser does.
fn assertion(passkey: &SigningKey, spki: &[u8], origin: &str, start: &Value) -> Signature {
    let public = |name: &str| b64u_decode(start[name].as_str().unwrap()).unwrap();
    let input = PairingInput {
        enrolment_id: ENROLMENT.to_owned(),
        org: ORG_A.to_owned(),
        identity_public_sha256: key_id(&public("identity_public")),
        vault_public_sha256: sha256_hex(&public("vault_public")),
        approver_keys_sha256: approver_keys_sha256(&[key_id(spki)]),
        gate_set_sha256: GateSet::builtin().sha256(),
        origin: origin.to_owned(),
    };
    let digest = sha256_hex(&digested_bytes(&input));
    let nonce = [3_u8; 32];
    let client = json!({
        "type": "webauthn.get", "origin": origin, "crossOrigin": false,
        "challenge": b64u(&challenge(&nonce, digest.as_bytes(), PERSON)),
    })
    .to_string();
    let mut data = sha256(b"127.0.0.1").to_vec();
    data.extend_from_slice(&[0x05, 0, 0, 0, 1]);
    let signed = [data.as_slice(), &sha256(client.as_bytes())].concat();
    let sig: Ecdsa = passkey.sign(&signed);
    Signature {
        fmt: Format::Webauthn,
        user: PERSON.to_owned(),
        key: key_id(spki),
        nonce32: Some(b64u(&nonce)),
        authenticator_data: Some(b64u(&data)),
        client_data_json: Some(b64u(client.as_bytes())),
        sig: b64u(sig.to_der().as_bytes()),
    }
}

impl Cloud {
    /// Each of `scripted` answers one call of its path instead of this cloud.
    async fn start(scripted: Vec<(&'static str, Answer)>) -> Self {
        let pki = Pki::new();
        let dir = scratch();
        std::fs::write(dir.join("ca.pem"), pki.pem()).unwrap();
        std::fs::write(dir.join("code"), "not-a-real-code\n").unwrap();
        let calls: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&calls);
        let start: Mutex<Value> = Mutex::default();
        let passkey = SigningKey::from_slice(&[1; 32]).unwrap();
        let spki = passkey
            .verifying_key()
            .to_public_key_der()
            .unwrap()
            .into_vec();
        let scripted = Mutex::new(scripted);
        let handler: Handler = Arc::new(move |request: &Recorded| {
            let path = request.target.as_str();
            let mut start = start.lock().unwrap();
            if path == START_PATH {
                *start = request.json();
            }
            let identity = b64u_decode(start["identity_public"].as_str().unwrap()).unwrap();
            let signature = request.header("x-bma-signature").unwrap_or_default();
            assert!(
                bma_pairing::signed::verify(
                    &identity,
                    "POST",
                    path,
                    &request.body,
                    signature,
                    support::exec::now(),
                ),
                "{path} is signed by the identity key"
            );
            seen.lock().unwrap().push(path.to_owned());
            let mut scripted = scripted.lock().unwrap();
            if let Some(at) = scripted.iter().position(|(at, _)| *at == path) {
                return scripted.remove(at).1;
            }
            let origin = format!("https://{}", request.header("host").unwrap());
            match path {
                START_PATH => answer(
                    200,
                    &json!({
                        "enrolment_id": ENROLMENT, "user_code": "ABCD2345",
                        "verification_uri": format!("{origin}/helpers/enrol"),
                        "expires_in": 600, "interval": 1,
                    }),
                ),
                POLL_PATH => {
                    let mut approved = json!({
                        "state": "approved", "helper_id": HELPER, "org": ORG_A,
                        "org_slug": "acme", "gates": GateSet::builtin(), "origins": [origin],
                        "rp_id": "127.0.0.1",
                        "approvers": [{
                            "device": "cred-1", "user": PERSON, "name": "a passkey",
                            "spki": b64u(&spki),
                        }],
                    });
                    // A code approved before the keys existed has no assertion over them.
                    if start.get("code").is_none() {
                        approved["assertion"] = json!(assertion(&passkey, &spki, &origin, &start));
                    }
                    answer(200, &approved)
                }
                TOKEN_PATH => answer(
                    200,
                    &json!({ "token": "bmh_not-a-real-token", "expires_in": 3600 }),
                ),
                CONFIRM_PATH | DENY_PATH => answer(200, &json!({})),
                _ => answer(404, &json!({})),
            }
        });
        let addr = serve(pki.server("127.0.0.1"), handler).await;
        Self {
            dir,
            origin: format!("https://127.0.0.1:{}", addr.port()),
            calls,
        }
    }

    /// Runs `buffmyagent <args>` on the machine: its exit code and all it said.
    async fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_buffmyagent"))
            .args(args)
            .env_clear()
            .env("HOME", &self.dir)
            .env("BMA_CONFIG_DIR", self.dir.join("c"))
            .env("BMA_STATE_DIR", self.dir.join("s"))
            .env("BMA_DAEMON_SOCKET", self.dir.join("r/d.sock"))
            .env("BMA_ORIGIN", &self.origin)
            .env("BMA_TEST_CA_PEM", self.dir.join("ca.pem"))
            .stdin(Stdio::null())
            .output()
            .await
            .unwrap();
        let said = [output.stdout, output.stderr].concat();
        (output.status.code(), String::from_utf8(said).unwrap())
    }

    async fn enroll_with_code(&self) -> (Option<i32>, String) {
        let code = self.dir.join("code");
        self.run(&["enroll", "--code-file", code.to_str().unwrap()])
            .await
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    /// Whether the enrolment's files, and whether its keys, are on the machine.
    fn enrolled(&self) -> (bool, bool) {
        let files = self.dir.join("c/enrolments/acme").exists();
        // The keys are kept under `<org>/<helper>/<key>`.
        let keys = std::fs::read(self.dir.join("c/keys.bin")).unwrap_or_default();
        (files, String::from_utf8_lossy(&keys).contains(HELPER))
    }
}

const LOST: &str = "this helper may be enrolled there";

#[tokio::test(flavor = "multi_thread")]
async fn an_enrolment_is_minted_confirmed_and_kept() {
    let cloud = Cloud::start(Vec::new()).await;
    let (status, said) = cloud.enroll_with_code().await;
    assert_eq!(status, Some(0), "{said}");
    assert!(said.contains("Enrolled in acme"), "{said}");
    assert_eq!(
        cloud.calls(),
        [START_PATH, POLL_PATH, TOKEN_PATH, CONFIRM_PATH]
    );
    assert_eq!(cloud.enrolled(), (true, true));
    assert!(!said.contains("bmh_"), "the token is not printed");
    // The files open with the keys kept here.
    let (status, said) = cloud.run(&["fingerprint", "--org", "acme"]).await;
    assert_eq!(status, Some(0), "{said}");
}

/// The service of this machine runs a helper with other folders: starting that one again would not
/// bring this enrolment up.
#[tokio::test(flavor = "multi_thread")]
async fn an_enrolment_for_another_helper_than_the_services_does_not_start_that_one() {
    let cloud = Cloud::start(Vec::new()).await;
    let folder = cloud.dir.join(".config/systemd/user");
    std::fs::create_dir_all(&folder).unwrap();
    let unit = "[Service]\nEnvironment=\"BMA_STATE_DIR=/elsewhere\"\n";
    std::fs::write(folder.join("buffmyagent.service"), unit).unwrap();
    let (status, said) = cloud.enroll_with_code().await;
    assert_eq!(status, Some(0), "{said}");
    assert!(
        said.contains("Start the helper with `buffmyagent run`"),
        "{said}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_mint_or_confirm_leaves_nothing_here() {
    let refused = |code: &str| answer(403, &json!({ "code": code }));
    let steps = [TOKEN_PATH, CONFIRM_PATH];
    for (path, code) in steps
        .iter()
        .flat_map(|path| REFUSALS.map(|code| (*path, code.as_str())))
    {
        let cloud = Cloud::start(vec![(path, refused(code))]).await;
        let (status, said) = cloud.enroll_with_code().await;
        assert_ne!(status, Some(0), "{path}: {said}");
        assert!(said.contains(code), "{path}: {said}");
        assert!(!said.contains(LOST), "the app answered: {said}");
        assert_eq!(cloud.calls().last().unwrap(), path);
        assert_eq!(cloud.enrolled(), (false, false), "{path}");
        // Nothing of it is in the way of the next one.
        let (status, said) = cloud.run(&["fingerprint", "--org", "acme"]).await;
        assert_ne!(status, Some(0), "{said}");
    }
}

// The waits between polls are tested on a paused clock beside the loop (`bma-cli`,
// `cmd/enroll/polling.rs`): this enrolment ends before the first of them.
#[tokio::test(flavor = "multi_thread")]
async fn a_rate_limited_poll_is_no_refusal_and_the_enrolment_ends_when_its_time_does() {
    let started = json!({
        "enrolment_id": ENROLMENT, "user_code": "ABCD2345", "verification_uri": "",
        "expires_in": 5, "interval": 1,
    });
    let limited = answer(429, &json!({ "code": "X_RATE_LIMITED" }));
    let cloud = Cloud::start(vec![
        (START_PATH, answer(200, &started)),
        (POLL_PATH, limited),
    ])
    .await;
    let (status, said) = cloud.enroll_with_code().await;
    assert_ne!(status, Some(0), "{said}");
    assert!(said.contains("X_HELPER_ENROLMENT_EXPIRED"), "{said}");
    assert_eq!(cloud.calls(), [START_PATH, POLL_PATH]);
    assert_eq!(cloud.enrolled(), (false, false));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_confirm_answer_leaves_nothing_here_and_says_it_may_be_enrolled_there() {
    let cloud = Cloud::start(vec![(CONFIRM_PATH, (502, Vec::new(), Vec::new()))]).await;
    let (status, said) = cloud.enroll_with_code().await;
    assert_ne!(status, Some(0), "{said}");
    assert!(said.contains(LOST), "{said}");
    assert_eq!(cloud.enrolled(), (false, false));
}

#[tokio::test(flavor = "multi_thread")]
async fn words_that_do_not_match_are_denied_to_the_app_and_nothing_is_written() {
    let cloud = Cloud::start(Vec::new()).await;
    let args = ["enroll", "--assume-phrase", "not the four words"];
    let (status, said) = cloud.run(&args).await;
    assert_ne!(status, Some(0), "{said}");
    assert!(said.contains("Open https://127.0.0.1"), "{said}");
    assert!(said.contains("ABCD-2345"), "{said}");
    assert_eq!(cloud.calls(), [START_PATH, POLL_PATH, DENY_PATH]);
    assert_eq!(cloud.enrolled(), (false, false));
}
