//! Attack: somebody gets the memory of a sidecar some time after a secret was used, and an old copy
//! of the database beside it: a core file, a debugger, a swapped page. A key that is still there opens
//! every envelope it ever sealed: the org's key those of the whole org.
//!
//! Expected: the org's key and the secret's data key are kept for five minutes, and after the tick
//! that follows neither is anywhere in the process, not in a buffer that was freed either.
//!
//! The sidecar's executor runs in a process of its own, this file started a second time, so that all
//! it ever had of the keys is what the key store answered: the vault that sealed the secret and the
//! scanner are out here. Its memory is read as a debugger reads it, from `/proc/<pid>/mem`, which a
//! parent may do for its own child (`gcore`, a process beside it, may not). That the scanner sees
//! keys is shown by the same two, which are still cached right after the call. That the binary itself
//! cannot be read like this is `bma-sidecar`'s `harden`.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use axum::routing::post;
use bma_broker::Trust;
use bma_keysvc::fake::FakeKeyService;
use bma_keysvc::{KeyService, ObjectName, RootVersion, Wrapped};
use bma_managed::testing::{KEY_ID, TestClock, World};
use bma_managed::{EntryKeys, ManagedVault};
use bma_redteam::canary::canary;
use bma_redteam::key_store::data_key_name;
use bma_redteam::managed_use::{API_HOST, API_URL};
use bma_redteam::testing::support::{Handler, broker};
use bma_redteam::testing::*;
use bma_sidecar::{AppState, AppTokens, Limits, router, wiring};
use bma_vault::OsRandom;
use bma_vault::managed::hierarchy::wrap_data_key_with_nonce;
use bma_vault::managed::{DataKey, ManagedAddress, OrgKey, org_key_aad, unwrap_data_key};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use serde_json::{Value, json};

mod keys_leave_memory {
    use super::*;

    const PLACE: &str = "BMA_REDTEAM_MEMORY_DIR";
    /// More than the five minutes a key is kept.
    const KEPT: u64 = 301;

    /// The replica: the wiring `main.rs` serves with, over the key store in the parent's folder, on
    /// a clock `/tick` moves, which then runs the part of the minute's tick that drops keys.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "the process that is read: started by the case below"]
    async fn the_executor_in_a_process_of_its_own() {
        let dir = PathBuf::from(std::env::var(PLACE).expect("started by the case below"));
        let read = |name: &str| std::fs::read(dir.join(name)).unwrap();
        let settings: Value = serde_json::from_slice(&read("settings.json")).unwrap();
        let api: SocketAddr = settings["api"].as_str().unwrap().parse().unwrap();
        let clock = TestClock::at(settings["now"].as_u64().unwrap());
        let net = Arc::new(Net::default());
        net.answer(API_HOST, &[&[BOUND_IP]]).route(BOUND_IP, api);
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(read("api.der"))).unwrap();
        let mut broker = broker(&net, &Pki::new());
        broker.trust = Trust::with_roots(roots).unwrap();
        let keys = Arc::new(FakeKeyService::open(&dir.join("keys"), clock.clock()).unwrap());
        // It opens no entry, so any root serves.
        let entry = EntryKeys {
            key_ids: vec![KEY_ID.into()],
            root_public: read("root.pub").try_into().unwrap(),
        };
        let limits = wiring::vault_limits();
        let vault = ManagedVault::new(keys, clock.clock(), Box::new(OsRandom), entry, limits);
        let vault = Arc::new(vault.unwrap());
        let mut parts = wiring::parts(broker, None, "alone".into(), Some(vault.clone()));
        parts.clock = Arc::new(Ticking(clock.clone()));
        let exec = wiring::executor(parts, Some(vault.clone()));
        let tokens = AppTokens::new(TOKEN.as_bytes(), None);
        let state = AppState::with_vault(exec, tokens, Limits::default(), Some(vault.clone()));
        let tick = move || async move {
            clock.advance(KEPT);
            vault.forget_expired_keys().unwrap();
        };
        let app = router(state).merge(axum::Router::new().route("/tick", post(tick)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::fs::write(dir.join("addr.new"), addr).unwrap();
        std::fs::rename(dir.join("addr.new"), dir.join("addr")).unwrap();
        axum::serve(listener, app).await.unwrap();
    }

    struct Ticking(TestClock);

    impl bma_resolve::Clock for Ticking {
        fn now(&self) -> u64 {
            self.0.now()
        }
    }

    /// The other process, ended with the test.
    struct Alone {
        child: Child,
        addr: String,
    }

    impl Drop for Alone {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Alone {
        fn start(dir: &Path) -> Self {
            let name = "keys_leave_memory::the_executor_in_a_process_of_its_own";
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", name])
                .env(PLACE, dir)
                .spawn()
                .unwrap();
            for _ in 0..600 {
                if let Ok(addr) = std::fs::read_to_string(dir.join("addr")) {
                    return Self { child, addr };
                }
                assert!(child.try_wait().unwrap().is_none(), "the process ended");
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            panic!("the process did not serve within 30 s");
        }

        fn post(&self, path: &str, body: &str) -> String {
            let mut tcp = TcpStream::connect(&self.addr).unwrap();
            let head = format!(
                "POST {path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\
                 authorization: Bearer {TOKEN}\r\ncontent-type: application/json\r\n\
                 content-length: {}\r\n\r\n",
                body.len()
            );
            tcp.write_all([head.as_bytes(), body.as_bytes()].concat().as_slice())
                .unwrap();
            let mut answer = String::new();
            tcp.read_to_string(&mut answer).unwrap();
            assert!(answer.starts_with("HTTP/1.1 200"), "{path}: {answer}");
            answer
        }

        /// Every page the process can write to, without the empty ones.
        fn memory(&self) -> std::io::Result<Vec<u8>> {
            let proc = PathBuf::from(format!("/proc/{}", self.child.id()));
            let mut mem = std::fs::File::open(proc.join("mem"))?;
            let mut all = Vec::new();
            for line in std::fs::read_to_string(proc.join("maps"))?.lines() {
                let mut fields = line.split_whitespace();
                let (range, rights) = (fields.next().unwrap(), fields.next().unwrap());
                if !rights.starts_with("rw") {
                    continue;
                }
                let (from, to) = range.split_once('-').unwrap();
                let at = |text: &str| u64::from_str_radix(text, 16).unwrap();
                mem.seek(SeekFrom::Start(at(from)))?;
                let mut page = [0u8; 4096];
                for _ in (at(from)..at(to)).step_by(page.len()) {
                    // A page of a device or past the end of its file has nothing to read.
                    if mem.read_exact(&mut page).is_err() {
                        break;
                    }
                    if page.iter().any(|byte| *byte != 0) {
                        all.extend_from_slice(&page);
                    }
                }
            }
            Ok(all)
        }
    }

    /// The bound host: its address, and the certificate a client has to trust for it.
    async fn bound_host() -> (Server, Vec<u8>) {
        let made = rcgen::generate_simple_self_signed([API_HOST.to_owned()]).unwrap();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key)
            .unwrap();
        let ok: Handler = Arc::new(|_| reply(200, &[], b"ok"));
        let server = Server::start(Arc::new(config), ok).await;
        (server, made.cert.der().to_vec())
    }

    /// The org key and the data key `dk_id` of `at`, opened from the key store as the vault does.
    fn keys_of(keys: &FakeKeyService, at: ManagedAddress, dk_id: &str) -> [Vec<u8>; 2] {
        let object = |name: String| {
            let name = ObjectName::new(&name).unwrap();
            KeyService::get(keys, &name).unwrap().unwrap().bytes
        };
        // Format, count, length, then the wrap: the root's version and the ciphertext.
        let stored = object(format!("orgkeys/{}", at.org));
        let wrapped = Wrapped {
            root_version: RootVersion(u32::from_be_bytes(stored[4..8].try_into().unwrap())),
            bytes: stored[8..].to_vec(),
        };
        let aad = org_key_aad(at.org).unwrap();
        let org = OrgKey::from_bytes(&KeyService::unwrap(keys, &wrapped, &aad).unwrap()).unwrap();
        // The time it was sealed, then the wrap: nonce, ciphertext, tag. A data key prints and hands
        // out no bytes, so the ones of this key are what differs from the wrap of 32 zeros.
        let wrapped = object(data_key_name(at, dk_id))[8..].to_vec();
        assert!(unwrap_data_key(&org, &at, &wrapped).is_ok());
        let (nonce, zeros) = (
            wrapped[..12].try_into().unwrap(),
            DataKey::from_bytes(&[0; 32]),
        );
        let blank = wrap_data_key_with_nonce(&org, &at, &zeros.unwrap(), &nonce).unwrap();
        let data = wrapped[12..44]
            .iter()
            .zip(&blank[12..44])
            .map(|(a, b)| a ^ b);
        [org.expose().to_vec(), data.collect()]
    }

    fn holds(memory: &[u8], key: &[u8]) -> bool {
        memory.windows(key.len()).any(|bytes| bytes == key)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_key_stays_in_the_process_past_its_five_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let (api, certificate) = bound_host().await;
        let world = World::with_limits(&dir.path().join("keys"), wiring::vault_limits());
        let (at, now) = (address(1, 7, 1), world.clock.now());
        let sealed = world.seal_active(&world.a, at, &plain(&canary(1), now));
        let [org_key, data_key] = keys_of(&world.a.keys, at, &sealed.dk_id.to_hex());
        let write =
            |name: &str, bytes: &[u8]| std::fs::write(dir.path().join(name), bytes).unwrap();
        write("api.der", &certificate);
        write("root.pub", &world.root.public_key());
        let settings = json!({ "api": api.addr.to_string(), "now": now });
        write("settings.json", settings.to_string().as_bytes());

        let alone = Alone::start(dir.path());
        let call = managed_exec(1, now, at, &sealed.envelope, "GET", API_URL);
        let answer = alone.post("/v1/exec", &call.to_string());
        assert!(answer.contains(r#""status":"ok""#), "{answer}");
        let bearer = format!("Bearer {}", String::from_utf8(canary(1)).unwrap());
        let sent = api.requests();
        assert_eq!(sent[0].header("authorization"), Some(bearer.as_str()));

        let after = match alone.memory() {
            Ok(memory) => memory,
            Err(error) => {
                eprintln!("skipped: this system does not let a parent read its child: {error}");
                return;
            }
        };
        // Still cached: the scanner finds what is there.
        assert!(holds(&after, &org_key), "the org key was not found");
        assert!(holds(&after, &data_key), "the data key was not found");
        alone.post("/tick", "");
        let later = alone.memory().unwrap();
        assert!(!holds(&later, &data_key), "the data key, after the tick");
        assert!(!holds(&later, &org_key), "the org key, after the tick");
    }
}
