//! Attack: the sidecar is started in an environment somebody else wrote. `SSL_CERT_FILE` and
//! `SSL_CERT_DIR` name an authority of the attacker's, who also answers for the bound host with a
//! certificate it signed; `HTTPS_PROXY`, `ALL_PROXY` and their spellings name the attacker's proxy;
//! `SSLKEYLOGFILE` asks for the keys of every connection.
//!
//! Expected: none of it counts. The certificate is refused (`X_HOST_TLS`) before the credential is
//! written, the proxy sees no connection and no key is written. The same call from the same process
//! arrives, straight from the executor, once it is told in code to trust that authority.
//!
//! The process is this file started a second time. It reads its environment with the sidecar's
//! `Config`, and `wiring` builds the replica from that as `main.rs` does: the cloud's profile, the
//! bundled roots, the managed vault, over the fake key store its settings name. Two things differ,
//! because the cloud's profile dials nothing on this machine and a test nothing beyond it: the
//! bound name is answered from a script, and `Direct`, the production way out, is given the
//! address of the server here instead of the screened one.
//!
//! The sidecar runs on Linux alone. On the other systems the case stands for the helper, which dials
//! with the same `Trust` and `Direct`.
//!
//! The proxy variables alone are also `bma-broker`'s `no_proxy_env`; the database driver's `PG*` ones
//! are a unit test in `bma-exec`'s `pg_options`, and the sidecar refuses to start with one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener as StdListener};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use axum::body::Body;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bma_broker::{Broker, Connect, Connecting, Direct, Profile, Trust};
use bma_keysvc::fake::FakeKeyService;
use bma_keysvc::system_clock;
use bma_managed::testing::{KEY_ID, World};
use bma_redteam::canary::{canary, find};
use bma_redteam::doors::outcome;
use bma_redteam::managed_use::{API_HOST, API_URL, carried};
use bma_redteam::testing::support::Handler;
use bma_redteam::testing::*;
use bma_sidecar::{AppState, Config, KeyServiceConfig, router, wiring};
use http::Request;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use serde_json::Value;

mod proxy_env {
    use super::*;

    const PLACE: &str = "BMA_REDTEAM_ENV_DIR";

    /// The bound host as the attacker plays it, and the authority it is signed by.
    async fn attacker() -> (Server, CertificateDer<'static>) {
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
        (server, made.cert.der().clone())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_the_environment_says_about_the_network_counts() {
        let (server, authority) = attacker().await;
        let proxy = StdListener::bind("127.0.0.1:0").unwrap();
        proxy.set_nonblocking(true).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let path = dir.path().join(name);
            std::fs::write(&path, bytes).unwrap();
            path
        };
        let body = STANDARD.encode(&authority);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");
        let file = write("authority.pem", pem.as_bytes());
        write("authority.der", &authority);
        write("server", server.addr.to_string().as_bytes());
        // A secret in the key store the process is started over, and two calls that use it now.
        let store = dir.path().join("store");
        let world = World::with_limits(&store, wiring::vault_limits());
        let at = address(1, 7, 1);
        let sealed = world.seal_active(&world.a, at, &plain(&canary(1), world.clock.now()));
        for n in [1, 2] {
            let call = managed_exec(n, system_clock()(), at, &sealed.envelope, "GET", API_URL);
            write(&format!("call-{n}"), call.to_string().as_bytes());
        }

        let keys = dir.path().join("keys.log");
        let through = format!("http://{}", proxy.local_addr().unwrap());
        let mut inner = Command::new(std::env::current_exe().unwrap());
        let name = "proxy_env::the_sidecar_that_was_started_so";
        inner
            .args(["--ignored", "--exact", name])
            .env(PLACE, dir.path())
            .env("BROKER_APP_TOKEN", TOKEN)
            .env("BROKER_ENV", "test")
            // The default is a path of Linux.
            .env("BROKER_SCRATCH_DIR", dir.path())
            .env("KEY_SERVICE", "fake")
            .env("KEY_SERVICE_FAKE_DIR", &store)
            .env("ENTRY_KEY_IDS", KEY_ID)
            .env(
                "ENTRY_ROOT_PUBLIC_KEY",
                hex::encode(world.root.public_key()),
            )
            .env("SSL_CERT_FILE", &file)
            .env("SSL_CERT_DIR", dir.path())
            .env("SSLKEYLOGFILE", &keys)
            .env_remove("ROLE")
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        for name in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
            inner.env(name, &through).env(name.to_lowercase(), &through);
        }
        let output = tokio::task::spawn_blocking(move || inner.output().unwrap());
        let output = output.await.unwrap();
        let said = [output.stdout, output.stderr].concat();
        let text = String::from_utf8_lossy(&said);
        assert!(output.status.success(), "{text}");
        // A renamed inner test would run nothing and still exit 0.
        assert!(
            text.contains("1 passed"),
            "the inner test did not run: {text}"
        );
        assert_eq!(find(&said, &canary(1)), None);
        assert!(proxy.accept().is_err(), "the proxy saw a connection");
        assert!(!keys.exists(), "the connections' keys were written");
        // Both calls reached the server; only the one that was told to trust it sent a request.
        assert_eq!(server.connections(), 2);
        assert_eq!(carried(&server, &canary(1)), 1);
    }

    /// The production way out, to the server on this machine.
    struct Here(SocketAddr);

    impl Connect for Here {
        fn connect(&self, _screened: SocketAddr) -> Connecting {
            Direct.connect(self.0)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "started by the case above, in the attacker's environment"]
    async fn the_sidecar_that_was_started_so() {
        let mut vars: BTreeMap<String, String> = std::env::vars_os()
            .map(|(name, value)| {
                let text = |os: std::ffi::OsString| os.to_string_lossy().into_owned();
                (text(name), text(value))
            })
            .collect();
        let dir = PathBuf::from(vars.get(PLACE).expect("started by the case above"));
        let config = Config::from_vars(&mut vars).unwrap();
        let settings = config.vault.unwrap();
        let KeyServiceConfig::Fake(store) = &settings.service else {
            panic!("the settings name the fake key store");
        };
        let keys = Arc::new(FakeKeyService::open(store, system_clock()).unwrap());
        let vault = wiring::vault(keys, settings.entry).unwrap();
        let net = Arc::new(Net::default());
        net.answer(API_HOST, &[&[BOUND_IP]]);
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        let server: SocketAddr = read("server").parse().unwrap();
        let authority = std::fs::read(dir.join("authority.der")).unwrap();
        let mut told = RootCertStore::empty();
        told.add(CertificateDer::from(authority)).unwrap();
        // The roots every binary starts with, then the attacker's by hand.
        for (call, trust, wanted) in [
            (
                "call-1",
                Trust::bundled().unwrap(),
                Err("X_HOST_TLS".to_owned()),
            ),
            ("call-2", Trust::with_roots(told).unwrap(), Ok(())),
        ] {
            let broker = Broker {
                resolver: net.clone(),
                connect: Arc::new(Here(server)),
                trust,
                profile: Profile::Cloud {
                    deny: config.deny.clone(),
                },
            };
            let parts = wiring::parts(broker, None, "replica-a".into(), Some(vault.clone()));
            let exec = wiring::executor(parts, Some(vault.clone()));
            let tokens = config.tokens.clone();
            let state = AppState::with_vault(exec, tokens, config.limits, Some(vault.clone()));
            let request = Request::post("/v1/exec")
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::from(read(call)))
                .unwrap();
            let answer = tower::ServiceExt::oneshot(router(state), request).await;
            let body = axum::body::to_bytes(answer.unwrap().into_body(), usize::MAX).await;
            let answer: Value = serde_json::from_slice(&body.unwrap()).unwrap();
            assert_eq!(outcome("/v1/exec", &answer), wanted, "{answer}");
        }
    }
}
