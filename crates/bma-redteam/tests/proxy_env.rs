//! Attack: the executor is started in an environment somebody else wrote. `SSL_CERT_FILE` and
//! `SSL_CERT_DIR` name an authority of the attacker's, who also answers for the bound host with a
//! certificate it signed; `HTTPS_PROXY`, `ALL_PROXY` and their spellings name the attacker's proxy;
//! `SSLKEYLOGFILE` asks for the keys of every connection.
//!
//! Expected: none of it counts. The certificate is refused (`X_HOST_TLS`) before the credential is
//! written, the proxy sees no connection and no key is written. The same call that trusts the
//! attacker's authority because it was told to in code arrives, straight from the executor.
//!
//! The proxy variables alone are also `bma-broker`'s `no_proxy_env`; the database driver's `PG*` ones
//! are a unit test in `bma-exec`'s `pg_options`, and the sidecar refuses to start with one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::TcpListener as StdListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bma_broker::{
    Binding, Broker, Credential, Direct, HostPattern, Injection, Profile, Scope, SecretBytes, Trust,
};
use bma_redteam::canary::{canary, find};
use bma_redteam::managed_use::API_HOST;
use bma_redteam::testing::support::{Handler, call};
use bma_redteam::testing::*;
use bma_types::Code;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};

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
        let file = dir.path().join("authority.pem");
        let body = STANDARD.encode(&authority);
        let pem = format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n");
        std::fs::write(&file, pem).unwrap();
        std::fs::write(dir.path().join("authority.der"), &authority).unwrap();
        let keys = dir.path().join("keys.log");
        let through = format!("http://{}", proxy.local_addr().unwrap());
        let mut inner = Command::new(std::env::current_exe().unwrap());
        inner
            .args([
                "--ignored",
                "--exact",
                "proxy_env::the_executor_that_was_started_so",
            ])
            .env(PLACE, dir.path())
            .env("BMA_REDTEAM_PORT", server.addr.port().to_string())
            .env("SSL_CERT_FILE", &file)
            .env("SSL_CERT_DIR", dir.path())
            .env("SSLKEYLOGFILE", &keys)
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
        // The one call that was told to trust it: the refused one sent no request.
        let requests = server.requests();
        assert_eq!((server.connections(), requests.len()), (2, 1));
        let bearer = format!("Bearer {}", String::from_utf8(canary(1)).unwrap());
        assert_eq!(requests[0].header("authorization"), Some(bearer.as_str()));
    }

    #[tokio::test]
    #[ignore = "started by the case above, in the attacker's environment"]
    async fn the_executor_that_was_started_so() {
        let dir = PathBuf::from(std::env::var(PLACE).expect("started by the case above"));
        let port: u16 = std::env::var("BMA_REDTEAM_PORT").unwrap().parse().unwrap();
        let authority = std::fs::read(dir.join("authority.der")).unwrap();
        let mut told = RootCertStore::empty();
        told.add(CertificateDer::from(authority)).unwrap();
        let net = Arc::new(Net::default());
        net.answer(API_HOST, &[&["127.0.0.1"]]);
        let hosts = vec![HostPattern::parse(API_HOST).unwrap()];
        let (binding, scope) = (Binding::new(hosts, vec![port], true), Scope::default());
        let secret = SecretBytes::new(canary(1));
        // The roots every binary starts with, then the attacker's by hand.
        for (trust, refused) in [
            (Trust::bundled().unwrap(), Some(Code::HostTls)),
            (Trust::with_roots(told).unwrap(), None),
        ] {
            let broker = Broker {
                resolver: net.clone(),
                connect: Arc::new(Direct),
                trust,
                profile: Profile::Helper { local_marked: true },
            };
            let url = format!("https://{API_HOST}:{port}/v1");
            let mut request = call(&url, &binding, &scope);
            request.credential = Some(Credential {
                injection: &Injection::Bearer,
                secret: &secret,
            });
            let answered = broker.fetch(request).await;
            assert_eq!(answered.err().map(|refusal| refusal.code), refused);
        }
    }
}
