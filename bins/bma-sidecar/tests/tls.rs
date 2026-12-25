//! TLS of the contract's port, over real connections: who is let in, what a renewed certificate
//! changes and what it does not, where the sidecar listens without one, and the health routes for
//! a prober that has no certificate.

// Test helpers outside `#[test]` functions panic on a broken fixture, as the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bma_sidecar::serve::{HANDSHAKE_TIMEOUT, Stopped, serve};
use bma_sidecar::tls::listen_from_vars;
use bma_sidecar::{ConfigError, Tls, TlsError, TlsFiles};
use common::{TOKEN, lone};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

const HOST: &str = "bma-sidecar.test";

/// A certificate and its key, as PEM.
struct Identity {
    cert: String,
    key: String,
}

/// An authority that signs certificates of one use each, as cert-manager's does.
struct Authority(CertifiedIssuer<'static, KeyPair>);

impl Authority {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        Self(CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap())
    }

    fn signs(&self, usage: ExtendedKeyUsagePurpose) -> Identity {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![HOST.to_owned()]).unwrap();
        params.extended_key_usages = vec![usage];
        Identity {
            cert: params.signed_by(&key, &self.0).unwrap().pem(),
            key: key.serialize_pem(),
        }
    }

    fn server(&self) -> Identity {
        self.signs(ExtendedKeyUsagePurpose::ServerAuth)
    }

    fn client(&self) -> Identity {
        self.signs(ExtendedKeyUsagePurpose::ClientAuth)
    }

    /// A client that trusts this authority and shows `identity`, or nothing.
    fn connector(&self, identity: Option<&Identity>) -> TlsConnector {
        self.connector_of(identity, rustls::DEFAULT_VERSIONS)
    }

    /// The same, speaking `versions` of TLS only.
    fn connector_of(
        &self,
        identity: Option<&Identity>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(self.0.der().clone()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots);
        let config = match identity {
            None => config.with_no_client_auth(),
            Some(own) => config
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(own.cert.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(own.key.as_bytes()).unwrap(),
                )
                .unwrap(),
        };
        TlsConnector::from(Arc::new(config))
    }
}

/// The three files in a directory of their own.
struct Files(tempfile::TempDir);

impl Files {
    fn new(server: &Identity, clients: &Authority) -> Self {
        let files = Self(tempfile::tempdir().unwrap());
        files.put("tls.crt", &server.cert);
        files.put("tls.key", &server.key);
        files.put("ca.crt", &clients.0.pem());
        files
    }

    fn put(&self, name: &str, pem: &str) {
        std::fs::write(self.0.path().join(name), pem).unwrap();
    }

    fn open(&self) -> Result<Tls, TlsError> {
        let at = |name: &str| self.0.path().join(name);
        Tls::open(TlsFiles {
            cert: at("tls.crt"),
            key: at("tls.key"),
            client_ca: at("ca.crt"),
        })
    }
}

/// A sidecar on loopback, until `stop` is sent or dropped.
struct Running {
    addr: SocketAddr,
    metrics: SocketAddr,
    stop: oneshot::Sender<()>,
    ended: tokio::task::JoinHandle<Stopped>,
}

async fn start(tls: &Arc<Tls>) -> Running {
    let (state, _, _) = lone();
    let main = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let side = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (addr, metrics) = (main.local_addr().unwrap(), side.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let ended = tokio::spawn(serve(
        state,
        main,
        Some(tls.clone()),
        side,
        async move {
            let _ = stopped.await;
        },
        Duration::from_secs(25),
    ));
    Running {
        addr,
        metrics,
        stop,
        ended,
    }
}

async fn dial(addr: SocketAddr, by: &TlsConnector) -> std::io::Result<TlsStream<TcpStream>> {
    let name = ServerName::try_from(HOST).unwrap();
    by.connect(name, TcpStream::connect(addr).await?).await
}

/// One request on an open connection: the answer's head and body, read to the end of the body.
async fn ask<S>(stream: &mut S, request: &str) -> std::io::Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await?;
        answer.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&answer);
        if read == 0 || text.trim_end().ends_with('}') {
            return Ok(text.into_owned());
        }
    }
}

const HEALTH: &str = "GET /healthz HTTP/1.1\r\nhost: bma-sidecar.test\r\n\r\n";

/// `/healthz` over a new connection of `by`: the status line, or nothing when it was not let in.
async fn health(addr: SocketAddr, by: &TlsConnector) -> Option<String> {
    let mut stream = dial(addr, by).await.ok()?;
    let answer = ask(&mut stream, HEALTH).await.ok()?;
    answer.lines().next().map(str::to_owned)
}

const LET_IN: &str = "HTTP/1.1 200 OK";

/// The certificate the sidecar shows a new connection of `by`.
async fn shown(addr: SocketAddr, by: &TlsConnector) -> CertificateDer<'static> {
    let stream = dial(addr, by).await.unwrap();
    let (_, session) = stream.get_ref();
    session.peer_certificates().unwrap()[0].clone()
}

fn der(identity: &Identity) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(identity.cert.as_bytes()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_client_certificate_of_the_authority_is_let_in_and_the_bearer_is_asked_all_the_same()
{
    let (ours, other) = (Authority::new(), Authority::new());
    let tls = Arc::new(Files::new(&ours.server(), &ours).open().unwrap());
    let running = start(&tls).await;
    let app = ours.connector(Some(&ours.client()));
    assert_eq!(health(running.addr, &app).await.as_deref(), Some(LET_IN));
    // No certificate, another authority's, and one of ours that is for servers.
    assert_eq!(health(running.addr, &ours.connector(None)).await, None);
    for stranger in [other.client(), ours.server()] {
        let by = ours.connector(Some(&stranger));
        assert_eq!(health(running.addr, &by).await, None);
    }
    // Plain HTTP gets no answer of ours.
    let mut plain = TcpStream::connect(running.addr).await.unwrap();
    let answer = ask(&mut plain, HEALTH).await.unwrap_or_default();
    assert!(!answer.contains("HTTP/1.1"), "{answer}");
    // The certificate opens the door, not the contract.
    let exec = |bearer: &str| {
        format!("POST /v1/exec HTTP/1.1\r\nhost: x\r\n{bearer}content-length: 2\r\n\r\n{{}}")
    };
    let mut stream = dial(running.addr, &app).await.unwrap();
    let refused = ask(&mut stream, &exec("")).await.unwrap();
    assert!(refused.starts_with("HTTP/1.1 401"), "{refused}");
    let bearer = format!("authorization: Bearer {TOKEN}\r\n");
    let mut stream = dial(running.addr, &app).await.unwrap();
    let read = ask(&mut stream, &exec(&bearer)).await.unwrap();
    // Read by the contract, which answers a request of no version it knows.
    assert!(read.starts_with(LET_IN), "{read}");
    assert!(read.contains("X_HELPER_UNSUPPORTED"), "{read}");
}

#[tokio::test(flavor = "multi_thread")]
async fn renewed_files_are_taken_for_new_connections_and_half_of_a_renewal_is_not() {
    let ours = Authority::new();
    let (first, second) = (ours.server(), ours.server());
    let files = Files::new(&first, &ours);
    let tls = Arc::new(files.open().unwrap());
    let running = start(&tls).await;
    let app = ours.connector(Some(&ours.client()));
    let mut open = dial(running.addr, &app).await.unwrap();
    assert_eq!(shown(running.addr, &app).await, der(&first));
    assert_eq!(tls.renew(), Ok(false));

    // The certificate is there, its key is not yet.
    files.put("tls.crt", &second.cert);
    assert_eq!(tls.renew(), Err(TlsError::Mismatch));
    assert_eq!(shown(running.addr, &app).await, der(&first));
    files.put("tls.key", &second.key);
    assert_eq!(tls.renew(), Ok(true));
    assert_eq!(shown(running.addr, &app).await, der(&second));
    // The connection from before goes on.
    let answer = ask(&mut open, HEALTH).await.unwrap();
    assert!(answer.starts_with(LET_IN), "{answer}");

    // Another authority for the clients: the one from before is let in no longer.
    let next = Authority::new();
    files.put("ca.crt", &next.0.pem());
    assert_eq!(tls.renew(), Ok(true));
    assert_eq!(health(running.addr, &app).await, None);
    let theirs = ours.connector(Some(&next.client()));
    assert_eq!(health(running.addr, &theirs).await.as_deref(), Some(LET_IN));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_sidecar_finds_the_renewed_certificate_by_itself() {
    let ours = Authority::new();
    let files = Files::new(&ours.server(), &ours);
    let tls = Arc::new(files.open().unwrap());
    let running = start(&tls).await;
    let watching = tokio::spawn(tls.clone().watch(Duration::from_millis(10)));
    let app = ours.connector(Some(&ours.client()));
    let renewed = ours.server();
    files.put("tls.crt", &renewed.cert);
    files.put("tls.key", &renewed.key);
    let seen = async {
        while shown(running.addr, &app).await != der(&renewed) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), seen)
        .await
        .expect("the renewed certificate is shown");
    watching.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn only_tls_1_3_is_spoken_whatever_certificate_the_client_has() {
    let ours = Authority::new();
    let tls = Arc::new(Files::new(&ours.server(), &ours).open().unwrap());
    let running = start(&tls).await;
    let app = ours.client();
    let old = ours.connector_of(Some(&app), &[&TLS12]);
    assert_eq!(health(running.addr, &old).await, None);
    let new = ours.connector_of(Some(&app), &[&TLS13]);
    assert_eq!(health(running.addr, &new).await.as_deref(), Some(LET_IN));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_never_speaks_is_cut_at_the_time_for_a_handshake() {
    let ours = Authority::new();
    let tls = Arc::new(Files::new(&ours.server(), &ours).open().unwrap());
    let running = start(&tls).await;
    let since = std::time::Instant::now();
    let mut silent = TcpStream::connect(running.addr).await.unwrap();
    let end = tokio::time::timeout(HANDSHAKE_TIMEOUT * 2, silent.read(&mut [0u8; 1])).await;
    assert_eq!(end.expect("cut").unwrap(), 0);
    let took = since.elapsed();
    assert!(took >= HANDSHAKE_TIMEOUT, "cut early: {took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_never_speaks_holds_up_nobody_and_a_stop_ends_the_open_connections() {
    let ours = Authority::new();
    let tls = Arc::new(Files::new(&ours.server(), &ours).open().unwrap());
    let running = start(&tls).await;
    let mut silent = TcpStream::connect(running.addr).await.unwrap();
    let app = ours.connector(Some(&ours.client()));
    let mut open = dial(running.addr, &app).await.unwrap();
    assert!(ask(&mut open, HEALTH).await.unwrap().starts_with(LET_IN));
    running.stop.send(()).unwrap();
    // Well before its handshake's own time is up: no call runs on it.
    let ended = tokio::time::timeout(HANDSHAKE_TIMEOUT / 2, running.ended).await;
    assert_eq!(ended.expect("the stop waited").unwrap(), Stopped::Drained);
    assert_eq!(silent.read(&mut [0u8; 1]).await.unwrap(), 0);
    let mut rest = Vec::new();
    assert_eq!(
        open.read_to_end(&mut rest).await.unwrap(),
        0,
        "closed in order"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_prober_without_a_certificate_asks_the_metrics_port() {
    let ours = Authority::new();
    let tls = Arc::new(Files::new(&ours.server(), &ours).open().unwrap());
    let running = start(&tls).await;
    for path in ["/healthz", "/readyz"] {
        let mut plain = TcpStream::connect(running.metrics).await.unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n");
        let answer = ask(&mut plain, &request).await.unwrap();
        assert!(answer.starts_with(LET_IN), "{path}: {answer}");
    }
    // Nothing else of the contract is there.
    let mut plain = TcpStream::connect(running.metrics).await.unwrap();
    let request = "GET /v1/key HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n";
    let answer = ask(&mut plain, request).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
}

#[test]
fn files_that_make_no_tls_are_named_by_their_variable_and_never_quoted() {
    let ours = Authority::new();
    let server = ours.server();
    let files = Files::new(&server, &ours);
    let refused = |name: &str, pem: &str, whole: &str| {
        files.put(name, pem);
        let error = files.open().err().expect("refused");
        files.put(name, whole);
        error
    };
    let malformed = [
        ("tls.crt", "BROKER_TLS_CERT_FILE", server.cert.as_str()),
        ("tls.key", "BROKER_TLS_KEY_FILE", server.key.as_str()),
        ("ca.crt", "BROKER_TLS_CLIENT_CA_FILE", &ours.0.pem()),
    ];
    for (name, variable, whole) in malformed {
        assert_eq!(
            refused(name, "canary", whole),
            TlsError::Malformed(variable)
        );
        assert!(
            !refused(name, "canary", whole)
                .to_string()
                .contains("canary")
        );
    }
    let another = ours.server();
    assert_eq!(
        refused("tls.key", &another.key, &server.key),
        TlsError::Mismatch
    );
    std::fs::remove_file(files.0.path().join("ca.crt")).unwrap();
    let missing = files.open().err();
    assert_eq!(
        missing,
        Some(TlsError::Unreadable("BROKER_TLS_CLIENT_CA_FILE"))
    );
}

#[test]
fn without_a_certificate_the_contract_is_for_this_machine_alone() {
    let from = |pairs: &[(&str, &str)]| {
        let vars: BTreeMap<String, String> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        listen_from_vars(&vars).map(|(listen, tls)| (listen.to_string(), tls.is_some()))
    };
    let local = |listen: &str| Ok((listen.to_owned(), false));
    assert_eq!(from(&[]), local("127.0.0.1"));
    assert_eq!(from(&[("BROKER_LISTEN", "::1")]), local("::1"));
    assert_eq!(from(&[("BROKER_TLS_CERT_FILE", " ")]), local("127.0.0.1"));
    for beyond in ["0.0.0.0", "::", "10.42.0.7"] {
        assert_eq!(
            from(&[("BROKER_LISTEN", beyond)]),
            Err(ConfigError::PlainBeyondLoopback)
        );
    }
    assert_eq!(
        from(&[("BROKER_LISTEN", "broker")]),
        Err(ConfigError::BadListen)
    );
    let all = [
        ("BROKER_TLS_CERT_FILE", "/tls/tls.crt"),
        ("BROKER_TLS_KEY_FILE", "/tls/tls.key"),
        ("BROKER_TLS_CLIENT_CA_FILE", "/tls/ca.crt"),
    ];
    assert_eq!(from(&all), Ok(("0.0.0.0".to_owned(), true)));
    for missing in all {
        let two: Vec<_> = all.into_iter().filter(|one| *one != missing).collect();
        assert_eq!(from(&two), Err(ConfigError::MissingTlsFile(missing.0)));
    }
}
