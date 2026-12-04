//! The Google adapter's identity: token exchange, impersonation, caching, refresh on 401, and
//! the mapping of refusals. The token never reaches an error or a `Debug`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::sync::Arc;

use base64::Engine;
use std::sync::atomic::Ordering;

use bma_keysvc::gcp::{GcpConfig, GcpKeyService, HttpRequest, STS_URL};
use bma_keysvc::{KeyError, KeyService};
use support::{Local, SUBJECT, config, manual, service};

#[test]
fn the_exchange_sends_the_projected_token_and_the_api_gets_the_bearer() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    keys.ready().unwrap();
    let seen = local.google.seen();
    // The exchange, the root key probe, the bucket read.
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[2].host, "storage.googleapis.com");
    assert_eq!(seen[2].bearer.as_deref(), Some("access-1"));
    let exchange = &seen[0];
    assert_eq!(
        (
            exchange.method.as_str(),
            exchange.host.as_str(),
            exchange.target.as_str()
        ),
        ("POST", "sts.googleapis.com", "/v1/token")
    );
    assert_eq!(exchange.bearer, None);
    assert_eq!(exchange.content_type.as_deref(), Some("application/json"));
    let body = exchange.json();
    assert_eq!(
        body["subjectToken"], SUBJECT,
        "the file's trailing newline is trimmed"
    );
    assert_eq!(
        body["subjectTokenType"],
        "urn:ietf:params:oauth:token-type:jwt"
    );
    assert_eq!(
        body["requestedTokenType"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    assert_eq!(
        body["scope"],
        "https://www.googleapis.com/auth/cloud-platform"
    );
    assert_eq!(body["audience"], config(dir.path()).audience);
    assert_eq!(seen[1].host, "cloudkms.googleapis.com");
    assert_eq!(seen[1].bearer.as_deref(), Some("access-1"));
    assert!(STS_URL.ends_with("/v1/token"));
}

#[test]
fn the_token_is_cached_until_shortly_before_it_expires() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, now) = service(dir.path(), local.clone());
    keys.ready().unwrap();
    now.fetch_add(3600 - 121, Ordering::SeqCst);
    keys.ready().unwrap();
    let exchanges = |l: &Local| {
        l.google
            .seen()
            .iter()
            .filter(|s| s.host == "sts.googleapis.com")
            .count()
    };
    assert_eq!(exchanges(&local), 1);
    now.fetch_add(2, Ordering::SeqCst);
    keys.ready().unwrap();
    assert_eq!(exchanges(&local), 2);
    assert_eq!(
        local.google.seen().last().unwrap().bearer.as_deref(),
        Some("access-2")
    );
}

#[test]
fn impersonation_trades_the_federated_token() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let mut cfg = config(dir.path());
    cfg.impersonate = Some("broker@keys-project.iam.gserviceaccount.com".into());
    let (clock, _) = manual(1_000_000);
    let keys = GcpKeyService::new(cfg, local.clone(), clock).unwrap();
    keys.ready().unwrap();
    let seen = local.google.seen();
    assert_eq!(seen[1].host, "iamcredentials.googleapis.com");
    assert_eq!(
        seen[1].target,
        "/v1/projects/-/serviceAccounts/broker%40keys-project.iam.gserviceaccount.com:generateAccessToken"
    );
    assert_eq!(seen[1].bearer.as_deref(), Some("access-1"));
    assert_eq!(seen[1].json()["lifetime"], "3600s");
    assert_eq!(seen[2].bearer.as_deref(), Some("impersonated-token"));
}

#[test]
fn a_401_refreshes_the_token_once() {
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    keys.ready().unwrap();
    local.script("cloudkms.googleapis.com", 401, "{}");
    keys.ready().unwrap();
    let seen = local.google.seen();
    let hosts: Vec<&str> = seen.iter().map(|s| s.host.as_str()).collect();
    assert_eq!(
        hosts,
        [
            "sts.googleapis.com",
            "cloudkms.googleapis.com",
            "storage.googleapis.com",
            "cloudkms.googleapis.com",
            "sts.googleapis.com",
            "cloudkms.googleapis.com",
            "storage.googleapis.com"
        ]
    );
    assert_eq!(seen[5].bearer.as_deref(), Some("access-2"));
    local.script("cloudkms.googleapis.com", 401, "{}");
    local.script("cloudkms.googleapis.com", 401, "{}");
    assert_eq!(keys.ready(), Err(KeyError::Denied));
}

#[test]
fn identity_failures_map_to_errors() {
    let table: &[(u16, KeyError)] = &[
        (400, KeyError::Denied),
        (401, KeyError::Denied),
        (403, KeyError::Denied),
        (429, KeyError::Unavailable),
        (500, KeyError::Unavailable),
        (503, KeyError::Unavailable),
    ];
    for (status, want) in table {
        let dir = tempfile::tempdir().unwrap();
        let local = Local::new();
        let (keys, _) = service(dir.path(), local.clone());
        local.script("sts.googleapis.com", *status, "{\"error\":\"x\"}");
        assert_eq!(keys.ready(), Err(*want), "{status}");
    }
    let dir = tempfile::tempdir().unwrap();
    let local = Local::new();
    let (keys, _) = service(dir.path(), local.clone());
    local.script("sts.googleapis.com", 200, "not json");
    assert_eq!(keys.ready(), Err(KeyError::Invalid));
    std::fs::remove_file(dir.path().join("token")).unwrap();
    assert_eq!(
        keys.ready(),
        Err(KeyError::Unavailable),
        "no projected token"
    );
    std::fs::write(dir.path().join("token"), " \n").unwrap();
    assert_eq!(
        keys.ready(),
        Err(KeyError::Unavailable),
        "an empty projected token"
    );
}

#[test]
fn the_token_prints_as_a_placeholder() {
    let dir = tempfile::tempdir().unwrap();
    let (keys, _) = service(dir.path(), Local::new());
    keys.ready().unwrap();
    let capture = Arc::new(std::sync::Mutex::new(String::new()));
    struct Debugging(Arc<std::sync::Mutex<String>>, Arc<Local>);
    impl bma_keysvc::gcp::Http for Debugging {
        fn send(&self, request: HttpRequest) -> Result<bma_keysvc::gcp::HttpResponse, KeyError> {
            self.0.lock().unwrap().push_str(&format!("{request:?}"));
            let answer = self.1.send(request)?;
            self.0.lock().unwrap().push_str(&format!("{answer:?}"));
            Ok(answer)
        }
    }
    let (keys, _) = service(
        dir.path(),
        Arc::new(Debugging(capture.clone(), Local::new())),
    );
    keys.ready().unwrap();
    let wrapped = keys.wrap(b"org-key-canary", b"{}").unwrap();
    keys.unwrap(&wrapped, b"{}").unwrap();
    let printed = capture.lock().unwrap().clone();
    assert!(printed.contains("AccessToken(<redacted>)"), "{printed}");
    assert!(!printed.contains("access-1"), "{printed}");
    // Neither the projected token of the exchange nor a wrapped key, as text or as the byte
    // list a derived `Debug` of a `Vec<u8>` prints.
    let as_list = |bytes: &[u8]| format!("{bytes:?}").trim_matches(['[', ']']).to_owned();
    let wrapped_b64 = base64::engine::general_purpose::STANDARD.encode("org-key-canary");
    for secret in [
        SUBJECT.as_bytes(),
        wrapped_b64.as_bytes(),
        b"org-key-canary",
    ] {
        let text = String::from_utf8_lossy(secret);
        assert!(!printed.contains(text.as_ref()), "{printed}");
        assert!(!printed.contains(&as_list(secret)), "{printed}");
    }
    assert!(printed.contains("body: <"), "{printed}");
}

#[test]
fn config_values_cannot_reshape_a_request() {
    let dir = tempfile::tempdir().unwrap();
    let edits: [fn(&mut GcpConfig); 9] = [
        |c| c.project = "p/../q".into(),
        |c| c.location = String::new(),
        |c| c.key_ring = "r?x=1".into(),
        |c| c.key = "k:decrypt".into(),
        |c| c.bucket = "b/o".into(),
        |c| c.audience = String::new(),
        |c| c.impersonate = Some("a/b@c".into()),
        |c| c.object_prefix = "env".into(),
        |c| c.object_prefix = "/env/".into(),
    ];
    for edit in edits {
        let mut cfg = config(dir.path());
        edit(&mut cfg);
        let (clock, _) = manual(0);
        assert!(matches!(
            GcpKeyService::new(cfg, Local::new(), clock),
            Err(KeyError::Invalid)
        ));
    }
}
