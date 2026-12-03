//! The fake cloud's REST side on TLS: `token-mint` only, checking the identity signature the way
//! the app does (`bma_pairing::signed::verify`). Every token it mints carries a canary prefix, so
//! a test can look for it on disk.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::json;

use super::pki::{Handler, Pki, serve};

/// What a minted token starts with: made at run time, nothing key-shaped in the source.
pub fn canary_prefix() -> String {
    format!("bmh_{}{}", "cAnAry", "Tok3n")
}

pub struct Cloud {
    pub addr: SocketAddr,
    pub mints: Arc<AtomicU64>,
    /// Every token minted, with the identity key (SPKI) it was minted for.
    pub tokens: Arc<Mutex<Vec<(String, Vec<u8>)>>>,
    /// Identity keys the cloud knows.
    pub helpers: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl Cloud {
    /// Serves token-mint for the helpers it knows, on TLS with `pki`'s certificate for
    /// 127.0.0.1.
    pub async fn start(pki: &Pki) -> Self {
        let mints = Arc::new(AtomicU64::new(0));
        let tokens = Arc::new(Mutex::new(Vec::new()));
        let helpers: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let (count, minted, known) = (
            Arc::clone(&mints),
            Arc::clone(&tokens),
            Arc::clone(&helpers),
        );
        let handler: Handler = Arc::new(move |request| {
            let header = request.header("x-bma-signature").unwrap_or_default();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let signer = known
                .lock()
                .unwrap()
                .iter()
                .find(|spki| {
                    bma_pairing::signed::verify(
                        spki,
                        "POST",
                        &request.target,
                        &request.body,
                        header,
                        now,
                    )
                })
                .cloned();
            let Some(spki) = signer.filter(|_| request.target == bma_pairing::enrol::TOKEN_PATH)
            else {
                let body = json!({ "code": "X_HELPER_REVOKED" }).to_string();
                return (
                    401,
                    vec![("content-type".into(), "application/json".into())],
                    body.into_bytes(),
                );
            };
            let n = count.fetch_add(1, Ordering::SeqCst);
            let token = format!("{}{:0>30}", canary_prefix(), n);
            minted.lock().unwrap().push((token.clone(), spki));
            let body = json!({ "token": token, "expires_in": 3600 }).to_string();
            (
                200,
                vec![("content-type".into(), "application/json".into())],
                body.into_bytes(),
            )
        });
        let addr = serve(pki.server("127.0.0.1"), handler).await;
        Self {
            addr,
            mints,
            tokens,
            helpers,
        }
    }

    /// The identity key a bearer was minted for.
    pub fn minted_for(&self, bearer: &str) -> Option<Vec<u8>> {
        self.tokens
            .lock()
            .unwrap()
            .iter()
            .find(|(t, _)| t == bearer)
            .map(|(_, s)| s.clone())
    }

    pub fn origin(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }
}
