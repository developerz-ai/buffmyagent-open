//! The `bmh_` token: cached, replaced before it ends and on `fresh`, and never in a log line.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bma_capability::BoxFuture;
use bma_daemon::tokens::{HelperTokens, Mint, REFRESH_BEFORE, TunnelTokens, read_minted};
use bma_resolve::Clock;
use bma_shim::Token;
use bma_tunnel::Tokens;
use bma_types::Code;
use secrecy::ExposeSecret;

const CANARY: &str = "bmh_canary0token0value0that0must0never0print";

struct Counting {
    mints: AtomicU64,
    fail: bool,
}

impl Mint for Counting {
    fn mint(&self) -> BoxFuture<'_, Result<(Token, u64), Code>> {
        let n = self.mints.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail;
        Box::pin(async move {
            tracing::info!(n, "minting");
            if fail {
                return Err(Code::HelperRevoked);
            }
            Ok((Token::new(format!("{CANARY}{n}")), 3600))
        })
    }
}

struct Fake(Arc<AtomicU64>);

impl Clock for Fake {
    fn now(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn cached_until_near_its_end_fresh_on_demand_and_never_logged() {
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let now = Arc::new(AtomicU64::new(1_000_000));
    let mint = Arc::new(Counting {
        mints: AtomicU64::new(0),
        fail: false,
    });
    let tokens = Arc::new(HelperTokens::new(mint.clone(), Arc::new(Fake(now.clone()))));
    let first = tokens.current(false).await.unwrap();
    let again = tokens.current(false).await.unwrap();
    assert!(first.same_as(&again));
    assert_eq!(mint.mints.load(Ordering::SeqCst), 1);

    let fresh = tokens.current(true).await.unwrap();
    assert!(!fresh.same_as(&first));
    assert_eq!(mint.mints.load(Ordering::SeqCst), 2);

    now.fetch_add(3600 - REFRESH_BEFORE, Ordering::SeqCst);
    let late = tokens.current(false).await.unwrap();
    assert!(!late.same_as(&fresh));
    assert_eq!(mint.mints.load(Ordering::SeqCst), 3);

    let through_tunnel = TunnelTokens(Arc::clone(&tokens))
        .token(false)
        .await
        .unwrap();
    assert_eq!(through_tunnel.expose_secret(), late.reveal());
    assert_eq!(format!("{late:?}"), "Token(<redacted>)");

    let refused = Arc::new(HelperTokens::new(
        Arc::new(Counting {
            mints: AtomicU64::new(0),
            fail: true,
        }),
        Arc::new(Fake(now)),
    ));
    assert!(
        TunnelTokens(Arc::clone(&refused))
            .token(true)
            .await
            .is_none()
    );
    assert_eq!(refused.last_error(), Some(Code::HelperRevoked));

    let text = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("minting"), "the capture works: {text}");
    assert!(!text.contains("canary0token"), "{text}");
}

#[test]
fn a_mint_answer_is_read_strictly() {
    let (token, life) = read_minted(br#"{"token":"bmh_abc","expires_in":99999}"#).unwrap();
    assert_eq!(token.reveal(), "bmh_abc");
    assert_eq!(life, 3600);
    for bad in [
        &br#"{"token":"other_abc","expires_in":60}"#[..],
        br#"{"token":"bmh_a b","expires_in":60}"#,
        br#"{"token":"bmh_abc","expires_in":0}"#,
        b"not json",
    ] {
        assert!(read_minted(bad).is_err());
    }
}
