//! The 1 hour `bmh_` token of one enrolment: minted with a signed `token-mint` call
//! (`bma_pairing::enrol::token_mint`, the identity key), kept in memory until shortly before it
//! expires, handed to the tunnel on every dial ([`TunnelTokens`]) and to REST pulls. `fresh`
//! (after a 401) always mints a new one. Never logged, never on disk.
//!
//! The answer of `token-mint` read here is `{ "token": "bmh_...", "expires_in": <seconds> }`.

use std::sync::{Arc, Mutex};

use bma_capability::BoxFuture;
use bma_pairing::IdentityKey;
use bma_resolve::Clock;
use bma_shim::Token;
use bma_types::Code;
use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::rest::Rest;

/// A cached token is replaced this long before it expires.
pub const REFRESH_BEFORE: u64 = 300;
/// The longest life a minted token is trusted for, whatever the answer says.
pub const MAX_LIFE: u64 = 3600;

/// Mints a token. A seam: [`RestMint`] in the daemon, a counter in tests.
pub trait Mint: Send + Sync {
    /// A fresh token and its life in seconds.
    fn mint(&self) -> BoxFuture<'_, Result<(Token, u64), Code>>;
}

#[derive(Deserialize)]
struct Minted {
    token: Zeroizing<String>,
    expires_in: u64,
}

/// `token-mint` over REST, signed by the identity key.
pub struct RestMint {
    /// The app.
    pub rest: Rest,
    /// The identity key.
    pub identity: Arc<IdentityKey>,
    /// The helper id.
    pub helper_id: String,
    /// Unix seconds, for the signature's `ts`.
    pub clock: Arc<dyn Clock + Send + Sync>,
}

/// 16 random bytes, for a signed call's nonce.
///
/// # Errors
///
/// The random source failed.
pub fn nonce16() -> Result<[u8; 16], Code> {
    let mut nonce = [0_u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| Code::HelperOffline)?;
    Ok(nonce)
}

/// Reads a `token-mint` answer.
///
/// # Errors
///
/// `X_HELPER_ENROLMENT_INVALID` for anything but a `bmh_` token of printable ASCII.
pub fn read_minted(body: &[u8]) -> Result<(Token, u64), Code> {
    let minted: Minted = serde_json::from_slice(body).map_err(|_| Code::HelperEnrolmentInvalid)?;
    let ok = minted.token.starts_with("bmh_")
        && minted.token.len() <= 256
        && minted.token.bytes().all(|b| b.is_ascii_graphic());
    if !ok || minted.expires_in == 0 {
        return Err(Code::HelperEnrolmentInvalid);
    }
    Ok((
        Token::new(minted.token.as_str().to_owned()),
        minted.expires_in.min(MAX_LIFE),
    ))
}

impl Mint for RestMint {
    fn mint(&self) -> BoxFuture<'_, Result<(Token, u64), Code>> {
        Box::pin(async move {
            let call = bma_pairing::enrol::token_mint(
                &self.identity,
                &self.helper_id,
                self.clock.now(),
                &nonce16()?,
            );
            let body = self.rest.signed(&call).await?;
            read_minted(&body)
        })
    }
}

/// The token cache of one enrolment.
pub struct HelperTokens {
    mint: Arc<dyn Mint>,
    clock: Arc<dyn Clock + Send + Sync>,
    cached: tokio::sync::Mutex<Option<(Token, u64)>>,
    last_error: Mutex<Option<Code>>,
}

impl HelperTokens {
    /// A cache over `mint`.
    #[must_use]
    pub fn new(mint: Arc<dyn Mint>, clock: Arc<dyn Clock + Send + Sync>) -> Self {
        Self {
            mint,
            clock,
            cached: tokio::sync::Mutex::new(None),
            last_error: Mutex::new(None),
        }
    }

    /// The token to use now: the cached one unless `fresh`, or it is within
    /// [`REFRESH_BEFORE`] of its end.
    ///
    /// # Errors
    ///
    /// The mint's refusal (`X_HELPER_REVOKED` for a revoked helper).
    pub async fn current(&self, fresh: bool) -> Result<Token, Code> {
        let mut cached = self.cached.lock().await;
        let now = self.clock.now();
        if !fresh
            && let Some((token, until)) = cached.as_ref()
            && now.saturating_add(REFRESH_BEFORE) < *until
        {
            return Ok(token.clone());
        }
        *cached = None;
        let minted = self.mint.mint().await;
        if let Ok(mut last) = self.last_error.lock() {
            *last = minted.as_ref().err().copied();
        }
        let (token, life) = minted?;
        *cached = Some((token.clone(), now.saturating_add(life)));
        Ok(token)
    }

    /// The last mint's refusal, for `doctor`.
    #[must_use]
    pub fn last_error(&self) -> Option<Code> {
        self.last_error.lock().ok().and_then(|last| *last)
    }

    /// Forgets the cached token (shutdown).
    pub async fn forget(&self) {
        *self.cached.lock().await = None;
    }
}

/// The tunnel's side of [`HelperTokens`].
pub struct TunnelTokens(pub Arc<HelperTokens>);

impl bma_tunnel::Tokens for TunnelTokens {
    fn token(&self, fresh: bool) -> futures_util::future::BoxFuture<'static, Option<SecretString>> {
        let tokens = Arc::clone(&self.0);
        Box::pin(async move {
            match tokens.current(fresh).await {
                Ok(token) => Some(SecretString::from(token.reveal().to_owned())),
                Err(code) => {
                    tracing::warn!(%code, "no helper token");
                    None
                }
            }
        })
    }
}
