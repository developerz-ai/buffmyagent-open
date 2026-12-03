//! A person's sign-in on this machine: [`login`], [`logout`], and [`SignIn`], the
//! [`Credentials`] attended mode forwards with.
//!
//! The keystore entry `shim/<origin>` holds the access token, its expiry and the refresh token.
//! A refresh token is single use: the server revokes the whole grant when a spent one comes back.
//! Several desktop clients each start a shim, so a refresh runs under an exclusive lock on a file
//! beside the helper's state (the file holds nothing), re-reads the entry first, and uses what
//! another shim stored meanwhile instead of spending the same token twice.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bma_types::Code;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use zeroize::Zeroizing;

use crate::keystore::{Keystore, entry_name};
use crate::loopback::{CALLBACK_WINDOW, Loopback};
use crate::oauth::{Attempt, Endpoints, Grant, OAuth};
use crate::token::{Credentials, Pending, Token};

/// An access token closer than this to its expiry is refreshed before use.
const EXPIRY_MARGIN_SECS: u64 = 30;

#[derive(Serialize, Deserialize)]
struct Record {
    access_token: String,
    expires_at: u64,
    refresh_token: String,
}

impl Record {
    fn of(grant: &Grant) -> Self {
        Self {
            access_token: grant.access.reveal().to_owned(),
            expires_at: now().saturating_add(grant.expires_in),
            refresh_token: grant.refresh.reveal().to_owned(),
        }
    }

    fn fresh_access(&self) -> Option<Token> {
        (self.expires_at > now().saturating_add(EXPIRY_MARGIN_SECS))
            .then(|| Token::new(self.access_token.clone()))
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.access_token.zeroize();
        self.refresh_token.zeroize();
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Where a sign-in lives and how it is refreshed.
pub struct SignIn {
    oauth: OAuth,
    keystore: Arc<dyn Keystore>,
    lock: PathBuf,
    endpoints: OnceCell<Endpoints>,
}

impl SignIn {
    /// The sign-in for `oauth`'s app, in `keystore`, locked through a file in `state_dir`.
    pub fn new(oauth: OAuth, keystore: Arc<dyn Keystore>, state_dir: &Path) -> Self {
        let digest = Sha256::digest(oauth.app().origin().as_bytes());
        let name: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        Self {
            oauth,
            keystore,
            lock: state_dir.join(format!("shim-{name}.lock")),
            endpoints: OnceCell::new(),
        }
    }

    fn name(&self) -> String {
        entry_name(self.oauth.app().origin())
    }

    async fn endpoints(&self) -> Result<&Endpoints, Code> {
        self.endpoints
            .get_or_try_init(|| self.oauth.endpoints())
            .await
    }

    async fn read(&self) -> Result<Option<Record>, Code> {
        let (keystore, name) = (self.keystore.clone(), self.name());
        let value = blocking(move || keystore.get(&name)).await?;
        Ok(value.and_then(|value| serde_json::from_str(&value).ok()))
    }

    async fn write(&self, record: &Record) -> Result<(), Code> {
        let value = Zeroizing::new(
            serde_json::to_string(record).map_err(|_| Code::HelperKeystoreUnavailable)?,
        );
        let (keystore, name) = (self.keystore.clone(), self.name());
        blocking(move || keystore.set(&name, &value)).await
    }

    async fn delete(&self) -> Result<(), Code> {
        let (keystore, name) = (self.keystore.clone(), self.name());
        blocking(move || keystore.delete(&name)).await
    }

    /// Refreshes under the lock, unless another shim already did. `stale` is the token the
    /// server just refused, if any.
    async fn refresh(&self, stale: Option<&Token>) -> Result<Option<Token>, Code> {
        let _held = lock(self.lock.clone()).await?;
        let Some(record) = self.read().await? else {
            return Ok(None);
        };
        if let Some(access) = record.fresh_access()
            && stale.is_none_or(|stale| !access.same_as(stale))
        {
            return Ok(Some(access));
        }
        let endpoints = self.endpoints().await?;
        let refresh = Token::new(record.refresh_token.clone());
        match self.oauth.refresh(endpoints, &refresh).await? {
            Some(grant) => {
                self.write(&Record::of(&grant)).await?;
                Ok(Some(grant.access))
            }
            None => {
                tracing::info!("the hub refused the refresh token; signed out");
                self.delete().await?;
                Ok(None)
            }
        }
    }
}

impl Credentials for SignIn {
    fn current(&self) -> Pending<'_> {
        Box::pin(async move {
            match self.read().await? {
                None => Ok(None),
                Some(record) => match record.fresh_access() {
                    Some(access) => Ok(Some(access)),
                    None => self.refresh(None).await,
                },
            }
        })
    }

    fn refreshed<'a>(&'a self, stale: &'a Token) -> Pending<'a> {
        Box::pin(self.refresh(Some(stale)))
    }
}

/// Signs in through the browser. `show` gets the URL to open; the listener waits up to 5 minutes
/// for one callback. On success the grant is in the keystore.
pub async fn login(sign_in: &SignIn, show: impl FnOnce(&str)) -> Result<(), Code> {
    let endpoints = sign_in.endpoints().await?;
    let attempt = Attempt::new()?;
    let loopback = Loopback::bind().await?;
    let redirect = loopback.redirect_uri();
    show(&sign_in.oauth.authorize_url(endpoints, &attempt, &redirect));
    let code = loopback.wait(&attempt.state, CALLBACK_WINDOW).await?;
    let grant = sign_in
        .oauth
        .exchange(endpoints, &attempt, &code, &redirect)
        .await?;
    let _held = lock(sign_in.lock.clone()).await?;
    sign_in.write(&Record::of(&grant)).await
}

/// Revokes the refresh token, best effort, and removes the entry. Signed out already is fine.
pub async fn logout(sign_in: &SignIn) -> Result<(), Code> {
    let _held = lock(sign_in.lock.clone()).await?;
    if let Some(record) = sign_in.read().await? {
        let refresh = Token::new(record.refresh_token.clone());
        match sign_in.endpoints().await {
            Ok(endpoints) => {
                if let Err(code) = sign_in.oauth.revoke(endpoints, &refresh).await {
                    tracing::warn!(%code, "could not revoke the refresh token; removing it here");
                }
            }
            Err(code) => {
                tracing::warn!(%code, "could not reach the hub; removing the sign-in here")
            }
        }
    }
    sign_in.delete().await
}

/// True when this machine holds a sign-in for the app.
pub async fn is_signed_in(sign_in: &SignIn) -> Result<bool, Code> {
    Ok(sign_in.read().await?.is_some())
}

/// The lock file, held until the returned handle drops.
async fn lock(path: PathBuf) -> Result<File, Code> {
    blocking(move || {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|_| Code::HelperKeystoreUnavailable)?;
        }
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|_| Code::HelperKeystoreUnavailable)?;
        file.lock().map_err(|_| Code::HelperKeystoreUnavailable)?;
        Ok(file)
    })
    .await
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, Code> + Send + 'static,
) -> Result<T, Code> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Code::HelperKeystoreUnavailable)?
}
