//! A person's sign-in on this machine: [`login`], [`logout`], and [`SignIn`], the
//! [`Credentials`] attended mode forwards with.
//!
//! The keystore entry `shim/<origin>` holds the access token, its expiry and the refresh token.
//! A refresh token is single use: the server revokes the whole grant when a spent one comes back.
//! Several desktop clients each start a shim, so a refresh runs under an exclusive lock on a file
//! beside the helper's state (the file holds nothing), re-reads the entry first, and uses what
//! another shim stored meanwhile instead of spending the same token twice. From the moment it
//! spends the token, a refresh runs on a task of its own: a call dropped then (the client went
//! away) still ends with the new token stored, and [`SignIn::settled`] waits for it at exit.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bma_types::Code;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{OnceCell, RwLock};
use zeroize::Zeroizing;

use crate::keystore::{Keystore, entry_name};
use crate::loopback::{CALLBACK_WINDOW, Loopback};
use crate::oauth::{Attempt, Endpoints, Grant, OAuth};
use crate::token::{Credentials, Pending, Token};

/// An access token closer than this to its expiry is refreshed before use.
const EXPIRY_MARGIN_SECS: u64 = 30;

/// The longest [`SignIn::settled`] waits.
pub const SETTLE: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
struct Record {
    client_id: String,
    access_token: String,
    expires_at: u64,
    refresh_token: String,
}

impl Record {
    fn of(grant: &Grant, client_id: &str) -> Self {
        Self {
            client_id: client_id.to_owned(),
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

/// The keystore entry of one app's sign-in.
#[derive(Clone)]
struct Entry {
    keystore: Arc<dyn Keystore>,
    name: String,
}

impl Entry {
    async fn read(&self) -> Result<Option<Record>, Code> {
        let Self { keystore, name } = self.clone();
        let value = blocking(move || keystore.get(&name)).await?;
        Ok(value.and_then(|value| serde_json::from_str(&value).ok()))
    }

    async fn write(&self, record: &Record) -> Result<(), Code> {
        let value = Zeroizing::new(
            serde_json::to_string(record).map_err(|_| Code::HelperKeystoreUnavailable)?,
        );
        let Self { keystore, name } = self.clone();
        blocking(move || keystore.set(&name, &value)).await
    }

    async fn delete(&self) -> Result<(), Code> {
        let Self { keystore, name } = self.clone();
        blocking(move || keystore.delete(&name)).await
    }
}

/// Where a sign-in lives and how it is refreshed.
pub struct SignIn {
    oauth: OAuth,
    entry: Entry,
    lock: PathBuf,
    endpoints: OnceCell<Endpoints>,
    /// Read-held by a refresh from before it spends its token until the new one is stored.
    refreshing: Arc<RwLock<()>>,
}

impl SignIn {
    /// The sign-in for `oauth`'s app, in `keystore`, locked through a file in `state_dir`.
    pub fn new(oauth: OAuth, keystore: Arc<dyn Keystore>, state_dir: &Path) -> Self {
        let digest = Sha256::digest(oauth.app().origin().as_bytes());
        let name: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        let entry = Entry {
            keystore,
            name: entry_name(oauth.app().origin()),
        };
        Self {
            oauth,
            entry,
            lock: state_dir.join(format!("shim-{name}.lock")),
            endpoints: OnceCell::new(),
            refreshing: Arc::default(),
        }
    }

    /// Waits, at most [`SETTLE`], for a refresh whose call was dropped to store its new token:
    /// a spent one left in the keystore would come back, and the hub revokes the grant for that.
    pub async fn settled(&self) {
        let settled = tokio::time::timeout(SETTLE, self.refreshing.write()).await;
        if settled.is_err() {
            tracing::warn!("a refresh did not end in time; the next start may ask to sign in");
        }
    }

    async fn endpoints(&self) -> Result<&Endpoints, Code> {
        self.endpoints
            .get_or_try_init(|| self.oauth.endpoints())
            .await
    }

    /// Refreshes under the lock, unless another shim already did. `stale` is the token the
    /// server just refused, if any.
    async fn refresh(&self, stale: Option<&Token>) -> Result<Option<Token>, Code> {
        let held = lock(self.lock.clone()).await?;
        let Some(record) = self.entry.read().await? else {
            return Ok(None);
        };
        if let Some(access) = record.fresh_access()
            && stale.is_none_or(|stale| !access.same_as(stale))
        {
            return Ok(Some(access));
        }
        let endpoints = self.endpoints().await?.clone();
        let (oauth, entry) = (self.oauth.clone(), self.entry.clone());
        let refreshing = self.refreshing.clone().read_owned().await;
        let spent = tokio::spawn(async move {
            let _until_stored = (held, refreshing);
            spend(&oauth, &endpoints, &entry, &record).await
        });
        spent.await.map_err(|_| Code::HelperSignInFailed)?
    }
}

/// Spends `record`'s refresh token and stores what came back, or removes the entry when the hub
/// refused the token.
async fn spend(
    oauth: &OAuth,
    endpoints: &Endpoints,
    entry: &Entry,
    record: &Record,
) -> Result<Option<Token>, Code> {
    let refresh = Token::new(record.refresh_token.clone());
    match oauth
        .refresh(endpoints, &record.client_id, &refresh)
        .await?
    {
        Some(grant) => {
            entry.write(&Record::of(&grant, &record.client_id)).await?;
            Ok(Some(grant.access))
        }
        None => {
            tracing::info!("the hub refused the refresh token; signed out");
            entry.delete().await?;
            Ok(None)
        }
    }
}

impl Credentials for SignIn {
    fn current(&self) -> Pending<'_> {
        Box::pin(async move {
            match self.entry.read().await? {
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
/// for one callback. On success the grant is in the keystore, and a grant this machine held before
/// is revoked, best effort, so it does not stay live on the hub.
pub async fn login(sign_in: &SignIn, show: impl FnOnce(&str)) -> Result<(), Code> {
    let endpoints = sign_in.endpoints().await?;
    let attempt = Attempt::new()?;
    let loopback = Loopback::bind().await?;
    let redirect = loopback.redirect_uri();
    let client_id = sign_in.oauth.client_for(endpoints, &redirect).await?;
    let oauth = &sign_in.oauth;
    show(&oauth.authorize_url(endpoints, &client_id, &attempt, &redirect));
    let code = loopback.wait(&attempt.state, CALLBACK_WINDOW).await?;
    let grant = oauth
        .exchange(endpoints, &client_id, &attempt, &code, &redirect)
        .await?;
    let _held = lock(sign_in.lock.clone()).await?;
    if let Some(before) = sign_in.entry.read().await? {
        let _ = revoke(sign_in, &before).await;
    }
    sign_in.entry.write(&Record::of(&grant, &client_id)).await
}

/// What [`logout`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum SignedOut {
    /// The hub revoked the grant, and the entry is gone.
    Revoked,
    /// The entry is gone, but the hub did not confirm the revocation: the grant may still be
    /// live until it expires or the person revokes it in the web app.
    RemovedHereOnly,
    /// There was no sign-in on this machine.
    WasNot,
}

/// Revokes the refresh token and removes the entry. The entry goes even when the hub cannot be
/// reached; the answer says whether the hub confirmed.
pub async fn logout(sign_in: &SignIn) -> Result<SignedOut, Code> {
    let _held = lock(sign_in.lock.clone()).await?;
    let Some(record) = sign_in.entry.read().await? else {
        return Ok(SignedOut::WasNot);
    };
    let revoked = revoke(sign_in, &record).await;
    sign_in.entry.delete().await?;
    Ok(match revoked {
        Ok(()) => SignedOut::Revoked,
        Err(_) => SignedOut::RemovedHereOnly,
    })
}

async fn revoke(sign_in: &SignIn, record: &Record) -> Result<(), Code> {
    let refresh = Token::new(record.refresh_token.clone());
    let endpoints = sign_in.endpoints().await?;
    let revoked = sign_in
        .oauth
        .revoke(endpoints, &record.client_id, &refresh)
        .await;
    if let Err(code) = revoked {
        tracing::warn!(%code, "the hub did not confirm the revocation");
    }
    revoked
}

/// True when this machine holds a sign-in for the app.
pub async fn is_signed_in(sign_in: &SignIn) -> Result<bool, Code> {
    Ok(sign_in.entry.read().await?.is_some())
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
