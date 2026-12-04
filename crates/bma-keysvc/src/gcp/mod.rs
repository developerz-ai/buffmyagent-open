//! [`GcpKeyService`]: the real adapter. The root key is a Google Cloud KMS key at HSM protection
//! level (`encrypt` and `decrypt` with `additionalAuthenticatedData`); objects live in one Cloud
//! Storage bucket (JSON API, generation preconditions). Every call goes through [`Http`], whose
//! production form is `bma-broker` bound to the four Google hosts, with a token from workload
//! identity federation.
//!
//! Objects are stored as raw bytes (`application/octet-stream`). A read is two requests: the
//! metadata (conditional on the generation for [`KeyService::get_if_changed`]), then the media
//! pinned to the generation the metadata named, so bytes and generation always belong together.

mod config;
mod crc32c;
mod http;
mod kms;
mod storage;
mod text;
mod token;

use std::sync::{Arc, Mutex};

use zeroize::Zeroizing;

pub use self::config::GcpConfig;
pub use self::crc32c::crc32c;
pub use self::http::{
    AccessToken, BrokerHttp, GOOGLE_HOSTS, Http, HttpRequest, HttpResponse, REQUEST_DEADLINE,
    failure,
};
pub use self::text::unix_seconds;
pub use self::token::{REFRESH_MARGIN, SCOPE, STS_URL};

use crate::error::KeyError;
use crate::name::ObjectName;
use crate::types::{
    Clock, DeleteIf, Fetched, Generation, ListPage, Object, Precondition, RootVersion, Wrapped,
};
use crate::{KeyService, READY_OBJECT};
use config::{config_valid, key_path};
use token::TokenSource;

/// The Google Cloud key service. See the module comment.
pub struct GcpKeyService {
    http: Arc<dyn Http>,
    tokens: TokenSource,
    key_path: String,
    /// `/keyRings/<r>/cryptoKeys/<k>`: what an encrypt answer's key name must end with.
    key_suffix: String,
    bucket: String,
    object_prefix: String,
    clock: Clock,
    /// The primary version an encrypt answer last named, and when.
    root: Mutex<Option<(RootVersion, u64)>>,
}

/// How long the primary root version is reused, in seconds. Asking is a KMS encrypt, and every
/// org key load asks (the lazy root re-wrap check): cached, a load costs its unwraps only. A new
/// primary version is seen a minute late at most, and re-wrapping under it is lazy anyway.
pub const ROOT_REUSE_SECS: u64 = 60;

impl GcpKeyService {
    /// The adapter over `http`. Names that do not fit the APIs' own rules (a bucket name
    /// Cloud Storage would refuse, `.` and `..` among them) are [`KeyError::Invalid`], so no
    /// config value can change a request's path.
    pub fn new(config: GcpConfig, http: Arc<dyn Http>, clock: Clock) -> Result<Self, KeyError> {
        if !config_valid(&config) {
            return Err(KeyError::Invalid);
        }
        let key_path = key_path(&config);
        let key_suffix = format!("/keyRings/{}/cryptoKeys/{}", config.key_ring, config.key);
        Ok(Self {
            http,
            tokens: TokenSource::new(
                config.audience,
                config.token_file,
                config.impersonate,
                clock.clone(),
            ),
            clock,
            root: Mutex::new(None),
            key_path,
            key_suffix,
            bucket: config.bucket,
            object_prefix: config.object_prefix,
        })
    }

    /// Sends the request `build` makes, with a bearer. On a 401 the token is dropped, a new one
    /// fetched, and the request built and sent once more: no copy of a body is kept for the retry.
    fn send(
        &self,
        build: impl Fn() -> Result<HttpRequest, KeyError>,
    ) -> Result<HttpResponse, KeyError> {
        let token = self.tokens.get(self.http.as_ref())?;
        let answer = self.http.send(HttpRequest {
            bearer: Some(token),
            ..build()?
        })?;
        if answer.status != 401 {
            return Ok(answer);
        }
        self.tokens.invalidate()?;
        let token = self.tokens.get(self.http.as_ref())?;
        let answer = self.http.send(HttpRequest {
            bearer: Some(token),
            ..build()?
        })?;
        if answer.status == 401 {
            return Err(KeyError::Denied);
        }
        Ok(answer)
    }
}

impl KeyService for GcpKeyService {
    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Wrapped, KeyError> {
        let wrapped = kms::encrypt(self, plaintext, aad)?;
        // Every encrypt answer names the primary version: remembered for `current_root`.
        if let Ok(mut root) = self.root.lock() {
            *root = Some((wrapped.root_version, (self.clock)()));
        }
        Ok(wrapped)
    }

    fn unwrap(&self, wrapped: &Wrapped, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        kms::decrypt(self, wrapped, aad)
    }

    fn current_root(&self) -> Result<RootVersion, KeyError> {
        let now = (self.clock)();
        let known = self.root.lock().ok().and_then(|root| *root);
        match known {
            Some((version, at)) if now < at.saturating_add(ROOT_REUSE_SECS) && at <= now => {
                Ok(version)
            }
            _ => self
                .wrap(kms::PROBE, kms::PROBE)
                .map(|wrapped| wrapped.root_version),
        }
    }

    fn get(&self, name: &ObjectName) -> Result<Option<Object>, KeyError> {
        Ok(match storage::read(self, name, None)? {
            Fetched::Changed(object) => Some(object),
            Fetched::Missing | Fetched::Unchanged => None,
        })
    }

    fn get_if_changed(&self, name: &ObjectName, known: Generation) -> Result<Fetched, KeyError> {
        storage::read(self, name, Some(known))
    }

    fn put(
        &self,
        name: &ObjectName,
        bytes: &[u8],
        pre: Precondition,
    ) -> Result<Generation, KeyError> {
        storage::put(self, name, bytes, pre)
    }

    fn delete(&self, name: &ObjectName, pre: DeleteIf) -> Result<(), KeyError> {
        storage::delete(self, name, pre)
    }

    fn list_page(
        &self,
        prefix: &str,
        token: Option<&str>,
        max: usize,
    ) -> Result<ListPage, KeyError> {
        storage::list_page(self, prefix, token, max)
    }

    fn ready(&self) -> Result<(), KeyError> {
        // Asked every time: readiness is about now. The sidecar reuses one answer for 5 s.
        self.wrap(kms::PROBE, kms::PROBE)?;
        // The bucket too: a replica whose bucket is gone or denied is not ready.
        let probe = ObjectName::new(READY_OBJECT).map_err(|_| KeyError::Invalid)?;
        storage::read(self, &probe, None).map(drop)
    }
}
