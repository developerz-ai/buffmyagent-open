//! [`GcpKeyService`]: the real adapter. The root key is a Google Cloud KMS key at HSM protection
//! level (`encrypt` and `decrypt` with `additionalAuthenticatedData`); objects live in one Cloud
//! Storage bucket (JSON API, generation preconditions). Every call goes through [`Http`], whose
//! production form is `bma-broker` bound to the four Google hosts, with a token from workload
//! identity federation.
//!
//! Objects are stored as raw bytes (`application/octet-stream`). A read is two requests: the
//! metadata (conditional on the generation for [`KeyService::get_if_changed`]), then the media
//! pinned to the generation the metadata named, so bytes and generation always belong together.

mod http;
mod kms;
mod storage;
mod text;
mod token;

use std::path::PathBuf;
use std::sync::Arc;

use zeroize::Zeroizing;

pub use self::http::{
    AccessToken, BrokerHttp, GOOGLE_HOSTS, Http, HttpRequest, HttpResponse, REQUEST_DEADLINE,
    failure,
};
pub use self::text::unix_seconds;
pub use self::token::{REFRESH_MARGIN, SCOPE, STS_URL};

use crate::KeyService;
use crate::error::KeyError;
use crate::name::ObjectName;
use crate::types::{
    Clock, Fetched, Generation, Listed, Object, Precondition, RootVersion, Wrapped,
};
use token::TokenSource;

/// Where the root key and the bucket are, and how this workload proves who it is. Plain values:
/// the binary reads them from its environment, this crate reads none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcpConfig {
    /// The Google Cloud project id.
    pub project: String,
    /// The key ring's location (`europe-west1`, `global`).
    pub location: String,
    /// The key ring.
    pub key_ring: String,
    /// The root key in the ring.
    pub key: String,
    /// The key store bucket.
    pub bucket: String,
    /// The workload identity provider's audience:
    /// `//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
    pub audience: String,
    /// The projected service account token's file.
    pub token_file: PathBuf,
    /// A service account to impersonate with the federated token, if the pool grants none
    /// directly.
    pub impersonate: Option<String>,
    /// Prepended to every object name in the bucket (`""`, or `staging/`).
    pub object_prefix: String,
}

/// The Google Cloud key service. See the module comment.
pub struct GcpKeyService {
    http: Arc<dyn Http>,
    tokens: TokenSource,
    key_path: String,
    bucket: String,
    object_prefix: String,
}

fn plain(text: &str, extra: &[u8]) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || extra.contains(&b))
}

impl GcpKeyService {
    /// The adapter over `http`. Names that do not fit the APIs' own rules are
    /// [`KeyError::Invalid`], so no config value can change a request's path.
    pub fn new(config: GcpConfig, http: Arc<dyn Http>, clock: Clock) -> Result<Self, KeyError> {
        let prefix_ok = config.object_prefix.is_empty()
            || config
                .object_prefix
                .strip_suffix('/')
                .is_some_and(|base| ObjectName::new(base).is_ok());
        let valid = plain(&config.project, b"")
            && plain(&config.location, b"")
            && plain(&config.key_ring, b"")
            && plain(&config.key, b"")
            && plain(&config.bucket, b".")
            && config
                .impersonate
                .as_deref()
                .is_none_or(|sa| plain(sa, b".@"))
            && !config.audience.is_empty()
            && prefix_ok;
        if !valid {
            return Err(KeyError::Invalid);
        }
        let key_path = format!(
            "projects/{}/locations/{}/keyRings/{}/cryptoKeys/{}",
            config.project, config.location, config.key_ring, config.key
        );
        Ok(Self {
            http,
            tokens: TokenSource::new(
                config.audience,
                config.token_file,
                config.impersonate,
                clock,
            ),
            key_path,
            bucket: config.bucket,
            object_prefix: config.object_prefix,
        })
    }

    /// Sends `request` with a bearer. On a 401 the token is dropped, a new one fetched, and the
    /// request sent once more.
    fn send(&self, request: HttpRequest) -> Result<HttpResponse, KeyError> {
        let token = self.tokens.get(self.http.as_ref())?;
        let answer = self.http.send(HttpRequest {
            bearer: Some(token),
            ..request.clone()
        })?;
        if answer.status != 401 {
            return Ok(answer);
        }
        self.tokens.invalidate()?;
        let token = self.tokens.get(self.http.as_ref())?;
        let answer = self.http.send(HttpRequest {
            bearer: Some(token),
            ..request
        })?;
        if answer.status == 401 {
            return Err(KeyError::Denied);
        }
        Ok(answer)
    }
}

impl KeyService for GcpKeyService {
    fn wrap(&self, plaintext: &[u8], aad: &[u8]) -> Result<Wrapped, KeyError> {
        kms::encrypt(self, plaintext, aad)
    }

    fn unwrap(&self, wrapped: &Wrapped, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        kms::decrypt(self, wrapped, aad)
    }

    fn current_root(&self) -> Result<RootVersion, KeyError> {
        kms::current(self)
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

    fn delete(&self, name: &ObjectName) -> Result<(), KeyError> {
        storage::delete(self, name)
    }

    fn list(&self, prefix: &str) -> Result<Vec<Listed>, KeyError> {
        storage::list(self, prefix)
    }

    fn ready(&self) -> Result<(), KeyError> {
        kms::current(self).map(drop)
    }
}
