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

use std::sync::Arc;

use zeroize::Zeroizing;

pub use self::config::GcpConfig;
pub use self::crc32c::crc32c;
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
    Clock, DeleteIf, Fetched, Generation, ListPage, Object, Precondition, RootVersion, Wrapped,
};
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
}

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
                clock,
            ),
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
        kms::current(self).map(drop)
    }
}
