//! Access tokens by workload identity federation: the projected Kubernetes service account token
//! is read from its file, exchanged at the security token service, and, when a service account is
//! named, traded for that account's token at IAM credentials. The token is cached until shortly
//! before it expires. No token is ever logged or put in an error.

use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use http::Method;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::http::{AccessToken, Http, HttpRequest};
use super::text::unix_seconds;
use crate::error::KeyError;
use crate::types::Clock;

/// The security token service's exchange endpoint.
pub const STS_URL: &str = "https://sts.googleapis.com/v1/token";
/// The scope every token asks for.
pub const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
/// A cached token is refreshed this many seconds before it expires.
pub const REFRESH_MARGIN: u64 = 120;

/// Where tokens come from.
pub(crate) struct TokenSource {
    pub(crate) audience: String,
    pub(crate) token_file: PathBuf,
    pub(crate) impersonate: Option<String>,
    pub(crate) clock: Clock,
    cached: Mutex<Option<(AccessToken, u64)>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StsRequest<'a> {
    grant_type: &'a str,
    audience: &'a str,
    scope: &'a str,
    requested_token_type: &'a str,
    subject_token: &'a str,
    subject_token_type: &'a str,
}

#[derive(Deserialize)]
struct StsAnswer {
    access_token: Zeroizing<String>,
    expires_in: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IamAnswer {
    access_token: Zeroizing<String>,
    expire_time: String,
}

impl TokenSource {
    pub(crate) fn new(
        audience: String,
        token_file: PathBuf,
        impersonate: Option<String>,
        clock: Clock,
    ) -> Self {
        Self {
            audience,
            token_file,
            impersonate,
            clock,
            cached: Mutex::new(None),
        }
    }

    fn cache(&self) -> Result<MutexGuard<'_, Option<(AccessToken, u64)>>, KeyError> {
        self.cached.lock().map_err(|_| KeyError::Unavailable)
    }

    /// A token valid for at least [`REFRESH_MARGIN`] more seconds. Callers wait for one refresh
    /// at a time.
    pub(crate) fn get(&self, http: &dyn Http) -> Result<AccessToken, KeyError> {
        let mut cached = self.cache()?;
        let now = (self.clock)();
        if let Some((token, expires)) = cached.as_ref()
            && now.saturating_add(REFRESH_MARGIN) < *expires
        {
            return Ok(token.clone());
        }
        let (token, expires) = self.fetch(http, now)?;
        *cached = Some((token.clone(), expires));
        Ok(token)
    }

    /// Forgets the cached token: the API answered 401 to it.
    pub(crate) fn invalidate(&self) -> Result<(), KeyError> {
        *self.cache()? = None;
        Ok(())
    }

    fn fetch(&self, http: &dyn Http, now: u64) -> Result<(AccessToken, u64), KeyError> {
        let subject =
            std::fs::read_to_string(&self.token_file).map_err(|_| KeyError::Unavailable)?;
        let subject = Zeroizing::new(subject);
        if subject.trim().is_empty() {
            return Err(KeyError::Unavailable);
        }
        let request = StsRequest {
            grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
            audience: &self.audience,
            scope: SCOPE,
            requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
            subject_token: subject.trim(),
            subject_token_type: "urn:ietf:params:oauth:token-type:jwt",
        };
        // Reserved for the worst escaping up front: no growth leaves a copy of the token behind.
        let room = subject.len() * 6 + self.audience.len() * 6 + 512;
        let mut body = Zeroizing::new(Vec::with_capacity(room));
        serde_json::to_writer(&mut *body, &request).map_err(|_| KeyError::Invalid)?;
        let answer = http.send(post(STS_URL, body, None))?;
        let sts: StsAnswer = parse(answer.status, &answer.body)?;
        let federated = AccessToken::new(sts.access_token);
        let Some(account) = &self.impersonate else {
            return Ok((federated, now.saturating_add(sts.expires_in)));
        };
        let url = format!(
            "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{}:generateAccessToken",
            super::text::encode(account)
        );
        let body = serde_json::json!({ "scope": [SCOPE], "lifetime": "3600s" });
        let body = serde_json::to_vec(&body).map_err(|_| KeyError::Invalid)?;
        let answer = http.send(post(&url, Zeroizing::new(body), Some(federated)))?;
        let iam: IamAnswer = parse(answer.status, &answer.body)?;
        let expires = unix_seconds(&iam.expire_time)?;
        Ok((AccessToken::new(iam.access_token), expires))
    }
}

fn post(url: &str, body: Zeroizing<Vec<u8>>, bearer: Option<AccessToken>) -> HttpRequest {
    HttpRequest {
        method: Method::POST,
        url: url.to_owned(),
        content_type: Some("application/json"),
        body,
        bearer,
    }
}

/// A token answer. Any refusal of the identity (400 from the exchange is a bad or expired
/// subject token) is [`KeyError::Denied`]; throttling and server errors are unavailable.
fn parse<T: for<'de> Deserialize<'de>>(status: u16, body: &[u8]) -> Result<T, KeyError> {
    match status {
        200 => serde_json::from_slice(body).map_err(|_| KeyError::Invalid),
        400 | 401 | 403 | 404 => Err(KeyError::Denied),
        _ => Err(KeyError::Unavailable),
    }
}
