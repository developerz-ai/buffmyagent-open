//! Cloud Storage, JSON API. Preconditions are the API's own: `ifGenerationMatch=0` creates only,
//! `ifGenerationMatch=<g>` swaps, `ifGenerationNotMatch=<g>` makes a metadata read answer 304
//! while the object is unchanged. 412 is a failed precondition.

use http::Method;
use serde::Deserialize;

use super::GcpKeyService;
use super::http::{HttpRequest, HttpResponse, failure};
use super::text::{encode, unix_seconds};
use crate::error::KeyError;
use crate::name::ObjectName;
use crate::types::{Fetched, Generation, Listed, Object, Precondition};

const API: &str = "https://storage.googleapis.com/storage/v1/b";
const UPLOAD: &str = "https://storage.googleapis.com/upload/storage/v1/b";
/// A read whose object changes between its two requests is tried this many times.
const READ_TRIES: usize = 3;
/// At most this many listing pages (1000 objects each) are read.
const MAX_PAGES: usize = 1000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Meta {
    name: String,
    generation: String,
    time_created: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Page {
    #[serde(default)]
    items: Vec<Meta>,
    next_page_token: Option<String>,
}

impl Meta {
    fn generation(&self) -> Result<Generation, KeyError> {
        self.generation
            .parse()
            .map(Generation)
            .map_err(|_| KeyError::Invalid)
    }
}

fn request(method: Method, url: String) -> HttpRequest {
    HttpRequest {
        method,
        url,
        content_type: None,
        body: Vec::new(),
        bearer: None,
    }
}

fn object_url(service: &GcpKeyService, name: &ObjectName) -> String {
    let full = format!("{}{}", service.object_prefix, name.as_str());
    format!("{API}/{}/o/{}", service.bucket, encode(&full))
}

fn meta(answer: &HttpResponse) -> Result<Meta, KeyError> {
    serde_json::from_slice(&answer.body).map_err(|_| KeyError::Invalid)
}

/// The object, or [`Fetched::Unchanged`] when `known` is its generation.
pub(super) fn read(
    service: &GcpKeyService,
    name: &ObjectName,
    known: Option<Generation>,
) -> Result<Fetched, KeyError> {
    let url = object_url(service, name);
    for _ in 0..READ_TRIES {
        let condition = known.map_or(String::new(), |g| format!("?ifGenerationNotMatch={}", g.0));
        let head = service.send(request(Method::GET, format!("{url}{condition}")))?;
        let found = match head.status {
            200 => meta(&head)?,
            304 => return Ok(Fetched::Unchanged),
            404 => return Ok(Fetched::Missing),
            status => return Err(failure(status)),
        };
        let generation = found.generation()?;
        let media = format!("{url}?alt=media&ifGenerationMatch={}", generation.0);
        let body = service.send(request(Method::GET, media))?;
        match body.status {
            200 => {
                return Ok(Fetched::Changed(Object {
                    bytes: body.body,
                    generation,
                    created_at: unix_seconds(&found.time_created)?,
                }));
            }
            // Rewritten or deleted between the two requests: read the metadata again.
            404 | 412 => continue,
            status => return Err(failure(status)),
        }
    }
    Err(KeyError::Unavailable)
}

/// Uploads `bytes` under `pre`.
pub(super) fn put(
    service: &GcpKeyService,
    name: &ObjectName,
    bytes: &[u8],
    pre: Precondition,
) -> Result<Generation, KeyError> {
    let full = format!("{}{}", service.object_prefix, name.as_str());
    let condition = match pre {
        Precondition::CreateOnly => "&ifGenerationMatch=0".to_owned(),
        Precondition::Matches(g) => format!("&ifGenerationMatch={}", g.0),
        Precondition::Any => String::new(),
    };
    let url = format!(
        "{UPLOAD}/{}/o?uploadType=media&name={}{condition}",
        service.bucket,
        encode(&full)
    );
    let answer = service.send(HttpRequest {
        content_type: Some("application/octet-stream"),
        body: bytes.to_vec(),
        ..request(Method::POST, url)
    })?;
    match answer.status {
        200 => meta(&answer)?.generation(),
        status => Err(failure(status)),
    }
}

/// Deletes the live object; one that is not there is already deleted.
pub(super) fn delete(service: &GcpKeyService, name: &ObjectName) -> Result<(), KeyError> {
    let answer = service.send(request(Method::DELETE, object_url(service, name)))?;
    match answer.status {
        200 | 204 | 404 => Ok(()),
        status => Err(failure(status)),
    }
}

/// Every object under `prefix`, all pages. A name in the bucket that is not a valid object name
/// under the configured prefix is [`KeyError::Invalid`]: nothing else writes there.
pub(super) fn list(service: &GcpKeyService, prefix: &str) -> Result<Vec<Listed>, KeyError> {
    let full = format!("{}{prefix}", service.object_prefix);
    let mut found = Vec::new();
    let mut token: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let mut url = format!("{API}/{}/o?prefix={}", service.bucket, encode(&full));
        if let Some(token) = &token {
            url.push_str(&format!("&pageToken={}", encode(token)));
        }
        let answer = service.send(request(Method::GET, url))?;
        if answer.status != 200 {
            return Err(failure(answer.status));
        }
        let page: Page = serde_json::from_slice(&answer.body).map_err(|_| KeyError::Invalid)?;
        for item in &page.items {
            let name = item
                .name
                .strip_prefix(&service.object_prefix)
                .ok_or(KeyError::Invalid)?;
            found.push(Listed {
                name: ObjectName::new(name)?,
                generation: item.generation()?,
                created_at: unix_seconds(&item.time_created)?,
            });
        }
        match page.next_page_token {
            Some(next) if !next.is_empty() => token = Some(next),
            _ => {
                found.sort_by(|a, b| a.name.cmp(&b.name));
                return Ok(found);
            }
        }
    }
    Err(KeyError::Unavailable)
}
