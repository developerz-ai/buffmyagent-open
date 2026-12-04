//! Cloud Storage, JSON API. Preconditions are the API's own: `ifGenerationMatch=0` creates only,
//! `ifGenerationMatch=<g>` swaps, `ifGenerationNotMatch=<g>` makes a metadata read answer 304
//! while the object is unchanged, and `ifGenerationMatch=<g>` on a delete removes only that
//! generation. 412 is a failed precondition.

use http::Method;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::GcpKeyService;
use super::http::{HttpRequest, HttpResponse, failure};
use super::text::{encode, unix_seconds};
use crate::error::KeyError;
use crate::name::ObjectName;
use crate::types::{DeleteIf, Fetched, Generation, ListPage, Listed, Object, Precondition};

const API: &str = "https://storage.googleapis.com/storage/v1/b";
const UPLOAD: &str = "https://storage.googleapis.com/upload/storage/v1/b";
/// A read whose object changes between its two requests is tried this many times.
const READ_TRIES: usize = 3;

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

fn request(method: Method, url: &str) -> Result<HttpRequest, KeyError> {
    Ok(HttpRequest {
        method,
        url: url.to_owned(),
        content_type: None,
        body: Zeroizing::default(),
        bearer: None,
    })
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
        let head_url = format!("{url}{condition}");
        let head = service.send(|| request(Method::GET, &head_url))?;
        let found = match head.status {
            200 => meta(&head)?,
            304 => return Ok(Fetched::Unchanged),
            404 => return Ok(Fetched::Missing),
            status => return Err(failure(status)),
        };
        let generation = found.generation()?;
        let media = format!("{url}?alt=media&ifGenerationMatch={}", generation.0);
        let body = service.send(|| request(Method::GET, &media))?;
        match body.status {
            200 => {
                return Ok(Fetched::Changed(Object {
                    bytes: body.body.to_vec(),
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
    let answer = service.send(|| {
        Ok(HttpRequest {
            content_type: Some("application/octet-stream"),
            body: Zeroizing::new(bytes.to_vec()),
            ..request(Method::POST, &url)?
        })
    })?;
    match answer.status {
        200 => meta(&answer)?.generation(),
        status => Err(failure(status)),
    }
}

/// Deletes the live object, or only generation `g` under [`DeleteIf::Matches`]; one that is not
/// there is already deleted.
pub(super) fn delete(
    service: &GcpKeyService,
    name: &ObjectName,
    pre: DeleteIf,
) -> Result<(), KeyError> {
    let condition = match pre {
        DeleteIf::Any => String::new(),
        DeleteIf::Matches(g) => format!("?ifGenerationMatch={}", g.0),
    };
    let url = format!("{}{condition}", object_url(service, name));
    let answer = service.send(|| request(Method::DELETE, &url))?;
    match answer.status {
        200 | 204 | 404 => Ok(()),
        status => Err(failure(status)),
    }
}

/// One page of the objects under `prefix`. A name in the bucket that is not a valid object name
/// under the configured prefix (a console "folder" placeholder, a name with a space) is skipped
/// and counted: nothing here wrote it, and it must not stop a sweep.
pub(super) fn list_page(
    service: &GcpKeyService,
    prefix: &str,
    token: Option<&str>,
    max: usize,
) -> Result<ListPage, KeyError> {
    if !(1..=crate::MAX_PAGE).contains(&max) {
        return Err(KeyError::Invalid);
    }
    let full = format!("{}{prefix}", service.object_prefix);
    let mut url = format!(
        "{API}/{}/o?prefix={}&maxResults={max}",
        service.bucket,
        encode(&full)
    );
    if let Some(token) = token {
        url.push_str(&format!("&pageToken={}", encode(token)));
    }
    let answer = service.send(|| request(Method::GET, &url))?;
    if answer.status != 200 {
        return Err(failure(answer.status));
    }
    let page: Page = serde_json::from_slice(&answer.body).map_err(|_| KeyError::Invalid)?;
    let mut listed = ListPage::default();
    for item in &page.items {
        let name = item
            .name
            .strip_prefix(&service.object_prefix)
            .and_then(|name| ObjectName::new(name).ok());
        let Some(name) = name else {
            listed.skipped += 1;
            continue;
        };
        listed.items.push(Listed {
            name,
            generation: item.generation()?,
            created_at: unix_seconds(&item.time_created)?,
        });
    }
    listed.items.sort_by(|a, b| a.name.cmp(&b.name));
    listed.next = page.next_page_token.filter(|next| !next.is_empty());
    Ok(listed)
}
