//! [`Handles`]: the `handle.stat`, `handle.read`, `handle.search` and `handle.drop` capability.
//!
//! The org is the enrolment's, never the body's; the project is the body's `project`, and the run
//! or client session the body's `run`, else its `client`: a handle made in a run is read only
//! with that `run`, one made by a client outside a run only with that `client`, and a kill of a
//! run drops that run's handles. A handle of another session, project or org, an expired, evicted, dropped or unknown one, a malformed id and one
//! from before a restart all answer the same `X_BROKER_HANDLE_NOT_FOUND`, with no cause, before
//! any file is opened. Everything read from a handle carries `flags: ["untrusted_content"]`.
//! The work runs on a blocking thread: a search may take up to its 5 s cap.

use std::sync::Arc;
use std::time::Instant;

use bma_broker::Flag;
use bma_capability::{
    BoxFuture, Cancel, Capability, Ctx, Json, KillScope, Probe, Refusal, Shutdown, Stopped,
};
use bma_exec::{HandleOwner, HandleSession};
use bma_types::{Code, OrgId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::quota::Body;
use crate::read::{Mode, read};
use crate::scan::Shape;
use crate::search::{Query, Resume, search};
use crate::settings::READ_MAX;
use crate::source::Source;
use crate::store::Store;

/// The capability of one enrolment, over that enrolment's [`Store`].
#[derive(Debug)]
pub struct Handles {
    store: Arc<Store>,
}

impl Handles {
    /// The capability over `store`: the same store the executor writes to.
    #[must_use]
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }

    /// The store.
    #[must_use]
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }
}

#[derive(Deserialize)]
struct Target {
    handle: String,
    project: String,
    /// The run of the call that made the handle; else `client`, its OAuth client.
    #[serde(default)]
    run: Option<String>,
    #[serde(default)]
    client: Option<String>,
}

#[derive(Deserialize)]
struct ReadBody {
    mode: String,
    offset: Option<u64>,
    len: Option<u64>,
    start: Option<u64>,
    count: Option<u64>,
    pointer: Option<String>,
}

#[derive(Deserialize)]
struct SearchBody {
    query: String,
    #[serde(default)]
    pattern: bool,
    max: Option<u64>,
    next: Option<ResumeBody>,
}

#[derive(Deserialize)]
struct ResumeBody {
    line: u64,
    at: u64,
    column: u64,
    #[serde(default)]
    from: Option<u64>,
}

fn invalid() -> Refusal {
    Refusal::from(Code::BrokerRequestInvalid).with_cause("body does not match the message")
}

fn parse<T: for<'de> Deserialize<'de>>(body: &Json) -> Result<T, Refusal> {
    serde_json::from_value(Value::Object(body.clone())).map_err(|_| invalid())
}

/// `h_` and 26 characters of lowercase Crockford base32.
fn well_formed(id: &str) -> bool {
    id.strip_prefix("h_").is_some_and(|rest| {
        rest.len() == 26
            && rest.bytes().all(|b| {
                b.is_ascii_digit()
                    || (b.is_ascii_lowercase() && !matches!(b, b'i' | b'l' | b'o' | b'u'))
            })
    })
}

fn mode_of(body: ReadBody) -> Result<Mode, Refusal> {
    Ok(match body.mode.as_str() {
        "bytes" => Mode::Bytes {
            offset: body.offset.unwrap_or(0),
            len: body.len.unwrap_or(READ_MAX as u64),
        },
        "lines" => Mode::Lines {
            start: body.start.unwrap_or(0),
            count: body.count,
        },
        "rows" => Mode::Rows {
            start: body.start.unwrap_or(0),
            count: body.count,
        },
        "pointer" => Mode::Pointer {
            pointer: body.pointer.unwrap_or_default(),
            offset: body.offset,
            count: body.count,
        },
        _ => {
            return Err(Refusal::from(Code::BrokerRequestInvalid)
                .with_cause("mode is bytes, lines, pointer or rows"));
        }
    })
}

/// Answers one message for `org`.
pub(crate) fn answer(
    store: &Store,
    org: OrgId,
    t: &str,
    body: &Json,
    cancel: &Cancel,
) -> Result<Json, Refusal> {
    let target: Target = parse(body)?;
    let too_long = |field: &Option<String>| field.as_ref().is_some_and(|f| f.len() > 128);
    if target.project.is_empty()
        || target.project.len() > 128
        || too_long(&target.run)
        || too_long(&target.client)
    {
        return Err(invalid());
    }
    let session = match (target.run, target.client) {
        (Some(run), _) => Some(HandleSession::Run(run)),
        (None, Some(client)) => Some(HandleSession::Client(client)),
        (None, None) => None,
    };
    let owner = HandleOwner {
        org,
        project: target.project,
        session,
    };
    let id = target.handle;
    if t == "handle.drop" {
        let dropped = well_formed(&id) && store.drop_one(&owner, &id);
        return Ok(object(json!({ "dropped": dropped })));
    }
    let now = store.now();
    if !well_formed(&id) {
        return Err(Refusal::from(Code::BrokerHandleNotFound));
    }
    let mut answer = match t {
        "handle.stat" => stat(&Source::open(store, &owner, &id, now)?),
        "handle.read" => {
            let mode = mode_of(parse(body)?)?;
            read(&mut Source::open(store, &owner, &id, now)?, &mode)?
        }
        "handle.search" => {
            let request: SearchBody = parse(body)?;
            let query = Query {
                query: request.query,
                pattern: request.pattern,
                max: request.max,
                after: request.next.map(|n| Resume {
                    line: n.line,
                    at: n.at,
                    column: n.column,
                    from: n.from,
                }),
            };
            crate::search::compile(&query)?;
            let deadline = Instant::now() + store.settings().search_cap();
            search(
                &mut Source::open(store, &owner, &id, now)?,
                &query,
                deadline,
                cancel,
            )?
        }
        _ => return Err(Refusal::from(Code::HelperUnsupported)),
    };
    answer.insert("handle".into(), Value::String(id));
    answer.insert("flags".into(), json!([Flag::UntrustedContent]));
    Ok(answer)
}

fn stat(src: &Source<'_>) -> Json {
    let entry = &src.entry;
    let shape = match &entry.meta.shape {
        Some(Shape::Object { keys, truncated }) => {
            json!({ "type": "object", "keys": keys, "truncated": truncated })
        }
        Some(Shape::Array { length }) => json!({ "type": "array", "length": length }),
        None => Value::Null,
    };
    let mut answer = object(json!({
        "kind": "local",
        "bytes": entry.meta.bytes,
        "content_type": entry.content_type,
        "lines": entry.meta.lines,
        "created": entry.created,
        "expires": entry.expires,
        "json": shape,
    }));
    if let Body::File(object) = &entry.body {
        answer.insert("kind".into(), Value::from("file"));
        answer.insert(
            "object".into(),
            json!({ "bucket": object.bucket, "key": object.key, "size": object.size }),
        );
    }
    answer
}

fn object(value: Value) -> Json {
    match value {
        Value::Object(map) => map,
        _ => Json::new(),
    }
}

impl Capability for Handles {
    fn handle<'a>(
        &'a self,
        ctx: &'a Ctx<'a>,
        t: &'a str,
        body: Json,
    ) -> BoxFuture<'a, Result<Json, Refusal>> {
        let store = Arc::clone(&self.store);
        let org = ctx.scope.org;
        let cancel = ctx.cancel.clone();
        let t = t.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || answer(&store, org, &t, &body, &cancel))
                .await
                .map_err(|_| Refusal::from(Code::HelperBusy))?
        })
    }

    /// The files are removed off the runtime (a slow disk must not hold a kill's other stops or
    /// its answer back); the stop waits for it within the caller's bound.
    fn shutdown<'a>(&'a self, reason: &'a Shutdown) -> BoxFuture<'a, Stopped> {
        let store = Arc::clone(&self.store);
        let reason = reason.clone();
        Box::pin(async move {
            let _ = tokio::task::spawn_blocking(move || match reason {
                Shutdown::Exit => store.close(),
                // A revoked item may be in any body: drop them all, as the sidecar does.
                Shutdown::Kill(KillScope::All) | Shutdown::Evict(_) => {
                    store.drop_where(|_| true);
                }
                Shutdown::Kill(KillScope::Project(project)) => {
                    store.drop_where(|owner| owner.project == project);
                }
                Shutdown::Kill(KillScope::Runs(runs)) => {
                    store.drop_where(|owner| {
                        matches!(&owner.session, Some(HandleSession::Run(run)) if runs.contains(run))
                    });
                }
            })
            .await;
            // Handles are not running work: nothing was stopped and nothing survives.
            Stopped::default()
        })
    }

    fn probe(&self) -> Probe {
        self.store.sweep();
        Probe {
            handles_bytes: self.store.bytes(),
            ..Probe::default()
        }
    }
}
