//! [`FileLogs`]: the `tracing` layer that writes the helper's local log, one JSON line per event,
//! one file set per enrolment ([`crate::log_file`]). Nothing leaves the machine.
//!
//! A line is `{"ts": <epoch ms>, "level", "target", "msg", "org"?, "fields": {…}}`. The enrolment
//! is the event's `org` field, else the nearest span's; it must name an enrolment directory that
//! exists, else the line goes to the daemon's own file. Every field passes [`crate::redact`]
//! first (the `SafeFields` names, body names, long values), so no field value can be a secret
//! and no body is written; a field is visited only once its name passed.
//!
//! The event's thread only builds the line: the enrolment check and the write run on the writer
//! thread of [`crate::log_writer`], behind a bounded queue, so a slow disk never holds a request
//! or a kill back. Keep [`FileLogs::flusher`] and flush it before the process exits.
//!
//! Install it with a level filter of its own:
//!
//! ```ignore
//! let files = bma_control::log::FileLogs::new(&state_dir);
//! let flush = files.flusher();
//! tracing_subscriber::registry().with(stderr).with(files.with_filter(LevelFilter::INFO))
//! ```

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;
use tracing_subscriber::registry::LookupSpan;

use crate::log_file::{Limits, Rotating, logs_dir};
use crate::log_writer::{LogFlush, QUEUE, Sink, Writer};
use crate::redact::{self, MAX_LINE, MAX_VALUE};

/// The layer. One per process; its writer thread holds an open file per enrolment.
pub struct FileLogs {
    state_dir: PathBuf,
    writer: Writer,
}

impl FileLogs {
    /// Logs under `state_dir`, rotated 10 MiB by 5.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self::with_limits_of(state_dir, Limits::default())
    }

    fn with_limits_of(state_dir: &Path, limits: Limits) -> Self {
        let files = Files {
            state_dir: state_dir.to_path_buf(),
            limits,
            open: HashMap::new(),
        };
        Self {
            state_dir: state_dir.to_path_buf(),
            writer: Writer::spawn(files, QUEUE),
        }
    }

    /// Other rotation sizes (tests).
    #[must_use]
    pub fn with_limits(self, limits: Limits) -> Self {
        Self::with_limits_of(&self.state_dir, limits)
    }

    /// Flushes the lines queued so far; keep it before handing the layer to a subscriber.
    #[must_use]
    pub fn flusher(&self) -> LogFlush {
        self.writer.flusher()
    }

    /// Lines dropped because the writer fell behind.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.writer.dropped()
    }
}

/// The writer thread's side: the files it has open, by enrolment.
struct Files {
    state_dir: PathBuf,
    limits: Limits,
    open: HashMap<Option<String>, Rotating>,
}

impl Files {
    /// The enrolment `slug` names, when it is a slug with a state directory here.
    fn enrolment(&self, slug: &str) -> Option<String> {
        let shaped = (1..=63).contains(&slug.len())
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !slug.starts_with('-');
        let real = shaped
            && std::fs::symlink_metadata(self.state_dir.join(slug)).is_ok_and(|meta| meta.is_dir());
        real.then(|| slug.to_owned())
    }
}

impl Sink for Files {
    /// `named` is the enrolment the event named; one without a directory here goes to the
    /// daemon's own file.
    fn write(&mut self, named: Option<&str>, line: &str) {
        let org = named.and_then(|slug| self.enrolment(slug));
        let dir = logs_dir(&self.state_dir, org.as_deref());
        let limits = self.limits;
        let file = self
            .open
            .entry(org)
            .or_insert_with(|| Rotating::new(dir, limits));
        // A line that cannot be written is lost: the logger has nowhere to report it.
        let _ = file.write_line(format!("{line}\n").as_bytes());
    }
}

/// The enrolment a span names.
struct OrgOf(String);

/// Collects an event's fields under the rules.
#[derive(Default)]
struct Fields {
    org: Option<String>,
    message: Option<String>,
    map: Map<String, Value>,
}

impl Fields {
    fn put(&mut self, field: &Field, value: Value) {
        match field.name() {
            "message" => {
                self.message = value.as_str().map(str::to_owned);
            }
            "org" => {
                self.org = value.as_str().map(str::to_owned);
            }
            name => {
                self.map.insert(name.to_owned(), value);
            }
        }
    }
}

/// A `fmt::Write` that keeps at most [`MAX_VALUE`] bytes and counts the rest.
#[derive(Default)]
struct Capped {
    text: String,
    len: usize,
}

impl fmt::Write for Capped {
    fn write_str(&mut self, part: &str) -> fmt::Result {
        self.len = self.len.saturating_add(part.len());
        if self.len <= MAX_VALUE {
            self.text.push_str(part);
        }
        Ok(())
    }
}

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if redact::is_dropped(field.name()) {
            return;
        }
        let mut capped = Capped::default();
        let _ = write!(capped, "{value:?}");
        let text = if capped.len <= MAX_VALUE {
            capped.text
        } else {
            redact::dropped(capped.len)
        };
        self.put(field, Value::String(text));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if !redact::is_dropped(field.name()) {
            self.put(field, redact::value(value));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if !redact::is_dropped(field.name()) {
            self.put(field, Value::from(value));
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if !redact::is_dropped(field.name()) {
            self.put(field, Value::from(value));
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        if !redact::is_dropped(field.name()) {
            self.put(field, Value::from(value));
        }
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        if !redact::is_dropped(field.name()) {
            self.put(field, Value::from(value));
        }
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

impl<S> Layer<S> for FileLogs
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let mut fields = Fields::default();
        attrs.record(&mut fields);
        if let (Some(org), Some(span)) = (fields.org, ctx.span(id)) {
            span.extensions_mut().replace(OrgOf(org));
        }
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let mut fields = Fields::default();
        values.record(&mut fields);
        if let (Some(org), Some(span)) = (fields.org, ctx.span(id)) {
            span.extensions_mut().replace(OrgOf(org));
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let named = fields.org.take().or_else(|| {
            ctx.event_scope(event)?
                .find_map(|span| span.extensions().get::<OrgOf>().map(|org| org.0.clone()))
        });
        let meta = event.metadata();
        let mut line = Map::new();
        line.insert("ts".into(), Value::from(now_ms()));
        line.insert("level".into(), Value::from(meta.level().as_str()));
        line.insert("target".into(), redact::value(meta.target()));
        if let Some(message) = fields.message {
            line.insert("msg".into(), Value::String(message));
        }
        if let Some(slug) = &named {
            line.insert("org".into(), redact::value(slug));
        }
        let count = fields.map.len();
        line.insert("fields".into(), Value::Object(fields.map));
        let mut text = Value::Object(line.clone()).to_string();
        if text.len() > MAX_LINE {
            line.remove("msg");
            line.insert("fields".into(), Value::Object(Map::new()));
            line.insert("dropped_fields".into(), Value::from(count));
            text = Value::Object(line).to_string();
        }
        self.writer.send(named, text);
    }
}
