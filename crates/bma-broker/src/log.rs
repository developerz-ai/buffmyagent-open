//! [`SafeFields`]: the field formatter the binaries log with. It drops any field whose name
//! holds `authorization`, `token`, `secret`, `password`, `cookie` or `query`, whoever logs it,
//! this crate or a dependency.
//!
//! What the broker itself logs: ids, host, method, status, byte counts, duration, `Code`. Never
//! a URL query, a header value or a body.

use std::fmt;

use tracing::field::{Field, Visit};
use tracing_subscriber::field::RecordFields;
use tracing_subscriber::fmt::FormatFields;
use tracing_subscriber::fmt::format::Writer;

const DROPPED: &[&str] = &[
    "authorization",
    "token",
    "secret",
    "password",
    "cookie",
    "query",
];

/// True when a field of this name is never written.
#[must_use]
pub fn is_dropped(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    DROPPED.iter().any(|dropped| name.contains(dropped))
}

/// Formats an event's fields as `name=value`, without the dropped ones. Use it with
/// `tracing_subscriber::fmt().fmt_fields(SafeFields)`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SafeFields;

impl<'writer> FormatFields<'writer> for SafeFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'writer>, fields: R) -> fmt::Result {
        let mut visitor = SafeVisitor {
            writer,
            result: Ok(()),
            first: true,
        };
        fields.record(&mut visitor);
        visitor.result
    }
}

struct SafeVisitor<'writer> {
    writer: Writer<'writer>,
    result: fmt::Result,
    first: bool,
}

impl Visit for SafeVisitor<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if self.result.is_err() || is_dropped(field.name()) {
            return;
        }
        let gap = if self.first { "" } else { " " };
        self.first = false;
        self.result = if field.name() == "message" {
            write!(self.writer, "{gap}{value:?}")
        } else {
            write!(self.writer, "{gap}{}={value:?}", field.name())
        };
    }
}
