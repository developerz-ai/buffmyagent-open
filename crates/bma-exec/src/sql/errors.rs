//! Step 12: driver errors as refusals. A connection error is a fixed cause: never the driver's
//! text, which can name the host, the user or the connection string. A statement error keeps the
//! database's code and message, scrubbed of the password's forms and cut short, so the agent can
//! correct its statement; a syntax error keeps only its position.

use bma_broker::{Needles, Refusal};
use bma_types::Code;
use sqlx::mysql::MySqlDatabaseError;
use sqlx::postgres::{PgDatabaseError, PgErrorPosition};

/// The longest database message a cause carries.
pub const MAX_CAUSE: usize = 200;

/// An error while connecting or signing in.
#[must_use]
pub fn connect(error: &sqlx::Error) -> Refusal {
    match error {
        sqlx::Error::Tls(_) => Refusal::from(Code::HostTls).with_cause("tls handshake failed"),
        sqlx::Error::Io(_) => Refusal::from(Code::SqlConnect).with_cause("unreachable"),
        sqlx::Error::Database(db) => {
            let state = db.code().unwrap_or_default().into_owned();
            let number = db
                .try_downcast_ref::<MySqlDatabaseError>()
                .map(|e| e.number());
            let cause = match (state.get(..2), number) {
                (Some("28"), _) | (_, Some(1045 | 1044 | 1698)) => "authentication failed",
                (_, Some(1049)) | (Some("3D"), _) => "database not found",
                _ => "refused by the server",
            };
            Refusal::from(Code::SqlConnect).with_cause(cause)
        }
        _ => Refusal::from(Code::SqlConnect).with_cause("protocol"),
    }
}

/// An error while running the session's statements or the caller's.
#[must_use]
pub fn statement(error: &sqlx::Error, needles: &Needles) -> Refusal {
    let sqlx::Error::Database(db) = error else {
        return match error {
            sqlx::Error::ColumnDecode { .. } | sqlx::Error::Decode(_) => {
                Refusal::from(Code::SqlDialect).with_cause("a value could not be decoded")
            }
            sqlx::Error::Encode(_) => {
                Refusal::from(Code::BrokerRequestInvalid).with_cause("params")
            }
            _ => Refusal::from(Code::SqlConnect).with_cause("connection lost"),
        };
    };
    let state = db.code().unwrap_or_default().into_owned();
    let number = db
        .try_downcast_ref::<MySqlDatabaseError>()
        .map(|e| e.number());
    let code = match (state.as_str(), number) {
        ("57014" | "55P03", _) | (_, Some(3024 | 1317 | 1205 | 3572)) => Code::SqlTimeout,
        ("25006", _) | (_, Some(1792)) => Code::SqlReadOnly,
        ("42601", _) | (_, Some(1064)) => {
            return Refusal::from(Code::SqlUnparseable).with_cause(syntax(db.as_ref()));
        }
        (_, Some(1295)) => {
            return Refusal::from(Code::SqlDialect)
                .with_cause("not supported as a prepared statement");
        }
        (state, _) if state.starts_with("08") => Code::SqlConnect,
        _ => Code::SqlDialect,
    };
    let (message, _) = needles.scrub_str(db.message());
    let mut cause = format!("{state}: {message}");
    if cause.len() > MAX_CAUSE {
        let mut end = MAX_CAUSE;
        while !cause.is_char_boundary(end) {
            end -= 1;
        }
        cause.truncate(end);
    }
    Refusal::from(code).with_cause(cause)
}

/// `syntax error at position N`: the position only, never the text around it.
fn syntax(db: &dyn sqlx::error::DatabaseError) -> String {
    match db
        .try_downcast_ref::<PgDatabaseError>()
        .and_then(PgDatabaseError::position)
    {
        Some(PgErrorPosition::Original(at)) => format!("syntax error at position {at}"),
        _ => "syntax error".to_owned(),
    }
}
