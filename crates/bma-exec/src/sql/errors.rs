//! Step 12: driver errors as refusals. A connection error is a fixed cause: never the driver's
//! text, which can name the host, the user or the connection string. A statement error keeps the
//! database's SQLSTATE (and MySQL's error number) with a fixed description of that code or its
//! class: never the server's message, which quotes row data (`invalid input syntax for type
//! integer: "<value>"`) and object names. A syntax error keeps only its position.

use bma_broker::Refusal;
use bma_types::Code;
use sqlx::mysql::MySqlDatabaseError;
use sqlx::postgres::{PgDatabaseError, PgErrorPosition};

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
            let (code, cause) = match (state.as_str(), number) {
                // MySQL also turns away an expired password (1862) and a locked account (3118,
                // 3955): another login is the way on there too.
                (_, Some(1862 | 3118 | 3955)) => (Code::SqlLoginRefused, "authentication failed"),
                (state, _) if state.starts_with("28") => {
                    (Code::SqlLoginRefused, "authentication failed")
                }
                ("42501", _) | (_, Some(1044)) => (Code::SqlConnect, "no access to the database"),
                (_, Some(1049)) | ("3D000", _) => (Code::SqlConnect, "database not found"),
                _ => (Code::SqlConnect, "refused by the server"),
            };
            Refusal::from(code).with_cause(cause)
        }
        _ => Refusal::from(Code::SqlConnect).with_cause("protocol"),
    }
}

/// An error while running the session's statements or the caller's.
#[must_use]
pub fn statement(error: &sqlx::Error) -> Refusal {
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
    let cause = match number {
        Some(number) => format!("{state} ({number}): {}", describe(&state, Some(number))),
        None => format!("{state}: {}", describe(&state, None)),
    };
    Refusal::from(code).with_cause(cause)
}

/// A fixed description of `state` (and MySQL's `number`): the code's own when it is a common
/// one, else its class's.
#[must_use]
pub fn describe(state: &str, number: Option<u16>) -> &'static str {
    match (state, number) {
        ("42501", _) | (_, Some(1142 | 1143 | 1227 | 1370)) => "insufficient privilege",
        ("42P01", _) | (_, Some(1146)) => "undefined table",
        ("42703", _) | (_, Some(1054)) => "undefined column",
        ("42883", _) | (_, Some(1305)) => "undefined function",
        ("23505", _) | (_, Some(1062)) => "unique violation",
        ("23503", _) | (_, Some(1451 | 1452)) => "foreign key violation",
        ("23502", _) | (_, Some(1048)) => "not null violation",
        ("23514", _) | (_, Some(3819)) => "check violation",
        ("22P02", _) | (_, Some(1366)) => "invalid value for the type",
        ("22012", _) | (_, Some(1365)) => "division by zero",
        ("40P01", _) | (_, Some(1213)) => "deadlock",
        ("40001", _) => "serialization failure",
        ("25006", _) | (_, Some(1792)) => "read-only transaction",
        ("57014", _) | (_, Some(3024 | 1317)) => "statement cancelled",
        ("55P03", _) | (_, Some(1205 | 3572)) => "lock not available",
        _ => match state.get(..2) {
            Some("0A") => "feature not supported",
            Some("21") => "cardinality violation",
            Some("22") => "data exception",
            Some("23") => "integrity constraint violation",
            Some("25") => "invalid transaction state",
            Some("28") => "invalid authorization",
            Some("2B" | "2D" | "3B") => "invalid transaction state",
            Some("40") => "transaction rollback",
            Some("42") => "syntax error or access rule violation",
            Some("53") => "insufficient resources",
            Some("54") => "program limit exceeded",
            Some("55") => "object not in prerequisite state",
            Some("57") => "operator intervention",
            Some("58") => "system error",
            Some("P0") => "raised by a function",
            Some("XX") => "internal error",
            _ => "database error",
        },
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_description_is_fixed_text() {
        assert_eq!(describe("22P02", None), "invalid value for the type");
        assert_eq!(describe("22007", None), "data exception");
        assert_eq!(describe("HY000", Some(1146)), "undefined table");
        assert_eq!(describe("HY000", Some(9999)), "database error");
        assert_eq!(describe("", None), "database error");
    }
}
