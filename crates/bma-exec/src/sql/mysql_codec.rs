//! MySQL values on the binary protocol: canonical parameters as the types MySQL converts from
//! (a decimal or a timestamp as text, which the server converts exactly), and result values read
//! from their binary form into the JSON of step 8.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::Refusal;
use bma_canon::{SqlParam, SqlType};
use bma_types::Code;
use serde_json::Value;
use sqlx::mysql::{MySqlArguments, MySqlRow};
use sqlx::{Arguments, Row, TypeInfo};

use super::rows::{bytes, float, int, json, text, unsupported};
use super::time::{clock, days_from_civil, timestamp};

/// Adds `param` to `arguments`.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` naming the parameter when a checked spelling does not convert.
pub fn add(arguments: &mut MySqlArguments, index: usize, param: &SqlParam) -> Result<(), Refusal> {
    let invalid =
        || Refusal::from(Code::BrokerRequestInvalid).with_cause(format!("params[{index}]"));
    let added = match (&param.v, param.t) {
        (None, _) | (_, SqlType::Null) => arguments.add(None::<String>),
        (Some(v), SqlType::Bool) => arguments.add(v == "true"),
        (Some(v), SqlType::Int8) => arguments.add(v.parse::<i64>().map_err(|_| invalid())?),
        (Some(v), SqlType::Float8) => arguments.add(v.parse::<f64>().map_err(|_| invalid())?),
        (Some(v), SqlType::Bytea) => {
            arguments.add(URL_SAFE_NO_PAD.decode(v).map_err(|_| invalid())?)
        }
        // `2026-01-02T03:04:05.000006Z` as `2026-01-02 03:04:05.000006`: the session's zone is UTC.
        (Some(v), SqlType::Timestamptz) => {
            arguments.add(v.replacen('T', " ", 1).trim_end_matches('Z').to_owned())
        }
        (Some(v), SqlType::Numeric | SqlType::Text | SqlType::Jsonb) => arguments.add(v.clone()),
    };
    added.map_err(|_| invalid())
}

/// The JSON of column `index` of `row`.
#[must_use]
pub fn value(row: &MySqlRow, index: usize) -> Value {
    let raw: Option<&[u8]> = match row.try_get_unchecked(index) {
        Ok(raw) => raw,
        Err(_) => return Value::Null,
    };
    let Some(raw) = raw else {
        return Value::Null;
    };
    let Some(column) = row.columns().get(index) else {
        return Value::Null;
    };
    let name = sqlx::Column::type_info(column).name();
    decode(name, raw).unwrap_or_else(|| unsupported(name))
}

fn le<const N: usize>(raw: &[u8]) -> Option<[u8; N]> {
    raw.try_into().ok()
}

fn decode(name: &str, raw: &[u8]) -> Option<Value> {
    Some(match name {
        "BOOLEAN" | "TINYINT" => int(i8::from_le_bytes(le(raw)?).into()),
        "TINYINT UNSIGNED" => int(u8::from_le_bytes(le(raw)?).into()),
        "SMALLINT" => int(i16::from_le_bytes(le(raw)?).into()),
        "SMALLINT UNSIGNED" | "YEAR" => int(u16::from_le_bytes(le(raw)?).into()),
        "INT" | "MEDIUMINT" => int(i32::from_le_bytes(le(raw)?).into()),
        "INT UNSIGNED" | "MEDIUMINT UNSIGNED" => int(u32::from_le_bytes(le(raw)?).into()),
        "BIGINT" => int(i64::from_le_bytes(le(raw)?).into()),
        "BIGINT UNSIGNED" => int(u64::from_le_bytes(le(raw)?).into()),
        "FLOAT" => float(f32::from_le_bytes(le(raw)?).into()),
        "DOUBLE" => float(f64::from_le_bytes(le(raw)?)),
        "DECIMAL" => text(raw),
        "BIT" => int(raw
            .iter()
            .fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
            .into()),
        "DATE" | "DATETIME" | "TIMESTAMP" => Value::String(datetime(name, raw)?),
        "TIME" => Value::String(time(raw)?),
        "JSON" => json(raw),
        "NULL" => Value::Null,
        "CHAR" | "VARCHAR" | "TINYTEXT" | "TEXT" | "MEDIUMTEXT" | "LONGTEXT" | "ENUM" | "SET" => {
            text(raw)
        }
        "BINARY" | "VARBINARY" | "TINYBLOB" | "BLOB" | "MEDIUMBLOB" | "LONGBLOB" | "GEOMETRY"
        | "VECTOR" => bytes(raw),
        _ => return None,
    })
}

/// The binary date form: a length byte, then year, month, day, and for a longer form hour,
/// minute, second and microseconds. A `TIMESTAMP` is an instant (the session's zone is UTC).
fn datetime(name: &str, raw: &[u8]) -> Option<String> {
    let (&len, rest) = raw.split_first()?;
    if len == 0 {
        return Some("0000-00-00".into());
    }
    let year = i64::from(u16::from_le_bytes(le(rest.get(..2)?)?));
    let (month, day) = (*rest.get(2)?, *rest.get(3)?);
    if month == 0 || day == 0 {
        return Some(format!("{year:04}-{month:02}-{day:02}"));
    }
    let days = days_from_civil(year, month.into(), day.into());
    if name == "DATE" {
        return Some(super::time::date(days));
    }
    let byte = |at: usize| rest.get(at).copied().map_or(0, i64::from);
    let micros = if len >= 11 {
        i64::from(u32::from_le_bytes(le(rest.get(7..11)?)?))
    } else {
        0
    };
    let seconds = (byte(4) * 60 + byte(5)) * 60 + byte(6);
    Some(timestamp(
        days * 86_400_000_000 + seconds * 1_000_000 + micros,
        name == "TIMESTAMP",
    ))
}

/// The binary time form: a length byte, a sign, days, hours, minutes, seconds, microseconds.
fn time(raw: &[u8]) -> Option<String> {
    let (&len, rest) = raw.split_first()?;
    if len == 0 {
        return Some(clock(0));
    }
    let negative = *rest.first()? == 1;
    let days = i64::from(u32::from_le_bytes(le(rest.get(1..5)?)?));
    let byte = |at: usize| rest.get(at).copied().map_or(0, i64::from);
    let micros = if len >= 12 {
        i64::from(u32::from_le_bytes(le(rest.get(8..12)?)?))
    } else {
        0
    };
    let seconds = ((days * 24 + byte(5)) * 60 + byte(6)) * 60 + byte(7);
    let sign = if negative { "-" } else { "" };
    Some(format!("{sign}{}", clock(seconds * 1_000_000 + micros)))
}
