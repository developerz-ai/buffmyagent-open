//! Postgres values on the binary protocol: each canonical parameter encoded under its own type
//! oid, and each result value read from its binary form into the JSON of step 8. No `chrono`,
//! `bigdecimal` or `uuid` crate: the forms are small and fixed.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::Refusal;
use bma_canon::{SqlParam, SqlType};
use bma_types::Code;
use serde_json::Value;
use sqlx::encode::{Encode, IsNull};
use sqlx::error::BoxDynError;
use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgArgumentBuffer, PgRow, PgTypeInfo, PgTypeKind};
use sqlx::{Postgres, Row, Type, TypeInfo};

use super::params::{pg_numeric, pg_numeric_text};
use super::rows::{bytes, float, int, json, text, unsupported};
use super::time::{PG_EPOCH_DAYS, clock, date, parse_canonical, timestamp};

const MICROS_PER_DAY: i64 = 86_400_000_000;

/// One bound parameter: its type and its binary value.
#[derive(Clone, Debug)]
pub struct PgParam {
    /// The declared type. Oid 0 lets the server infer it (a typed null would fail to compare
    /// with a column of another type).
    pub info: PgTypeInfo,
    bytes: Option<Vec<u8>>,
}

impl Type<Postgres> for PgParam {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(25))
    }

    fn compatible(_: &PgTypeInfo) -> bool {
        true
    }
}

impl Encode<'_, Postgres> for PgParam {
    fn encode_by_ref(&self, buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        match &self.bytes {
            Some(bytes) => {
                buf.extend_from_slice(bytes);
                Ok(IsNull::No)
            }
            None => Ok(IsNull::Yes),
        }
    }

    fn produces(&self) -> Option<PgTypeInfo> {
        Some(self.info.clone())
    }
}

/// `param` in its binary form.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` naming the parameter when a checked spelling does not convert.
pub fn param(index: usize, param: &SqlParam) -> Result<PgParam, Refusal> {
    let invalid =
        || Refusal::from(Code::BrokerRequestInvalid).with_cause(format!("params[{index}]"));
    let oid = match param.t {
        SqlType::Null => 0,
        SqlType::Bool => 16,
        SqlType::Bytea => 17,
        SqlType::Int8 => 20,
        SqlType::Text => 25,
        SqlType::Float8 => 701,
        SqlType::Timestamptz => 1184,
        SqlType::Numeric => 1700,
        SqlType::Jsonb => 3802,
    };
    let bytes = match (&param.v, param.t) {
        (None, _) | (_, SqlType::Null) => None,
        (Some(v), SqlType::Bool) => Some(vec![u8::from(v == "true")]),
        (Some(v), SqlType::Int8) => Some(
            v.parse::<i64>()
                .map_err(|_| invalid())?
                .to_be_bytes()
                .to_vec(),
        ),
        (Some(v), SqlType::Float8) => Some(
            v.parse::<f64>()
                .map_err(|_| invalid())?
                .to_be_bytes()
                .to_vec(),
        ),
        (Some(v), SqlType::Numeric) => Some(pg_numeric(v).ok_or_else(invalid)?),
        (Some(v), SqlType::Text) => Some(v.as_bytes().to_vec()),
        (Some(v), SqlType::Bytea) => Some(URL_SAFE_NO_PAD.decode(v).map_err(|_| invalid())?),
        (Some(v), SqlType::Timestamptz) => {
            let micros = parse_canonical(v).ok_or_else(invalid)? - PG_EPOCH_DAYS * MICROS_PER_DAY;
            Some(micros.to_be_bytes().to_vec())
        }
        (Some(v), SqlType::Jsonb) => Some([&[1u8][..], v.as_bytes()].concat()),
    };
    Ok(PgParam {
        info: PgTypeInfo::with_oid(Oid(oid)),
        bytes,
    })
}

/// The JSON of column `index` of `row`.
#[must_use]
pub fn value(row: &PgRow, index: usize) -> Value {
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
    let info = sqlx::Column::type_info(column);
    if matches!(info.kind(), PgTypeKind::Enum(_)) {
        return text(raw);
    }
    decode(info.name(), raw).unwrap_or_else(|| unsupported(info.name()))
}

fn be<const N: usize>(raw: &[u8]) -> Option<[u8; N]> {
    raw.try_into().ok()
}

fn decode(name: &str, raw: &[u8]) -> Option<Value> {
    Some(match name {
        "BOOL" => Value::Bool(raw.first()? != &0),
        "INT2" => int(i16::from_be_bytes(be(raw)?).into()),
        "INT4" => int(i32::from_be_bytes(be(raw)?).into()),
        "INT8" => int(i64::from_be_bytes(be(raw)?).into()),
        "OID" => int(u32::from_be_bytes(be(raw)?).into()),
        "FLOAT4" => float(f32::from_be_bytes(be(raw)?).into()),
        "FLOAT8" => float(f64::from_be_bytes(be(raw)?)),
        "NUMERIC" => Value::String(pg_numeric_text(raw)?),
        "TEXT" | "VARCHAR" | "BPCHAR" | "NAME" | "CHAR" | "CITEXT" | "UNKNOWN" | "XML" => text(raw),
        "BYTEA" => bytes(raw),
        "JSON" => json(raw),
        "JSONB" => json(raw.get(1..)?),
        "UUID" => Value::String(uuid(raw)?),
        "TIMESTAMPTZ" | "TIMESTAMP" => {
            let micros = i64::from_be_bytes(be(raw)?);
            match micros {
                i64::MAX => Value::String("infinity".into()),
                i64::MIN => Value::String("-infinity".into()),
                _ => {
                    let unix = micros.checked_add(PG_EPOCH_DAYS * MICROS_PER_DAY)?;
                    Value::String(timestamp(unix, name == "TIMESTAMPTZ"))
                }
            }
        }
        "DATE" => match i32::from_be_bytes(be(raw)?) {
            i32::MAX => Value::String("infinity".into()),
            i32::MIN => Value::String("-infinity".into()),
            days => Value::String(date(i64::from(days) + PG_EPOCH_DAYS)),
        },
        "TIME" => Value::String(clock(i64::from_be_bytes(be(raw)?))),
        "VOID" => Value::Null,
        _ => return None,
    })
}

fn uuid(raw: &[u8]) -> Option<String> {
    let raw: [u8; 16] = be(raw)?;
    let hex = hex::encode(raw);
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}
