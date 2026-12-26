//! `body_sha256` of a SQL request: JCS of `{"sql", "params": [{"t", "v"}]}`, and `"removes"` on a call
//! that names what may go with it. Every value is a string or null in its one spelling per type, so
//! no implementation ever formats a number.

use std::collections::BTreeSet;

use crate::fault::{Fault, refuse};
use crate::jcs::{Json, canonicalize, canonicalize_to_bytes};
use crate::json_text::read_raw;
use crate::mcp_args::assert_mcp_numbers;
use crate::parts::Sha256Hex;
use crate::raw::{first_lone_surrogate, lossy};

/// The type of a bound parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlType {
    /// `null`: the value is always null.
    Null,
    /// `bool`: `true` or `false`.
    Bool,
    /// `int8`: a decimal integer within 64 bits, no `-0`.
    Int8,
    /// `float8`: a decimal with an optional lowercase `e` exponent, finite as a double, no `-0`.
    Float8,
    /// `numeric`: a decimal with no exponent.
    Numeric,
    /// `text`: any string.
    Text,
    /// `bytea`: base64url with no padding.
    Bytea,
    /// `timestamptz`: RFC 3339 in UTC with microseconds, a real date and time, no leap second.
    Timestamptz,
    /// `jsonb`: JSON text already in its canonical form.
    Jsonb,
}

const TYPES: [(SqlType, &str); 9] = [
    (SqlType::Null, "null"),
    (SqlType::Bool, "bool"),
    (SqlType::Int8, "int8"),
    (SqlType::Float8, "float8"),
    (SqlType::Numeric, "numeric"),
    (SqlType::Text, "text"),
    (SqlType::Bytea, "bytea"),
    (SqlType::Timestamptz, "timestamptz"),
    (SqlType::Jsonb, "jsonb"),
];

impl SqlType {
    /// The name on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        TYPES
            .iter()
            .find(|(kind, _)| *kind == self)
            .map_or("null", |(_, name)| name)
    }

    /// The type a wire name names. `index` is the parameter's place, for the refusal.
    ///
    /// # Errors
    ///
    /// A name that is not one of the nine types.
    pub fn parse(name: &str, index: usize) -> Result<Self, Fault> {
        TYPES
            .iter()
            .find(|(_, known)| *known == name)
            .map(|(kind, _)| *kind)
            .ok_or_else(|| Fault::new(format!("params[{index}]"), "unknown parameter type"))
    }
}

/// A bound parameter. The value is a string or null, so nobody formats a number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqlParam {
    /// The type.
    pub t: SqlType,
    /// The value in the type's one spelling, or `None` for SQL null.
    pub v: Option<String>,
}

/// `-?(0|[1-9]\d*)`, the integer part every numeric spelling starts with; the rest of the text.
fn integer_part(text: &str) -> Option<&str> {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let digits = unsigned.bytes().take_while(u8::is_ascii_digit).count();
    let (whole, rest) = unsigned.split_at(digits);
    let canonical = whole == "0" || (!whole.is_empty() && !whole.starts_with('0'));
    canonical.then_some(rest)
}

/// `(\.\d+)?` taken from the front of `rest`; the remainder.
fn fraction_part(rest: &str) -> Option<&str> {
    let Some(after_dot) = rest.strip_prefix('.') else {
        return Some(rest);
    };
    let digits = after_dot.bytes().take_while(u8::is_ascii_digit).count();
    (digits > 0).then(|| &after_dot[digits..])
}

fn is_int8(value: &str) -> bool {
    integer_part(value) == Some("") && value != "-0" && value.parse::<i64>().is_ok()
}

fn is_numeric(value: &str) -> bool {
    integer_part(value).and_then(fraction_part) == Some("")
}

fn is_float8(value: &str) -> bool {
    let Some(rest) = integer_part(value).and_then(fraction_part) else {
        return false;
    };
    let shape = match rest.strip_prefix('e') {
        None => rest.is_empty(),
        Some(exponent) => {
            let digits = exponent.strip_prefix(['+', '-']).unwrap_or(exponent);
            !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
        }
    };
    let negative_zero = |number: f64| number == 0.0 && number.is_sign_negative();
    shape
        && value
            .parse::<f64>()
            .is_ok_and(|number| number.is_finite() && !negative_zero(number))
}

fn is_bytea(value: &str) -> bool {
    let alphabet = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-';
    value.bytes().all(alphabet) && value.len() % 4 != 1
}

/// `\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z`, a day its month has and a time of day.
fn is_timestamptz(value: &str) -> bool {
    const SHAPE: &[u8] = b"0000-00-00T00:00:00.000000Z";
    let shape = value.len() == SHAPE.len()
        && value.bytes().zip(SHAPE).all(|(byte, &shape)| match shape {
            b'0' => byte.is_ascii_digit(),
            other => byte == other,
        });
    let part = |from: usize, to: usize| value.get(from..to).and_then(|part| part.parse().ok());
    let (Some(year), Some(month), Some(day)) = (part(0, 4), part(5, 7), part(8, 10)) else {
        return false;
    };
    let (Some(hour), Some(minute), Some(second)) = (part(11, 13), part(14, 16), part(17, 19))
    else {
        return false;
    };
    shape
        && (1..=days_in_month(year, month)).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59
}

/// The days `month` has, 0 for a number that is no month.
fn days_in_month(year: u16, month: u16) -> u16 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        2 => 28 + u16::from(leap),
        4 | 6 | 9 | 11 => 30,
        1..=12 => 31,
        _ => 0,
    }
}

/// The reference's order: syntax and duplicate keys, the number range, lone surrogates, then
/// the comparison with the canonical text.
fn is_canonical_json_text(value: &str, field: &str) -> Result<bool, Fault> {
    let raw = read_raw(value, field)?;
    let parsed = lossy(&raw);
    assert_mcp_numbers(&parsed, field)?;
    if let Some(fault) = first_lone_surrogate(&raw, field) {
        return Err(fault);
    }
    Ok(canonicalize(&parsed, field)? == value)
}

/// One spelling per type, checked and never repaired.
fn spelling_holds(kind: SqlType, value: &str, field: &str) -> Result<bool, Fault> {
    Ok(match kind {
        SqlType::Null => false,
        SqlType::Bool => value == "true" || value == "false",
        SqlType::Int8 => is_int8(value),
        SqlType::Float8 => is_float8(value),
        SqlType::Numeric => is_numeric(value),
        SqlType::Text => true,
        SqlType::Bytea => is_bytea(value),
        SqlType::Timestamptz => is_timestamptz(value),
        SqlType::Jsonb => return is_canonical_json_text(value, field),
    })
}

fn checked_param(param: &SqlParam, index: usize) -> Result<Json, Fault> {
    let field = format!("params[{index}]");
    if param.t == SqlType::Null && param.v.is_some() {
        return refuse(field, "type null carries null");
    }
    if let Some(value) = &param.v
        && !spelling_holds(param.t, value, &field)?
    {
        return refuse(
            field,
            format!("not the canonical spelling of {}", param.t.as_str()),
        );
    }
    let value = param.v.clone().map_or(Json::Null, Json::String);
    Ok(Json::Object(vec![
        ("t".to_owned(), Json::String(param.t.as_str().to_owned())),
        ("v".to_owned(), value),
    ]))
}

/// What a person agreed may go with a statement besides what its text says. One of the two at
/// least.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SqlRemoves {
    /// These tables, each once with each way it may go, sorted by code points.
    pub tables: BTreeSet<RemovedTable>,
    /// What goes and nobody can see.
    pub unseen: bool,
}

/// A table of [`SqlRemoves`]: its schema, its name, then how it may go.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RemovedTable {
    /// The schema.
    pub schema: String,
    /// The table.
    pub table: String,
    /// `deleted`, `emptied`, `dropped` or `columns_dropped`.
    pub how: String,
}

impl SqlRemoves {
    /// `{"tables": [{"how", "schema", "table"}], "unseen": "all"}`, without the one there is not.
    fn json(&self) -> Json {
        let text = |name: &str, value: &str| (name.to_owned(), Json::String(value.to_owned()));
        let mut members = Vec::new();
        if !self.tables.is_empty() {
            let table = |one: &RemovedTable| {
                Json::Object(vec![
                    text("schema", &one.schema),
                    text("table", &one.table),
                    text("how", &one.how),
                ])
            };
            let tables = self.tables.iter().map(table).collect();
            members.push(("tables".to_owned(), Json::Array(tables)));
        }
        if self.unseen {
            members.push(text("unseen", "all"));
        }
        Json::Object(members)
    }
}

/// `body_sha256` of a SQL request: the exact statement, its bound parameters, and what may go
/// with it. A call that names nothing has the hash it had before there was a third member.
///
/// # Errors
///
/// An empty statement, or the first parameter whose value is not its type's one spelling.
pub fn sql_body_sha256(
    sql: &str,
    params: &[SqlParam],
    removes: Option<&SqlRemoves>,
) -> Result<Sha256Hex, Fault> {
    if sql.is_empty() {
        return refuse("sql", "the statement is a non-empty string");
    }
    let params = params
        .iter()
        .enumerate()
        .map(|(index, param)| checked_param(param, index))
        .collect::<Result<Vec<_>, _>>()?;
    let mut body = vec![
        ("sql".to_owned(), Json::String(sql.to_owned())),
        ("params".to_owned(), Json::Array(params)),
    ];
    if let Some(removes) = removes {
        body.push(("removes".to_owned(), removes.json()));
    }
    Ok(Sha256Hex::of(&canonicalize_to_bytes(
        &Json::Object(body),
        "sql",
    )?))
}
