//! Bound parameters on the wire: `{ "t": "<type>", "v": "<text>" | null }`, the canonical
//! request's own form (slice 02). Every value is a string in its type's one spelling, so the hash
//! the approval binds and the value the database receives come from the same text, and nobody
//! formats a number. `bma-canon` checks each spelling while it builds the request.

use bma_broker::Refusal;
use bma_canon::{SqlParam, SqlType};
use bma_types::Code;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The most parameters one statement binds (both protocols count them in 16 bits).
pub const MAX_PARAMS: usize = 65_535;

/// One bound parameter.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Param {
    /// `null`, `bool`, `int8`, `float8`, `numeric`, `text`, `bytea` (base64url),
    /// `timestamptz` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) or `jsonb` (canonical JSON text).
    pub t: String,
    /// The value in the type's one spelling, or null for SQL null.
    pub v: Option<String>,
}

/// The parameters as the canonical request reads them.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` past [`MAX_PARAMS`]; `X_CANONICAL_INVALID` naming the parameter
/// for a type that is not one of the nine.
pub fn canonical(params: &[Param]) -> Result<Vec<SqlParam>, Refusal> {
    if params.len() > MAX_PARAMS {
        return Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("params"));
    }
    params
        .iter()
        .enumerate()
        .map(|(index, param)| {
            let t = SqlType::parse(&param.t, index)
                .map_err(|fault| Refusal::from(Code::CanonicalInvalid).with_cause(fault.field()))?;
            Ok(SqlParam {
                t,
                v: param.v.clone(),
            })
        })
        .collect()
}

/// `numeric` text (`-?\d+(\.\d+)?`) as Postgres's binary `numeric`: digit count, weight, sign,
/// display scale, then base-10000 digits.
#[must_use]
pub fn pg_numeric(text: &str) -> Option<Vec<u8>> {
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let scale = u16::try_from(fraction.len())
        .ok()
        .filter(|s| *s <= 0x3FFF)?;
    let whole = whole.trim_start_matches('0');
    let lead = (4 - whole.len() % 4) % 4;
    let trail = (4 - fraction.len() % 4) % 4;
    let digits: String = "0".repeat(lead) + whole + fraction + &"0".repeat(trail);
    let mut groups: Vec<i16> = digits
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).ok()?.parse::<i16>().ok())
        .collect::<Option<_>>()?;
    let mut weight = i32::try_from((lead + whole.len()) / 4).ok()? - 1;
    while groups.first() == Some(&0) {
        groups.remove(0);
        weight -= 1;
    }
    while groups.last() == Some(&0) {
        groups.pop();
    }
    if groups.is_empty() {
        weight = 0;
    }
    let sign: u16 = if negative && !groups.is_empty() {
        0x4000
    } else {
        0
    };
    let mut out = Vec::with_capacity(8 + groups.len() * 2);
    out.extend_from_slice(&i16::try_from(groups.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&i16::try_from(weight).ok()?.to_be_bytes());
    out.extend_from_slice(&sign.to_be_bytes());
    out.extend_from_slice(&scale.to_be_bytes());
    for group in groups {
        out.extend_from_slice(&group.to_be_bytes());
    }
    Some(out)
}

/// Postgres's binary `numeric` as text, or `NaN`, `Infinity`, `-Infinity`.
#[must_use]
pub fn pg_numeric_text(bytes: &[u8]) -> Option<String> {
    let word = |at: usize| Some(u16::from_be_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]));
    let (count, weight) = (usize::from(word(0)?), i32::from(word(2)? as i16));
    let (sign, scale) = (word(4)?, usize::from(word(6)?));
    match sign {
        0xC000 => return Some("NaN".into()),
        0xD000 => return Some("Infinity".into()),
        0xF000 => return Some("-Infinity".into()),
        _ => {}
    }
    let groups = (0..count)
        .map(|index| word(8 + index * 2))
        .collect::<Option<Vec<u16>>>()?;
    let digit = |index: i32| {
        usize::try_from(index)
            .ok()
            .and_then(|index| groups.get(index).copied())
            .unwrap_or(0)
    };
    let mut text = String::new();
    if sign == 0x4000 {
        text.push('-');
    }
    if weight < 0 {
        text.push('0');
    } else {
        for index in 0..=weight {
            if index == 0 {
                text.push_str(&digit(index).to_string());
            } else {
                text.push_str(&format!("{:04}", digit(index)));
            }
        }
    }
    if scale > 0 {
        let mut fraction = String::new();
        let mut index = weight + 1;
        while fraction.len() < scale {
            fraction.push_str(&format!("{:04}", digit(index)));
            index += 1;
        }
        fraction.truncate(scale);
        text.push('.');
        text.push_str(&fraction);
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_round_trips() {
        for text in [
            "0",
            "1",
            "-1",
            "12345.678",
            "0.0001",
            "100000000",
            "-0.50",
            "9999.9999",
        ] {
            let bytes = pg_numeric(text).unwrap();
            let back = pg_numeric_text(&bytes).unwrap();
            assert_eq!(back, text, "{text}");
        }
    }
}
