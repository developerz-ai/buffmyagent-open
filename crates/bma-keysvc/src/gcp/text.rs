//! Small text forms the Google APIs use: percent-encoding of a path segment or query value, and
//! RFC 3339 timestamps.

use crate::error::KeyError;

/// Percent-encodes everything but RFC 3986 unreserved characters, so `/` becomes `%2F`.
#[must_use]
pub fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// An RFC 3339 timestamp (`2026-11-23T10:11:12.345Z`, `...+01:00`) in unix seconds. Fractions
/// are dropped. Anything else, or a time before 1970, is [`KeyError::Invalid`].
pub fn unix_seconds(text: &str) -> Result<u64, KeyError> {
    let bytes = text.as_bytes();
    let digits = |from: usize, len: usize| -> Result<i64, KeyError> {
        let part = text.get(from..from + len).ok_or(KeyError::Invalid)?;
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(KeyError::Invalid);
        }
        part.parse().map_err(|_| KeyError::Invalid)
    };
    let shape = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')];
    let t = bytes.get(10).copied().ok_or(KeyError::Invalid)?;
    if !shape.iter().all(|(at, c)| bytes.get(*at) == Some(c)) || !matches!(t, b'T' | b't') {
        return Err(KeyError::Invalid);
    }
    let (year, month, day) = (digits(0, 4)?, digits(5, 2)?, digits(8, 2)?);
    let (hour, minute, second) = (digits(11, 2)?, digits(14, 2)?, digits(17, 2)?);
    let ranges = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 61;
    if !ranges {
        return Err(KeyError::Invalid);
    }
    let mut rest = text.get(19..).ok_or(KeyError::Invalid)?;
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .find(|c: char| !c.is_ascii_digit())
            .ok_or(KeyError::Invalid)?;
        if end == 0 {
            return Err(KeyError::Invalid);
        }
        rest = &fraction[end..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ => {
            let sign = match rest.as_bytes().first() {
                Some(b'+') => 1,
                Some(b'-') => -1,
                _ => return Err(KeyError::Invalid),
            };
            if rest.len() != 6 || rest.as_bytes()[3] != b':' {
                return Err(KeyError::Invalid);
            }
            let at = text.len() - 6;
            sign * (digits(at + 1, 2)? * 3600 + digits(at + 4, 2)? * 60)
        }
    };
    let days = days_from_civil(year, month, day);
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second - offset;
    u64::try_from(seconds).map_err(|_| KeyError::Invalid)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let shifted_month = (month + 9) % 12;
    let day_of_year = (153 * shifted_month + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_parse() {
        let table = [
            ("1970-01-01T00:00:00Z", Ok(0)),
            ("2026-11-23T10:11:12.345Z", Ok(1_795_428_672)),
            ("2026-11-23T11:11:12+01:00", Ok(1_795_428_672)),
            ("2026-11-23T09:11:12.5-01:00", Ok(1_795_428_672)),
            ("2000-02-29T00:00:00Z", Ok(951_782_400)),
            ("1969-12-31T23:59:59Z", Err(KeyError::Invalid)),
            ("2026-13-01T00:00:00Z", Err(KeyError::Invalid)),
            ("2026-11-23 10:11:12Z", Err(KeyError::Invalid)),
            ("2026-11-23T10:11:12", Err(KeyError::Invalid)),
            ("2026-11-23T10:11:12.Z", Err(KeyError::Invalid)),
            ("2026-11-23T10:11:12+0100", Err(KeyError::Invalid)),
            ("2026-1-23T10:11:12Z", Err(KeyError::Invalid)),
            ("", Err(KeyError::Invalid)),
        ];
        for (text, want) in table {
            assert_eq!(unix_seconds(text), want, "{text}");
        }
    }

    #[test]
    fn encoding_keeps_only_unreserved() {
        assert_eq!(encode("a/b c~d.e_f-g"), "a%2Fb%20c~d.e_f-g");
        assert_eq!(encode("é"), "%C3%A9");
    }
}
