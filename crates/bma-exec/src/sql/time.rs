//! Calendar arithmetic for the wire forms of dates and times: days from the civil date and back
//! (proleptic Gregorian, H. Hinnant's algorithm), with no time-zone database. Every instant here
//! is UTC.

/// Days from 1970-01-01 to 2000-01-01, the Postgres epoch.
pub const PG_EPOCH_DAYS: i64 = 10_957;
const MICROS_PER_DAY: i64 = 86_400_000_000;

/// Days since 1970-01-01 of a civil date.
#[must_use]
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let month = i64::from(month);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The civil date of a day count since 1970-01-01.
#[must_use]
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    // `day` is 1 to 31 and `month` 1 to 12 by construction.
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

/// `YYYY-MM-DD`.
#[must_use]
pub fn date(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// `HH:MM:SS.ffffff` of microseconds into a day (hours may pass 24 for an interval-like time).
#[must_use]
pub fn clock(micros: i64) -> String {
    let (seconds, fraction) = (micros.div_euclid(1_000_000), micros.rem_euclid(1_000_000));
    let (hours, minutes, seconds) = (seconds / 3600, (seconds / 60) % 60, seconds % 60);
    format!("{hours:02}:{minutes:02}:{seconds:02}.{fraction:06}")
}

/// ISO 8601 of microseconds since 1970-01-01, with `Z` when the value is an instant in UTC.
#[must_use]
pub fn timestamp(micros: i64, utc: bool) -> String {
    let days = micros.div_euclid(MICROS_PER_DAY);
    let zone = if utc { "Z" } else { "" };
    format!(
        "{}T{}{zone}",
        date(days),
        clock(micros.rem_euclid(MICROS_PER_DAY))
    )
}

/// Microseconds since 1970-01-01 of the canonical `timestamptz` spelling
/// (`YYYY-MM-DDTHH:MM:SS.ffffffZ`, already checked by `bma-canon`).
#[must_use]
pub fn parse_canonical(text: &str) -> Option<i64> {
    let field = |from: usize, to: usize| text.get(from..to)?.parse::<i64>().ok();
    let (year, month, day) = (field(0, 4)?, field(5, 7)?, field(8, 10)?);
    let (hour, minute, second) = (field(11, 13)?, field(14, 16)?, field(17, 19)?);
    let micros = field(20, 26)?;
    let valid = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !valid {
        return None;
    }
    let days = days_from_civil(year, u32::try_from(month).ok()?, u32::try_from(day).ok()?);
    let (_, m, d) = civil_from_days(days);
    if i64::from(m) != month || i64::from(d) != day {
        return None;
    }
    Some(days * MICROS_PER_DAY + ((hour * 60 + minute) * 60 + second) * 1_000_000 + micros)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        assert_eq!(days_from_civil(2000, 1, 1), PG_EPOCH_DAYS);
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(-1), "1969-12-31");
        let micros = parse_canonical("2024-02-29T23:59:59.123456Z").unwrap();
        assert_eq!(timestamp(micros, true), "2024-02-29T23:59:59.123456Z");
        assert_eq!(parse_canonical("2023-02-29T00:00:00.000000Z"), None);
        assert_eq!(clock(3_600_000_001), "01:00:00.000001");
    }
}
