//! The ECMAScript Number::toString rule (ECMA-262 6.1.6.1.20), which RFC 8785 section 3.2.2.3
//! adopts for numbers.
//!
//! Rust's `{:e}` formatting writes the shortest digits that read back as the same double, which
//! is the digit string ECMAScript asks for, except on an exact tie: when the double lies exactly
//! halfway between two shortest candidates, ECMAScript takes the even one and Rust may not
//! (`1424953923781206.25` is `…206.2` in ECMAScript). [`even_on_tie`] settles that case.

/// The ECMAScript text of a finite double, or `None` for NaN and the infinities. `-0` is `0`.
#[must_use]
pub fn format_number(value: f64) -> Option<String> {
    if !value.is_finite() {
        return None;
    }
    if value == 0.0 {
        return Some("0".to_owned());
    }
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e')?;
    let exponent: i64 = exponent.parse().ok()?;
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let (digits, n) = even_on_tie(value.abs(), digits, exponent + 1);
    let sign = if value < 0.0 { "-" } else { "" };
    Some(format!("{sign}{}", layout(&digits, n)))
}

/// More digits than any double's exact decimal expansion has (767 significant digits).
const EXACT_DIGITS: usize = 780;

/// The shortest digits `digits` of `value` (a value `digits × 10^(n−k)`), moved to the even
/// candidate when `value` lies exactly halfway between two k-digit decimals that both read back
/// as `value`. ECMA-262 Number::toString: "If there are two such possible values of s, choose
/// the one that is even."
fn even_on_tie(value: f64, digits: String, n: i64) -> (String, i64) {
    let k = digits.len();
    // An integer below 2^53 is written exactly, so it is never halfway. Otherwise a tie needs
    // the digit after the k-th to be exactly 5: one more digit, correctly rounded, says whether
    // the full expansion is worth writing out.
    if (value.fract() == 0.0 && value < 9_007_199_254_740_992.0) || !next_digit_is_five(value, k) {
        return (digits, n);
    }
    let exact = format!("{value:.EXACT_DIGITS$e}");
    let Some((mantissa, exponent)) = exact.split_once('e') else {
        return (digits, n);
    };
    let exact_digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let (Some(truncated), Some(rest)) = (exact_digits.get(..k), exact_digits.get(k..)) else {
        return (digits, n);
    };
    let halfway = rest.starts_with('5') && rest.bytes().skip(1).all(|byte| byte == b'0');
    if exponent.parse::<i64>().ok() != Some(n - 1) || !halfway {
        return (digits, n);
    }
    let Ok(lower) = truncated.parse::<u64>() else {
        return (digits, n);
    };
    let even = if lower % 2 == 0 { lower } else { lower + 1 };
    let shift = n - i64::try_from(k).unwrap_or(0);
    let reads_back = format!("{even}e{shift}").parse::<f64>().ok() == Some(value);
    let even_text = even.to_string();
    if !reads_back || even_text == digits {
        return (digits, n);
    }
    // A carry (…9 + 1) lengthens the integer; trailing zeros carry no digits of their own.
    let grown = i64::try_from(even_text.len()).unwrap_or(0) - i64::try_from(k).unwrap_or(0);
    (even_text.trim_end_matches('0').to_owned(), n + grown)
}

/// Whether the (k+1)-th significant digit of `value`, correctly rounded, is 5.
fn next_digit_is_five(value: f64, k: usize) -> bool {
    let rounded = format!("{value:.k$e}");
    rounded
        .split_once('e')
        .is_some_and(|(mantissa, _)| mantissa.ends_with('5'))
}

/// Lays out the digits `s` (k of them) of a value `s × 10^(n−k)` by the four cases of the rule.
fn layout(digits: &str, n: i64) -> String {
    let k = i64::try_from(digits.len()).unwrap_or(i64::MAX);
    if k <= n && n <= 21 {
        return format!("{digits}{}", zeros(n - k));
    }
    if 0 < n && n <= 21 {
        let (whole, fraction) = digits.split_at(usize::try_from(n).unwrap_or(0));
        return format!("{whole}.{fraction}");
    }
    if -6 < n && n <= 0 {
        return format!("0.{}{digits}", zeros(-n));
    }
    let shown = n - 1;
    let sign = if shown < 0 { '-' } else { '+' };
    let (first, rest) = digits.split_at(1);
    if rest.is_empty() {
        format!("{first}e{sign}{}", shown.abs())
    } else {
        format!("{first}.{rest}e{sign}{}", shown.abs())
    }
}

fn zeros(count: i64) -> String {
    "0".repeat(usize::try_from(count).unwrap_or(0))
}
