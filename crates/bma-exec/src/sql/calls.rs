//! Function calls the classifier cannot see into (slice 10, step 5). `SELECT my_func()` parses
//! as a read, but the function can write or drop (`lo_unlink`, a user's function). On a read
//! connection layers 1 and 2 stop a write in this session; on a write connection nothing would,
//! so a statement that calls a function outside [`pure_functions`] is `unknown` there and passes
//! the "Destroying data" gate first ([`super::classify::classify_for`]).
//!
//! `dblink*` is another matter: it opens its own session, to this server or another, where this
//! call's read-only transaction does not reach. A call to it is `admin` on every connection.
//!
//! A name is matched unqualified (or under Postgres' `pg_catalog`), unquoted names
//! case-insensitively: `public.count()` is a user's function. In MySQL and `MariaDB` it counts only
//! unquoted and directly before its `(`: a quoted name is a stored function's, and so is one with a
//! space behind it. There `COUNT (*)` asks a person, and `COUNT(*)` does not. A function left out
//! costs a gate prompt, and people who are asked at every query stop reading. So a list may grow,
//! by this rule only:
//!
//! - The name is built in on every server of its dialect that `calls_tests.rs` names, and comes
//!   from no extension. A name one of them lacks is a user's function there: Postgres knows no
//!   `hour()`.
//! - Postgres calls each overload immutable or stable. It takes no SQL text, no name of a table,
//!   sequence, file, server, large object or setting, takes no lock and waits for nothing.
//! - It says nothing of another session or of the server's files. What Postgres names `pg_*` stays
//!   out.
//!
//! `calls_tests.rs` asks real servers, and holds the few exceptions with their reasons.

use sqlparser::ast::{Expr, Ident, ObjectName, ObjectNamePart, TableFactor};

use super::apart::Apart;
use crate::message::Dialect;

/// The built-in functions of `dialect` that read their arguments and nothing else.
pub(super) fn pure_functions(dialect: Dialect) -> impl Iterator<Item = &'static str> {
    let own = match dialect {
        Dialect::Postgres => POSTGRES,
        Dialect::Mysql => MYSQL,
    };
    BOTH.iter().chain(own).copied()
}

/// Of [`BOTH`], the words of Postgres' grammar: no function of `pg_catalog` has the name. Unquoted
/// they are nobody's; quoted they are a user's function.
#[rustfmt::skip]
const POSTGRES_WORDS: &[&str] = &[
    "coalesce", "nullif", "greatest", "least", "cast", "trim", "current_timestamp",
    "current_date", "current_time", "localtime", "localtimestamp",
];

/// Built in under this name in Postgres and in MySQL.
#[rustfmt::skip]
const BOTH: &[&str] = &[
    // aggregates and windows
    "count", "sum", "avg", "min", "max", "bit_and", "bit_or", "bit_xor", "stddev", "stddev_pop",
    "stddev_samp", "variance", "var_pop", "var_samp", "row_number", "rank", "dense_rank",
    "percent_rank", "cume_dist", "ntile", "lag", "lead", "first_value", "last_value", "nth_value",
    // conditionals and casts
    "coalesce", "nullif", "greatest", "least", "cast", "convert",
    // text
    "lower", "upper", "length", "bit_length", "char_length", "character_length", "octet_length",
    "concat", "concat_ws", "substring", "substr", "trim", "ltrim", "rtrim", "replace", "left",
    "right", "lpad", "rpad", "position", "regexp_replace", "reverse", "repeat", "format", "md5",
    "ascii",
    // numbers
    "abs", "round", "floor", "ceil", "ceiling", "mod", "power", "pow", "sqrt", "exp", "ln", "log",
    "log10", "sign", "acos", "asin", "atan", "atan2", "cos", "cot", "sin", "tan", "degrees",
    "radians", "pi", "bit_count",
    // dates and times
    "now", "current_timestamp", "current_date", "current_time", "localtime", "localtimestamp",
    "extract",
    // JSON, and the server's version
    "json_object", "version",
];

#[rustfmt::skip]
const POSTGRES: &[&str] = &[
    // aggregates
    "array_agg", "string_agg", "json_agg", "jsonb_agg", "json_object_agg", "jsonb_object_agg",
    "range_agg", "bool_and", "bool_or", "every", "mode", "percentile_cont", "percentile_disc",
    "corr", "covar_pop", "covar_samp", "regr_avgx", "regr_avgy", "regr_count", "regr_intercept",
    "regr_r2", "regr_slope", "regr_sxx", "regr_sxy", "regr_syy",
    // text
    "btrim", "chr", "encode", "decode", "initcap", "normalize", "overlay", "quote_ident",
    "quote_literal", "quote_nullable", "regexp_match", "regexp_matches", "regexp_split_to_array",
    "regexp_split_to_table", "sha224", "sha256", "sha384", "sha512", "split_part", "starts_with",
    "string_to_table", "strpos", "to_char", "to_hex", "translate", "unistr",
    // numbers
    "cbrt", "cosh", "sinh", "tanh", "div", "factorial", "gcd", "lcm", "min_scale", "scale",
    "trim_scale", "trunc", "num_nulls", "num_nonnulls", "random", "to_number", "width_bucket",
    // dates and times
    "clock_timestamp", "statement_timestamp", "transaction_timestamp", "date_trunc", "date_part",
    "date_bin", "age", "isfinite", "justify_days", "justify_hours", "justify_interval", "to_date",
    "to_timestamp", "make_date", "make_time", "make_timestamp", "make_timestamptz",
    "make_interval",
    // JSON
    "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array",
    "jsonb_object", "to_json", "to_jsonb", "row_to_json", "array_to_json", "json_extract_path",
    "jsonb_extract_path", "json_extract_path_text", "jsonb_extract_path_text", "json_array_length",
    "jsonb_array_length", "json_typeof", "jsonb_typeof", "json_array_elements",
    "jsonb_array_elements", "json_array_elements_text", "jsonb_array_elements_text", "json_each",
    "jsonb_each", "json_each_text", "jsonb_each_text", "json_object_keys", "jsonb_object_keys",
    "json_strip_nulls", "jsonb_strip_nulls", "json_to_record", "jsonb_to_record",
    "json_to_recordset", "jsonb_to_recordset", "jsonb_insert", "jsonb_set", "jsonb_set_lax",
    "jsonb_pretty", "jsonb_path_exists", "jsonb_path_exists_tz", "jsonb_path_match",
    "jsonb_path_match_tz", "jsonb_path_query", "jsonb_path_query_tz", "jsonb_path_query_array",
    "jsonb_path_query_array_tz", "jsonb_path_query_first", "jsonb_path_query_first_tz",
    // arrays
    "unnest", "cardinality", "array_length", "array_ndims", "array_dims", "array_lower",
    "array_upper", "array_append", "array_prepend", "array_cat", "array_fill", "array_position",
    "array_positions", "array_remove", "array_replace", "array_to_string", "string_to_array",
    "trim_array", "generate_subscripts",
    // generators and ids, and where it runs
    "generate_series", "gen_random_uuid", "current_database", "current_schema",
];

#[rustfmt::skip]
const MYSQL: &[&str] = &[
    // aggregates, conditionals
    "group_concat", "json_arrayagg", "json_objectagg", "std", "ifnull", "if", "isnull",
    // text
    "hex", "unhex", "bin", "oct", "conv", "char", "ord", "locate", "instr", "elt", "field",
    "find_in_set", "lcase", "ucase", "mid", "space", "strcmp", "soundex", "quote",
    "substring_index", "regexp_instr", "regexp_substr", "to_base64", "from_base64", "sha", "sha1",
    "sha2", "crc32",
    // numbers
    "truncate", "rand", "log2",
    // dates and times
    "date_format", "time_format", "str_to_date", "unix_timestamp", "from_unixtime", "datediff",
    "timediff", "date_add", "date_sub", "adddate", "subdate", "addtime", "subtime",
    "timestampdiff", "timestampadd", "curdate", "curtime", "sysdate", "utc_timestamp", "utc_date",
    "utc_time", "convert_tz", "date", "time", "timestamp", "year", "quarter", "month", "week",
    "day", "hour", "minute", "second", "microsecond", "dayname", "monthname", "dayofmonth",
    "dayofweek", "dayofyear", "weekday", "weekofyear", "yearweek", "last_day", "makedate",
    "maketime", "from_days", "to_days", "to_seconds", "sec_to_time", "time_to_sec", "period_add",
    "period_diff",
    // JSON
    "json_extract", "json_unquote", "json_quote", "json_array", "json_contains",
    "json_contains_path", "json_overlaps", "json_length", "json_depth", "json_keys", "json_type",
    "json_valid", "json_value", "json_search", "json_set", "json_insert", "json_replace",
    "json_remove", "json_array_append", "json_array_insert", "json_merge_patch",
    "json_merge_preserve", "json_pretty",
    // ids and addresses, and where it runs
    "uuid", "inet_aton", "inet_ntoa", "inet6_aton", "inet6_ntoa", "is_ipv4", "is_ipv6", "database",
    "schema",
];

/// The call `expr` makes, when it is one and not on the list of `dialect`.
pub(super) fn impure_expr(dialect: Dialect, apart: &Apart, expr: &Expr) -> bool {
    // The parser reads these words by their own grammar, and its tree does not hold their place.
    let words: &[&str] = match expr {
        Expr::Function(function) => return !is_pure(dialect, apart, &function.name),
        Expr::Cast { .. } => &["cast"],
        Expr::Convert { .. } => &["convert"],
        Expr::Extract { .. } => &["extract"],
        Expr::Position { .. } => &["position"],
        Expr::Substring { .. } => &["substring", "substr"],
        Expr::Trim { .. } => &["trim"],
        Expr::Ceil { .. } => &["ceil"],
        Expr::Floor { .. } => &["floor"],
        _ => return false,
    };
    apart.any_of(words)
}

/// A table function in `FROM` that is not on the list.
pub(super) fn impure_table(dialect: Dialect, apart: &Apart, factor: &TableFactor) -> bool {
    match factor {
        TableFactor::Table {
            name,
            args: Some(_),
            ..
        }
        | TableFactor::Function { name, .. } => !is_pure(dialect, apart, name),
        TableFactor::TableFunction { .. } => true,
        _ => false,
    }
}

/// A call to `dblink*` (`dblink`, `dblink_exec`, `dblink_connect`...), as an expression or a
/// table in `FROM`.
pub(super) fn reaches_out(expr: Option<&Expr>, factor: Option<&TableFactor>) -> bool {
    let name = match (expr, factor) {
        (Some(Expr::Function(function)), _) => &function.name,
        (_, Some(TableFactor::Function { name, .. }))
        | (
            _,
            Some(TableFactor::Table {
                name,
                args: Some(_),
                ..
            }),
        ) => name,
        _ => return false,
    };
    name.0.last().is_some_and(|part| match part {
        ObjectNamePart::Identifier(ident) => ident.value.to_ascii_lowercase().starts_with("dblink"),
        ObjectNamePart::Function(_) => false,
    })
}

fn is_pure(dialect: Dialect, apart: &Apart, name: &ObjectName) -> bool {
    let postgres = dialect == Dialect::Postgres;
    let (bare, name) = match name.0.as_slice() {
        [ObjectNamePart::Identifier(name)]
            if !postgres && (name.quote_style.is_some() || apart.at(name.span.start)) =>
        {
            return false;
        }
        [ObjectNamePart::Identifier(name)] => (name.quote_style.is_none(), folded(name)),
        [
            ObjectNamePart::Identifier(schema),
            ObjectNamePart::Identifier(name),
        ] if postgres && folded(schema) == "pg_catalog" => (false, folded(name)),
        _ => return false,
    };
    if postgres && POSTGRES_WORDS.contains(&name.as_str()) {
        return bare;
    }
    pure_functions(dialect).any(|pure| pure == name)
}

/// A name as Postgres reads it: an unquoted one in lower case.
fn folded(name: &Ident) -> String {
    if name.quote_style.is_none() {
        name.value.to_ascii_lowercase()
    } else {
        name.value.clone()
    }
}

#[cfg(test)]
#[path = "calls_tests.rs"]
mod tests;
