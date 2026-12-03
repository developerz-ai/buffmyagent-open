//! Function calls the classifier cannot see into (slice 10, step 5). `SELECT my_func()` parses
//! as a read, but the function can write or drop (`lo_unlink`, a user's function). On a read
//! connection layers 1 and 2 stop a write in this session; on a write connection nothing would,
//! so a statement that calls a function outside [`PURE_FUNCTIONS`] is `unknown` there and passes
//! the "Destroying data" gate first ([`super::classify::classify_for`]).
//!
//! `dblink*` is another matter: it opens its own session, to this server or another, where this
//! call's read-only transaction does not reach. A call to it is `admin` on every connection.
//!
//! The list holds built-ins that only compute: aggregates, window functions, text, numbers,
//! dates, JSON accessors and a few generators. A name is matched unqualified (or under Postgres'
//! `pg_catalog`), unquoted names case-insensitively: `public.count()` is a user's function and is
//! not on the list. A false "calls" costs a gate prompt; a missing one costs nothing it did not
//! cost before. Widen the list when ordinary work trips it.

use sqlparser::ast::{Expr, ObjectName, ObjectNamePart, TableFactor};

/// Built-in functions that read their arguments and nothing else. `nextval` is not one: it
/// advances a sequence, which a read-only transaction refuses.
#[rustfmt::skip]
pub const PURE_FUNCTIONS: &[&str] = &[
    // aggregates and windows
    "count", "sum", "avg", "min", "max", "array_agg", "string_agg", "json_agg", "jsonb_agg",
    "json_object_agg", "jsonb_object_agg", "group_concat", "bool_and", "bool_or", "every",
    "stddev", "variance", "row_number", "rank", "dense_rank", "percent_rank", "cume_dist",
    "ntile", "lag", "lead", "first_value", "last_value", "nth_value",
    // conditionals and casts
    "coalesce", "nullif", "greatest", "least", "ifnull", "if", "isnull", "cast", "convert",
    // text
    "lower", "upper", "length", "char_length", "character_length", "octet_length", "concat",
    "concat_ws", "substring", "substr", "trim", "ltrim", "rtrim", "btrim", "replace", "left",
    "right", "lpad", "rpad", "position", "strpos", "split_part", "regexp_replace",
    "regexp_match", "regexp_like", "initcap", "reverse", "repeat", "format", "to_char",
    "md5", "encode", "decode", "hex", "unhex", "locate", "instr", "char", "ascii",
    // numbers
    "abs", "round", "floor", "ceil", "ceiling", "trunc", "truncate", "mod", "power", "pow",
    "sqrt", "exp", "ln", "log", "sign", "random", "rand", "to_number",
    // dates and times
    "now", "current_timestamp", "current_date", "current_time", "localtime", "localtimestamp",
    "clock_timestamp", "statement_timestamp", "transaction_timestamp", "date_trunc",
    "date_part", "extract", "age", "to_date", "to_timestamp", "make_date", "make_timestamp",
    "make_interval", "date_format", "str_to_date", "unix_timestamp", "from_unixtime",
    "datediff", "date_add", "date_sub", "timestampdiff", "timestampadd", "curdate", "curtime",
    "sysdate", "utc_timestamp", "utc_date", "year", "month", "day", "hour", "minute", "second",
    // JSON
    "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array",
    "to_json", "to_jsonb", "json_extract_path", "jsonb_extract_path",
    "json_extract_path_text", "jsonb_extract_path_text", "jsonb_array_length",
    "json_array_length", "jsonb_typeof", "json_typeof", "json_extract", "json_unquote",
    "json_object", "json_array", "json_contains", "json_length", "json_keys",
    // generators and ids
    "generate_series", "unnest", "array_length", "cardinality", "gen_random_uuid", "uuid",
    "currval",
];

/// The call `expr` makes, when it is one and not on the list.
pub(super) fn impure_expr(expr: &Expr) -> bool {
    matches!(expr, Expr::Function(function) if !is_pure(&function.name))
}

/// A table function in `FROM` that is not on the list.
pub(super) fn impure_table(factor: &TableFactor) -> bool {
    match factor {
        TableFactor::Table {
            name,
            args: Some(_),
            ..
        }
        | TableFactor::Function { name, .. } => !is_pure(name),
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

fn is_pure(name: &ObjectName) -> bool {
    let words: Option<Vec<String>> = name
        .0
        .iter()
        .map(|part| match part {
            ObjectNamePart::Identifier(ident) if ident.quote_style.is_none() => {
                Some(ident.value.to_ascii_lowercase())
            }
            ObjectNamePart::Identifier(ident) => Some(ident.value.clone()),
            ObjectNamePart::Function(_) => None,
        })
        .collect();
    match words.as_deref() {
        Some([name]) => PURE_FUNCTIONS.contains(&name.as_str()),
        Some([schema, name]) if schema == "pg_catalog" => PURE_FUNCTIONS.contains(&name.as_str()),
        _ => false,
    }
}
