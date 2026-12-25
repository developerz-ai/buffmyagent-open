//! Function calls the classifier cannot see into (slice 10, step 5). `SELECT my_func()` parses
//! as a read, but the function can write or drop (`lo_unlink`, a user's function). On a read
//! connection layers 1 and 2 stop a write in this session; on a write connection nothing would,
//! so a statement that calls a function outside [`pure_functions`] is `unknown` there and passes
//! the "Destroying data" gate first ([`super::classify::classify_for`]).
//!
//! `dblink*` is another matter: it opens its own session, to this server or another, where this
//! call's read-only transaction does not reach. A call to it is `admin` on every connection.
//!
//! The lists hold built-ins that only compute: aggregates, window functions, text, numbers,
//! dates, JSON accessors and a few generators. They are one per dialect, because a name only the
//! other one has is a user's function here: Postgres knows no `hour()`. A name is matched
//! unqualified (or under Postgres' `pg_catalog`), unquoted names case-insensitively:
//! `public.count()` is a user's function and is not on the list. A false "calls" costs a gate
//! prompt; a missing one costs nothing it did not cost before. Widen a list when ordinary work
//! trips it.

use sqlparser::ast::{Expr, ObjectName, ObjectNamePart, TableFactor};

use crate::message::Dialect;

/// The built-in functions of `dialect` that read their arguments and nothing else. `nextval` is
/// not one: it advances a sequence, which a read-only transaction refuses.
fn pure_functions(dialect: Dialect) -> [&'static [&'static str]; 2] {
    match dialect {
        Dialect::Postgres => [BOTH, POSTGRES],
        Dialect::Mysql => [BOTH, MYSQL],
    }
}

/// Built in under this name in Postgres and in MySQL.
#[rustfmt::skip]
const BOTH: &[&str] = &[
    // aggregates and windows
    "count", "sum", "avg", "min", "max", "stddev", "variance", "row_number", "rank", "dense_rank",
    "percent_rank", "cume_dist", "ntile", "lag", "lead", "first_value", "last_value", "nth_value",
    // conditionals and casts
    "coalesce", "nullif", "greatest", "least", "cast", "convert",
    // text
    "lower", "upper", "length", "char_length", "character_length", "octet_length", "concat",
    "concat_ws", "substring", "substr", "trim", "ltrim", "rtrim", "replace", "left", "right",
    "lpad", "rpad", "position", "regexp_replace", "regexp_like", "reverse", "repeat", "format",
    "md5", "ascii",
    // numbers
    "abs", "round", "floor", "ceil", "ceiling", "mod", "power", "pow", "sqrt", "exp", "ln", "log",
    "sign",
    // dates and times
    "now", "current_timestamp", "current_date", "current_time", "localtime", "localtimestamp",
    "extract",
    // JSON
    "json_object",
];

#[rustfmt::skip]
const POSTGRES: &[&str] = &[
    // aggregates
    "array_agg", "string_agg", "json_agg", "jsonb_agg", "json_object_agg", "jsonb_object_agg",
    "bool_and", "bool_or", "every",
    // text
    "btrim", "strpos", "split_part", "regexp_match", "initcap", "to_char", "encode", "decode",
    // numbers
    "trunc", "random", "to_number",
    // dates and times
    "clock_timestamp", "statement_timestamp", "transaction_timestamp", "date_trunc", "date_part",
    "age", "to_date", "to_timestamp", "make_date", "make_timestamp", "make_interval",
    // JSON
    "json_build_object", "jsonb_build_object", "json_build_array", "jsonb_build_array",
    "to_json", "to_jsonb", "json_extract_path", "jsonb_extract_path", "json_extract_path_text",
    "jsonb_extract_path_text", "jsonb_array_length", "json_array_length", "jsonb_typeof",
    "json_typeof",
    // generators and ids
    "generate_series", "unnest", "array_length", "cardinality", "gen_random_uuid", "currval",
];

#[rustfmt::skip]
const MYSQL: &[&str] = &[
    // aggregates, conditionals
    "group_concat", "ifnull", "if", "isnull",
    // text
    "hex", "unhex", "locate", "instr", "char",
    // numbers
    "truncate", "rand",
    // dates and times
    "date_format", "str_to_date", "unix_timestamp", "from_unixtime", "datediff", "date_add",
    "date_sub", "timestampdiff", "timestampadd", "curdate", "curtime", "sysdate",
    "utc_timestamp", "utc_date", "year", "month", "day", "hour", "minute", "second",
    // JSON
    "json_extract", "json_unquote", "json_array", "json_contains", "json_length", "json_keys",
    // ids
    "uuid",
];

/// The call `expr` makes, when it is one and not on the list of `dialect`.
pub(super) fn impure_expr(dialect: Dialect, expr: &Expr) -> bool {
    matches!(expr, Expr::Function(function) if !is_pure(dialect, &function.name))
}

/// A table function in `FROM` that is not on the list.
pub(super) fn impure_table(dialect: Dialect, factor: &TableFactor) -> bool {
    match factor {
        TableFactor::Table {
            name,
            args: Some(_),
            ..
        }
        | TableFactor::Function { name, .. } => !is_pure(dialect, name),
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

fn is_pure(dialect: Dialect, name: &ObjectName) -> bool {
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
    let name = match words.as_deref() {
        Some([name]) => name,
        Some([schema, name]) if dialect == Dialect::Postgres && schema == "pg_catalog" => name,
        _ => return false,
    };
    pure_functions(dialect)
        .iter()
        .any(|list| list.contains(&name.as_str()))
}
