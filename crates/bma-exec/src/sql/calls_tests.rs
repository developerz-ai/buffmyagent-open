//! The lists of functions known to only compute, held to their rule (`calls.rs`) by real servers.
//! CI asks Postgres 17, MySQL 8.4 and `MariaDB` 10.11. A name to be added is asked of every server the lists stand
//! for: Postgres 14 to 19, MySQL 8.0 and 8.4, `MariaDB` 10.11 and 11.4. The same tests run against
//! each, with its URL in the variable.
//!
//! Needs `BMA_TEST_PG_ADMIN_URL` and `BMA_TEST_MYSQL_ADMIN_URL`; skipped without them unless
//! `BMA_TEST_SQL_REQUIRED=1`.

use sqlx::mysql::{MySqlConnectOptions, MySqlDatabaseError};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions};

use super::{POSTGRES_WORDS, pure_functions};
use crate::message::Dialect::{self, Mysql, Postgres};
use crate::sql::classify::classify_for;
use crate::sql::read_only_tests::admin_url;
use bma_broker::Mode;

/// On the list though Postgres calls them volatile. No other name is, and none is here that the
/// rule lets in.
const EXCEPTIONS: &[(&str, &str)] = &[
    (
        "random",
        "takes no name and touches nothing: only its answer differs",
    ),
    (
        "gen_random_uuid",
        "as `random`, and the key of an ordinary INSERT",
    ),
    ("clock_timestamp", "as `now`, read again at each call"),
];

/// What the rule says of the functions of one name, as far as the catalog knows it. That a text is
/// SQL, or names a file or a setting, it does not know: [`NEVER`] holds those.
const LETS_IN: &str = r"
    SELECT count(*) > 0
       AND bool_and(p.provolatile IN ('i', 's'))
       AND bool_and(l.lanname IN ('internal', 'sql'))
       AND bool_and(p.prokind IN ('f', 'a', 'w'))
       AND bool_and(p.proname NOT LIKE 'pg\_%')
       AND NOT bool_or(EXISTS (
             SELECT 1 FROM unnest(p.proargtypes) AS a(type)
              WHERE format_type(a.type, NULL) LIKE 'reg%' OR a.type = 'refcursor'::regtype))
      FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid = p.prolang
     WHERE p.pronamespace = 'pg_catalog'::regnamespace AND p.proname = $1";

/// Of each kind the rule keeps out: SQL text, a table, a file, a large object, a setting, a
/// sequence, a lock, a wait, another session.
#[rustfmt::skip]
const NEVER: &[&str] = &[
    "query_to_xml", "query_to_xmlschema", "query_to_xml_and_xmlschema", "cursor_to_xml",
    "table_to_xml", "schema_to_xml", "database_to_xml", "ts_stat", "ts_rewrite",
    "statement_digest", "has_table_privilege", "to_regclass", "obj_description",
    "pg_read_file", "pg_ls_dir", "load_file", "lo_get", "lo_export", "lo_import",
    "current_setting", "set_config", "setseed", "nextval", "setval", "currval", "lastval",
    "last_insert_id", "pg_advisory_lock", "get_lock", "release_lock", "is_free_lock",
    "pg_sleep", "sleep", "benchmark", "source_pos_wait", "pg_terminate_backend",
    "pg_cancel_backend", "pg_relation_size", "dblink", "dblink_exec", "txid_current",
];

#[tokio::test]
async fn postgres_lets_each_name_in_but_the_exceptions() {
    let Some(url) = admin_url("BMA_TEST_PG_ADMIN_URL") else {
        return;
    };
    let mut db = url
        .parse::<PgConnectOptions>()
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut wrong = Vec::new();
    for name in pure_functions(Postgres) {
        // A word no function can have as its name, unless it is quoted.
        let word: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_get_keywords() WHERE word = $1 AND catcode IN ('C', 'R'))",
        )
        .bind(name)
        .fetch_one(&mut db)
        .await
        .unwrap();
        let lets_in: bool = sqlx::query_scalar(LETS_IN)
            .bind(name)
            .fetch_one(&mut db)
            .await
            .unwrap();
        let excepted = EXCEPTIONS.iter().any(|(each, _)| *each == name);
        let right = if POSTGRES_WORDS.contains(&name) {
            word && !lets_in && !excepted
        } else {
            lets_in != excepted
        };
        if !right {
            wrong.push((name, lets_in, excepted));
        }
    }
    assert!(wrong.is_empty(), "(name, let in, excepted): {wrong:?}");
}

#[tokio::test]
async fn mysql_has_each_name_built_in() {
    let Some(url) = admin_url("BMA_TEST_MYSQL_ADMIN_URL") else {
        return;
    };
    let mut db = url
        .parse::<MySqlConnectOptions>()
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut unknown = Vec::new();
    for name in pure_functions(Mysql).chain(["bma_no_such_function"]) {
        // Without its arguments a built-in function refuses the call, or does not parse. For a
        // name it does not know, the server looks for a stored function: 1305.
        let answer = sqlx::raw_sql(AssertSqlSafe(format!("SELECT {name}()")))
            .execute(&mut db)
            .await;
        if let Err(sqlx::Error::Database(error)) = answer
            && error.downcast_ref::<MySqlDatabaseError>().number() == 1305
        {
            unknown.push(name);
        }
    }
    assert_eq!(unknown, ["bma_no_such_function"]);
}

#[test]
fn no_name_is_there_twice_and_every_exception_is_on_the_list() {
    for dialect in [Postgres, Mysql] {
        let mut names: Vec<_> = pure_functions(dialect).collect();
        let listed = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), listed, "{dialect:?}");
        for never in NEVER {
            assert!(!names.contains(never), "{dialect:?}: {never}");
        }
    }
    for (name, reason) in EXCEPTIONS {
        assert!(pure_functions(Postgres).any(|each| each == *name), "{name}");
        assert!(!reason.is_empty(), "{name}");
    }
    for word in POSTGRES_WORDS {
        assert!(pure_functions(Postgres).any(|each| each == *word), "{word}");
    }
}

fn class(dialect: Dialect, sql: &str) -> String {
    classify_for(dialect, sql, Mode::Write).class
}

#[test]
fn what_people_read_with_is_read() {
    for (dialect, sql) in [
        (
            Postgres,
            "SELECT version(), current_database(), current_schema()",
        ),
        (
            Postgres,
            "SELECT e ->> 'id' FROM t, jsonb_array_elements(t.items) AS e",
        ),
        (
            Postgres,
            "SELECT key, value FROM t CROSS JOIN LATERAL jsonb_each_text(t.doc)",
        ),
        (
            Postgres,
            "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY ms) FROM t",
        ),
        (
            Postgres,
            "SELECT array_to_string(string_to_array(a, ','), ';') FROM t",
        ),
        (
            Postgres,
            "SELECT stddev_pop(ms), corr(a, b) FROM t GROUP BY date_bin('1 h', at, now())",
        ),
        (Mysql, "SELECT version(), database()"),
        (
            Mysql,
            "SELECT json_arrayagg(json_value(doc, '$.id')) FROM t",
        ),
        (
            Mysql,
            "SELECT substring_index(a, ',', 1), yearweek(at), std(ms) FROM t",
        ),
    ] {
        assert_eq!(class(dialect, sql), "read", "{sql}");
    }
    let insert = "INSERT INTO t (id, at) VALUES (gen_random_uuid(), clock_timestamp())";
    assert_eq!(class(Postgres, insert), "write");
}

#[test]
fn a_word_of_the_grammar_in_quotes_is_a_users_function() {
    assert_eq!(class(Postgres, "SELECT coalesce(a, b) FROM t"), "read");
    for sql in [
        "SELECT \"coalesce\"(a, b) FROM t",
        "SELECT pg_catalog.coalesce(a, b) FROM t",
        "SELECT \"greatest\"(a, b) FROM t",
    ] {
        assert_eq!(class(Postgres, sql), "unknown", "{sql}");
    }
    // A name of `pg_catalog` is the same in quotes.
    assert_eq!(class(Postgres, "SELECT \"lower\"(a) FROM t"), "read");
}
