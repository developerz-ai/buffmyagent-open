//! Part of `classify_cases.rs`: `EXPLAIN` options, definitions replaced in place, MariaDB's
//! executable comments, and function calls the parser cannot see into (slice 10, step 5): `Classified.calls_functions` is set for a call off
//! `bma_exec::sql::PURE_FUNCTIONS`, and the class itself stays.

use bma_exec::message::Dialect::{Mysql, Postgres};
use bma_exec::sql::classify;

#[test]
fn a_call_outside_the_pure_list_is_seen() {
    for (dialect, sql, class) in [
        (Postgres, "SELECT my_func()", "read"),
        (Postgres, "SELECT dblink_exec('x', 'DROP TABLE t')", "read"),
        (Postgres, "SELECT lo_unlink(1)", "read"),
        (Postgres, "SELECT * FROM my_func()", "read"),
        (Postgres, "SELECT public.count(*) FROM t", "read"),
        (Postgres, "SELECT \"COUNT\"(*) FROM t", "read"),
        (Postgres, "SELECT (SELECT f()) AS x", "read"),
        (Postgres, "SELECT * FROM t WHERE id = f()", "read"),
        (Postgres, "WITH x AS (SELECT f()) SELECT * FROM x", "read"),
        (Postgres, "INSERT INTO t VALUES (f())", "write"),
        // `nextval` advances a sequence: not pure.
        (
            Postgres,
            "INSERT INTO t (id) VALUES (nextval('s'))",
            "write",
        ),
        (
            Postgres,
            "CREATE TABLE u AS SELECT dblink_exec('x', 'y')",
            "ddl",
        ),
        (Mysql, "SELECT SLEEP(1)", "read"),
        (Mysql, "SELECT my_func()", "read"),
    ] {
        let got = classify(dialect, sql);
        assert!(got.calls_functions, "{sql}");
        assert_eq!(got.class, class, "{sql}: the class stays");
    }
    for (dialect, sql) in [
        (Postgres, "SELECT 1"),
        (Postgres, "SELECT count(*), max(a) FROM t"),
        (
            Postgres,
            "SELECT now(), COALESCE(a, 1), lower(b), CAST(c AS int) FROM t",
        ),
        (Postgres, "SELECT * FROM generate_series(1, 5)"),
        (Postgres, "SELECT pg_catalog.lower('A')"),
        (
            Postgres,
            "SELECT date_trunc('day', ts), jsonb_build_object('a', 1) FROM t",
        ),
        (Postgres, "EXPLAIN SELECT my_func()"),
        (Mysql, "SELECT IFNULL(a, 0), DATE_FORMAT(b, '%Y') FROM t"),
    ] {
        assert!(!classify(dialect, sql).calls_functions, "{sql}");
    }
}

#[test]
fn explain_keeps_its_statement_class_unless_every_option_only_plans() {
    let cases: &[(_, &str, &str)] = &[
        // `ANALYSE` is Postgres' other spelling; an option not known to only shape the plan counts
        // as running the statement.
        (Postgres, "EXPLAIN (ANALYSE) DELETE FROM t", "destructive"),
        // Not parsed by sqlparser 0.64: unknown, so gated.
        (Postgres, "EXPLAIN ANALYSE DELETE FROM t", "unknown"),
        (
            Postgres,
            "EXPLAIN (analyse true) DELETE FROM t",
            "destructive",
        ),
        (
            Postgres,
            "EXPLAIN (ANALYZE false) DELETE FROM t",
            "destructive",
        ),
        (
            Postgres,
            "EXPLAIN (FORMAT JSON, ANALYSE) DROP TABLE t",
            "destructive",
        ),
        (
            Postgres,
            "EXPLAIN (SOME_NEW_OPTION) DELETE FROM t",
            "destructive",
        ),
        (
            Postgres,
            "EXPLAIN (VERBOSE, ANALYSE) INSERT INTO t VALUES (1)",
            "write",
        ),
        (
            Postgres,
            "EXPLAIN (FORMAT JSON, COSTS off, BUFFERS, SETTINGS, GENERIC_PLAN) DELETE FROM t",
            "read",
        ),
        (Postgres, "EXPLAIN (VERBOSE) DELETE FROM t", "read"),
    ];
    for (dialect, sql, want) in cases {
        assert_eq!(classify(*dialect, sql).class, *want, "{sql}");
    }
}

#[test]
fn replacing_a_definition_and_hidden_code_are_not_ddl_or_read() {
    for (dialect, sql, want) in [
        (
            Postgres,
            "CREATE OR REPLACE VIEW v AS SELECT 1",
            "destructive",
        ),
        (Postgres, "CREATE VIEW v AS SELECT 1", "ddl"),
        (
            Postgres,
            "CREATE OR REPLACE FUNCTION f() RETURNS int AS $$ SELECT 1 $$ LANGUAGE sql",
            "destructive",
        ),
        (
            Postgres,
            "CREATE OR REPLACE TRIGGER tr AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()",
            "destructive",
        ),
        (Postgres, "ALTER VIEW v RENAME TO w", "destructive"),
        (Mysql, "CREATE OR REPLACE VIEW v AS SELECT 1", "destructive"),
        (Mysql, "ALTER VIEW v AS SELECT 2", "destructive"),
        // MariaDB runs `/*M!...*/`; the parser reads a comment.
        (
            Mysql,
            "/*M!DELETE FROM t WHERE id IN*/ (SELECT 1)",
            "unknown",
        ),
        (Mysql, "SELECT 1 /*M!, evil() */", "unknown"),
        (Mysql, "SELECT 1 /*M!100100 , evil() */", "unknown"),
        (Mysql, "SELECT 1 /* M is a letter */", "read"),
        (Postgres, "SELECT 1 /*M! not run by Postgres */", "read"),
    ] {
        assert_eq!(classify(dialect, sql).class, want, "{sql}");
    }
}
