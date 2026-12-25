//! Part of `classify_cases.rs`: `EXPLAIN` options, definitions replaced or run later, MariaDB's
//! executable comments, `MERGE`, `dblink`, and function calls the parser cannot see into (slice
//! 10, step 5): `Classified.calls_functions` is set for a call off the pure list of the dialect
//! (`src/sql/calls.rs`); on a read connection the class stays, on a write one (`classify`, what
//! the gate sees) it is `unknown`.

use bma_broker::Mode;
use bma_exec::message::Dialect::{Mysql, Postgres};
use bma_exec::sql::{classify, classify_for};

#[test]
fn a_call_outside_the_pure_list_is_seen() {
    for (dialect, sql, class) in [
        (Postgres, "SELECT my_func()", "read"),
        (Postgres, "SELECT lo_unlink(1)", "read"),
        (Postgres, "SELECT * FROM my_func()", "read"),
        (Postgres, "SELECT public.count(*) FROM t", "read"),
        (Postgres, "SELECT \"COUNT\"(*) FROM t", "read"),
        (Postgres, "SELECT (SELECT f()) AS x", "read"),
        (Postgres, "SELECT * FROM t WHERE id = f()", "read"),
        (Postgres, "WITH x AS (SELECT f()) SELECT * FROM x", "read"),
        (Postgres, "INSERT INTO t VALUES (f())", "write"),
        (Postgres, "INSERT INTO log SELECT my_func()", "write"),
        // `nextval` advances a sequence: not pure.
        (
            Postgres,
            "INSERT INTO t (id) VALUES (nextval('s'))",
            "write",
        ),
        (Postgres, "CREATE TABLE u AS SELECT my_func()", "ddl"),
        (Mysql, "SELECT SLEEP(1)", "read"),
        (Mysql, "SELECT my_func()", "read"),
    ] {
        let read = classify_for(dialect, sql, Mode::Read);
        assert!(read.calls_functions, "{sql}");
        assert_eq!(
            read.class, class,
            "{sql}: the class stays on a read connection"
        );
        let write = classify(dialect, sql);
        assert_eq!(write.class, "unknown", "{sql}: gated on a write connection");
        assert_eq!(classify_for(dialect, sql, Mode::Write), write);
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
fn a_call_is_seen_however_it_is_written() {
    for (dialect, schema, quote, call, class) in [
        (
            Postgres,
            "pg_catalog",
            '"',
            "pg_terminate_backend(7)",
            "unknown",
        ),
        (Postgres, "pg_catalog", '"', "pg_read_file('a')", "unknown"),
        (Postgres, "pg_catalog", '"', "lo_export(1, 'a')", "unknown"),
        (
            Postgres,
            "pg_catalog",
            '"',
            "set_config('a', 'b', false)",
            "unknown",
        ),
        (Postgres, "pg_catalog", '"', "nextval('s')", "unknown"),
        (Postgres, "public", '"', "my_func()", "unknown"),
        (Postgres, "public", '"', "dblink_exec('a', 'b')", "admin"),
        (Mysql, "app", '`', "sleep(1)", "unknown"),
        (Mysql, "app", '`', "load_file('a')", "unknown"),
        (Mysql, "app", '`', "get_lock('a', 1)", "unknown"),
        (Mysql, "app", '`', "my_func()", "unknown"),
    ] {
        let (name, args) = call.split_once('(').unwrap();
        for sql in [
            format!("SELECT {call}"),
            format!("SELECT {schema}.{call}"),
            format!("SELECT {quote}{name}{quote}({args}"),
            format!("SELECT {quote}{schema}{quote}.{quote}{name}{quote}({args}"),
            format!("SELECT {}({args}", name.to_uppercase()),
            format!("WITH x AS (SELECT {call}) SELECT * FROM x"),
            format!("SELECT (SELECT {call}) AS x"),
            format!("SELECT a FROM t WHERE EXISTS (SELECT {schema}.{call})"),
        ] {
            assert_eq!(classify(dialect, &sql).class, class, "{sql}");
        }
    }
}

#[test]
fn a_name_only_the_other_dialect_has_built_in_is_a_users_function() {
    for (dialect, sql) in [
        (Postgres, "SELECT hour()"),
        (Postgres, "SELECT isnull(a) FROM t"),
        (Postgres, "SELECT datediff(a, b) FROM t"),
        (Mysql, "SELECT split_part(a, b, 1) FROM t"),
        (Mysql, "SELECT date_trunc(a, b) FROM t"),
        (Mysql, "SELECT pg_catalog.lower(a) FROM t"),
    ] {
        let classified = classify(dialect, sql);
        assert!(classified.calls_functions, "{sql}");
        assert_eq!(classified.class, "unknown", "{sql}");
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
            "unknown",
        ),
        (
            Postgres,
            "CREATE OR REPLACE TRIGGER tr AFTER INSERT ON t FOR EACH ROW EXECUTE FUNCTION f()",
            "unknown",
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

#[test]
fn code_run_later_dblink_and_merge_have_their_class() {
    for (dialect, sql, want) in [
        // A definition runs later, out of sight: gated, never a plain `ddl`.
        (
            Postgres,
            "CREATE FUNCTION wipe() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN TRUNCATE t; RETURN NULL; END $$",
            "unknown",
        ),
        (
            Postgres,
            "CREATE TRIGGER tr AFTER INSERT ON log FOR EACH STATEMENT EXECUTE FUNCTION wipe()",
            "unknown",
        ),
        // The insert that fires it cannot be seen to: its definition was the gate.
        (Postgres, "INSERT INTO log VALUES (1)", "write"),
        (
            Postgres,
            "CREATE RULE r AS ON INSERT TO log DO ALSO DELETE FROM t",
            "unknown",
        ),
        (
            Postgres,
            "CREATE PROCEDURE p() LANGUAGE sql AS $$ DELETE FROM t $$",
            "unknown",
        ),
        (
            Postgres,
            "CREATE AGGREGATE a (int) (sfunc = f, stype = int)",
            "unknown",
        ),
        (
            Postgres,
            "CREATE OPERATOR === (leftarg = int, rightarg = int, function = f)",
            "unknown",
        ),
        (
            Postgres,
            "CREATE CAST (int AS text) WITH FUNCTION f(int)",
            "unknown",
        ),
        (
            Mysql,
            "CREATE TRIGGER tr AFTER INSERT ON log FOR EACH ROW DELETE FROM t",
            "unknown",
        ),
        (
            Mysql,
            "CREATE EVENT e ON SCHEDULE EVERY 1 HOUR DO DELETE FROM t",
            "admin",
        ),
        // `dblink` opens its own session, out of the read-only transaction's reach.
        (
            Postgres,
            "SELECT dblink_exec('dbname=app', 'DROP TABLE t')",
            "admin",
        ),
        (
            Postgres,
            "SELECT * FROM dblink('dbname=app', 'SELECT 1') AS x(n int)",
            "admin",
        ),
        (Postgres, "EXPLAIN SELECT dblink_exec('x', 'y')", "read"),
        // A `MERGE` that deletes every matched row of a table joined on nothing.
        (
            Postgres,
            "MERGE INTO t USING u ON TRUE WHEN MATCHED THEN DELETE",
            "destructive",
        ),
        (
            Postgres,
            "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE",
            "write",
        ),
        (
            Postgres,
            "MERGE INTO t USING u ON TRUE WHEN MATCHED AND t.a > 1 THEN DELETE",
            "write",
        ),
    ] {
        assert_eq!(classify(dialect, sql).class, want, "{sql}");
        let read = classify_for(dialect, sql, Mode::Read).class;
        assert_eq!(
            read, want,
            "{sql}: no call off the list, so both modes agree"
        );
    }
}
