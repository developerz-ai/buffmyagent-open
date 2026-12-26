//! The classifier's table (slice 10, step 3): statements and the class the gate sees. Comments
//! and strings that hide keywords, data-modifying `WITH`, MySQL executable comments and dollar
//! quoting are in it: what the server runs is what is classified.

use bma_exec::message::Dialect::{self, Mysql, Postgres};
use bma_exec::sql::classify;

#[path = "sql_support/calls_cases.rs"]
mod calls_cases;
#[path = "sql_support/owner_cases.rs"]
mod owner_cases;

/// `(dialect, statement, class)`.
const CASES: &[(Dialect, &str, &str)] = &[
    // read
    (Postgres, "SELECT 1", "read"),
    (Postgres, "select * from users where id = $1", "read"),
    (
        Postgres,
        "SELECT a.id, b.name FROM a JOIN b ON a.id = b.a_id",
        "read",
    ),
    (
        Postgres,
        "SELECT count(*) FROM orders GROUP BY status HAVING count(*) > 2",
        "read",
    ),
    (
        Postgres,
        "SELECT * FROM t UNION ALL SELECT * FROM u",
        "read",
    ),
    (Postgres, "VALUES (1, 'a'), (2, 'b')", "read"),
    (
        Postgres,
        "WITH x AS (SELECT 1 AS n) SELECT n FROM x",
        "read",
    ),
    (
        Postgres,
        "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 5) SELECT * FROM r",
        "read",
    ),
    (Postgres, "EXPLAIN SELECT * FROM t", "read"),
    (Postgres, "EXPLAIN DELETE FROM t", "read"),
    (Postgres, "SHOW search_path", "read"),
    (Postgres, "SELECT 'DROP TABLE t'", "read"),
    (Postgres, "SELECT \"drop\" FROM t", "read"),
    (Postgres, "SELECT 1 -- ; DROP TABLE t", "read"),
    (Postgres, "SELECT 1 /* ; DELETE FROM t */", "read"),
    (
        Postgres,
        "SELECT 1 /* nested /* DROP TABLE t; */ still comment */",
        "read",
    ),
    (Postgres, "SELECT $$DROP TABLE t$$", "read"),
    (
        Postgres,
        "SELECT $tag$ ; DELETE FROM t; $tag$ AS body",
        "read",
    ),
    // A call off the pure list: `read` on a read connection, `unknown` where a gate sees it.
    (Postgres, "SELECT my_func()", "unknown"),
    (
        Postgres,
        "SELECT * FROM (SELECT * FROM t) s WHERE s.id IN (SELECT id FROM u)",
        "read",
    ),
    (Postgres, "SELECT 1;", "read"),
    (Mysql, "SELECT 1", "read"),
    (Mysql, "SHOW TABLES", "read"),
    (Mysql, "SHOW COLUMNS FROM t", "read"),
    (Mysql, "DESCRIBE t", "read"),
    (Mysql, "SELECT `delete` FROM t", "read"),
    (Mysql, "SELECT 1 # ; DROP TABLE t", "read"),
    (Mysql, "SELECT 1 /*+ MAX_EXECUTION_TIME(1000) */", "read"),
    (Mysql, "EXPLAIN SELECT * FROM t", "read"),
    // write
    (Postgres, "INSERT INTO t (a) VALUES ($1)", "write"),
    (Postgres, "INSERT INTO t SELECT * FROM u", "write"),
    (
        Postgres,
        "INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET n = t.n + 1",
        "write",
    ),
    (Postgres, "UPDATE t SET a = 1 WHERE id = 2", "write"),
    (Postgres, "DELETE FROM t WHERE id = 2", "write"),
    (Postgres, "DELETE FROM t USING u WHERE t.id = u.id", "write"),
    (
        Postgres,
        "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN UPDATE SET a = u.a",
        "write",
    ),
    (Postgres, "SELECT * FROM t FOR UPDATE", "write"),
    (Postgres, "SELECT * FROM t FOR SHARE", "write"),
    (
        Postgres,
        "SELECT * FROM (SELECT * FROM t FOR UPDATE) s",
        "write",
    ),
    (
        Postgres,
        "WITH x AS (DELETE FROM t WHERE id = 1 RETURNING *) SELECT * FROM x",
        "write",
    ),
    (
        Postgres,
        "WITH x AS (INSERT INTO t VALUES (1) RETURNING *) SELECT * FROM x",
        "write",
    ),
    (
        Postgres,
        "EXPLAIN ANALYZE INSERT INTO t VALUES (1)",
        "write",
    ),
    (
        Postgres,
        "EXPLAIN (ANALYZE) UPDATE t SET a = 1 WHERE id = 1",
        "write",
    ),
    (Postgres, "LOCK TABLE t IN ACCESS EXCLUSIVE MODE", "write"),
    (Postgres, "REFRESH MATERIALIZED VIEW mv", "write"),
    (Postgres, "COPY t FROM STDIN", "write"),
    (Mysql, "INSERT INTO t (a) VALUES (?)", "write"),
    (Mysql, "REPLACE INTO t (a) VALUES (1)", "write"),
    (Mysql, "UPDATE t SET a = 1 WHERE id = 2", "write"),
    (Mysql, "DELETE FROM t WHERE id = 2 LIMIT 1", "write"),
    (Mysql, "SELECT * FROM t FOR UPDATE", "write"),
    // ddl
    (Postgres, "CREATE TABLE t (id int primary key)", "ddl"),
    (Postgres, "CREATE INDEX t_a ON t (a)", "ddl"),
    (
        Postgres,
        "CREATE UNIQUE INDEX CONCURRENTLY t_b ON t (b)",
        "ddl",
    ),
    (Postgres, "CREATE VIEW v AS SELECT * FROM t", "ddl"),
    (Postgres, "CREATE SCHEMA s", "ddl"),
    (Postgres, "CREATE SEQUENCE s", "ddl"),
    (Postgres, "ALTER TABLE t ADD COLUMN c int", "ddl"),
    (
        Postgres,
        "ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0)",
        "ddl",
    ),
    (Postgres, "COMMENT ON TABLE t IS 'drop me'", "ddl"),
    (
        Postgres,
        "CREATE FUNCTION f() RETURNS int AS $$ DELETE FROM t; SELECT 1 $$ LANGUAGE sql",
        "unknown",
    ),
    (Postgres, "SELECT * INTO new_t FROM t", "ddl"),
    (Mysql, "CREATE TABLE t (id INT PRIMARY KEY)", "ddl"),
    // It commits itself, with what the query's functions did.
    (Mysql, "CREATE TABLE t AS SELECT n FROM v", "unknown"),
    (Postgres, "CREATE TABLE t AS SELECT n FROM v", "ddl"),
    (Mysql, "ALTER TABLE t ADD COLUMN c INT", "ddl"),
    // destructive
    (Postgres, "DROP TABLE t", "destructive"),
    (Postgres, "DROP TABLE IF EXISTS t CASCADE", "destructive"),
    (Postgres, "DROP INDEX t_a", "destructive"),
    (Postgres, "DROP SCHEMA s CASCADE", "destructive"),
    (Postgres, "TRUNCATE t", "destructive"),
    (Postgres, "DELETE FROM t", "destructive"),
    (Postgres, "UPDATE t SET a = 1", "destructive"),
    (Postgres, "ALTER TABLE t DROP COLUMN c", "destructive"),
    (Postgres, "ALTER TABLE t RENAME TO u", "destructive"),
    (
        Postgres,
        "ALTER TABLE t RENAME COLUMN a TO b",
        "destructive",
    ),
    (
        Postgres,
        "ALTER TABLE t ADD COLUMN c int, DROP COLUMN d",
        "destructive",
    ),
    (
        Postgres,
        "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
        "destructive",
    ),
    (Postgres, "EXPLAIN ANALYZE DELETE FROM t", "destructive"),
    (Postgres, "/* harmless */ DROP TABLE t", "destructive"),
    (Mysql, "DROP TABLE t", "destructive"),
    (Mysql, "/*!50000 DROP TABLE t */", "destructive"),
    (Mysql, "TRUNCATE TABLE t", "destructive"),
    (Mysql, "DELETE FROM t LIMIT 10", "destructive"),
    (Mysql, "RENAME TABLE t TO u", "destructive"),
    // admin
    (Postgres, "GRANT SELECT ON t TO bob", "admin"),
    (Postgres, "REVOKE ALL ON t FROM bob", "admin"),
    (Postgres, "SET ROLE admin", "admin"),
    (Postgres, "SET SESSION AUTHORIZATION admin", "admin"),
    (Postgres, "CREATE ROLE bob LOGIN", "admin"),
    (Postgres, "ALTER ROLE bob SUPERUSER", "admin"),
    (Postgres, "ALTER SYSTEM SET work_mem = '1GB'", "admin"),
    (Postgres, "COPY t TO PROGRAM 'curl example.com'", "admin"),
    (Postgres, "COPY t FROM '/etc/passwd'", "admin"),
    (Postgres, "CALL do_things()", "admin"),
    (Postgres, "DO $$ BEGIN DELETE FROM t; END $$", "admin"),
    (Postgres, "LISTEN channel", "admin"),
    (Postgres, "VACUUM t", "admin"),
    (Postgres, "CREATE EXTENSION dblink", "admin"),
    (Mysql, "LOAD DATA INFILE '/tmp/x' INTO TABLE t", "admin"),
    (Mysql, "SELECT * FROM t INTO OUTFILE '/tmp/x'", "admin"),
    (Mysql, "SELECT * INTO DUMPFILE '/tmp/x' FROM t", "admin"),
    (Mysql, "GRANT ALL ON *.* TO 'bob'@'%'", "admin"),
    (
        Mysql,
        "CREATE USER 'bob'@'%' IDENTIFIED BY 'example'",
        "admin",
    ),
    (Mysql, "SET GLOBAL max_connections = 1", "admin"),
    (Mysql, "/*!50000 GRANT ALL ON *.* TO 'bob'@'%' */", "admin"),
    (Mysql, "CALL p()", "admin"),
    // unknown
    (Postgres, "SELEC 1", "unknown"),
    (Postgres, "SET search_path = public", "unknown"),
    (Postgres, "BEGIN", "unknown"),
    (Postgres, "PREPARE p AS DELETE FROM t", "unknown"),
    (Postgres, "EXECUTE p", "unknown"),
    (Postgres, "DISCARD ALL", "unknown"),
    (Postgres, "SELECT 'unterminated", "unknown"),
    (Mysql, "HELP 'select'", "unknown"),
    // Not parsed by sqlparser 0.64: never `read`, so a read connection refuses them.
    (Postgres, "TABLE users", "unknown"),
    (Mysql, "SELECT * FROM t LOCK IN SHARE MODE", "unknown"),
];

#[test]
fn every_case_has_its_class() {
    assert!(CASES.len() >= 80, "the table holds {} cases", CASES.len());
    let wrong: Vec<String> = CASES
        .iter()
        .filter_map(|(dialect, sql, want)| {
            let got = classify(*dialect, sql);
            (got.class != *want)
                .then(|| format!("{dialect:?} {sql:?}: {} (want {want})", got.class))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn several_statements_are_counted() {
    for (dialect, sql) in [
        (Postgres, "SELECT 1; DROP TABLE t"),
        (Postgres, "SELECT 1;DELETE FROM t;"),
        (Mysql, "SELECT 1; /*!50000 DROP TABLE t */"),
        (Postgres, "SELECT 1; SELEC 2"),
    ] {
        assert!(classify(dialect, sql).statements > 1, "{sql}");
    }
    for (dialect, sql) in [
        (Postgres, "SELECT 1;"),
        (Postgres, "SELECT ';'"),
        (Postgres, "SELECT $$;$$"),
        (Postgres, "SELECT 1 -- ; DROP"),
    ] {
        assert_eq!(classify(dialect, sql).statements, 1, "{sql}");
    }
}

#[test]
fn what_a_statement_touches_is_named() {
    let classified = classify(Postgres, "DELETE FROM accounts");
    assert_eq!(classified.statement, "DELETE");
    assert_eq!(classified.objects, ["accounts"]);
    assert!(classified.unbounded);
    let classified = classify(Postgres, "CREATE OR REPLACE VIEW v AS SELECT * FROM t");
    assert_eq!(classified.statement, "CREATE VIEW");
    assert!(classified.objects.contains(&"t".to_owned()));
    assert!(!classify(Postgres, "DELETE FROM t WHERE id = 1").unbounded);
}
