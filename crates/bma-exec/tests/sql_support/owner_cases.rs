//! Part of `classify_cases.rs`: what loses the thing that was there (`CREATE OR REPLACE`), and who
//! sees which rows of a table (policies and row security). A read connection and a write one see
//! the same class.

use bma_broker::Mode;
use bma_exec::message::Dialect::{self, Mysql, Postgres};
use bma_exec::sql::classify_for;

fn each(cases: &[(Dialect, &str, &str)]) {
    let wrong: Vec<String> = cases
        .iter()
        .flat_map(|case| [(case, Mode::Read), (case, Mode::Write)])
        .filter_map(|((dialect, sql, want), mode)| {
            let got = classify_for(*dialect, sql, mode).class;
            (got != *want).then(|| format!("{dialect:?} {mode:?} {sql:?}: {got} (want {want})"))
        })
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// MariaDB, which speaks MySQL's protocol, drops a table with its rows before it makes the new
/// one, and a `SCHEMA` there is a whole database.
#[test]
fn what_replaces_a_thing_is_destructive() {
    each(&[
        (Mysql, "CREATE TABLE t (id INT)", "ddl"),
        (Mysql, "CREATE OR REPLACE TABLE t (id INT)", "destructive"),
        (
            Mysql,
            "create or replace temporary table t (id int)",
            "destructive",
        ),
        (
            Mysql,
            "CREATE OR REPLACE TABLE t AS SELECT * FROM u",
            "destructive",
        ),
        (Mysql, "CREATE OR REPLACE TABLE t LIKE u", "destructive"),
        (
            Mysql,
            "CREATE /*!50000 OR REPLACE */ TABLE t (id INT)",
            "destructive",
        ),
        (Mysql, "CREATE OR REPLACE SCHEMA s", "destructive"),
        (
            Postgres,
            "CREATE OR ALTER VIEW v AS SELECT * FROM t",
            "destructive",
        ),
        // The parser takes the words and keeps no trace of them.
        (Postgres, "CREATE OR REPLACE DOMAIN d AS int", "destructive"),
        // Words of a string, a comment or a name replace nothing.
        (Postgres, "SELECT 'CREATE OR REPLACE TABLE t'", "read"),
        (Mysql, "CREATE /* OR REPLACE */ TABLE t (id INT)", "ddl"),
    ]);
}

/// The parser refuses these. A read connection does not run what is `unknown`, and a gate is told
/// `destructive`.
#[test]
fn what_replaces_a_thing_and_does_not_parse_is_unknown() {
    each(&[
        (Mysql, "CREATE OR REPLACE DATABASE d", "unknown"),
        (Mysql, "CREATE OR REPLACE SEQUENCE s", "unknown"),
        (Mysql, "CREATE OR REPLACE INDEX i ON t (a)", "unknown"),
        (
            Mysql,
            "CREATE /*M! OR REPLACE */ TABLE t (id INT)",
            "unknown",
        ),
        (Postgres, "CREATE OR REPLACE TYPE y AS (a int)", "unknown"),
    ]);
}

/// A policy opens rows to whoever could not see them, and row security turned off opens them all:
/// what a grant does, so its class.
#[test]
fn who_sees_which_rows_is_the_owners_to_say() {
    each(&[
        (Postgres, "CREATE POLICY p ON t USING (true)", "admin"),
        (
            Postgres,
            "CREATE POLICY p ON t AS RESTRICTIVE FOR SELECT TO bob USING (a > 1)",
            "admin",
        ),
        (Postgres, "ALTER POLICY p ON t USING (true)", "admin"),
        (Postgres, "ALTER POLICY p ON t RENAME TO q", "admin"),
        (Postgres, "DROP POLICY p ON t", "admin"),
        (Postgres, "DROP POLICY IF EXISTS p ON t CASCADE", "admin"),
        (
            Postgres,
            "ALTER TABLE t DISABLE ROW LEVEL SECURITY",
            "admin",
        ),
        (
            Postgres,
            "ALTER TABLE t NO FORCE ROW LEVEL SECURITY",
            "admin",
        ),
        (
            Postgres,
            "ALTER TABLE ONLY s.t ADD COLUMN c int, disable row level security",
            "admin",
        ),
        (
            Postgres,
            "ALTER TABLE t SET LOGGED, NO FORCE ROW LEVEL SECURITY",
            "admin",
        ),
        // Turned on it hides rows: any other `ALTER`.
        (
            Postgres,
            "ALTER TABLE t ENABLE ROW LEVEL SECURITY",
            "destructive",
        ),
        (
            Postgres,
            "ALTER TABLE t FORCE ROW LEVEL SECURITY",
            "destructive",
        ),
        (Postgres, "ALTER TABLE t DISABLE TRIGGER g", "destructive"),
        (
            Postgres,
            "SELECT 'DISABLE ROW LEVEL SECURITY' FROM policy",
            "read",
        ),
    ]);
}
