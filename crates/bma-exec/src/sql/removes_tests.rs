//! What a text says itself that goes ([`super::Classified::removes`], [`super::says`]).

use bma_broker::Mode;

use super::classify::classify_for;
use super::says::Own;
use crate::message::Dialect;

/// Such a statement is gated as `destructive`, whatever its first word.
#[test]
fn a_text_that_takes_something_away_says_so() {
    let says = |dialect, sql| classify_for(dialect, sql, Mode::Write).removes;
    for sql in [
        "DELETE FROM t WHERE id = 1",
        "WITH gone AS (DELETE FROM t WHERE id = 1 RETURNING *) INSERT INTO u SELECT * FROM gone",
        "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE",
        "CREATE TABLE u AS WITH gone AS (DELETE FROM t WHERE id = 1 RETURNING *) SELECT * FROM gone",
        "EXPLAIN ANALYZE DELETE FROM t WHERE id = 1",
        "TRUNCATE t",
        "SELECT my_func()",
    ] {
        assert!(says(Dialect::Postgres, sql), "{sql}");
    }
    assert!(says(Dialect::Mysql, "REPLACE INTO t VALUES (1)"));
    for sql in [
        "INSERT INTO t VALUES ('DELETE FROM u')",
        "WITH x AS (SELECT 1 AS n) INSERT INTO t SELECT n FROM x",
        "UPDATE t SET a = 1 WHERE id = 1",
        "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN UPDATE SET a = 1",
        "CREATE TABLE u AS SELECT * FROM t",
        "EXPLAIN DELETE FROM t",
    ] {
        assert!(!says(Dialect::Postgres, sql), "{sql}");
    }
}

/// What is expected of a look: rows of the one table the whole statement is about, and a new file for
/// the one it alters. None of a table it only reads, or deletes from inside a `WITH`.
#[test]
fn a_text_names_the_table_it_acts_on() {
    let says = |sql| classify_for(Dialect::Postgres, sql, Mode::Write).says;
    let own = |table: &str, merges| {
        Some(Own {
            table: table.to_owned(),
            merges,
        })
    };
    for (sql, expected, alters) in [
        (
            "DELETE FROM app.\"T\" AS x USING u WHERE x.id = u.id",
            own("app.\"T\"", false),
            None,
        ),
        ("DELETE FROM ONLY t WHERE id = 1", own("t", false), None),
        (
            "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE",
            own("t", true),
            None,
        ),
        (
            "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DO NOTHING",
            None,
            None,
        ),
        (
            "WITH d AS (DELETE FROM t WHERE false) INSERT INTO v SELECT 1",
            None,
            None,
        ),
        (
            "WITH d AS (DELETE FROM t WHERE false) DELETE FROM v WHERE id = 1",
            None,
            None,
        ),
        ("EXPLAIN ANALYZE DELETE FROM t WHERE id = 1", None, None),
        ("ALTER TABLE t ADD COLUMN n int", None, Some("t")),
        ("CREATE TABLE t AS SELECT * FROM u", None, None),
    ] {
        let said = says(sql);
        assert_eq!(said.own, expected, "{sql}");
        assert_eq!(said.alters.as_deref(), alters, "{sql}");
    }
}

/// On MySQL a foreign key may take rows along that the login cannot see. The text tells that much, so
/// the first question can say it, and nobody is asked twice.
#[test]
fn a_mysql_text_that_deletes_says_that_nobody_can_see_all_of_it() {
    let facts = |dialect, sql| classify_for(dialect, sql, Mode::Write);
    for sql in [
        "DELETE FROM a.`T` WHERE id = 1",
        "DELETE x, u FROM t x JOIN u ON x.id = u.id WHERE u.id = 1",
        "DELETE FROM x USING t AS x JOIN u ON x.id = u.id WHERE u.id = 1",
        "REPLACE INTO a.t SELECT * FROM u",
    ] {
        let said = facts(Dialect::Mysql, sql);
        assert_eq!(said.class, "write", "{sql}");
        assert!(said.removes && said.removes_unseen, "{sql}");
    }
    for sql in [
        "INSERT INTO t SELECT * FROM u",
        "UPDATE t SET a = 1 WHERE id = 1",
        // A person is asked about these as they are: nobody looks, so no `removes` is taken.
        "DELETE FROM t",
        "DROP TABLE t",
        "DELETE FROM t WHERE id = my_func()",
    ] {
        assert!(!facts(Dialect::Mysql, sql).removes_unseen, "{sql}");
    }
    // Postgres names what goes along.
    assert!(!facts(Dialect::Postgres, "DELETE FROM t WHERE id = 1").removes_unseen);
}
