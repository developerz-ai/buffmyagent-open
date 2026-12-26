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

/// MySQL's `DELETE` may take rows from several tables, and name each by an alias.
#[test]
fn a_mysql_text_names_every_table_it_deletes_from() {
    let from = |sql| {
        classify_for(Dialect::Mysql, sql, Mode::Write)
            .says
            .deletes_from
    };
    for (sql, expected) in [
        ("DELETE FROM a.`T` WHERE id = 1", Some(vec!["a.T"])),
        ("DELETE FROM t AS x WHERE x.id = 1", Some(vec!["t"])),
        (
            "DELETE X FROM t AS x JOIN u ON x.id = u.id",
            Some(vec!["t"]),
        ),
        (
            "DELETE x, u FROM t x JOIN u ON x.id = u.id",
            Some(vec!["t", "u"]),
        ),
        (
            "DELETE FROM x USING t AS x JOIN u ON x.id = u.id",
            Some(vec!["t"]),
        ),
        ("DELETE y FROM t AS x JOIN u ON x.id = u.id", None),
        ("REPLACE INTO a.t SELECT * FROM u", Some(vec!["a.t"])),
        ("INSERT INTO t SELECT * FROM u", None),
    ] {
        let named = from(sql).map(|tables| {
            let one = |(schema, table): (Option<String>, String)| {
                schema.map_or(table.clone(), |schema| format!("{schema}.{table}"))
            };
            tables.into_iter().map(one).collect::<Vec<_>>()
        });
        let expected = expected.map(|names| names.into_iter().map(str::to_owned).collect());
        assert_eq!(named, expected, "{sql}");
    }
}
