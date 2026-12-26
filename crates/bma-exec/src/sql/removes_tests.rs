//! What a text says itself that goes ([`super::Classified::removes`], [`super::says`]).

use bma_broker::Mode;

use super::classify::classify_for;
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

/// What is expected of a look is the tables the text acts on, and none it only reads.
#[test]
fn a_text_names_the_tables_it_acts_on() {
    let says = |sql| classify_for(Dialect::Postgres, sql, Mode::Write).says;
    for (sql, deletes_from, alters) in [
        (
            "DELETE FROM app.\"T\" AS x USING u WHERE x.id = u.id",
            vec!["app.\"T\""],
            vec![],
        ),
        (
            "WITH a AS (DELETE FROM t WHERE false), b AS (DELETE FROM u WHERE false) INSERT INTO v SELECT 1",
            vec!["t", "u"],
            vec![],
        ),
        (
            "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN DELETE",
            vec!["t"],
            vec![],
        ),
        ("ALTER TABLE t ADD COLUMN n int", vec![], vec!["t"]),
        ("CREATE TABLE t AS SELECT * FROM u", vec![], vec![]),
        ("EXPLAIN DELETE FROM t", vec![], vec![]),
    ] {
        let said = says(sql);
        assert_eq!(said.deletes_from, deletes_from, "{sql}");
        assert_eq!(said.alters, alters, "{sql}");
    }
    let mentions = classify_for(
        Dialect::Mysql,
        "REPLACE INTO `a`.`T` SELECT * FROM u",
        Mode::Write,
    );
    let named = |schema: Option<&str>, table: &str| (schema.map(str::to_owned), table.to_owned());
    assert_eq!(
        mentions.says.mentions,
        [named(Some("a"), "T"), named(None, "u")]
    );
}
