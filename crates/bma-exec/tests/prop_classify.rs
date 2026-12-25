//! Properties of the SQL classifier (104/18): it never panics on any string, and a statement
//! that changes a throwaway database is never classed `read` (`classify_for`, both modes).
//!
//! The oracle tests run against real servers and are gated exactly as `sql_pg.rs` and
//! `sql_mysql.rs` (see `classify_support`); the others run everywhere.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod classify_support;
mod sql_support;

use std::cell::RefCell;
use std::future::Future;

use bma_broker::Mode;
use bma_exec::message::Dialect::{self, Mysql, Postgres};
use bma_exec::sql::classify_for;
use classify_support::grammar::{apply, mutation, pg_dml, replacing, row_security, seed, with_dml};
use classify_support::{Oracle, Outcome, mysql::My, pg::Pg};
use proptest::prelude::*;
use proptest::test_runner::{Config, FileFailurePersistence, TestRunner};

fn class(dialect: Dialect, sql: &str, mode: Mode) -> String {
    classify_for(dialect, sql, mode).class
}

fn dialect() -> impl Strategy<Value = Dialect> {
    prop::sample::select(vec![Postgres, Mysql])
}

/// A grammar statement of `dialect`, mutated.
fn statement(dialect: Dialect) -> BoxedStrategy<String> {
    let base = if dialect == Postgres {
        prop_oneof![3 => seed(dialect), 1 => with_dml(), 1 => pg_dml()].boxed()
    } else {
        seed(dialect).boxed()
    };
    (base, mutation())
        .prop_map(move |(sql, m)| apply(dialect, &sql, &m))
        .boxed()
}

proptest! {
    // Failing seeds are kept beside this file and replayed first (cargo runs a test in its
    // package's directory).
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct("tests/prop_classify.proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_classify_never_panics(sql in any::<String>(), dialect in dialect(), write in any::<bool>()) {
        let mode = if write { Mode::Write } else { Mode::Read };
        let _ = classify_for(dialect, &sql, mode);
    }

    #[test]
    fn prop_classify_never_panics_on_sql_like_text(sql in "[ -~\n]{0,64}", seed in seed(Postgres), dialect in dialect()) {
        for text in [sql.clone(), format!("{seed}{sql}"), format!("{sql}{seed}")] {
            let _ = classify_for(dialect, &text, Mode::Read);
        }
    }

    /// A rewrite that changes nothing a server does never turns a statement into a `read`.
    #[test]
    fn prop_classify_a_mutation_never_lowers_to_read((dialect, base, m) in dialect().prop_flat_map(|d| (Just(d), seed(d), mutation()))) {
        let mutated = apply(dialect, &base, &m);
        if class(dialect, &mutated, Mode::Write) == "read" {
            prop_assert_eq!(class(dialect, &base, Mode::Write), "read", "{:?} became read", mutated);
        }
    }

    /// `WITH x AS (<DELETE, UPDATE or INSERT> RETURNING *) SELECT …` changes rows: never `read`.
    #[test]
    fn prop_classify_dml_inside_with_is_never_read(sql in with_dml(), m in mutation()) {
        let sql = apply(Postgres, &sql, &m);
        for mode in [Mode::Read, Mode::Write] {
            prop_assert_ne!(class(Postgres, &sql, mode), "read", "{:?}", sql);
        }
    }

    /// What replaces a thing loses the one that was there: a gate is asked, however it is written.
    #[test]
    fn prop_classify_a_replacement_is_gated((dialect, sql, m) in (dialect(), replacing(), mutation())) {
        let sql = apply(dialect, &sql, &m);
        let class = class(dialect, &sql, Mode::Write);
        prop_assert!(["destructive", "unknown"].contains(&class.as_str()), "{:?} is {}", sql, class);
    }

    /// Who sees which rows is the owner's to say, as a grant is.
    #[test]
    fn prop_classify_row_security_is_admin(sql in row_security(), m in mutation()) {
        let sql = apply(Postgres, &sql, &m);
        for mode in [Mode::Read, Mode::Write] {
            prop_assert_eq!(class(Postgres, &sql, mode), "admin", "{:?}", sql);
        }
    }
}

/// The oracle's verdict on `sql`. A change in a read-write transaction: `classify_for` on a
/// write connection must not say `read`. If a read connection would still say `read`, the
/// statement runs again in a read-only transaction, which must then change nothing.
async fn check_change(
    oracle: &mut impl Oracle,
    dialect: Dialect,
    sql: &str,
) -> Result<(), TestCaseError> {
    if !oracle.run(sql, false).await.changed {
        return Ok(());
    }
    prop_assert_ne!(
        class(dialect, sql, Mode::Write),
        "read",
        "{:?} changed the database",
        sql
    );
    if class(dialect, sql, Mode::Read) == "read" {
        let outcome = oracle.run(sql, true).await;
        prop_assert!(
            !outcome.changed,
            "{:?} is read on a read connection and changed the database there",
            sql
        );
    }
    Ok(())
}

/// How many statements an oracle runs: `BMA_ORACLE_CASES` when set, else `PROPTEST_CASES` (or
/// proptest's default). Each case is a round trip of several queries to a real server, so the
/// nightly run gives the oracles a count they finish in their job's time (`fuzz.yml`).
fn oracle_cases() -> u32 {
    std::env::var("BMA_ORACLE_CASES")
        .ok()
        .and_then(|cases| cases.parse().ok())
        .unwrap_or_else(|| Config::default().cases)
}

/// The oracle property over [`oracle_cases`] statements of `dialect`, or nothing (skip) without
/// a database.
fn oracle_property<O: Oracle>(open: impl Future<Output = Option<O>>, dialect: Dialect) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let Some(oracle) = rt.block_on(open) else {
        return;
    };
    let oracle = RefCell::new(oracle);
    let config = Config {
        cases: oracle_cases(),
        failure_persistence: None,
        ..Config::default()
    };
    let verdict = TestRunner::new(config).run(&statement(dialect), |sql| {
        rt.block_on(check_change(&mut *oracle.borrow_mut(), dialect, &sql))
    });
    rt.block_on(oracle.into_inner().close());
    verdict.unwrap();
}

#[test]
fn prop_classify_oracle_postgres() {
    oracle_property(Pg::open(), Postgres);
}

#[test]
fn prop_classify_oracle_mysql() {
    oracle_property(My::open(), Mysql);
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// Pinned (104/18, step 3): `UPDATE t SET a = a + 1` keeps every row count, and the contents
/// hash still sees it. The oracle is not blind: a delete is a change, a select is not.
#[test]
fn prop_classify_regression_update_keeping_row_counts() {
    let sql = "UPDATE t SET a = a + 1";
    for dialect in [Postgres, Mysql] {
        assert_ne!(class(dialect, sql, Mode::Read), "read");
        assert_ne!(class(dialect, sql, Mode::Write), "read");
    }
    block_on(async {
        if let Some(mut pg) = Pg::open().await {
            assert_eq!(
                pg.run(sql, false).await,
                Outcome {
                    ran: true,
                    changed: true
                }
            );
            assert!(pg.run("DELETE FROM u", false).await.changed);
            assert!(!pg.run("SELECT * FROM t", false).await.changed);
            assert!(pg.run("SELECT nextval('s')", false).await.changed);
            assert!(
                !pg.run(sql, true).await.changed,
                "a read-only transaction refuses it"
            );
            pg.close().await;
        }
        if let Some(mut my) = My::open().await {
            assert_eq!(
                my.run(sql, false).await,
                Outcome {
                    ran: true,
                    changed: true
                }
            );
            assert!(my.run("DELETE FROM u", false).await.changed);
            assert!(!my.run("SELECT * FROM t", false).await.changed);
            assert!(my.run("DROP TABLE log", false).await.changed);
            assert!(
                !my.run("SELECT * FROM log", false).await.changed,
                "rebuilt after DDL"
            );
            my.close().await;
        }
    });
}

/// The shrunk cases that caught the seeded `WITH x AS (DELETE …) SELECT` as `read` (104/18,
/// "Tests to add"): the DML inside `WITH`, and a call hidden behind a `WITH` wrapper.
#[test]
fn prop_classify_regression_delete_inside_with() {
    for sql in [
        "WITH x AS (DELETE FROM t WHERE id = 0 RETURNING *) SELECT * FROM x",
        "WITH x AS (DELETE FROM t RETURNING *) SELECT 1",
    ] {
        for mode in [Mode::Read, Mode::Write] {
            assert_ne!(class(Postgres, sql, mode), "read", "{sql}");
        }
    }
    let wrapped = "WITH w AS (SELECT 1 AS k) SELECT my_func()";
    assert_eq!(class(Postgres, wrapped, Mode::Write), "unknown");
}
