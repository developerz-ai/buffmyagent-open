//! The classifier's property tests (104/18): the statement grammar, and the live oracle that runs
//! a statement against a throwaway Postgres or MySQL database and reports whether it changed
//! anything. The oracle needs `BMA_TEST_PG_ADMIN_URL` and `BMA_TEST_MYSQL_ADMIN_URL`, gated as
//! `sql_pg.rs` and `sql_mysql.rs` are (`sql_support::admin_url`): skipped without them, a failure
//! under `BMA_TEST_SQL_REQUIRED=1` (CI's `sql` job).

pub mod grammar;
pub mod mysql;
pub mod pg;

/// What running one statement did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The server accepted it.
    pub ran: bool,
    /// A row count, a table's contents, a sequence, a schema object, a role or a grant differs
    /// between the snapshots before and after it, inside its transaction.
    pub changed: bool,
}

/// A throwaway database that runs one statement at a time.
// Static dispatch only: no `Send` bound is needed on a current-thread runtime.
#[allow(async_fn_in_trait)]
pub trait Oracle {
    /// Runs `sql` in a transaction (read only when `read_only`), between a snapshot taken right
    /// after `BEGIN` and one taken after the statement, then rolls it back.
    async fn run(&mut self, sql: &str, read_only: bool) -> Outcome;

    /// Drops the throwaway database and its role.
    async fn close(self);
}
