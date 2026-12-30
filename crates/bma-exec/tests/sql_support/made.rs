//! Takes back the databases and logins a test made, when the test ends: also when it ends by a
//! failed assertion. Some of these logins may do anything on their server.
//!
//! An administrator's connection ([`super::admin`]) notes what it creates. Only a name of
//! [`super::unique`] is noted, so nothing that was there before the run is ever dropped.

use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{AssertSqlSafe, ConnectOptions};

/// The server a test made things on, as its administrator reaches it.
#[derive(Clone)]
pub enum On {
    Pg(PgConnectOptions),
    My(MySqlConnectOptions),
}

/// What is dropped with this value.
pub struct Made {
    on: On,
    databases: Vec<String>,
    logins: Vec<String>,
}

impl Made {
    pub fn on(on: On) -> Self {
        Self {
            on,
            databases: Vec::new(),
            logins: Vec::new(),
        }
    }

    /// Notes the databases and logins `sql` creates.
    pub fn note(&mut self, sql: &str) {
        let of_this_run = format!("_{}_", std::process::id());
        let apart = |c: char| c.is_whitespace() || ";'`\"@(".contains(c);
        let words: Vec<&str> = sql.split(apart).filter(|word| !word.is_empty()).collect();
        for three in words.windows(3) {
            let made = match three[..2] {
                ["CREATE", "DATABASE"] => &mut self.databases,
                ["CREATE", "ROLE" | "USER"] => &mut self.logins,
                _ => continue,
            };
            let name = three[2].to_owned();
            if name.contains(&of_this_run) && !made.contains(&name) {
                made.push(name);
            }
        }
    }

    /// Drops all of it. Tried again when that fails: another test may be changing the same row of a
    /// catalog.
    async fn drop_all(&self) -> Result<(), sqlx::Error> {
        let mut last = Ok(());
        for _ in 0..5 {
            last = match &self.on {
                On::Pg(options) => self.drop_pg(&mut options.connect().await?).await,
                On::My(options) => self.drop_my(&mut options.connect().await?).await,
            };
            if last.is_ok() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        last
    }

    async fn drop_pg(&self, admin: &mut PgConnection) -> Result<(), sqlx::Error> {
        // What the test left open holds locks, and nothing runs that could give them back. The
        // databases go first: what a login owns can be dropped in the database at hand alone.
        let mut sql = vec!["SET lock_timeout = '5s'".to_owned()];
        for name in &self.databases {
            sql.push(format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"));
        }
        for name in &self.logins {
            let there = format!("SELECT count(*) FROM pg_roles WHERE rolname = '{name}'");
            let there: i64 = sqlx::query_scalar(AssertSqlSafe(there))
                .fetch_one(&mut *admin)
                .await?;
            if there == 1 {
                sql.push(format!(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{name}'"
                ));
                sql.push(format!("DROP OWNED BY {name} CASCADE"));
                sql.push(format!("DROP ROLE {name}"));
            }
        }
        for sql in sql {
            sqlx::raw_sql(AssertSqlSafe(sql))
                .execute(&mut *admin)
                .await?;
        }
        Ok(())
    }

    async fn drop_my(&self, admin: &mut MySqlConnection) -> Result<(), sqlx::Error> {
        // A foreign key may lead from one of the databases to another.
        let mut sql = vec!["SET lock_wait_timeout = 5, foreign_key_checks = 0".to_owned()];
        for name in &self.logins {
            let open = format!(
                "SELECT CAST(ID AS SIGNED) FROM information_schema.PROCESSLIST WHERE USER = '{name}'"
            );
            let open: Vec<i64> = sqlx::query_scalar(AssertSqlSafe(open))
                .fetch_all(&mut *admin)
                .await?;
            for id in open {
                // Gone by now is as good.
                let _ = sqlx::raw_sql(AssertSqlSafe(format!("KILL {id}")))
                    .execute(&mut *admin)
                    .await;
            }
            sql.push(format!("DROP USER IF EXISTS '{name}'@'%'"));
        }
        for name in &self.databases {
            sql.push(format!("DROP DATABASE IF EXISTS {name}"));
        }
        for sql in sql {
            sqlx::raw_sql(AssertSqlSafe(sql))
                .execute(&mut *admin)
                .await?;
        }
        Ok(())
    }
}

impl Drop for Made {
    fn drop(&mut self) {
        if self.databases.is_empty() && self.logins.is_empty() {
            return;
        }
        let made = Self {
            on: self.on.clone(),
            databases: std::mem::take(&mut self.databases),
            logins: std::mem::take(&mut self.logins),
        };
        let names = [made.databases.as_slice(), &made.logins].concat();
        // A thread and a runtime of its own: the test's is the one that runs this.
        let done = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let done = runtime.block_on(made.drop_all());
            // Nothing is left for its own end.
            std::mem::forget(made);
            done.map_err(|error| error.to_string())
        });
        let done = done.join().unwrap_or_else(|_| Err("a panic".into()));
        if let Err(error) = done {
            let said = format!("{names:?} are still on the server: {error}");
            // A second panic would hide why the test failed.
            assert!(std::thread::panicking(), "{said}");
            eprintln!("{said}");
        }
    }
}
