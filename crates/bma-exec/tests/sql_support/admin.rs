//! The superuser connections a test sets its database up with: run a statement, read a count. What
//! they create is dropped with the last of them ([`super::made`]): keep one while its login is used.

use std::sync::{Arc, Mutex};

use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{AssertSqlSafe, ConnectOptions};

use super::made::{Made, On};

/// A Postgres superuser connection and the place it reached.
pub struct Pg {
    pub admin: PgConnection,
    pub port: u16,
    pub database: String,
    made: Arc<Mutex<Made>>,
}

/// The Postgres of `BMA_TEST_PG_ADMIN_URL`, or `None` (skip).
pub async fn pg() -> Option<Pg> {
    let options: PgConnectOptions = super::admin_url("BMA_TEST_PG_ADMIN_URL")?.parse().unwrap();
    Some(Pg {
        admin: options.connect().await.unwrap(),
        port: options.get_port(),
        database: options.get_database().unwrap_or("postgres").to_owned(),
        made: Arc::new(Mutex::new(Made::on(On::Pg(options)))),
    })
}

impl Pg {
    /// A new database of this server, with a superuser connection in it.
    pub async fn database(&mut self, name: &str) -> Pg {
        self.exec(&format!("CREATE DATABASE {name}")).await;
        let options: PgConnectOptions = super::admin_url("BMA_TEST_PG_ADMIN_URL")
            .unwrap()
            .parse()
            .unwrap();
        Pg {
            admin: options.database(name).connect().await.unwrap(),
            port: self.port,
            database: name.to_owned(),
            // One list: a login goes after every database it may own something in.
            made: self.made.clone(),
        }
    }

    pub async fn exec(&mut self, sql: &str) {
        let done = sqlx::raw_sql(AssertSqlSafe(sql.to_owned())).execute(&mut self.admin);
        done.await.unwrap_or_else(|error| panic!("{sql}: {error}"));
        // Not before: what is there already is somebody else's.
        self.made.lock().unwrap().note(sql);
    }

    pub async fn count(&mut self, sql: &str) -> i64 {
        let query = sqlx::query_scalar(AssertSqlSafe(sql.to_owned()));
        query.fetch_one(&mut self.admin).await.unwrap()
    }
}

/// A MySQL root connection and the port it reached.
pub struct My {
    pub admin: MySqlConnection,
    pub port: u16,
    made: Arc<Mutex<Made>>,
}

/// The MySQL of `BMA_TEST_MYSQL_ADMIN_URL`, or `None` (skip).
pub async fn mysql() -> Option<My> {
    let options: MySqlConnectOptions = super::admin_url("BMA_TEST_MYSQL_ADMIN_URL")?
        .parse()
        .unwrap();
    Some(My {
        admin: options.connect().await.unwrap(),
        port: options.get_port(),
        made: Arc::new(Mutex::new(Made::on(On::My(options)))),
    })
}

impl My {
    /// Runs `sql`. One that makes a database or a login is a statement by itself: MySQL commits each as
    /// it runs, so what a first one made would stay unnoted when a second one failed.
    pub async fn exec(&mut self, sql: &str) {
        let makes = sql.contains("CREATE DATABASE") || sql.contains("CREATE USER");
        assert!(!makes || !sql.contains(';'), "two statements: {sql}");
        let done = sqlx::raw_sql(AssertSqlSafe(sql.to_owned())).execute(&mut self.admin);
        done.await.unwrap_or_else(|error| panic!("{sql}: {error}"));
        // Not before: what is there already is somebody else's.
        self.made.lock().unwrap().note(sql);
    }

    pub async fn count(&mut self, sql: &str) -> i64 {
        let query = sqlx::query_scalar(AssertSqlSafe(sql.to_owned()));
        query.fetch_one(&mut self.admin).await.unwrap()
    }
}
