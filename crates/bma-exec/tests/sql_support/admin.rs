//! The superuser connections a test sets its database up with: run a statement, read a count.

use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::{AssertSqlSafe, ConnectOptions};

/// A Postgres superuser connection and the place it reached.
pub struct Pg {
    pub admin: PgConnection,
    pub port: u16,
    pub database: String,
}

/// The Postgres of `BMA_TEST_PG_ADMIN_URL`, or `None` (skip).
pub async fn pg() -> Option<Pg> {
    let options: PgConnectOptions = super::admin_url("BMA_TEST_PG_ADMIN_URL")?.parse().unwrap();
    Some(Pg {
        admin: options.connect().await.unwrap(),
        port: options.get_port(),
        database: options.get_database().unwrap_or("postgres").to_owned(),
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
        }
    }

    pub async fn exec(&mut self, sql: &str) {
        let done = sqlx::raw_sql(AssertSqlSafe(sql.to_owned())).execute(&mut self.admin);
        done.await.unwrap_or_else(|error| panic!("{sql}: {error}"));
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
}

/// The MySQL of `BMA_TEST_MYSQL_ADMIN_URL`, or `None` (skip).
pub async fn mysql() -> Option<My> {
    let options: MySqlConnectOptions = super::admin_url("BMA_TEST_MYSQL_ADMIN_URL")?
        .parse()
        .unwrap();
    Some(My {
        admin: options.connect().await.unwrap(),
        port: options.get_port(),
    })
}

impl My {
    pub async fn exec(&mut self, sql: &str) {
        let done = sqlx::raw_sql(AssertSqlSafe(sql.to_owned())).execute(&mut self.admin);
        done.await.unwrap_or_else(|error| panic!("{sql}: {error}"));
    }

    pub async fn count(&mut self, sql: &str) -> i64 {
        let query = sqlx::query_scalar(AssertSqlSafe(sql.to_owned()));
        query.fetch_one(&mut self.admin).await.unwrap()
    }
}
