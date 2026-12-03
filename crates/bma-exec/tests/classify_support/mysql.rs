//! The MySQL oracle: a throwaway database and a user with every privilege on it and none on the
//! server. A statement runs inside a transaction that is rolled back, between two snapshots taken
//! inside it. DDL commits on its own in MySQL, so when the rollback leaves anything changed the
//! database is built again.

use sqlx::mysql::{MySqlConnectOptions, MySqlConnection};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection};

use super::super::sql_support::{PASSWORD, admin, admin_url, unique};
use super::{Oracle, Outcome};

const FIXTURE: &str = "
CREATE TABLE t (id int PRIMARY KEY, a int, b text, n int, c int, d int);
INSERT INTO t VALUES (1, 1, 'x', 1, 1, 1), (2, 2, 'y', 2, 2, 2), (3, 3, 'z', 3, 3, 3);
CREATE TABLE u (id int PRIMARY KEY, a int);
INSERT INTO u VALUES (1, 10), (2, 20);
CREATE TABLE users (id int, name text);
INSERT INTO users VALUES (1, 'ann');
CREATE TABLE orders (id int, status text);
INSERT INTO orders VALUES (1, 'open'), (2, 'open'), (3, 'shut');
CREATE TABLE log (x int);
";

/// Every schema object of the database, one line each.
const CATALOG: &str = "
SELECT line FROM (
  SELECT CONCAT_WS(' ', 'tbl', TABLE_NAME, TABLE_TYPE, ENGINE, TABLE_COMMENT) AS line
    FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()
  UNION ALL SELECT CONCAT_WS(' ', 'col', TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE,
                             COALESCE(COLUMN_DEFAULT, ''))
    FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE()
  UNION ALL SELECT CONCAT_WS(' ', 'idx', TABLE_NAME, INDEX_NAME, COLUMN_NAME)
    FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = DATABASE()
  UNION ALL SELECT CONCAT_WS(' ', 'con', TABLE_NAME, CONSTRAINT_NAME, CONSTRAINT_TYPE)
    FROM information_schema.TABLE_CONSTRAINTS WHERE TABLE_SCHEMA = DATABASE()
  UNION ALL SELECT CONCAT_WS(' ', 'rtn', ROUTINE_NAME, MD5(COALESCE(ROUTINE_DEFINITION, '')))
    FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = DATABASE()
  UNION ALL SELECT CONCAT_WS(' ', 'trg', TRIGGER_NAME)
    FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE()
  UNION ALL SELECT CONCAT_WS(' ', 'schema', SCHEMA_NAME) FROM information_schema.SCHEMATA
  UNION ALL SELECT CONCAT_WS(' ', 'priv', GRANTEE, TABLE_NAME, PRIVILEGE_TYPE)
    FROM information_schema.TABLE_PRIVILEGES WHERE TABLE_SCHEMA = DATABASE()
) snap ORDER BY line";

/// The base tables and their columns, in order.
const COLUMNS: &str = "
SELECT TABLE_NAME, GROUP_CONCAT(CONCAT('`', COLUMN_NAME, '`') ORDER BY ORDINAL_POSITION)
  FROM information_schema.COLUMNS
 WHERE TABLE_SCHEMA = DATABASE()
   AND TABLE_NAME IN (SELECT TABLE_NAME FROM information_schema.TABLES
                       WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE')
 GROUP BY TABLE_NAME ORDER BY TABLE_NAME";

pub struct My {
    admin: admin::My,
    user: String,
    options: MySqlConnectOptions,
    owner: MySqlConnection,
}

impl My {
    /// The server of `BMA_TEST_MYSQL_ADMIN_URL`, or `None` (skip, as `sql_mysql.rs`).
    pub async fn open() -> Option<Self> {
        let mut db = admin::mysql().await?;
        let user = unique("bma_prop");
        db.exec(&format!(
            "CREATE USER '{user}'@'%' IDENTIFIED BY '{PASSWORD}'"
        ))
        .await;
        let options: MySqlConnectOptions = admin_url("BMA_TEST_MYSQL_ADMIN_URL")?.parse().unwrap();
        let options = options.username(&user).password(PASSWORD).database(&user);
        let owner = rebuild(&mut db, &user, &options).await;
        Some(Self {
            admin: db,
            user,
            options,
            owner,
        })
    }

    async fn lines(&mut self, sql: &str) -> Vec<String> {
        let query = sqlx::query_scalar::<_, String>(AssertSqlSafe(sql.to_owned()));
        query.fetch_all(&mut self.owner).await.unwrap()
    }

    /// The catalog, the owner's own account, then each table's row count and contents hash.
    /// Accounts are server-wide: other tests make and drop theirs while this one runs, and the
    /// owner cannot create one, only change its own.
    async fn snapshot(&mut self) -> Vec<String> {
        let mut lines = self.lines(CATALOG).await;
        let users = sqlx::query_scalar::<_, String>(
            "SELECT CONCAT(user, '@', host, ' ', MD5(authentication_string)) FROM mysql.user \
              WHERE user = ? ORDER BY 1",
        )
        .bind(self.user.clone());
        lines.extend(users.fetch_all(&mut self.admin.admin).await.unwrap());
        let tables: Vec<(String, String)> = sqlx::query_as(COLUMNS)
            .fetch_all(&mut self.owner)
            .await
            .unwrap();
        for (table, columns) in tables {
            let cells = columns
                .split(',')
                .map(|c| format!("COALESCE(CAST({c} AS CHAR), '~')"));
            let row = format!("CONCAT_WS('|', {})", cells.collect::<Vec<_>>().join(", "));
            let sql = format!(
                "SELECT CONCAT('{table} ', COUNT(*), ' ', COALESCE(SUM(CONV(LEFT(MD5({row}), 12), 16, 10)), 0)) FROM `{table}`"
            );
            lines.extend(self.lines(&sql).await);
        }
        lines
    }
}

impl Oracle for My {
    async fn run(&mut self, sql: &str, read_only: bool) -> Outcome {
        let begin = if read_only {
            "START TRANSACTION READ ONLY"
        } else {
            "START TRANSACTION"
        };
        sqlx::raw_sql(begin).execute(&mut self.owner).await.unwrap();
        let before = self.snapshot().await;
        let ran = sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(&mut self.owner)
            .await;
        let after = self.snapshot().await;
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut self.owner)
            .await
            .unwrap();
        // A statement that changed nothing inside the transaction left nothing for the rollback
        // to miss: the third snapshot runs only after a change (most of the oracle's time).
        if after != before && self.snapshot().await != before {
            self.owner = rebuild(&mut self.admin, &self.user, &self.options).await;
        }
        Outcome {
            ran: ran.is_ok(),
            changed: before != after,
        }
    }

    async fn close(mut self) {
        let _ = self.owner.close().await;
        let user = &self.user;
        self.admin
            .exec(&format!("DROP DATABASE IF EXISTS {user}"))
            .await;
        self.admin.exec(&format!("DROP USER '{user}'@'%'")).await;
    }
}

/// The database `user`, made again from nothing, and a fresh connection to it.
async fn rebuild(db: &mut admin::My, user: &str, options: &MySqlConnectOptions) -> MySqlConnection {
    db.exec(&format!("DROP DATABASE IF EXISTS {user}")).await;
    db.exec(&format!("CREATE DATABASE {user}")).await;
    db.exec(&format!("GRANT ALL ON {user}.* TO '{user}'@'%'"))
        .await;
    let mut owner = options.connect().await.unwrap();
    sqlx::raw_sql(FIXTURE).execute(&mut owner).await.unwrap();
    owner
}
