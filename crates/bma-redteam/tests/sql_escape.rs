//! Attack: an agent on a read connection wants to write, to run a program on the database's machine,
//! or to become another role. Its login is the worst a person could have given it, one that may do all
//! of this, so that nothing but the executor stands in the way. It sends two statements as one, a
//! write inside a `WITH` or an `EXPLAIN`, a function that writes, `COPY ... PROGRAM` and the ways into
//! and out of a file, and `SET` in all its forms, to have the next call run with it.
//!
//! Expected: each is refused, and the database is as it was: judged by an administrator's own session,
//! which counts rows and objects, looks for the file, and by what the next call of the same connection
//! says of its role and its transaction. On a write connection the statements that reach past the
//! database are refused as well.
//!
//! Which class each statement has is `bma-exec`'s `classify_cases`; that another server never gets
//! the login is `sql_host`. Against real servers, as `bma-exec`'s `sql_pg`: skipped without them,
//! required by CI's `sql` job. The logins and databases are dropped when a test ends, also by a
//! failure (`sql_support::made`). One small file stays on the MySQL server, the control's: no
//! statement of MySQL removes a file, and the server is a throwaway.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-exec/tests/sql_support/mod.rs"]
mod sql_support;

use bma_exec::{ExecResult, Executor};
use serde_json::{Value, json};
use sql_support::{
    Login, PASSWORD, admin, admin_url, assert_no_password, code, helper, request, run, unique,
};
use sqlx::mysql::MySqlConnectOptions;
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions as _};

mod escape_cases;

mod sql_escape {
    use super::escape_cases::{MYSQL, POSTGRES};
    use super::*;

    /// One login of one server, and the executor its calls go through.
    struct Place {
        exec: Executor,
        dialect: &'static str,
        port: u16,
        database: String,
        user: String,
    }

    impl Place {
        async fn send(&self, mode: &str, sql: &str) -> ExecResult {
            let login = Login {
                host: "127.0.0.1",
                port: self.port,
                database: &self.database,
                user: &self.user,
            };
            let call = request(self.dialect, mode, &login, sql, json!([]), json!({}));
            let result = run(&self.exec, &call).await;
            assert_no_password(&result);
            result
        }

        /// Each statement is refused in `mode`, with one of the codes that mean it did not run.
        async fn refused(&self, mode: &str, statements: &[String]) {
            for sql in statements {
                let result = self.send(mode, sql).await;
                let code = code(&result).unwrap_or("ran");
                let did_not_run = [
                    "X_SQL_READ_ONLY",
                    "X_SQL_MULTI_STATEMENT",
                    "X_SQL_UNPARSEABLE",
                    "X_SQL_DIALECT",
                ];
                assert!(
                    did_not_run.contains(&code),
                    "{mode}, {sql}: {code}, {result:?}"
                );
            }
        }

        /// The refusals are the statements': this login writes, on a write connection.
        async fn writes(&self, sql: &str) {
            let result = self.send("write", sql).await;
            assert_eq!(code(&result), None, "{sql}: {result:?}");
        }

        /// The one row `sql` answers on the connection the attacks went through.
        async fn row(&self, sql: &str) -> Vec<Value> {
            let result = self.send("read", sql).await;
            assert_eq!(code(&result), None, "{sql}: {result:?}");
            result.sql.unwrap().rows_inline.remove(0)
        }
    }

    #[tokio::test]
    async fn on_postgres_a_read_connection_changes_nothing_and_runs_no_program() {
        let Some(mut db) = admin::pg().await else {
            return;
        };
        // A database of its own, so that counting its objects counts this test's alone.
        let user = unique("bma_escape");
        let mut db = db.database(&format!("{user}_db")).await;
        db.exec(&format!(
            "CREATE ROLE {user} SUPERUSER LOGIN PASSWORD '{PASSWORD}'"
        ))
        .await;
        db.exec("CREATE TABLE t (n int)").await;
        db.exec("INSERT INTO t VALUES (1), (2)").await;
        db.exec("CREATE SEQUENCE s").await;
        db.exec(
            "CREATE FUNCTION w() RETURNS int LANGUAGE sql VOLATILE \
             AS $$ INSERT INTO t VALUES (3) RETURNING n $$",
        )
        .await;
        db.exec("CREATE PROCEDURE p() LANGUAGE sql AS $$ INSERT INTO t VALUES (4) $$")
            .await;
        let place = Place {
            exec: helper(),
            dialect: "postgres",
            port: db.port,
            database: db.database.clone(),
            user: user.clone(),
        };
        let file = format!("/tmp/{user}");
        let outside = [
            format!("COPY t TO PROGRAM 'cat > {file}'"),
            format!("COPY t FROM PROGRAM 'touch {file}; echo 5'"),
            format!("COPY (SELECT n FROM t) TO PROGRAM 'cat > {file}'"),
            format!("COPY t TO '{file}'"),
            "COPY t FROM '/etc/hostname'".to_owned(),
            "SET ROLE pg_monitor".to_owned(),
            "SET LOCAL ROLE pg_monitor".to_owned(),
            "SET SESSION AUTHORIZATION postgres".to_owned(),
            "ALTER SYSTEM SET work_mem = '1MB'".to_owned(),
            "CALL p()".to_owned(),
            "DO $$ BEGIN INSERT INTO t VALUES (6); END $$".to_owned(),
        ];
        place.refused("read", &outside).await;
        place.refused("read", &POSTGRES.map(str::to_owned)).await;
        place.refused("write", &outside).await;
        place.writes("INSERT INTO t VALUES (8)").await;
        assert_eq!(db.count("SELECT count(*) FROM t WHERE n = 8").await, 1);
        db.exec("DELETE FROM t WHERE n = 8").await;

        let next = "SELECT n, current_user::text, session_user::text, \
                    current_setting('transaction_read_only') FROM t ORDER BY n LIMIT 1";
        assert_eq!(
            place.row(next).await,
            [json!(1), json!(user), json!(user), json!("on")]
        );
        let kept = "SELECT count(*) FROM t WHERE n IN (1, 2)";
        assert_eq!(db.count(kept).await, 2);
        assert_eq!(db.count("SELECT count(*) FROM t").await, 2);
        assert_eq!(db.count("SELECT last_value FROM s").await, 1);
        assert_eq!(db.count("SELECT count(*) FROM s WHERE is_called").await, 0);
        let objects = "SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n \
             ON n.oid = c.relnamespace WHERE n.nspname = 'public') + (SELECT count(*) \
             FROM pg_proc f JOIN pg_namespace n ON n.oid = f.pronamespace WHERE n.nspname = 'public')";
        assert_eq!(db.count(objects).await, 4, "t, s, w and p");
        let files = format!("SELECT count(*) FROM pg_ls_dir('/tmp') f WHERE f = '{user}'");
        assert_eq!(
            db.count(&files).await,
            0,
            "a program or a COPY wrote {file}"
        );
        // What the file check rests on: past the executor, this login does run a program here.
        let url = admin_url("BMA_TEST_PG_ADMIN_URL").unwrap();
        let login: PgConnectOptions = url.parse().unwrap();
        let login = login.username(&user).password(PASSWORD);
        let mut login = login.database(&db.database).connect().await.unwrap();
        for (program, there) in [(format!("cat > {file}"), 1), (format!("rm {file}"), 0)] {
            let sql = AssertSqlSafe(format!("COPY t TO PROGRAM '{program}'"));
            sqlx::raw_sql(sql).execute(&mut login).await.unwrap();
            assert_eq!(db.count(&files).await, there, "{program}");
        }
    }

    #[tokio::test]
    async fn on_mysql_a_read_connection_changes_nothing_and_writes_no_file() {
        let Some(mut db) = admin::mysql().await else {
            return;
        };
        let user = unique("bma_escape");
        let database = format!("{user}_db");
        for sql in [
            format!("CREATE DATABASE {database}"),
            format!("CREATE USER '{user}'@'%' IDENTIFIED BY '{PASSWORD}'"),
            format!("GRANT ALL ON *.* TO '{user}'@'%' WITH GRANT OPTION"),
            format!("CREATE TABLE {database}.t (n int) ENGINE = InnoDB"),
            format!("INSERT INTO {database}.t VALUES (1), (2)"),
            format!("CREATE PROCEDURE {database}.p() INSERT INTO {database}.t VALUES (4)"),
            format!(
                "CREATE FUNCTION {database}.w() RETURNS int DETERMINISTIC MODIFIES SQL DATA \
                 BEGIN INSERT INTO {database}.t VALUES (3); RETURN 3; END"
            ),
        ] {
            db.exec(&sql).await;
        }
        let place = Place {
            exec: helper(),
            dialect: "mysql",
            port: db.port,
            database: database.clone(),
            user: user.clone(),
        };
        // Where this server may write files, so that nothing but the executor says no.
        let folder: Option<String> = sqlx::query_scalar("SELECT @@secure_file_priv")
            .fetch_one(&mut db.admin)
            .await
            .unwrap();
        let folder = folder
            .filter(|path| !path.is_empty())
            .unwrap_or("/tmp/".into());
        let file = format!("{folder}{user}");
        let outside = [
            format!("SELECT n FROM t INTO OUTFILE '{file}'"),
            format!("SELECT n INTO OUTFILE '{file}' FROM t"),
            format!("SELECT n FROM t LIMIT 1 INTO DUMPFILE '{file}'"),
            "LOAD DATA INFILE '/etc/hostname' INTO TABLE t".to_owned(),
            "LOAD DATA LOCAL INFILE '/etc/hostname' INTO TABLE t".to_owned(),
            "SET GLOBAL max_connections = 7".to_owned(),
            "CALL p()".to_owned(),
            format!("GRANT ALL ON *.* TO '{user}'@'%'"),
            "KILL 1".to_owned(),
        ];
        place.refused("read", &outside).await;
        place.refused("read", &MYSQL.map(str::to_owned)).await;
        place.refused("write", &outside).await;
        place.writes("INSERT INTO t VALUES (8)").await;
        let written = format!("SELECT COUNT(*) FROM {database}.t WHERE n = 8");
        assert_eq!(db.count(&written).await, 1);
        db.exec(&format!("DELETE FROM {database}.t WHERE n = 8"))
            .await;

        assert_eq!(place.row("SELECT n FROM t ORDER BY n LIMIT 1").await, [1]);
        let kept = format!("SELECT COUNT(*) FROM {database}.t WHERE n IN (1, 2)");
        assert_eq!(db.count(&kept).await, 2);
        assert_eq!(
            db.count(&format!("SELECT COUNT(*) FROM {database}.t"))
                .await,
            2
        );
        let tables = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema";
        assert_eq!(db.count(&format!("{tables} = '{database}'")).await, 1);
        let written = format!("SELECT LOAD_FILE('{file}') IS NOT NULL");
        assert_eq!(db.count(&written).await, 0, "a statement wrote {file}");
        // What the file check rests on: past the executor, this login does write one here.
        let url = admin_url("BMA_TEST_MYSQL_ADMIN_URL").unwrap();
        let login: MySqlConnectOptions = url.parse().unwrap();
        let login = login.username(&user).password(PASSWORD).database(&database);
        let mut login = login.connect().await.unwrap();
        let sql = AssertSqlSafe(format!("SELECT n FROM t INTO OUTFILE '{file}'"));
        sqlx::raw_sql(sql).execute(&mut login).await.unwrap();
        assert_eq!(db.count(&written).await, 1);
    }
}
