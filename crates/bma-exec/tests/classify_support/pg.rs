//! The Postgres oracle: a throwaway database owned by a throwaway login role (no superuser, so
//! no program or server file is reachable). Each statement runs inside a transaction that is
//! rolled back, between two snapshots taken inside it.

use sqlx::postgres::{PgConnectOptions, PgConnection};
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
CREATE SEQUENCE s;
CREATE MATERIALIZED VIEW mv AS SELECT id FROM t;
CREATE FUNCTION my_func() RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION w() RETURNS int LANGUAGE sql VOLATILE AS 'INSERT INTO log VALUES (1) RETURNING x';
";

/// Every schema object and grant of the database, and the owner's own role, one line each.
/// Roles are server-wide: other tests make and drop theirs while this one runs, and the owner
/// cannot create a role (no `CREATEROLE`), only change its own.
const CATALOG: &str = "
SELECT coalesce(string_agg(line, E'\\n' ORDER BY line), '') FROM (
  SELECT 'rel ' || n.nspname || '.' || c.relname || ' ' || c.relkind::text || ' '
         || coalesce(obj_description(c.oid), '') AS line
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%'
  UNION ALL SELECT 'col ' || table_schema || '.' || table_name || '.' || column_name || ' '
         || data_type || ' ' || is_nullable || ' ' || coalesce(column_default, '')
    FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
  UNION ALL SELECT 'con ' || table_name || '.' || constraint_name || ' ' || constraint_type
    FROM information_schema.table_constraints
   WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
  UNION ALL SELECT 'priv ' || grantee || ' ' || table_name || ' ' || privilege_type
    FROM information_schema.table_privileges
   WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
  UNION ALL SELECT 'schema ' || nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg_t%'
  UNION ALL SELECT 'role ' || rolname || ' ' || rolsuper::text || rolcreaterole::text || rolcanlogin::text
         || coalesce(array_to_string(rolconfig, ','), '')
    FROM pg_roles WHERE rolname = current_user
  UNION ALL SELECT 'fn ' || p.proname || ' ' || md5(p.prosrc) FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'
  UNION ALL SELECT 'trg ' || tgname FROM pg_trigger WHERE NOT tgisinternal
) lines";

/// A statement per table and sequence that reads its row count and a hash of its contents.
const CONTENTS: &str = "
SELECT CASE WHEN c.relkind = 'S'
            THEN format('SELECT %L || '' '' || last_value::text || '' '' || is_called::text FROM %I.%I',
                        c.relname, n.nspname, c.relname)
            ELSE format('SELECT %L || '' '' || count(*)::text || '' '' || coalesce(md5(string_agg(x::text, '','' ORDER BY x::text)), '''') FROM %I.%I x',
                        c.relname, n.nspname, c.relname) END
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE c.relkind IN ('r', 'm', 'p', 'S')
   AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%'
 ORDER BY 1";

pub struct Pg {
    admin: admin::Pg,
    role: String,
    owner: PgConnection,
}

impl Pg {
    /// The database of `BMA_TEST_PG_ADMIN_URL`, or `None` (skip, as `sql_pg.rs`).
    pub async fn open() -> Option<Self> {
        let mut db = admin::pg().await?;
        let role = unique("bma_prop");
        db.exec(&format!("CREATE ROLE {role} LOGIN PASSWORD '{PASSWORD}'"))
            .await;
        db.exec(&format!("CREATE DATABASE {role} OWNER {role}"))
            .await;
        let options: PgConnectOptions = admin_url("BMA_TEST_PG_ADMIN_URL")?.parse().unwrap();
        let options = options.username(&role).password(PASSWORD).database(&role);
        let mut owner = options.connect().await.unwrap();
        sqlx::raw_sql(FIXTURE).execute(&mut owner).await.unwrap();
        Some(Self {
            admin: db,
            role,
            owner,
        })
    }

    async fn lines(&mut self, sql: &str) -> Vec<String> {
        let query = sqlx::query_scalar::<_, String>(AssertSqlSafe(sql.to_owned()));
        query.fetch_all(&mut self.owner).await.unwrap()
    }

    /// The catalog, then every table's and sequence's line.
    async fn snapshot(&mut self) -> Vec<String> {
        let mut lines = self.lines(CATALOG).await;
        for statement in self.lines(CONTENTS).await {
            lines.extend(self.lines(&statement).await);
        }
        lines
    }
}

impl Oracle for Pg {
    async fn run(&mut self, sql: &str, read_only: bool) -> Outcome {
        let begin = if read_only {
            "BEGIN READ ONLY"
        } else {
            "BEGIN"
        };
        sqlx::raw_sql(begin).execute(&mut self.owner).await.unwrap();
        let before = self.snapshot().await;
        sqlx::raw_sql("SAVEPOINT p")
            .execute(&mut self.owner)
            .await
            .unwrap();
        let ran = sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(&mut self.owner)
            .await;
        if ran.is_err() {
            sqlx::raw_sql("ROLLBACK TO SAVEPOINT p")
                .execute(&mut self.owner)
                .await
                .unwrap();
        }
        let after = self.snapshot().await;
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut self.owner)
            .await
            .unwrap();
        Outcome {
            ran: ran.is_ok(),
            changed: before != after,
        }
    }

    async fn close(mut self) {
        let _ = self.owner.close().await;
        let role = &self.role;
        self.admin
            .exec(&format!("DROP DATABASE {role} WITH (FORCE)"))
            .await;
        self.admin.exec(&format!("DROP ROLE {role}")).await;
    }
}
