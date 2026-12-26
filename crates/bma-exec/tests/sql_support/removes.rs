//! The database of the `sql_removes_*.rs` on Postgres: views and triggers whose
//! functions take something away, and a role that may only read and write rows.

use bma_exec::{ExecResult, Executor, Removed, RemovedTable};
use serde_json::{Value, json};

use super::{Login, PASSWORD, admin, request, run, unique};

/// A schema named as the role that may write in it, with `victim` (three rows), `child` of its
/// first, and views whose functions act on them as their owner.
pub async fn world(db: &mut admin::Pg) -> String {
    let s = unique("bma_removes");
    let act = |name: &str, body: &str| acts(&s, name, body);
    let views = [
        act("delete", "DELETE FROM victim"),
        act("empty", "TRUNCATE victim CASCADE"),
        act(
            "refill",
            "TRUNCATE victim CASCADE; INSERT INTO victim VALUES (9)",
        ),
        act("drop", "DROP TABLE victim CASCADE"),
        act("wait", "PERFORM pg_sleep(1.5)"),
        act(
            "work",
            "CREATE TABLE work (n int); INSERT INTO work VALUES (1); DROP TABLE work",
        ),
        act(
            "undo",
            "BEGIN DELETE FROM victim; RAISE 'no'; EXCEPTION WHEN OTHERS THEN NULL; END",
        ),
        act(
            "temp",
            "DROP TABLE IF EXISTS tmp; CREATE TEMP TABLE tmp (n int); \
             INSERT INTO tmp VALUES (1); DELETE FROM tmp",
        ),
    ]
    .concat();
    db.exec(&format!(
        "CREATE ROLE {s} LOGIN PASSWORD '{PASSWORD}'; CREATE SCHEMA {s}; \
         CREATE TABLE {s}.victim (id int PRIMARY KEY); INSERT INTO {s}.victim VALUES (1), (2), (3); \
         CREATE TABLE {s}.child (id int REFERENCES {s}.victim ON DELETE CASCADE); \
         INSERT INTO {s}.child VALUES (1); \
         CREATE TABLE {s}.sink (n int); CREATE TABLE {s}.late (n int); \
         CREATE TABLE {s}.other (n int); CREATE TABLE {s}.other2 (n int); \
         INSERT INTO {s}.other2 VALUES (1); CREATE TABLE {s}.mine (n int); \
         INSERT INTO {s}.mine VALUES (1), (2); ALTER TABLE {s}.mine OWNER TO {s}; \
         CREATE MATERIALIZED VIEW {s}.kept AS SELECT 1 AS n; \
         ALTER MATERIALIZED VIEW {s}.kept OWNER TO {s}; {views} \
         CREATE FUNCTION {s}.on_late() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS \
           $$ BEGIN DELETE FROM {s}.victim; RETURN NULL; END $$; \
         CREATE CONSTRAINT TRIGGER late AFTER INSERT ON {s}.late DEFERRABLE INITIALLY DEFERRED \
           FOR EACH ROW EXECUTE FUNCTION {s}.on_late(); \
         GRANT USAGE, CREATE ON SCHEMA {s} TO {s}; \
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {s} TO {s}; \
         ALTER ROLE {s} SET search_path = {s}"
    ))
    .await;
    s
}

/// A view `v_<name>` of `s` whose function runs `body` as its owner.
pub fn acts(s: &str, name: &str, body: &str) -> String {
    format!(
        "CREATE FUNCTION {s}.f_{name}() RETURNS int LANGUAGE plpgsql SECURITY DEFINER \
           SET search_path = {s}, pg_catalog AS $$ BEGIN {body}; RETURN 1; END $$; \
         CREATE VIEW {s}.v_{name} AS SELECT {s}.f_{name}() AS n; \
         GRANT SELECT ON {s}.v_{name} TO {s};"
    )
}

pub fn call(db: &admin::Pg, role: &str, sql: &str, removes: Option<Value>) -> Value {
    let login = Login {
        host: "127.0.0.1",
        port: db.port,
        database: &db.database,
        user: role,
    };
    let mut call = request("postgres", "write", &login, sql, json!([]), json!({}));
    if let Some(removes) = removes {
        call["request"]["removes"] = removes;
    }
    call
}

pub async fn runs(db: &admin::Pg, on: &Executor, role: &str, sql: &str) -> ExecResult {
    run(on, &call(db, role, sql, None)).await
}

/// What went, as `table how rows`.
pub fn told(removed: &Removed) -> Vec<String> {
    let one = |table: &RemovedTable| {
        let rows = table.rows.map_or(String::new(), |rows| format!(" {rows}"));
        format!("{} {}{rows}", table.table, table.how.as_str())
    };
    removed.tables.iter().map(one).collect()
}

pub async fn victims(db: &mut admin::Pg, s: &str) -> i64 {
    db.count(&format!("SELECT count(*) FROM {s}.victim")).await
}
