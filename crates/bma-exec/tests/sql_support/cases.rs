//! Postgres cases too long to sit beside the others in `sql_pg.rs`: the byte budget, a statement
//! error's cause, and a writing function on a write connection. Each takes a superuser
//! connection and a role that owns `table`.

use bma_exec::sql::BYTES_HINT;
use serde_json::{Value, json};

use super::{Login, admin, assert_no_password, code, helper, request, run};

fn place<'a>(db: &'a admin::Pg, role: &'a str) -> Login<'a> {
    Login {
        host: "127.0.0.1",
        port: db.port,
        database: &db.database,
        user: role,
    }
}

/// Rows past `max_response_bytes` end the read: the ones before stay, cut and hinted.
pub async fn the_byte_budget_cuts_wide_rows(db: &admin::Pg, role: &str) {
    // Each line is `["xxx…"]\n`: 1005 bytes. 10 000 bytes hold 9 of the 100 rows.
    let sql = "SELECT repeat('x', 1000) AS wide FROM generate_series(1, 100)";
    let limits = json!({ "max_response_bytes": 10_000 });
    let call = request("postgres", "read", &place(db, role), sql, json!([]), limits);
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), None, "{result:?}");
    let rows = result.sql.as_ref().unwrap();
    assert_eq!((rows.row_count, rows.truncated), (9, true));
    assert_eq!(rows.next.as_deref(), Some(BYTES_HINT));
    assert_eq!(rows.rows_inline.len(), 9);
    assert!(rows.handle.is_none());
}

/// A statement error names the SQLSTATE and a fixed description, never the server's text.
pub async fn a_statement_error_carries_no_row_data(db: &admin::Pg, role: &str) {
    let sql = "SELECT 'row-data-made-up-0001'::int";
    let call = request(
        "postgres",
        "read",
        &place(db, role),
        sql,
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), Some("X_SQL_DIALECT"), "{result:?}");
    assert_eq!(
        result.cause.as_deref(),
        Some("22P02: invalid value for the type")
    );
    assert!(!serde_json::to_string(&result).unwrap().contains("row-data"));
    assert_no_password(&result);
}

/// On a write connection a call outside the pure list is gated as destructive, runs past the
/// gate, and answers class `unknown`.
pub async fn a_writing_function_on_a_write_connection_is_unknown(
    db: &mut admin::Pg,
    role: &str,
    table: &str,
) {
    let function = format!("{role}_w");
    db.exec(&format!(
        "CREATE FUNCTION {function}() RETURNS int LANGUAGE sql VOLATILE \
             AS $$ INSERT INTO {table} VALUES (7) RETURNING n $$"
    ))
    .await;
    db.exec(&format!("ALTER FUNCTION {function}() OWNER TO {role}"))
        .await;
    let sql = format!("SELECT {function}()");
    // What `POST /v1/classify/sql` answers is the class the call runs under.
    let classified = bma_exec::sql::classify(bma_exec::message::Dialect::Postgres, &sql);
    assert_eq!(classified.class, "unknown");
    let call = request(
        "postgres",
        "write",
        &place(db, role),
        &sql,
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), None, "{result:?}");
    let rows = result.sql.as_ref().unwrap();
    assert_eq!(rows.class, "unknown");
    assert_eq!(rows.rows_inline, vec![vec![Value::from(7)]]);
    let count = db.count(&format!("SELECT count(*) FROM {table}")).await;
    assert_eq!(count, 1);
}

/// `COMMIT` has only what is left of the call's deadline (plus the client's grace): a deferred
/// trigger that sleeps at commit time, which `statement_timeout` never covers, is cancelled and
/// nothing is committed.
pub async fn commit_runs_inside_the_deadline(db: &mut admin::Pg, role: &str, table: &str) {
    let function = format!("{role}_slow");
    db.exec(&format!(
        "CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN PERFORM pg_sleep(60); RETURN NULL; END $$"
    ))
    .await;
    db.exec(&format!(
        "CREATE CONSTRAINT TRIGGER {role}_at_commit AFTER INSERT ON {table} \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {function}()"
    ))
    .await;
    // The statement takes 1.5 s of a 2 s deadline; the trigger then sleeps inside `COMMIT`.
    let sql = format!("INSERT INTO {table} SELECT 1 FROM pg_sleep(1.5)");
    let limits = json!({ "deadline_ms": 2000 });
    let call = request(
        "postgres",
        "write",
        &place(db, role),
        &sql,
        json!([]),
        limits,
    );
    let started = std::time::Instant::now();
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), Some("X_SQL_TIMEOUT"), "{result:?}");
    let elapsed = started.elapsed();
    // 2 s deadline + 1.5 s grace + the cancel's round trip.
    let bound = std::time::Duration::from_millis(4500);
    assert!(elapsed < bound, "{elapsed:?}");
    let count = db.count(&format!("SELECT count(*) FROM {table}")).await;
    assert_eq!(count, 0, "nothing was committed");
}

/// Step 4: a `read` runs in a read-only transaction on a write connection too. `lower(1)` is on
/// the pure list, but `lower(integer)` is not a built-in: it resolves to the role's own function
/// (its schema is first on the search path), which writes.
pub async fn a_read_on_a_write_connection_is_read_only(
    db: &mut admin::Pg,
    role: &str,
    table: &str,
) {
    db.exec(&format!("CREATE SCHEMA {role} AUTHORIZATION {role}"))
        .await;
    db.exec(&format!(
        "CREATE FUNCTION {role}.lower(integer) RETURNS int LANGUAGE sql VOLATILE \
             AS $$ INSERT INTO public.{table} VALUES ($1) RETURNING n $$"
    ))
    .await;
    db.exec(&format!(
        "ALTER FUNCTION {role}.lower(integer) OWNER TO {role}"
    ))
    .await;
    let call = request(
        "postgres",
        "write",
        &place(db, role),
        "SELECT lower(1)",
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), Some("X_SQL_READ_ONLY"), "{result:?}");
    let count = db.count(&format!("SELECT count(*) FROM {table}")).await;
    assert_eq!(count, 0);
}

/// A role whose `standard_conforming_strings` is off would read `'a\' -- '` as one literal and
/// run what follows; the session's startup option keeps the server reading what the classifier
/// read: one literal `a\`, then a comment.
pub async fn string_literals_read_as_classified(db: &mut admin::Pg, role: &str) {
    db.exec(&format!(
        "ALTER ROLE {role} SET standard_conforming_strings = off"
    ))
    .await;
    let sql = "SELECT 'a\\' -- ', 2";
    let call = request(
        "postgres",
        "read",
        &place(db, role),
        sql,
        json!([]),
        json!({}),
    );
    let result = run(&helper(), &call).await;
    assert_eq!(code(&result), None, "{result:?}");
    let rows = result.sql.as_ref().unwrap();
    assert_eq!(rows.rows_inline, vec![vec![Value::from("a\\")]]);
}

/// A global `sql_mode` with `NO_BACKSLASH_ESCAPES` and `ANSI_QUOTES` would end `'a\'` early and
/// write a file; the session's pinned mode reads one literal, as the classifier did.
pub async fn mysql_literals_read_as_classified(db: &mut admin::My, login: &Login<'_>) {
    db.exec("SET GLOBAL sql_mode = 'NO_BACKSLASH_ESCAPES,ANSI_QUOTES'")
        .await;
    let sql = "SELECT 'a\\' INTO DUMPFILE \"/tmp/bma-x\" #'";
    let call = request("mysql", "read", login, sql, json!([]), json!({}));
    let result = run(&helper(), &call).await;
    db.exec("SET GLOBAL sql_mode = DEFAULT").await;
    assert_eq!(code(&result), None, "{result:?}");
    let rows = result.sql.as_ref().unwrap();
    let literal = "a' INTO DUMPFILE \"/tmp/bma-x\" #";
    assert_eq!(rows.rows_inline, vec![vec![Value::from(literal)]]);
}
