# bma-exec

`ExecRequest`, `ExecResult` and the `Executor` both binaries run: HTTP, SQL, `mcp_http`, presigned links, OAuth custody. The rules are in the root [CLAUDE.md](../../CLAUDE.md).

## The executor

- `ExecRequest`/`ExecResult` v1 and the `Executor` both binaries run: the `http` kind (104/09), `sql` (104/10, `docs/sql-roles.md`), `mcp_http`, reference placeholders, upstream OAuth custody (a connector's binding item and a client secret are items sealed with the injection `oauth_access_token`: the token endpoint routes take no other, and the call routes refuse that one; `refresh` and `forget` post a set's tokens only with the set's binding item in the message and no signed gates on it, and a forget revokes at the endpoint the exchange recorded) and stdio env (104/11).

- `bma_broker::sent` is what a call did (`Trace`: written, approval spent, the last status), and `Executor::run_entered` is the one place that puts it into a refused result (`meta.sent`, `http`). `false` is a promise that the call may be sent again: anything that writes upstream for the call marks it first, in the call's own task (a spawned one is not seen), and what the executor sends on its own account (a token refresh, a session handshake) runs in a `watch` of its own. A refusal before the admission says nothing: its id may have run.

## What a write removes (`src/sql/removed.rs`, `says.rs`, `pg_look.rs`, `my_look.rs`)

- Every `write` and `ddl` statement on a write connection is looked at before it commits. What went and nobody agreed to (`request.removes`) is rolled back: `X_SQL_REMOVES`, with `removed`.
- The text never decides whether anybody looks. It only says what is expected to go, table by table, by OID and not by name.
- Ask only what the call's own session knows (its locks, its counters), and compare it with what they said before the statement. A look at the whole catalog also shows what others do.
- The statement ran in the session that is asked, so nothing of the database may answer in the server's place. Every question is in `pg_questions.rs`, with `pg_catalog.` before each table, function, type and sign; a test there refuses one without. Before you add one, ask of every name, setting and row it reads: can a statement make this say something else? (`tests/sql_removes_tricks.rs`)
- What cannot be seen is `unseen`, never "nothing went", and hides nothing that was seen. A text that alone tells it (MySQL's `DELETE`) says so in `Classified.removes_unseen`, so that nobody is asked twice. Never answer "undone" for what was not (`kept`).
- The live tests need Postgres and MySQL: `--test sql_removes_pg --test sql_removes_text --test sql_removes_hidden --test sql_removes_unseen --test sql_removes_tricks --test sql_removes_alter --test sql_removes_agreed --test sql_removes_gate --test sql_removes_mysql`. `docs/sql-roles.md` has the rules.

## A sealed form at call time (its parts are in `bma-broker`)

- `crates/bma-exec/src/form.rs` runs them in step order.
- `connection.fields` carries the row's plain values.
- `crates/bma-exec/src/secret_use.rs` names every secret of a call, by item and version, in the canonical request (`secrets`), with each plain value the call uses, so an approval covers them.
- `crates/bma-exec/src/call_build.rs` builds a call for every place (body cap, binding, placeholders, a rehearsal of the rules, the canonical request) and `gate_facts.rs` is what a gate rule reads, also for the browser core. The tool of a call is `mcp_body.rs`; how a body's headers say it is written, and a decoded copy to read, is `body_encoding.rs`: a header a server reads the body by belongs in its table.

## `src/presign.rs`, `presign_key.rs`, `presign_message.rs`

- The `s3_presign` kind (104/28): a SigV4 query-string link to one object, signed with a sealed key for service `s3` (an `aws_sigv4` value, or the `sigv4` rule of a form: `presign_key.rs` says which form) by `bma_broker::sigv4_presign` after resolve, an exact binding check and the gate (an overwrite is not a read, so a sealed class gates it).
- Nothing is dialled, the URL is answered once (`sensitive_url`) and never logged.
- `docs/s3-providers.md` holds the provider results and the decisions.
- Live tests need `BMA_TEST_S3_URL` (CI job `s3`, RustFS).
