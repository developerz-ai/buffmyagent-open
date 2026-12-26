# SQL connections: roles and how a statement runs

An agent can run one SQL statement at a time against your Postgres or MySQL database without ever holding the password. The executor (the desktop helper or the cloud sidecar) opens the connection, runs the statement and returns the rows. This page is the role setup to copy, then what the executor does and does not promise.

Code: `crates/bma-exec/src/sql/`. Tests: `crates/bma-exec/tests/sql_pg.rs`, `sql_mysql.rs`, `classify_cases.rs`.

## The four layers

Each layer holds on its own. The strongest is the one you set up.

| # | Layer | Read connection | Write connection |
|---|---|---|---|
| 1 | The database role, below | `SELECT` only, on the schemas you choose | The grants you choose. Never a superuser, never the schema's owner |
| 2 | The transaction | Postgres: the session starts with `default_transaction_read_only = on`, then `BEGIN READ ONLY`. MySQL: `SET SESSION TRANSACTION READ ONLY`, then `START TRANSACTION READ ONLY` (the session setting is what refuses DDL: MySQL commits a transaction before a DDL statement and runs it outside). Always `ROLLBACK` | `BEGIN`, `COMMIT` on success, `ROLLBACK` on error and when it would remove what nobody was asked about (below) |
| 3 | Timeouts | Postgres: `SET LOCAL statement_timeout` (the call's deadline), `lock_timeout = 5s`, `idle_in_transaction_session_timeout`. MySQL: `max_execution_time`, `innodb_lock_wait_timeout = 5`, `lock_wait_timeout = 5`, and a client timer that sends `KILL QUERY` | Same |
| 4 | The classifier | Only `read` runs | `admin` is refused, `destructive` and `unknown` pass the "Destroying data" gate first, and so does any statement that calls a function off the pure list (below) |

A function called from a `SELECT` can write (`SELECT my_func()`, `SELECT lo_unlink(1)`). `dblink*` is not in that group: it opens its own session, where this call's read-only transaction does not reach, so a call to it is `admin` on every connection. The classifier cannot see into it. On a read connection layers 1 and 2 stop it: `sql_pg.rs` and `sql_mysql.rs` prove layer 2 alone, a role that owns the table runs a writing function on a read connection and gets `X_SQL_READ_ONLY`, and `src/sql/read_only_tests.rs` sends a plain `INSERT` (and, on MySQL, `CREATE TABLE` and `DROP TABLE`) straight into a read session past the classifier, refused the same way. A statement classed `read` runs in a read-only transaction on a write connection as well, which also stops a pure-looking call that resolves to a user's own function (`lower(1)` when the role defines `lower(integer)`). On a write connection only what a call removes is held back (below), so a `read`, `write` or `ddl` statement that calls a function off the pure list of its dialect (`crates/bma-exec/src/sql/calls.rs`: aggregates, window functions, text, numbers, dates, JSON, arrays, `generate_series`; not `nextval` or `currval`, which name a sequence; unqualified or `pg_catalog.` names only; on MySQL and MariaDB unquoted and directly before the `(`, since a quoted name, or one with a space behind it, is a stored function's there, so `COUNT (*)` is asked for and `COUNT(*)` is not; a name that only the other dialect has built in is a user's function) is treated as `unknown`: gated as `destructive`, and its result's class is `unknown`. `Classified.calls_functions` says so. If this fires on ordinary work, add the function to the list by the rule written above it, which `calls_tests.rs` holds against real servers; do not loosen the rule.

## What a write removes

A statement runs what the database's owner attached to it: triggers, column defaults, functions behind views, casts and operators. None of that is in its text. So on a write connection every `write` and `ddl` statement is looked at before it commits. Its text only says what is expected to go. If anything else went, all of it is rolled back and answered as `X_SQL_REMOVES`, with what it was in `removed`. The caller asks a person, and sends the call again with `removes`.

| | Postgres | MySQL and MariaDB |
|---|---|---|
| Looked at | `write` and `ddl` | `write`. A `ddl` statement commits itself, so `CREATE TABLE ... AS SELECT` is `unknown` and passes the gate first |
| How | The locks the session holds name every table it touched. The server's counter, read before the statement and after it, says how many rows went from each. What a table was, and its name, a second session says, which still sees it as it was | The server counts each `DELETE` and `REPLACE` a session runs, in a trigger or a function too. Rows that a foreign key takes along are in no counter, so a text with a `DELETE` or a `REPLACE` is asked about before it runs |
| Expected | As many rows of the table a `DELETE` or `MERGE` is about, with its partitions, as the statement reports. A new file for the table of an `ALTER TABLE` | No `DELETE` and no `REPLACE` |
| `removed` | `tables`: `schema`, `table`, `how` (`deleted` with `rows`, `emptied`, `dropped` or `columns_dropped`), at most 64, and `more`. One table can stand there twice, emptied and without a column. A composite type that lost an attribute, or was dropped, stands there like a table. With `unseen` when there may be more than was seen | `unseen` |
| `removes` | `{"tables": [{"schema", "table", "how"}]}`. It holds to the tables and to how each goes, not to the number of rows. Where the answer said `unseen` too, `"unseen": true` beside it | `{"unseen": true}` |

- **`removes` is part of the request's hash, and the gate takes the call as `destructive`.** A yes to the write is no yes to what goes with it. More than was agreed to is rolled back and answered again, with all of it. With a statement that is not looked at, `removes` is refused.
- **A statement whose text removes is gated as `destructive` too, whatever its first word**: a `DELETE` with a `WHERE`, a `REPLACE`, a `CREATE TABLE` around a `DELETE`. `/v1/classify/sql` says so in `removes`.
- **On MySQL and MariaDB a text that deletes is `unseen` from the start.** A foreign key can take rows along in a database the login may not see, and the server tells it neither the key nor the rows. `/v1/classify/sql` says so in `removes_unseen`, before anybody is asked. So the first question says it too, and the call carries `"removes": {"unseen": true}`. One yes holds for both.
- **`cannot_agree` says that no yes can cover it**: more than 64 tables went, so split the write, or a table's name holds the login's password and is not shown. Then nobody is to be asked for one.
- **A `DELETE` inside a `WITH` reports no rows of its own**, so its table is named with its rows, like any other.
- **Where nobody can see, the answer says `unseen`**, beside what was seen. A yes to one of the two is no yes to the other. So it is:
  - on MySQL, for a text with a `DELETE` or a `REPLACE`, and when a trigger or a function ran one
  - on Postgres, with `track_counts` off, for a write to a foreign table or to a table of another storage engine, for triggers that find no end, and without a second session on the same server where one is needed
  - on CockroachDB, YugabyteDB, Greenplum, Redshift, Vitess, a Postgres with Citus, and a server that speaks like MySQL and lacks its counters. There every write asks, before it runs, and "Test connection" says so
- **An ordinary `INSERT` or `UPDATE` does not ask**, on MySQL and MariaDB either. A login with every right on one database is enough. Foreign keys that cascade, triggers that keep a date, a sum or a log, `ON DUPLICATE KEY UPDATE` and MyISAM tables change nothing about that. It asks where a trigger or a function deletes.
- **`kept` says that a part could not be rolled back**: a table whose engine has no rollback, such as MyISAM. That part is done, so look at it before the call is sent again.
- **PlanetScale's MySQL and TiDB run no triggers and no stored functions**, so there only a text with a `DELETE` or a `REPLACE` asks.
- **Names in `removed` are the database's text**, as they were before the statement. They are scrubbed, and the answer is flagged `untrusted_content`. Where no second session can say what a table was called, its rows stand under the name it has after the statement, which the statement may have changed. The answer is `unseen` then: do not take the name for the one you know.
- **A row that moves to another partition counts as removed**, from the one it leaves. A `DROP`, a `TRUNCATE` and a `DELETE` without a `WHERE` are asked for by their text.

### What it does not hold

Read this before you connect a database whose triggers and functions you do not know. In these cases a write is done and nobody was asked:

- **An `UPDATE` with a `WHERE` is not asked about, however much it overwrites.** A changed row is not a removed one, and what stood in it before is gone all the same. Give the login `UPDATE` only on the tables, or the columns, that an agent may change.
- **A yes names tables, not a number of rows.** Between the question and the answer a table may have grown, and then more rows go than the person read.
- **What a trigger or a function does over another session or on another server** is not in this session's locks and counters. It is not undone either.
- **Deletions while a function of a superuser has the server's counters switched off, and what such a function writes into the server's own catalog.** Only a superuser can do either.
- **Rows that a rule on a table deletes from its own partitions in place of the statement's own.** They count as the rows the statement reports.
- **A function, a trigger, a policy or an index that goes.** They hold no data, so they are not named.

The first lock is what the login may do. This is the second.

`crates/bma-exec/tests/sql_removes_*.rs` hold each of these against real servers.

## Postgres roles

Run these as the database's owner, not through an agent. Replace `app`, `public` and the passwords: a placeholder in angle brackets is not valid SQL, so a block run unedited fails instead of creating a role with a published password.

`buffmyagent db role postgres` (or `mysql`) prints the same blocks with a new password for each role, made on your machine. The statements go to stdout and the passwords to stderr, so `buffmyagent db role postgres | psql ...` never sends a password to the server, where a failed statement would be logged. The Postgres statements carry each password's SCRAM-SHA-256 verifier, which Postgres stores as is, and `REVOKE CREATE ON SCHEMA public FROM PUBLIC`. The MySQL statements keep the placeholders: type each password from stderr, in quotes, where its placeholder is, and the host where `<host>` is.

A read connection:

```sql
CREATE ROLE agent_read LOGIN PASSWORD <a long password>;
GRANT CONNECT ON DATABASE app TO agent_read;
GRANT USAGE ON SCHEMA public TO agent_read;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO agent_read;
ALTER ROLE agent_read SET default_transaction_read_only = on;
```

A write connection, with only the grants it needs:

```sql
CREATE ROLE agent_write LOGIN PASSWORD <another long password>;
GRANT CONNECT ON DATABASE app TO agent_write;
GRANT USAGE ON SCHEMA public TO agent_write;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agent_write;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO agent_write;
```

Do not grant `CREATE` on the schema, `TRUNCATE`, ownership of any table, `pg_read_server_files`, `pg_write_server_files`, `pg_execute_server_program` or membership in another role.

## MySQL users

```sql
CREATE USER 'agent_read'@<host> IDENTIFIED BY <a long password>;
GRANT SELECT ON app.* TO 'agent_read'@<host>;

CREATE USER 'agent_write'@<host> IDENTIFIED BY <another long password>;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'agent_write'@<host>;
```

Do not grant `FILE`, `SUPER`, `PROCESS`, `CREATE USER`, `GRANT OPTION`, `DROP` or `ALTER`. `<host>` is the executor's address in quotes, or `'%'` for any; narrow it when you can. Every statement carries a placeholder on purpose: run unedited, even with `mysql --force`, none succeeds, so no `GRANT` line can create a user without a password on a server that still lets `GRANT` create accounts.

"Test connection" (`probe`) reports `is_superuser`, `can_create`, `can_write_any`, the server version and `removals_unseen` (the server cannot say what a write removes), in a read-only session. A read connection whose role can write, create or administer gets a warning pointing here. It does not block. A write connection to a server that does not say what a write removes gets a warning too.

## The sealed item

| Field | Value |
|---|---|
| Injection | `sql_password`. Any other injection is `X_SECRET_FORMAT_UNSUPPORTED` |
| Value | The JSON object `{"user": "agent_read", "password": "..."}`. The vault's binding has no user field, so the user travels inside the sealed value, as the `aws_sigv4` value does. Any other shape is `X_SECRET_FORMAT_UNSUPPORTED`; a password under 4 bytes is `X_SECRET_VALUE_INVALID` (it could not be scrubbed) |
| Binding | Exactly one host and one port, and the database. No database is `X_SECRET_FORMAT_UNSUPPORTED` |
| `allow_private` | Only for a database on your own machine or network, used through the desktop helper with the connection marked local on that PC |

The connection row names the same one host and port; the resolver refuses a row whose hosts differ from the sealed ones, and the sealed binding must admit the row's host and port. A connection without a secret is refused for SQL with `X_SECRET_NOT_FOUND` (cause `sql needs a secret`). The connection's scope `mode` (`read` or `write`) decides which column of the tables here applies.

## What each class does

The classes are the vocabulary the gate matches on. `crates/bma-exec/tests/classify_cases.rs` holds the table of statements.

| Class | Statements | Read connection | Write connection |
|---|---|---|---|
| `read` | `SELECT` without `INTO` and without a locking clause, `SHOW`, `DESCRIBE`, `EXPLAIN` whose every option only shapes the plan (`FORMAT`, `VERBOSE`, `COSTS`, `SETTINGS`, `BUFFERS`, `WAL`, `TIMING`, `SUMMARY`, `MEMORY`, `SERIALIZE`, `GENERIC_PLAN`), `VALUES`, `WITH` whose every part reads | Runs | Runs in a read-only transaction (`unknown`, and writable past the gate, when it calls a function off the pure list) |
| `write` | `INSERT`, `UPDATE` or `DELETE` with a `WHERE`, `MERGE`, `SELECT ... FOR UPDATE` or `FOR SHARE`, `LOCK`, `EXPLAIN` of a write with `ANALYZE`, `ANALYSE` (any value) or an option not in the plan-only list | `X_SQL_READ_ONLY` | Runs, unless it removes what its text does not say (above) |
| `ddl` | `CREATE` of a table, view, index, schema, sequence, type or domain (not `OR REPLACE` or `OR ALTER`), `ALTER TABLE` that only adds, `COMMENT`, `SELECT INTO` | `X_SQL_READ_ONLY` | Runs, unless it removes what its text does not say (above, Postgres) |
| `destructive` | `DROP`, `TRUNCATE`, `RENAME`, `DELETE` or `UPDATE` with no `WHERE`, `MERGE ... ON TRUE` with an unconditioned `WHEN MATCHED THEN DELETE` (another always-true join, such as `ON 1 = 1`, stays `write`), `CREATE OR REPLACE` or `OR ALTER` of anything (what was there is lost: MariaDB drops the table with its rows, and a `SCHEMA` there is a whole database), any other `ALTER`, `ALTER VIEW` included | `X_SQL_READ_ONLY` | Runs past the "Destroying data" gate |
| `admin` | `GRANT`, `REVOKE`, `SET ROLE`, `SET SESSION AUTHORIZATION`, `SET GLOBAL`, roles and users, `CREATE`, `ALTER` and `DROP POLICY`, `ALTER TABLE` that turns row security off or no longer forces it (both open rows to whoever could not see them, as a grant does), `ALTER SYSTEM`, extensions, `COPY` to or from a file or program, `LOAD DATA`, `INTO OUTFILE` and `DUMPFILE`, `CALL`, `DO`, `LISTEN`, `NOTIFY`, `VACUUM`, `ANALYZE`, `KILL` | `X_SQL_READ_ONLY` | `X_SQL_DIALECT`: run these yourself |
| `unknown` | Did not parse, or not in this table (`SET`, `BEGIN`, `PREPARE`, `EXECUTE`); a definition of code run later (`CREATE FUNCTION`, `PROCEDURE`, `TRIGGER`, `RULE`, `OPERATOR`, `CAST`, `AGGREGATE`, MySQL's `CREATE TRIGGER ... FOR EACH ROW DELETE ...`), whose body acts on a later call or event out of the classifier's sight; on a write connection, a `read`, `write` or `ddl` statement that calls a function off the pure list | `X_SQL_UNPARSEABLE` | Gated as `destructive`, then runs. The result's class stays `unknown` |

- `bma_exec::sql::classify_for(dialect, sql, mode)` is the one classification: the executor runs a call under exactly the class it answers, and `POST /v1/classify/sql` answers with it. `classify(dialect, sql)` is `classify_for` on a write connection, the class a gate sees. A `CREATE EVENT` is `admin`.
- The text is parsed with `sqlparser` in the request's dialect and the whole tree is walked: a `DELETE` inside a `WITH`, a locking clause in a subquery, a `SELECT INTO` anywhere raises the class. Keywords in strings, quoted names, comments and dollar-quoted bodies are not keywords. MySQL's executable comments (`/*!50000 DROP TABLE t */`) are read as the code the server runs. MariaDB's (`/*M!100100 ... */`), which the parser cannot expand, make the statement `unknown`.
- The server reads quotes and backslashes as the classifier did. Every Postgres session starts with `standard_conforming_strings = on` (a startup option, which wins over a database or role setting). Every MySQL session pins `sql_mode` to MySQL 8's default (`ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION`), so a global `NO_BACKSLASH_ESCAPES`, `ANSI_QUOTES` or `ANSI` cannot end a string literal where the classifier saw it go on. A statement that relied on a different global mode behaves as under the default.
- More than one statement is `X_SQL_MULTI_STATEMENT` before anything is resolved or dialed. The text is then sent as one prepared statement (Postgres extended protocol, MySQL binary protocol), which refuses a second statement on its own.
- `COPY ... FROM STDIN` and `TO STDOUT` are classified but refused with `X_SQL_DIALECT`: there is no stream to carry them.
- The parsed tree only classifies. The database receives the caller's exact text.

## Parameters and rows

Parameters are the canonical request's own form: `[{"t": "int8", "v": "42"}, {"t": "null", "v": null}]`, with `t` one of `null`, `bool`, `int8`, `float8`, `numeric`, `text`, `bytea` (base64url), `timestamptz` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) and `jsonb` (canonical JSON text). Every value is a string in its one spelling, so the hash an approval binds and the value the database receives come from the same text. On Postgres each value is bound under its type's oid (a null under oid 0, so the server infers its type); on MySQL a `numeric` or `timestamptz` is bound as text, which the server converts exactly (the session's time zone is UTC).

Rows: `max_rows` defaults to 1000, ceiling 100000, zero is refused. Numbers beyond 2^53 and decimals are strings, bytes base64url, timestamps ISO 8601 (`Z` when the value is an instant: Postgres `timestamptz`, MySQL `TIMESTAMP`), JSON parsed. A type the encoder does not read is `{"unsupported_type": "<name>"}`: cast it to text in the statement. A cut set has `truncated: true` and `next: "add LIMIT and OFFSET or raise max_rows"`. Rows are scrubbed and written as JSON lines while they are read, and the lines never pass `limits.max_response_bytes`: a row that would pass it ends the read, the rows before it are kept (they are valid), and the result has `truncated: true` with `next: "add LIMIT and OFFSET or select fewer columns: the rows passed max_response_bytes"`. A call so holds at most that many bytes of lines, plus the rows it keeps as values (all of them while they fit in `inline_bytes`, then only the first 20). One row is the exception: the driver decodes it whole before its line is measured, so a single wide row (a large `text`, `bytea` or `json` value) sits in memory at its full size before the cap refuses it. The bound is the server's: up to 1 GB per field on Postgres, `max_allowed_packet` on MySQL (64 MB by default). Size the executor's memory for a few such rows per concurrent call (plan 112), or keep wide columns out of agent-facing roles. A per-session `temp_file_limit` would not help (it bounds the server's temporary files, not a row on the wire, and needs a superuser), so none is set. Over `inline_bytes`, every line goes to a handle and the result keeps the first 20. Every string value, every JSON object key and every column name is scrubbed of the password's forms.

## Connection and TLS

- The address goes through the broker's resolver and screen (`bma_broker::screen`, slice 04) before any socket is opened. On the cloud profile a metadata, link-local, loopback or private answer is `X_HOST_PRIVATE_ADDRESS`; one refused answer refuses the call.
- The driver dials the screened address only: Postgres with `hostaddr`, MySQL with the address as host. TLS still verifies the bound name: Postgres `host` is the bound name, MySQL `tls_sni_servername` is. So a name is resolved once, by the broker, and there is no window between the check and the dial. This needs `sqlx` 0.9.1 or later (`Cargo.lock` pins 0.9.1).
- TLS is required, `sslmode=verify-full` equivalent: the chain against the bundled webpki roots (rustls, aws-lc-rs; never the system store), the name against the bound host.
- The one exception: a loopback or private address on the helper profile, with `allow_private` in the sealed binding and the connection marked local at that PC. On a loopback address the connection uses TLS when the server offers it, unverified, and plain TCP when it does not. On any other private address (the LAN, a VPN) TLS is required, unverified: Postgres `sslmode=require`, MySQL `REQUIRED`. A public address is always verified, even on the helper.
- Residual risk on a private address: `sqlx` 0.9.1 answers whatever password challenge the server sends (Postgres cleartext and MD5, MySQL `mysql_native_password`) and offers no hook to refuse all but SCRAM, and with no CA field there is nothing to verify the server's certificate against. Required TLS keeps the password off the wire for a passive listener, but an active impostor at that address, with any certificate, can ask for the password in cleartext (Postgres) or for a challenge response it can attack offline. Mitigation on your side: set `password_encryption = scram-sha-256` and `scram-sha-256` in `pg_hba.conf` (MySQL: `caching_sha2_password`), and bind `allow_private` only to addresses you control. Follow-up: verify a private server's certificate once the vault carries a CA, and refuse non-SCRAM authentication when the driver allows it.
- Errors while connecting are fixed causes, never the driver's text, the host or the connection string: `unreachable`, `database not found` and `no access to the database` as `X_SQL_CONNECT`, `authentication failed` as `X_SQL_LOGIN_REFUSED`, `tls handshake failed` as `X_HOST_TLS`. A refused login is a wrong user or password, a role that may not log in, a locked account or an expired password: try another login, not again. Postgres gives the same class of error when `pg_hba.conf` has no rule for the caller's address, user and database, so look there when the login is right. Five in a row open the connection's breaker for 30 seconds, as five lost connections do. A statement's error is its SQLSTATE (and MySQL's error number) with a fixed description of that code or its class, such as `22P02: invalid value for the type`: never the server's message, which quotes row data and object names. A syntax error keeps only its position.
- Postgres options read nothing from the executor's environment: `sqlx` starts them from `PGHOST`, `PGHOSTADDR`, `PGPORT`, `PGUSER`, `PGPASSWORD`, `PGDATABASE`, `PGSSLMODE`, `PGSSLROOTCERT`, `PGAPPNAME`, `PGSSLCERT`, `PGSSLKEY` and `PGOPTIONS`, and the executor replaces every one it can (the root certificate with an empty PEM, so no root joins the bundled ones). `PGSSLCERT`, `PGSSLKEY` and `PGOPTIONS` have no setter that clears them, so when one is set the call is refused, `X_SQL_CONNECT` with cause `PGOPTIONS, PGSSLCERT or PGSSLKEY is set in the executor's environment`. Unset them for the helper. MySQL's options read no environment.

## Timeouts and cancelling

The deadline is `limits.deadline_ms`: 30 s by default, 600 s at most. On Postgres the server's `statement_timeout` is the deadline and fires first; a client timer 1.5 s later cancels from a second connection (`pg_cancel_backend`). On MySQL the client timer is the deadline and sends `KILL QUERY` from a second connection, because an interrupted `SLEEP` returns instead of failing; `max_execution_time` (1.5 s later, `SELECT` only) is the server's backstop. Either way the answer is `X_SQL_TIMEOUT`. The whole session, from the dial through the setup statements, the caller's statement and `COMMIT`, runs inside the deadline plus that 1.5 s: past it the cancel runs. Postgres never applies `statement_timeout` to `COMMIT` (deferred triggers run there too), so `COMMIT` has only what is left of the client's deadline and a cancel rolls it back (`sql_pg.rs`, `commit_runs_inside_the_deadline`). "Test connection" runs inside the same deadline. When the call itself is dropped mid-statement (the tunnel request was cancelled), the same cancel runs in the background.

## Pools and the password's lifetime

Sessions are pooled by slice 19 (`crates/bma-exec/src/sql/pool.rs`). A session's key is the org, the connection, the database role, the secret version, the dialect, the read-only start option, the bound place and the screened addresses: two callers share a session only when all of them match, so read and write roles never share and a rotated password opens new sessions. Bounds: 4 sessions per key, 5 s to wait for one (then `X_SQL_TIMEOUT` with `meta.pool` and `retry_after_ms`), 5 minutes idle, 30 minutes of life, 200 per sidecar and 32 per helper, one tenth of that per org. Before reuse a Postgres session runs `DISCARD ALL` (settings, prepared statements, temporary tables, advisory locks, listeners); a reset that fails drops the session, and so does any call that ended in an error. MySQL's reset is `COM_RESET_CONNECTION`, which `sqlx` cannot send, so a MySQL session is closed after its call and never reused. `secret.evict`, a version change, a helper revoke and the kill switch drain the scope: idle sessions close at once, busy ones on release, and a call still running after 5 s is stopped. `crates/bma-redteam/tests/pool_never_crosses.rs` checks that no session crosses a role and that a `SET` is gone for the next caller.

The stated exception to "a secret lives for one call": the driver takes the password as text. It is copied out of the sealed value once into a zeroized string, and the driver's connect options hold a copy (not zeroized) until the connection is open; the cancel guard keeps a clone of those options until the statement ends or the cancel has run. With pooling the options live as long as the session: at most its 30 minutes of life, and no longer than a drain of its scope.

## Known limits and follow-ups

- **CA certificate in the sealed item.** The spec allows an optional CA (at most 16 KiB PEM) for a private CA. The vault format has no field for it yet; until it does, only certificates that chain to the bundled webpki roots are accepted. Follow-up: add the field in `bma-vault`, then pass it as the driver's root certificate.
- **Unix sockets.** The sealed binding names hosts and ports only, so a Unix socket target is not supported.
- **SQL through a proxy (egress mode `proxy`).** Spec 20 step 9 sends SQL through the connection's SOCKS5 proxy, but `sqlx` dials its own socket and has no connector seam to hand it a tunnel. Until there is one, a `sql` call that carries `ExecRequest.proxy` is refused before anything is resolved or dialed: `X_HELPER_UNSUPPORTED`, cause `sql via proxy` (an `http_connect` proxy is `X_BROKER_REQUEST_INVALID`, cause `proxy.kind`, since only SOCKS5 carries SQL). It never falls back to a direct dial, whatever `fallback_direct` says. The app (103's registry) must not offer egress `proxy` on a SQL connection until then. Follow-up: a connector seam in `sqlx` (or a driver that takes a stream), then a SOCKS5 `CONNECT` to the bound place through `bma_broker`'s tunnel.
- **MySQL on a local server without TLS.** No RSA backend is compiled in (the `rsa` crate has an open advisory), so `caching_sha2_password` full authentication needs TLS. A local server without TLS works once its password cache is warm, or with TLS turned on, which MySQL 8 does by default.
- **MariaDB** 10.11 and 11.4 are supported beside MySQL 8.0 and 8.4; CI runs on MariaDB 10.11 and MySQL 8.4. MariaDB has no `max_execution_time`; the client timer and `KILL QUERY` still hold.
- **Statements `sqlparser` 0.64 does not parse** (`TABLE t`, MySQL's `LOCK IN SHARE MODE`) are `unknown`: refused on a read connection, gated on a write connection. Fix the classifier rather than loosen the rule.
