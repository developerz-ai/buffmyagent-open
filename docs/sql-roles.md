# SQL connections: roles and how a statement runs

An agent can run one SQL statement at a time against your Postgres or MySQL database without ever holding the password. The executor (the desktop helper or the cloud sidecar) opens the connection, runs the statement and returns the rows. This page is the role setup to copy, then what the executor does and does not promise.

Code: `crates/bma-exec/src/sql/`. Tests: `crates/bma-exec/tests/sql_pg.rs`, `sql_mysql.rs`, `classify_cases.rs`.

## The four layers

Each layer holds on its own. The strongest is the one you set up.

| # | Layer | Read connection | Write connection |
|---|---|---|---|
| 1 | The database role, below | `SELECT` only, on the schemas you choose | The grants you choose. Never a superuser, never the schema's owner |
| 2 | The transaction | Postgres: the session starts with `default_transaction_read_only = on`, then `BEGIN READ ONLY`. MySQL: `START TRANSACTION READ ONLY`. Always `ROLLBACK` | `BEGIN`, `COMMIT` on success, `ROLLBACK` on error |
| 3 | Timeouts | Postgres: `SET LOCAL statement_timeout` (the call's deadline), `lock_timeout = 5s`, `idle_in_transaction_session_timeout`. MySQL: `max_execution_time`, `innodb_lock_wait_timeout = 5`, `lock_wait_timeout = 5`, and a client timer that sends `KILL QUERY` | Same |
| 4 | The classifier | Only `read` runs | `admin` is refused, `destructive` and `unknown` pass the "Destroying data" gate first |

A function called from a `SELECT` can write (`SELECT my_func()`). The classifier cannot see that; layers 1 and 2 stop it. `sql_pg.rs` and `sql_mysql.rs` prove layer 2 alone: a role that owns the table runs a writing function on a read connection and gets `X_SQL_READ_ONLY`.

## Postgres roles

Run these as the database's owner, not through an agent. Replace `app`, `public` and the passwords.

A read connection:

```sql
CREATE ROLE agent_read LOGIN PASSWORD 'choose-a-long-password';
GRANT CONNECT ON DATABASE app TO agent_read;
GRANT USAGE ON SCHEMA public TO agent_read;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO agent_read;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO agent_read;
ALTER ROLE agent_read SET default_transaction_read_only = on;
```

A write connection, with only the grants it needs:

```sql
CREATE ROLE agent_write LOGIN PASSWORD 'choose-another-long-password';
GRANT CONNECT ON DATABASE app TO agent_write;
GRANT USAGE ON SCHEMA public TO agent_write;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agent_write;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO agent_write;
```

Do not grant `CREATE` on the schema, `TRUNCATE`, ownership of any table, `pg_read_server_files`, `pg_write_server_files`, `pg_execute_server_program` or membership in another role.

## MySQL users

```sql
CREATE USER 'agent_read'@'%' IDENTIFIED BY 'choose-a-long-password';
GRANT SELECT ON app.* TO 'agent_read'@'%';

CREATE USER 'agent_write'@'%' IDENTIFIED BY 'choose-another-long-password';
GRANT SELECT, INSERT, UPDATE, DELETE ON app.* TO 'agent_write'@'%';
```

Do not grant `FILE`, `SUPER`, `PROCESS`, `CREATE USER`, `GRANT OPTION`, `DROP` or `ALTER`. Narrow `'%'` to the executor's address when you can.

"Test connection" (`probe`) reports `is_superuser`, `can_create`, `can_write_any` and the server version, in a read-only session. A read connection whose role can write, create or administer gets a warning pointing here. It does not block.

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
| `read` | `SELECT` without `INTO` and without a locking clause, `SHOW`, `DESCRIBE`, `EXPLAIN` without `ANALYZE`, `VALUES`, `WITH` whose every part reads | Runs | Runs, in the write transaction |
| `write` | `INSERT`, `UPDATE` or `DELETE` with a `WHERE`, `MERGE`, `SELECT ... FOR UPDATE` or `FOR SHARE`, `LOCK`, `EXPLAIN ANALYZE` of a write | `X_SQL_READ_ONLY` | Runs |
| `ddl` | `CREATE`, `ALTER` that only adds, `COMMENT`, `SELECT INTO` | `X_SQL_READ_ONLY` | Runs |
| `destructive` | `DROP`, `TRUNCATE`, `RENAME`, `DELETE` or `UPDATE` with no `WHERE`, any other `ALTER` | `X_SQL_READ_ONLY` | Runs past the "Destroying data" gate |
| `admin` | `GRANT`, `REVOKE`, `SET ROLE`, `SET SESSION AUTHORIZATION`, `SET GLOBAL`, roles and users, `ALTER SYSTEM`, extensions, `COPY` to or from a file or program, `LOAD DATA`, `INTO OUTFILE` and `DUMPFILE`, `CALL`, `DO`, `LISTEN`, `NOTIFY`, `VACUUM`, `ANALYZE`, `KILL` | `X_SQL_READ_ONLY` | `X_SQL_DIALECT`: run these yourself |
| `unknown` | Did not parse, or not in this table (`SET`, `BEGIN`, `PREPARE`, `EXECUTE`) | `X_SQL_UNPARSEABLE` | Gated as `destructive`, then runs. The result's class stays `unknown` |

- The text is parsed with `sqlparser` in the request's dialect and the whole tree is walked: a `DELETE` inside a `WITH`, a locking clause in a subquery, a `SELECT INTO` anywhere raises the class. Keywords in strings, quoted names, comments and dollar-quoted bodies are not keywords. MySQL's executable comments (`/*!50000 DROP TABLE t */`) are read as the code the server runs.
- More than one statement is `X_SQL_MULTI_STATEMENT` before anything is resolved or dialed. The text is then sent as one prepared statement (Postgres extended protocol, MySQL binary protocol), which refuses a second statement on its own.
- `COPY ... FROM STDIN` and `TO STDOUT` are classified but refused with `X_SQL_DIALECT`: there is no stream to carry them.
- The parsed tree only classifies. The database receives the caller's exact text.

## Parameters and rows

Parameters are the canonical request's own form: `[{"t": "int8", "v": "42"}, {"t": "null", "v": null}]`, with `t` one of `null`, `bool`, `int8`, `float8`, `numeric`, `text`, `bytea` (base64url), `timestamptz` (`YYYY-MM-DDTHH:MM:SS.ffffffZ`) and `jsonb` (canonical JSON text). Every value is a string in its one spelling, so the hash an approval binds and the value the database receives come from the same text. On Postgres each value is bound under its type's oid (a null under oid 0, so the server infers its type); on MySQL a `numeric` or `timestamptz` is bound as text, which the server converts exactly (the session's time zone is UTC).

Rows: `max_rows` defaults to 1000, ceiling 100000, zero is refused. Numbers beyond 2^53 and decimals are strings, bytes base64url, timestamps ISO 8601 (`Z` when the value is an instant: Postgres `timestamptz`, MySQL `TIMESTAMP`), JSON parsed. A type the encoder does not read is `{"unsupported_type": "<name>"}`: cast it to text in the statement. A cut set has `truncated: true` and `next: "add LIMIT and OFFSET or raise max_rows"`. Over `inline_bytes`, every row goes to a handle as JSON lines and the result keeps the first 20. Every string value is scrubbed of the password's forms.

## Connection and TLS

- The address goes through the broker's resolver and screen (`bma_broker::screen`, slice 04) before any socket is opened. On the cloud profile a metadata, link-local, loopback or private answer is `X_HOST_PRIVATE_ADDRESS`; one refused answer refuses the call.
- The driver dials the screened address only: Postgres with `hostaddr`, MySQL with the address as host. TLS still verifies the bound name: Postgres `host` is the bound name, MySQL `tls_sni_servername` is. So a name is resolved once, by the broker, and there is no window between the check and the dial. This needs `sqlx` 0.9.1 or later (`Cargo.lock` pins 0.9.1).
- TLS is required, `sslmode=verify-full` equivalent: the chain against the bundled webpki roots (rustls, aws-lc-rs; never the system store), the name against the bound host.
- The one exception: a loopback or private address on the helper profile, with `allow_private` in the sealed binding and the connection marked local at that PC. There the connection uses TLS when the server offers it, unverified, and plain TCP when it does not. A public address is always verified, even on the helper.
- Errors while connecting are fixed causes (`unreachable`, `authentication failed`, `database not found`, `tls handshake failed` as `X_HOST_TLS`), never the driver's text, the host or the connection string. A statement's error keeps the server's code and message, scrubbed of the password and cut to 200 characters; a syntax error keeps only its position.

## Timeouts and cancelling

The deadline is `limits.deadline_ms`: 30 s by default, 600 s at most. On Postgres the server's `statement_timeout` is the deadline and fires first; a client timer 1.5 s later cancels from a second connection (`pg_cancel_backend`). On MySQL the client timer is the deadline and sends `KILL QUERY` from a second connection, because an interrupted `SLEEP` returns instead of failing; `max_execution_time` (1.5 s later, `SELECT` only) is the server's backstop. Either way the answer is `X_SQL_TIMEOUT`. When the call itself is dropped mid-statement (the tunnel request was cancelled), the same cancel runs in the background.

## Pools and the password's lifetime

Nothing is pooled yet: each call opens one connection and closes it at its end, so a session never crosses an org, a connection, a role or a secret version, and `secret.evict`, a version change and the kill switch need nothing extra. Slice 19 owns pools keyed by org, connection, role and secret version, with a reset before reuse and a drop when the reset fails.

The stated exception to "a secret lives for one call": the driver takes the password as text. It is copied out of the sealed value once into a zeroized string, and the driver's connect options hold a copy (not zeroized) until the connection is open; the cancel guard keeps a clone of those options until the statement ends or the cancel has run. With slice 19 the options live as long as the pool.

## Known limits and follow-ups

- **CA certificate in the sealed item.** The spec allows an optional CA (at most 16 KiB PEM) for a private CA. The vault format has no field for it yet; until it does, only certificates that chain to the bundled webpki roots are accepted. Follow-up: add the field in `bma-vault`, then pass it as the driver's root certificate.
- **Unix sockets.** The sealed binding names hosts and ports only, so a Unix socket target is not supported.
- **PG environment variables.** `sqlx` reads `PGSSLROOTCERT`, `PGSSLCERT`, `PGSSLKEY`, `PGAPPNAME` and `PGOPTIONS` when it builds Postgres options. The executor overrides the host, address, port, user, password, database, TLS mode and application name, and its own options come after `PGOPTIONS`, but an extra root from `PGSSLROOTCERT` would be trusted beside the bundled roots. The binaries should start with those variables unset (follow-up for `bins/`).
- **MySQL on a local server without TLS.** No RSA backend is compiled in (the `rsa` crate has an open advisory), so `caching_sha2_password` full authentication needs TLS. A local server without TLS works once its password cache is warm, or with TLS turned on, which MySQL 8 does by default.
- **MariaDB** has no `max_execution_time`; the client timer and `KILL QUERY` still hold.
- **Statements `sqlparser` 0.64 does not parse** (`TABLE t`, MySQL's `LOCK IN SHARE MODE`) are `unknown`: refused on a read connection, gated on a write connection. Fix the classifier rather than loosen the rule.
