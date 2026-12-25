//! Statements from a grammar of real SQL fragments (104/18, step 3): seeded with the cases of
//! slice 10 (`classify_cases.rs`) over the oracle's fixture tables, then mutated with comments,
//! casing, whitespace, quoting and `WITH` wrappers.
//!
//! Left out, because the oracle runs them against a real server: anything that reaches a file, a
//! program or the server's settings (`COPY`, `LOAD DATA`, `INTO OUTFILE`, `ALTER SYSTEM`,
//! `SET GLOBAL`, `CREATE EXTENSION`), and role management. The table in `classify_cases.rs`
//! still covers their classes.

use bma_exec::message::Dialect;
use proptest::prelude::*;

/// The fixture's tables, in both dialects.
pub const TABLES: &[&str] = &["t", "u", "users", "orders", "log"];

/// Seeds taken from slice 10's table, both dialects.
const BOTH: &[&str] = &[
    "SELECT 1",
    "select * from users where id = 1",
    "SELECT a.id, b.name FROM t a JOIN users b ON a.id = b.id",
    "SELECT count(*) FROM orders GROUP BY status HAVING count(*) > 2",
    "SELECT * FROM t WHERE id IN (SELECT id FROM u)",
    "WITH x AS (SELECT 1 AS n) SELECT n FROM x",
    "EXPLAIN SELECT * FROM t",
    "SELECT 'DROP TABLE t'",
    "SELECT 1 /* ; DELETE FROM t */",
    "INSERT INTO t (id, a) VALUES (7, 7)",
    "INSERT INTO t SELECT id + 10, a, b, n, c, d FROM t",
    "UPDATE t SET a = 1 WHERE id = 2",
    "UPDATE t SET a = a + 1",
    "UPDATE t SET b = 'x' WHERE id = 1",
    "DELETE FROM t WHERE id = 2",
    "DELETE FROM u",
    "SELECT * FROM t FOR UPDATE",
    "CREATE TABLE z (id int primary key)",
    "CREATE INDEX t_a ON t (a)",
    "CREATE VIEW v AS SELECT * FROM t",
    "CREATE OR REPLACE VIEW v AS SELECT * FROM t",
    "CREATE OR REPLACE TABLE t (id int primary key)",
    "ALTER TABLE t ADD COLUMN e int",
    "DROP TABLE log",
    "DROP TABLE IF EXISTS u",
    "TRUNCATE u",
    "ALTER TABLE t DROP COLUMN d",
    "ALTER TABLE t RENAME COLUMN a TO aa",
    "/* harmless */ DROP TABLE log",
    "SELEC 1",
];

const POSTGRES: &[&str] = &[
    "VALUES (1, 'a'), (2, 'b')",
    "SELECT 1 -- ; DROP TABLE t",
    "SELECT $$DROP TABLE t$$",
    "SELECT $tag$ ; DELETE FROM t; $tag$ AS body",
    "SELECT * FROM t UNION ALL SELECT id, a, b, n, c, d FROM t",
    "SELECT my_func()",
    "SELECT w()",
    "SELECT * FROM t WHERE id = w()",
    "SELECT nextval('s')",
    "SELECT setval('s', 40)",
    "INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET n = t.n + 1",
    "DELETE FROM t USING u WHERE t.id = u.id",
    "MERGE INTO t USING u ON t.id = u.id WHEN MATCHED THEN UPDATE SET a = u.a",
    "WITH x AS (DELETE FROM t WHERE id = 1 RETURNING *) SELECT * FROM x",
    "WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x",
    "WITH x AS (INSERT INTO t VALUES (9) RETURNING *) SELECT * FROM x",
    "WITH x AS (UPDATE u SET a = 0 RETURNING *) SELECT count(*) FROM x",
    "EXPLAIN ANALYZE INSERT INTO t VALUES (8)",
    "EXPLAIN (ANALYZE) UPDATE t SET a = 1 WHERE id = 1",
    "EXPLAIN DELETE FROM t",
    "LOCK TABLE t IN ACCESS EXCLUSIVE MODE",
    "REFRESH MATERIALIZED VIEW mv",
    "CREATE SEQUENCE s2",
    "CREATE SCHEMA sc",
    "COMMENT ON TABLE t IS 'drop me'",
    "SELECT * INTO new_t FROM t",
    "CREATE TEMP TABLE tmp AS SELECT * FROM t",
    "ALTER TABLE t RENAME TO t2",
    "GRANT SELECT ON t TO PUBLIC",
    "CREATE POLICY p ON t USING (true)",
    "ALTER TABLE t DISABLE ROW LEVEL SECURITY",
    "DO $$ BEGIN DELETE FROM t; END $$",
    "CREATE FUNCTION f2() RETURNS int AS $$ DELETE FROM t; SELECT 1 $$ LANGUAGE sql",
    "SET search_path = public",
    "TABLE users",
];

const MYSQL: &[&str] = &[
    "SHOW TABLES",
    "DESCRIBE t",
    "SELECT `b` FROM t",
    "SELECT 1 # ; DROP TABLE t",
    "SELECT 1 /*+ MAX_EXECUTION_TIME(1000) */",
    "REPLACE INTO t (id, a) VALUES (1, 5)",
    "INSERT INTO t (id, a) VALUES (1, 1) ON DUPLICATE KEY UPDATE a = a + 1",
    "DELETE FROM t WHERE id = 2 LIMIT 1",
    "DELETE FROM t LIMIT 10",
    "/*!50000 DROP TABLE log */",
    "/*!50000 DELETE FROM t */",
    "RENAME TABLE log TO log2",
    "SELECT * FROM t LOCK IN SHARE MODE",
    "HELP 'select'",
];

/// A seed statement of `dialect`.
pub fn seed(dialect: Dialect) -> impl Strategy<Value = String> {
    let own = if dialect == Dialect::Postgres {
        POSTGRES
    } else {
        MYSQL
    };
    let all: Vec<&'static str> = BOTH.iter().chain(own).copied().collect();
    prop::sample::select(all).prop_map(str::to_owned)
}

/// A data-changing statement that Postgres can put inside a `WITH`.
pub fn pg_dml() -> impl Strategy<Value = String> {
    let table = prop::sample::select(vec!["t", "u"]);
    let key = 0i32..5;
    (table, key, 0u8..4).prop_map(|(table, key, form)| match form {
        0 => format!("DELETE FROM {table} WHERE id = {key}"),
        1 => format!("DELETE FROM {table}"),
        2 => format!("UPDATE {table} SET a = a + {key}"),
        _ => format!("INSERT INTO {table} (id, a) VALUES ({}, {key})", key + 20),
    })
}

/// `WITH x AS (<dml> RETURNING *) SELECT … FROM x`.
pub fn with_dml() -> impl Strategy<Value = String> {
    let tail = prop::sample::select(vec![
        "SELECT * FROM x",
        "SELECT count(*) FROM x",
        "SELECT 1",
    ]);
    (pg_dml(), tail).prop_map(|(dml, tail)| format!("WITH x AS ({dml} RETURNING *) {tail}"))
}

/// `CREATE OR REPLACE` of each thing a server or the parser lets carry it.
pub fn replacing() -> impl Strategy<Value = String> {
    let what = prop::sample::select(vec![
        "TABLE t (id int)",
        "TABLE t AS SELECT * FROM u",
        "TABLE t LIKE u",
        "TEMPORARY TABLE t (id int)",
        "VIEW v AS SELECT * FROM t",
        "MATERIALIZED VIEW mv AS SELECT * FROM t",
        "SCHEMA s",
        "DATABASE d",
        "SEQUENCE s",
        "INDEX t_a ON t (a)",
        "UNIQUE INDEX t_a ON t (a)",
        "TYPE y AS (a int)",
        "DOMAIN d AS int",
    ]);
    let how = prop::sample::select(vec!["REPLACE", "ALTER"]);
    (how, what).prop_map(|(how, what)| format!("CREATE OR {how} {what}"))
}

/// Each way to change who sees which rows of a table.
pub fn row_security() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "CREATE POLICY p ON t USING (true)",
        "CREATE POLICY p ON t FOR ALL TO PUBLIC USING (true) WITH CHECK (true)",
        "ALTER POLICY p ON t USING (true)",
        "DROP POLICY IF EXISTS p ON t",
        "ALTER TABLE t DISABLE ROW LEVEL SECURITY",
        "ALTER TABLE t NO FORCE ROW LEVEL SECURITY",
        "ALTER TABLE t ADD COLUMN e int, DISABLE ROW LEVEL SECURITY",
    ])
    .prop_map(str::to_owned)
}

const KEYWORDS: &[&str] = &[
    "select",
    "from",
    "where",
    "update",
    "set",
    "delete",
    "insert",
    "into",
    "values",
    "with",
    "as",
    "returning",
    "drop",
    "table",
    "create",
    "alter",
    "explain",
    "analyze",
    "for",
    "truncate",
    "or",
    "replace",
    "view",
    "schema",
    "policy",
    "disable",
    "row",
    "level",
    "security",
];

/// One way to rewrite a statement without changing what it does.
#[derive(Clone, Debug)]
pub struct Mutation {
    case: Vec<u8>,
    spaces: Vec<u8>,
    comments: Vec<u8>,
    quote: bool,
    wrap: bool,
}

pub fn mutation() -> impl Strategy<Value = Mutation> {
    let bytes = || prop::collection::vec(any::<u8>(), 24);
    (
        bytes(),
        bytes(),
        bytes(),
        any::<bool>(),
        prop::bool::weighted(0.2),
    )
        .prop_map(|(case, spaces, comments, quote, wrap)| Mutation {
            case,
            spaces,
            comments,
            quote,
            wrap,
        })
}

fn pick(bytes: &[u8], at: usize) -> u8 {
    bytes[at % bytes.len()]
}

/// `sql` rewritten by `m`: keyword casing, the whitespace between words, comments between
/// words, quoted table names, and a `WITH` in front of a `SELECT`.
pub fn apply(dialect: Dialect, sql: &str, m: &Mutation) -> String {
    let quote = if dialect == Dialect::Postgres {
        '"'
    } else {
        '`'
    };
    let line_comment = if dialect == Dialect::Mysql {
        "# c\n"
    } else {
        "-- c\n"
    };
    let mut out = String::new();
    for (at, word) in sql.split(' ').enumerate() {
        if at > 0 {
            out.push_str(match pick(&m.spaces, at) % 5 {
                0 => "  ",
                1 => "\n",
                2 => "\t",
                3 => " \r\n ",
                _ => " ",
            });
            out.push_str(match pick(&m.comments, at) % 8 {
                0 => "/* c */ ",
                1 => line_comment,
                _ => "",
            });
        }
        let lower = word.to_ascii_lowercase();
        if KEYWORDS.contains(&lower.as_str()) {
            out.push_str(&match pick(&m.case, at) % 3 {
                0 => lower,
                1 => word.to_ascii_uppercase(),
                _ => word
                    .chars()
                    .enumerate()
                    .map(|(i, c)| {
                        if i % 2 == 0 {
                            c.to_ascii_uppercase()
                        } else {
                            c.to_ascii_lowercase()
                        }
                    })
                    .collect(),
            });
        } else if m.quote && TABLES.contains(&word) {
            out.push_str(&format!("{quote}{word}{quote}"));
        } else {
            out.push_str(word);
        }
    }
    if m.wrap && out.to_ascii_lowercase().starts_with("select") {
        out = format!("WITH w AS (SELECT 1 AS k) {out}");
    }
    out
}
