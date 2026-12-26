//! What a Postgres session is asked around a write ([`super::pg_look`]). The statement ran in the same
//! session, so nothing of the database may answer in the server's place. Postgres looks for a table
//! or a type in the session's temporary schema first, and an operator or a function wherever the
//! search path says. So every table, function, type and operator here is written with the server's
//! own schema, and a test refuses one that is not.

/// Whether deletions are counted, the locks of this session are there to read, and a table's rows
/// are here: with Citus they are on other servers.
macro_rules! sees {
    () => {
        "pg_catalog.current_setting('track_counts') OPERATOR(pg_catalog.=) 'on' \
         AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks o \
           WHERE o.pid OPERATOR(pg_catalog.=) pg_catalog.pg_backend_pid() \
             AND o.relation OPERATOR(pg_catalog.=) 1259::pg_catalog.oid) \
         AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_extension e \
           WHERE e.extname OPERATOR(pg_catalog.=) 'citus')"
    };
}

/// The rows of `$id` this session wrote: inserted, changed or deleted.
macro_rules! written {
    ($id:literal) => {
        concat!(
            "(pg_catalog.pg_stat_get_xact_tuples_inserted(",
            $id,
            ") OPERATOR(pg_catalog.+) pg_catalog.pg_stat_get_xact_tuples_updated(",
            $id,
            ") OPERATOR(pg_catalog.+) pg_catalog.pg_stat_get_xact_tuples_deleted(",
            $id,
            "))"
        )
    };
}

/// Which server this is, and which of its databases: a second session may be led to another one.
macro_rules! place {
    () => {
        "pg_catalog.date_part('epoch', pg_catalog.pg_postmaster_start_time()) AS started, \
         pg_catalog.current_database()::pg_catalog.text AS database"
    };
}

/// Whether the session can be looked at, and what it counted so far. `written` is counted once:
/// the server does not take a subquery apart that calls a volatile function.
pub(super) const SO_FAR: &str = concat!(
    "SELECT s.seen, t.id, t.deleted, t.written FROM (SELECT ",
    sees!(),
    " AS seen) s LEFT JOIN (SELECT * FROM (SELECT c.oid AS id, \
        pg_catalog.pg_stat_get_xact_tuples_deleted(c.oid) AS deleted, ",
    written!("c.oid"),
    " AS written FROM pg_catalog.pg_class c WHERE c.relkind OPERATOR(pg_catalog.=) 'r') a \
      WHERE a.written OPERATOR(pg_catalog.>) 0) t ON true"
);

/// The table `$1` names as the statement will read it, and every table that inherits from it, with
/// its size. Here alone the search path counts: it is the statement's too.
pub(super) const FAMILY: &str = "WITH RECURSIVE family(id) AS ( \
    SELECT pg_catalog.to_regclass($1)::pg_catalog.oid \
    UNION SELECT i.inhrelid FROM pg_catalog.pg_inherits i \
      JOIN family f ON i.inhparent OPERATOR(pg_catalog.=) f.id) \
  SELECT f.id, COALESCE(pg_catalog.pg_relation_size(f.id::pg_catalog.regclass), 0) AS size \
  FROM family f WHERE f.id IS NOT NULL";

/// The rows written to each table that has a trigger that can wait for the commit, and whether that
/// table is locked whole.
macro_rules! in_line {
    ($turn:literal) => {
        concat!(
            "SELECT ",
            $turn,
            " AS turn, w.id, w.whole, w.written FROM (SELECT l.relation AS id, \
                pg_catalog.bool_or(l.mode OPERATOR(pg_catalog.=) 'AccessExclusiveLock') AS whole, ",
            written!("l.relation"),
            " AS written FROM pg_catalog.pg_locks l \
              WHERE l.pid OPERATOR(pg_catalog.=) pg_catalog.pg_backend_pid() \
                AND l.locktype OPERATOR(pg_catalog.=) 'relation' \
                AND EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t \
                  WHERE t.tgrelid OPERATOR(pg_catalog.=) l.relation AND t.tgdeferrable) \
              GROUP BY l.relation) w"
        )
    };
}

/// One round of the triggers that wait, in one trip: before, the triggers, after.
pub(super) const ROUND: &str = concat!(
    in_line!("false"),
    "; SET CONSTRAINTS ALL IMMEDIATE; ",
    in_line!("true")
);

/// The tables this transaction touched, as they are now. Objects under 16384 are the server's own,
/// but for the two that hold large objects (2613 and 2995). Rows of a foreign table, or of one that
/// another engine keeps (2 is the server's own), are `elsewhere` once written. A look that fails
/// takes back only itself.
pub(super) const TOUCHED: &str = concat!(
    "SAVEPOINT bma_look; SET LOCAL search_path = pg_catalog, pg_temp; SELECT s.*, t.* FROM (SELECT ",
    sees!(),
    " AS seen, ",
    place!(),
    ") s LEFT JOIN (SELECT l.id, l.whole, c.relkind::pg_catalog.text AS kind, \
        n.nspname::pg_catalog.text AS schema, c.relname::pg_catalog.text AS name, \
        c.relpersistence OPERATOR(pg_catalog.=) 't' AS temporary, c.relfilenode AS file, \
        l.writes AND (c.relkind OPERATOR(pg_catalog.=) 'f' \
          OR c.relkind OPERATOR(pg_catalog.=) 'r' AND c.relam OPERATOR(pg_catalog.<>) 0 \
            AND c.relam OPERATOR(pg_catalog.<>) 2) AS elsewhere, \
        (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a \
          WHERE a.attrelid OPERATOR(pg_catalog.=) l.id AND a.attisdropped) AS cut, \
        CASE WHEN l.whole AND c.relkind OPERATOR(pg_catalog.=) 'r' \
          THEN pg_catalog.pg_relation_size(l.id::pg_catalog.regclass) END AS size, \
        COALESCE(pg_catalog.pg_stat_get_xact_tuples_deleted(l.id), 0) AS deleted, \
        COALESCE(",
    written!("l.id"),
    ", 0) AS written \
      FROM (SELECT o.relation AS id, \
            pg_catalog.bool_or(o.mode OPERATOR(pg_catalog.=) 'AccessExclusiveLock') AS whole, \
            pg_catalog.bool_or(o.mode OPERATOR(pg_catalog.<>) 'AccessShareLock' \
              AND o.mode OPERATOR(pg_catalog.<>) 'RowShareLock') AS writes \
          FROM pg_catalog.pg_locks o \
          WHERE o.pid OPERATOR(pg_catalog.=) pg_catalog.pg_backend_pid() \
            AND o.locktype OPERATOR(pg_catalog.=) 'relation' \
            AND o.relation OPERATOR(pg_catalog.>=) 16384::pg_catalog.oid \
          GROUP BY o.relation \
          UNION ALL VALUES (2613::pg_catalog.oid, false, false), \
            (2995::pg_catalog.oid, false, false)) l \
        LEFT JOIN pg_catalog.pg_class c ON c.oid OPERATOR(pg_catalog.=) l.id \
        LEFT JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace) t \
      ON true"
);

/// What `$1` were before the transaction, asked in another session. Temporary ones are nobody's
/// data.
pub(super) const WERE: &str = concat!(
    "SELECT s.*, t.* FROM (SELECT ",
    place!(),
    ") s LEFT JOIN (SELECT c.oid AS id, c.relkind::pg_catalog.text AS kind, \
        n.nspname::pg_catalog.text AS schema, c.relname::pg_catalog.text AS name, \
        c.relfilenode AS file, (SELECT pg_catalog.count(*) FROM pg_catalog.pg_attribute a \
          WHERE a.attrelid OPERATOR(pg_catalog.=) c.oid AND a.attisdropped) AS cut \
      FROM pg_catalog.unnest($1::pg_catalog.oid[]) i(id) \
        JOIN pg_catalog.pg_class c ON c.oid OPERATOR(pg_catalog.=) i.id \
        JOIN pg_catalog.pg_namespace n ON n.oid OPERATOR(pg_catalog.=) c.relnamespace \
      WHERE c.relpersistence OPERATOR(pg_catalog.<>) 't') t ON true"
);

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;

    use sqlparser::ast::{
        BinaryOperator, DataType, Expr, Function, ObjectName, Query, Visit, Visitor,
    };
    use sqlparser::dialect::PostgreSqlDialect;
    use sqlparser::parser::Parser;

    use super::*;

    /// Every name a question reads that is not the server's own.
    #[derive(Default)]
    struct Strangers {
        with: Vec<String>,
        found: Vec<String>,
    }

    impl Strangers {
        fn name(&mut self, name: &ObjectName) {
            let name = name.to_string();
            if !name.starts_with("pg_catalog.") && !self.with.contains(&name) {
                self.found.push(name);
            }
        }

        fn kind(&mut self, kind: &DataType) {
            let kind = kind.to_string();
            if !kind.starts_with("pg_catalog.") {
                self.found.push(kind);
            }
        }
    }

    impl Visitor for Strangers {
        type Break = ();

        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
            let with = query.with.iter().flat_map(|with| &with.cte_tables);
            self.with
                .extend(with.map(|table| table.alias.name.to_string()));
            ControlFlow::Continue(())
        }

        fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<()> {
            self.name(relation);
            ControlFlow::Continue(())
        }

        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
            match expr {
                // The grammar's own, not a function that is looked up.
                Expr::Function(Function { name, .. }) if name.to_string() != "COALESCE" => {
                    self.name(name);
                }
                Expr::Cast { data_type, .. } => self.kind(data_type),
                Expr::BinaryOp { op, .. } => match op {
                    BinaryOperator::And | BinaryOperator::Or => {}
                    BinaryOperator::PGCustomBinaryOperator(parts) if parts[0] == "pg_catalog" => {}
                    other => self.found.push(other.to_string()),
                },
                // These look their operator up, and it cannot be written with a schema.
                Expr::AnyOp { .. }
                | Expr::AllOp { .. }
                | Expr::In { .. }
                | Expr::Between { .. }
                | Expr::Like { .. }
                | Expr::ILike { .. }
                | Expr::SimilarTo { .. }
                | Expr::IsDistinctFrom(..)
                | Expr::IsNotDistinctFrom(..) => self.found.push(expr.to_string()),
                _ => {}
            }
            ControlFlow::Continue(())
        }
    }

    fn strangers(sql: &str) -> Vec<String> {
        let mut found = Strangers::default();
        for statement in Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap() {
            let _ = statement.visit(&mut found);
        }
        found.found
    }

    #[test]
    fn every_name_a_question_reads_is_the_servers_own() {
        // The parser knows neither `SET CONSTRAINTS` nor a path of two names: they name nothing.
        let known = |one: &&str| !one.trim_start().starts_with("SET ");
        for questions in [SO_FAR, FAMILY, ROUND, TOUCHED, WERE] {
            for sql in questions.split(';').filter(known) {
                assert_eq!(strangers(sql), Vec::<String>::new(), "{sql}");
            }
        }
    }

    #[test]
    fn a_name_that_is_not_the_servers_own_is_found() {
        for (sql, stranger) in [
            ("SELECT 1 FROM pg_locks", "pg_locks"),
            ("SELECT count(*) FROM pg_catalog.pg_locks", "count"),
            ("SELECT 'x'::text", "TEXT"),
            ("SELECT l.pid = 1 FROM pg_catalog.pg_locks l", "="),
            (
                "SELECT l.pid IN (1) FROM pg_catalog.pg_locks l",
                "l.pid IN (1)",
            ),
        ] {
            assert_eq!(strangers(sql), [stranger], "{sql}");
        }
    }
}
