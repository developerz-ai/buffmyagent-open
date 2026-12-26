//! Statement classes (slice 10, step 3): the vocabulary the gate matches on. Defence in depth,
//! last of the four layers: the database role and the read-only transaction hold without it.
//!
//! The text is lexed ([`super::lex`]) and parsed with `sqlparser` in the request's dialect. The
//! tree is walked whole: a `DELETE` inside a `WITH`, a locking clause in a subquery or a
//! `SELECT INTO` anywhere raises the class of the statement around it. The parsed tree is used
//! only to classify; the database gets the caller's exact text.

use std::ops::ControlFlow;

use bma_broker::Mode;
use bma_types::Code;
use bma_types::contain::{Alone, contained};
use sqlparser::ast::{Expr, ObjectName, Query, Select, Statement, TableFactor, Visit, Visitor};
use sqlparser::dialect::{Dialect as SqlDialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use super::Classified;
use super::apart::Apart;
use super::calls::{impure_expr, impure_table, reaches_out};
use super::lex::{Lexed, lex};
use super::my_look;
use super::says::Says;
use super::statement::{fills_a_new_table, shallow};
use crate::message::Dialect;

/// The most objects a classification lists.
pub const MAX_OBJECTS: usize = 32;

/// `EXPLAIN` options that only shape the plan's text: none of them runs the statement.
/// `ANALYZE`, `ANALYSE` and any option not listed here do, or might.
pub const EXPLAIN_PLAN_ONLY: &[&str] = &[
    "format",
    "verbose",
    "costs",
    "settings",
    "buffers",
    "wal",
    "timing",
    "summary",
    "memory",
    "serialize",
    "generic_plan",
];

/// A statement class, in rising order of what it can do: the class of a statement with parts is
/// the highest of its parts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// Reads only.
    #[default]
    Read,
    /// Changes rows.
    Write,
    /// Creates or adds to the schema.
    Ddl,
    /// Drops, replaces, truncates, renames, or changes every row.
    Destructive,
    /// Not in the table, or not parsed.
    Unknown,
    /// Roles, grants, row security, server files and programs, procedures: the user runs these
    /// themselves.
    Admin,
}

impl Class {
    /// The name on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Ddl => "ddl",
            Self::Destructive => "destructive",
            Self::Unknown => "unknown",
            Self::Admin => "admin",
        }
    }

    /// The class a wire name names; `unknown` for any other text.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        [
            Self::Read,
            Self::Write,
            Self::Ddl,
            Self::Destructive,
            Self::Admin,
        ]
        .into_iter()
        .find(|class| class.as_str() == name)
        .unwrap_or(Self::Unknown)
    }
}

/// Classifies `sql` in `dialect` for a `mode` connection: the class its call runs under. On a
/// write connection a `read`, `write` or `ddl` statement that calls a function off the pure list
/// of its dialect is `unknown` (the parser cannot see into the call), and gated as `destructive`,
/// and so is MySQL's `CREATE TABLE ... AS SELECT`;
/// on a read connection the role and the read-only transaction hold it, so the class stays.
/// Pure; `run` and `POST /v1/classify/sql` both answer with it.
#[must_use]
pub fn classify_for(dialect: Dialect, sql: &str, mode: Mode) -> Classified {
    let parser_dialect: &dyn SqlDialect = match dialect {
        Dialect::Postgres => &PostgreSqlDialect {},
        Dialect::Mysql => &MySqlDialect {},
    };
    let lexed = lex(parser_dialect, sql).unwrap_or(Lexed {
        statements: 1,
        keyword: String::new(),
        admin: false,
        replaces: false,
        executable: false,
        apart: Apart::default(),
    });
    let mut walk = Walk::new(dialect, &lexed.apart);
    let class = match Parser::parse_sql(parser_dialect, sql) {
        Ok(statements) if statements.len() == 1 => {
            walk.top(&statements[0]);
            walk.class
        }
        _ => Class::Unknown,
    };
    let class = if lexed.replaces {
        class.max(Class::Destructive)
    } else {
        class
    };
    let class = match (lexed.admin, lexed.executable) {
        (true, _) => Class::Admin,
        (false, true) => Class::Unknown,
        (false, false)
            if mode == Mode::Write
                && (walk.calls || walk.commits)
                && class < Class::Destructive =>
        {
            Class::Unknown
        }
        (false, false) => class,
    };
    Classified {
        class: class.as_str().to_owned(),
        statement: lexed.keyword,
        objects: walk.objects,
        unbounded: walk.unbounded,
        calls_functions: walk.calls,
        statements: lexed.statements,
        removes: walk.says.deletes || class >= Class::Destructive,
        // Any other class is not looked at, and takes no `removes`.
        removes_unseen: class == Class::Write && my_look::unseen_by_its_text(dialect, &walk.says),
        says: walk.says,
    }
}

/// A statement as an agent wrote it, to be read and nothing else.
struct Written<'a> {
    dialect: Dialect,
    sql: &'a str,
    mode: Mode,
}

impl Alone for Written<'_> {}

/// [`classify_for`] for a call. The parser reads what somebody else wrote, so a panic in it ends
/// this call and no other.
///
/// # Errors
///
/// [`Code::SqlUnparseable`] when the parser panicked: the statement does not run.
pub fn classify_call(dialect: Dialect, sql: &str, mode: Mode) -> Result<Classified, Code> {
    let written = Written { dialect, sql, mode };
    contained(written, |w| classify_for(w.dialect, w.sql, w.mode)).map_err(|_| Code::SqlUnparseable)
}

/// The walk over one statement's tree.
struct Walk<'a> {
    dialect: Dialect,
    apart: &'a Apart,
    class: Class,
    objects: Vec<String>,
    unbounded: bool,
    calls: bool,
    says: Says,
    /// MySQL commits a table it makes from a query, with what the query's functions did: nothing
    /// could be taken back, so a write connection asks first.
    commits: bool,
}

impl<'a> Walk<'a> {
    fn new(dialect: Dialect, apart: &'a Apart) -> Self {
        Self {
            dialect,
            apart,
            class: Class::default(),
            objects: Vec::new(),
            unbounded: false,
            calls: false,
            says: Says::default(),
            commits: false,
        }
    }

    fn raise(&mut self, class: Class) {
        self.class = self.class.max(class);
    }

    /// The top statement. `EXPLAIN` runs its statement with `ANALYZE` (or Postgres' `ANALYSE`)
    /// and may with an option this list does not know: then the statement's own class applies.
    /// Only a plain `EXPLAIN`, or one whose every option is in [`EXPLAIN_PLAN_ONLY`], is `read`,
    /// its statement walked for its objects only. An `ANALYZE` option counts whatever its value
    /// (`ANALYZE false` is classed as if it ran): a value is not parsed to lower a class.
    fn top(&mut self, statement: &Statement) {
        if let Statement::Explain {
            analyze,
            options,
            statement: inner,
            ..
        } = statement
        {
            let runs = *analyze
                || options.iter().flatten().any(|option| {
                    let name = option.name.value.to_ascii_lowercase();
                    !EXPLAIN_PLAN_ONLY.contains(&name.as_str())
                });
            let _ = inner.visit(self);
            if !runs {
                self.class = Class::Read;
                self.unbounded = false;
                self.calls = false;
                self.says = Says::default();
            }
            return;
        }
        let _ = statement.visit(self);
        self.says.top(statement);
    }
}

impl Visitor for Walk<'_> {
    type Break = ();

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<()> {
        let (class, unbounded) = shallow(statement);
        self.raise(class);
        self.commits |= self.dialect == Dialect::Mysql && fills_a_new_table(statement);
        self.unbounded |= unbounded;
        self.says.add(statement);
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        if !query.locks.is_empty() {
            self.raise(Class::Write);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<()> {
        if select.into.is_some() {
            self.raise(Class::Ddl);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
        self.calls |= impure_expr(self.dialect, self.apart, expr);
        if reaches_out(Some(expr), None) {
            self.raise(Class::Admin);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<()> {
        self.calls |= impure_table(self.dialect, self.apart, factor);
        if reaches_out(None, Some(factor)) {
            self.raise(Class::Admin);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<()> {
        let name = relation.to_string();
        if self.objects.len() < MAX_OBJECTS && !self.objects.contains(&name) {
            self.objects.push(name);
        }
        ControlFlow::Continue(())
    }
}
