//! Statement classes (slice 10, step 3): the vocabulary the gate matches on. Defence in depth,
//! last of the four layers: the database role and the read-only transaction hold without it.
//!
//! The text is lexed ([`super::lex`]) and parsed with `sqlparser` in the request's dialect. The
//! tree is walked whole: a `DELETE` inside a `WITH`, a locking clause in a subquery or a
//! `SELECT INTO` anywhere raises the class of the statement around it. The parsed tree is used
//! only to classify; the database gets the caller's exact text.

use std::ops::ControlFlow;

use sqlparser::ast::{ObjectName, Query, Select, Statement, Visit, Visitor};
use sqlparser::dialect::{Dialect as SqlDialect, MySqlDialect, PostgreSqlDialect};
use sqlparser::parser::Parser;

use super::Classified;
use super::lex::{Lexed, lex};
use super::statement::shallow;
use crate::message::Dialect;

/// The most objects a classification lists.
pub const MAX_OBJECTS: usize = 32;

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
    /// Drops, truncates, renames, or changes every row.
    Destructive,
    /// Not in the table, or not parsed.
    Unknown,
    /// Roles, grants, server files and programs, procedures: the user runs these themselves.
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

/// Classifies `sql` in `dialect`. Pure.
#[must_use]
pub fn classify(dialect: Dialect, sql: &str) -> Classified {
    let parser_dialect: &dyn SqlDialect = match dialect {
        Dialect::Postgres => &PostgreSqlDialect {},
        Dialect::Mysql => &MySqlDialect {},
    };
    let lexed = lex(parser_dialect, sql).unwrap_or(Lexed {
        statements: 1,
        keyword: String::new(),
        admin: false,
    });
    let mut walk = Walk::default();
    let class = match Parser::parse_sql(parser_dialect, sql) {
        Ok(statements) if statements.len() == 1 => {
            walk.top(&statements[0]);
            walk.class
        }
        _ => Class::Unknown,
    };
    let class = if lexed.admin { Class::Admin } else { class };
    Classified {
        class: class.as_str().to_owned(),
        statement: lexed.keyword,
        objects: walk.objects,
        unbounded: walk.unbounded,
        statements: lexed.statements,
    }
}

/// The walk over one statement's tree.
#[derive(Default)]
struct Walk {
    class: Class,
    objects: Vec<String>,
    unbounded: bool,
}

impl Walk {
    fn raise(&mut self, class: Class) {
        self.class = self.class.max(class);
    }

    /// The top statement. `EXPLAIN` runs its statement only with `ANALYZE`: without it the
    /// statement is walked for its objects only.
    fn top(&mut self, statement: &Statement) {
        if let Statement::Explain {
            analyze,
            options,
            statement: inner,
            ..
        } = statement
        {
            let analyze = *analyze
                || options.iter().flatten().any(|option| {
                    option.name.value.eq_ignore_ascii_case("analyze")
                        && option.arg.as_ref().is_none_or(|arg| {
                            !matches!(
                                arg.to_string().to_ascii_lowercase().as_str(),
                                "false" | "off" | "0"
                            )
                        })
                });
            let _ = inner.visit(self);
            if !analyze {
                self.class = Class::Read;
                self.unbounded = false;
            }
            return;
        }
        let _ = statement.visit(self);
    }
}

impl Visitor for Walk {
    type Break = ();

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<()> {
        let (class, unbounded) = shallow(statement);
        self.raise(class);
        self.unbounded |= unbounded;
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

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<()> {
        let name = relation.to_string();
        if self.objects.len() < MAX_OBJECTS && !self.objects.contains(&name) {
            self.objects.push(name);
        }
        ControlFlow::Continue(())
    }
}
