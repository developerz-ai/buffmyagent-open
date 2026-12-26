//! What a statement's own text does to a table: which it takes rows from, which it may write anew.
//! That much is expected when a write is looked at ([`super::removed`]). It never decides whether
//! anybody looks.

use sqlparser::ast::{
    Delete, FromTable, MergeAction, ObjectName, ObjectNamePart, Statement, TableFactor,
    TableObject, TableWithJoins,
};

/// A table as a text writes it: its schema, if it says one, and its name.
pub type Named = (Option<String>, String);

/// The tables a text acts on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Says {
    /// It takes rows away, on its own or inside another statement: a `DELETE`, a `MERGE` that may
    /// delete, MySQL's `REPLACE`.
    pub deletes: bool,
    /// The table it takes rows from, where the statement is nothing else: the rows it reports are
    /// rows of that table. One inside a `WITH` reports none, so what it takes is told.
    pub own: Option<Own>,
    /// The table whose shape it changes: the server may write that anew, with every row.
    pub alters: Option<String>,
    /// MySQL's names of the tables it takes rows from; `None` when one cannot be told.
    pub deletes_from: Option<Vec<Named>>,
}

/// The table of [`Says::own`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Own {
    /// As the text writes it.
    pub table: String,
    /// The statement also reports the rows it inserted and changed: a `MERGE`.
    pub merges: bool,
}

impl Says {
    /// Adds what the whole statement does.
    pub(super) fn top(&mut self, statement: &Statement) {
        let own = |name: Option<&ObjectName>, merges| {
            let table = name.and_then(written)?;
            Some(Own { table, merges })
        };
        match statement {
            Statement::Delete(delete) => {
                if let [one] = from_of(delete) {
                    self.own = own(name_of(&one.relation), false);
                }
            }
            Statement::Merge(merge) if self.deletes => self.own = own(name_of(&merge.table), true),
            Statement::AlterTable(alter) => self.alters = written(&alter.name),
            _ => {}
        }
    }

    /// Adds what `statement` takes away, which may stand inside another one.
    pub(super) fn add(&mut self, statement: &Statement) {
        let from = match statement {
            Statement::Delete(delete) => tables_of(delete),
            Statement::Insert(insert) if insert.replace_into => match &insert.table {
                TableObject::TableName(name) => named(name).map(|name| vec![name]),
                _ => None,
            },
            Statement::Merge(merge)
                if merge
                    .clauses
                    .iter()
                    .any(|clause| matches!(clause.action, MergeAction::Delete { .. })) =>
            {
                None
            }
            _ => return,
        };
        let first = !std::mem::replace(&mut self.deletes, true);
        self.deletes_from = match (first, self.deletes_from.take(), from) {
            (true, _, from) => from,
            (false, Some(mut before), Some(from)) => {
                before.extend(from);
                Some(before)
            }
            _ => None,
        };
    }
}

fn from_of(delete: &Delete) -> &[TableWithJoins] {
    let (FromTable::WithFromKeyword(from) | FromTable::WithoutKeyword(from)) = &delete.from;
    from
}

fn name_of(factor: &TableFactor) -> Option<&ObjectName> {
    match factor {
        TableFactor::Table { name, .. } => Some(name),
        _ => None,
    }
}

/// `name` as Postgres reads it: each part in quotes where the text had it in quotes, and a quote in it
/// twice. The parser's own spelling does not keep two quotes in a name apart from one.
fn written(name: &ObjectName) -> Option<String> {
    let part = |part: &ObjectNamePart| {
        let ident = part.as_ident()?;
        Some(match ident.quote_style {
            None => ident.value.clone(),
            Some(_) => format!("\"{}\"", ident.value.replace('"', "\"\"")),
        })
    };
    let parts: Option<Vec<_>> = name.0.iter().map(part).collect();
    Some(parts?.join("."))
}

fn named(name: &ObjectName) -> Option<Named> {
    let mut parts = name.0.iter().rev().map(|part| part.as_ident());
    let table = parts.next()??.value.clone();
    let schema = parts.next().flatten().map(|schema| schema.value.clone());
    Some((schema, table))
}

/// The tables a MySQL `DELETE` takes rows from: `DELETE FROM a`, or `DELETE a, b FROM ...` and
/// `DELETE FROM a, b USING ...`, which may name a joined table by its alias.
fn tables_of(delete: &Delete) -> Option<Vec<Named>> {
    let from = from_of(delete);
    let of = |one: &TableWithJoins| name_of(&one.relation).and_then(named);
    let (targets, joined): (Vec<Named>, _) = match (&delete.using, delete.tables.is_empty()) {
        (None, true) => return from.iter().map(of).collect(),
        (Some(using), true) => (
            from.iter().map(of).collect::<Option<_>>()?,
            using.as_slice(),
        ),
        (_, false) => (
            delete.tables.iter().map(named).collect::<Option<_>>()?,
            from,
        ),
    };
    let mut found = Vec::new();
    for (schema, called) in targets {
        let before = found.len();
        for one in joined {
            let relations = std::iter::once(&one.relation);
            for factor in relations.chain(one.joins.iter().map(|join| &join.relation)) {
                let TableFactor::Table { name, alias, .. } = factor else {
                    continue;
                };
                let name = named(name)?;
                let is = alias.as_ref().map_or(&name.1, |alias| &alias.name.value);
                if is.eq_ignore_ascii_case(&called) && (schema.is_none() || schema == name.0) {
                    found.push(name);
                }
            }
        }
        if found.len() == before {
            return None;
        }
    }
    Some(found)
}
