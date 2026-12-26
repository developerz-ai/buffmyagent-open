//! What a statement's own text does to a table: which it takes rows from, which it may write anew.
//! That much is expected when a write is looked at ([`super::removed`]). It never decides whether
//! anybody looks.

use sqlparser::ast::{
    Delete, FromTable, MergeAction, ObjectName, ObjectNamePart, Statement, TableFactor,
    TableWithJoins,
};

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
        self.deletes |= match statement {
            Statement::Delete(_) => true,
            Statement::Insert(insert) => insert.replace_into,
            Statement::Merge(merge) => {
                let deletes = |action: &MergeAction| matches!(action, MergeAction::Delete { .. });
                merge.clauses.iter().any(|clause| deletes(&clause.action))
            }
            _ => false,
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
