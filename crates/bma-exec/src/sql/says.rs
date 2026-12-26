//! What a statement's own text does to a table: which it deletes from, which it may write anew.
//! That much is expected when a write is looked at ([`super::removed`]), table by table. It never
//! decides whether anybody looks.

use sqlparser::ast::{Delete, FromTable, MergeAction, ObjectName, Statement, TableFactor};

/// The tables a text acts on, each as it wrote the name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Says {
    /// It takes rows away: a `DELETE`, a `MERGE` that may delete, MySQL's `REPLACE`.
    pub deletes: bool,
    /// The tables it deletes rows from. A name that cannot be told is left out, and its table is
    /// then not expected.
    pub deletes_from: Vec<String>,
    /// The tables whose shape it changes: the server may write these anew, with every row.
    pub alters: Vec<String>,
    /// Every table it mentions: its schema, if it says one, and its name.
    pub mentions: Vec<(Option<String>, String)>,
}

impl Says {
    /// Adds what `statement` does, without its children.
    pub(super) fn add(&mut self, statement: &Statement) {
        let from = match statement {
            Statement::Delete(delete) => from_of(delete),
            Statement::Merge(merge)
                if merge
                    .clauses
                    .iter()
                    .any(|clause| matches!(clause.action, MergeAction::Delete { .. })) =>
            {
                name_of(&merge.table)
            }
            Statement::Insert(insert) if insert.replace_into => None,
            Statement::AlterTable(alter) => {
                self.alters.push(alter.name.to_string());
                return;
            }
            _ => return,
        };
        self.deletes = true;
        self.deletes_from.extend(from.map(ToString::to_string));
    }

    /// Adds a table the statement mentions.
    pub(super) fn mention(&mut self, name: &ObjectName) {
        let mut parts = name.0.iter().rev().filter_map(|part| part.as_ident());
        if let Some(table) = parts.next() {
            let schema = parts.next().map(|schema| schema.value.clone());
            self.mentions.push((schema, table.value.clone()));
        }
    }
}

/// The table a Postgres `DELETE` takes rows from. MySQL's may name more, and none is told there.
fn from_of(delete: &Delete) -> Option<&ObjectName> {
    let (FromTable::WithFromKeyword(from) | FromTable::WithoutKeyword(from)) = &delete.from;
    match from.as_slice() {
        [one] => name_of(&one.relation),
        _ => None,
    }
}

fn name_of(factor: &TableFactor) -> Option<&ObjectName> {
    match factor {
        TableFactor::Table { name, .. } => Some(name),
        _ => None,
    }
}
