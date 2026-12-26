//! The class of one statement node, without its children: the table of step 3 over
//! `sqlparser`'s statements. Anything not named here is `unknown`. What `CREATE OR REPLACE` and
//! the clauses of row security add to a class is read off the words ([`super::lex`]).
//!
//! A statement that defines code run later (a function, procedure, trigger, rule, operator,
//! aggregate or macro) is `unknown` too: what the body does happens on a later call or event,
//! out of the classifier's sight, so a write connection gates it as `destructive`.

use sqlparser::ast::{
    AlterTableOperation, CopyTarget, Expr, Merge, MergeAction, Set, Statement, Value,
};

use super::classify::Class;

/// The class of one statement node, without its children; and whether it is a `DELETE` or an
/// `UPDATE` with no `WHERE`.
pub(super) fn shallow(statement: &Statement) -> (Class, bool) {
    use Statement as S;
    let class = match statement {
        S::CreateFunction(_)
        | S::CreateTrigger(_)
        | S::CreateProcedure { .. }
        | S::CreateRule(_)
        | S::CreateOperator(_)
        | S::CreateOperatorFamily(_)
        | S::CreateOperatorClass(_)
        | S::CreateAggregate(_)
        | S::CreateMacro { .. } => Class::Unknown,
        S::Merge(merge) => return merged(merge),
        S::Query(_)
        | S::ExplainTable { .. }
        | S::ShowFunctions { .. }
        | S::ShowVariable { .. }
        | S::ShowStatus { .. }
        | S::ShowVariables { .. }
        | S::ShowCreate { .. }
        | S::ShowColumns { .. }
        | S::ShowCatalogs { .. }
        | S::ShowDatabases { .. }
        | S::ShowProcessList { .. }
        | S::ShowSchemas { .. }
        | S::ShowCharset(_)
        | S::ShowObjects(_)
        | S::ShowTables { .. }
        | S::ShowViews { .. }
        | S::ShowCollation { .. } => Class::Read,
        S::Update(update) => return bounded(update.selection.is_some()),
        S::Delete(delete) => return bounded(delete.selection.is_some()),
        S::Insert(_) | S::Lock(_) | S::LockTables { .. } | S::RefreshMaterializedView(_) => {
            Class::Write
        }
        S::Copy { to, target, .. } => match target {
            CopyTarget::Stdin => Class::Write,
            CopyTarget::Stdout if *to => Class::Read,
            _ => Class::Admin,
        },
        S::CreateView(_)
        | S::CreateTable(_)
        | S::CreateVirtualTable { .. }
        | S::CreateIndex(_)
        | S::CreateSchema { .. }
        | S::CreateDatabase { .. }
        | S::CreateSequence { .. }
        | S::CreateDomain(_)
        | S::CreateType { .. }
        | S::CreateCollation(_)
        | S::Comment { .. } => Class::Ddl,
        S::AlterTable(alter) if alter.operations.iter().all(adds) => Class::Ddl,
        S::AlterTable(_)
        | S::AlterView(_)
        | S::AlterIndex { .. }
        | S::AlterSchema(_)
        | S::AlterFunction(_)
        | S::AlterType(_)
        | S::AlterCollation(_)
        | S::AlterTrigger(_)
        | S::Drop { .. }
        | S::DropFunction(_)
        | S::DropDomain(_)
        | S::DropProcedure { .. }
        | S::DropRule(_)
        | S::DropTrigger(_)
        | S::Truncate(_)
        | S::RenameTable(_) => Class::Destructive,
        S::Set(Set::SetRole { .. } | Set::SetSessionAuthorization(_))
        | S::Grant(_)
        | S::GrantRole(_)
        | S::Deny(_)
        | S::Revoke(_)
        | S::RevokeRole(_)
        | S::AlterDefaultPrivileges(_)
        | S::CreatePolicy(_)
        | S::AlterPolicy(_)
        | S::DropPolicy(_)
        | S::CreateRole(_)
        | S::AlterRole { .. }
        | S::CreateUser(_)
        | S::AlterUser(_)
        | S::CreateExtension(_)
        | S::DropExtension(_)
        | S::CreateServer(_)
        | S::CreateForeignDataWrapper(_)
        | S::CreateUserMapping(_)
        | S::Call(_)
        | S::LISTEN { .. }
        | S::UNLISTEN { .. }
        | S::NOTIFY { .. }
        | S::Vacuum(_)
        | S::Analyze(_)
        | S::LoadData { .. }
        | S::Load { .. }
        | S::Install { .. }
        | S::Kill { .. }
        | S::Flush { .. }
        | S::Pragma { .. }
        | S::AttachDatabase { .. }
        | S::Directory { .. }
        | S::Unload { .. }
        | S::ExportData(_)
        | S::CopyIntoSnowflake { .. }
        | S::AlterSession { .. }
        | S::OptimizeTable { .. } => Class::Admin,
        _ => Class::Unknown,
    };
    (class, false)
}

/// `CREATE TABLE ... AS SELECT`.
pub(super) fn fills_a_new_table(statement: &Statement) -> bool {
    matches!(statement, Statement::CreateTable(table) if table.query.is_some())
}

/// A `MERGE`: `destructive` when it can delete every row of its table (an unconditioned
/// `WHEN MATCHED THEN DELETE` joined `ON TRUE`), else `write`. Kept simple on purpose: a join
/// that is true for every row in some other spelling (`ON 1 = 1`) is a `write` here.
fn merged(merge: &Merge) -> (Class, bool) {
    let always =
        matches!(merge.on.as_ref(), Expr::Value(value) if value.value == Value::Boolean(true));
    let deletes_all = merge.clauses.iter().any(|clause| {
        clause.predicate.is_none() && matches!(clause.action, MergeAction::Delete { .. })
    });
    bounded(!(always && deletes_all))
}

/// A `DELETE` or `UPDATE`: `write` with a `WHERE`, `destructive` without.
fn bounded(has_where: bool) -> (Class, bool) {
    if has_where {
        (Class::Write, false)
    } else {
        (Class::Destructive, true)
    }
}

/// An `ALTER TABLE` operation that only adds.
fn adds(operation: &AlterTableOperation) -> bool {
    matches!(
        operation,
        AlterTableOperation::AddColumn { .. }
            | AlterTableOperation::AddConstraint { .. }
            | AlterTableOperation::AddPartitions { .. }
            | AlterTableOperation::AddProjection { .. }
    )
}
