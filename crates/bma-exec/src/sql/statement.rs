//! The class of one statement node, without its children: the table of step 3 over
//! `sqlparser`'s statements. Anything not named here is `unknown`.

use sqlparser::ast::{AlterTableOperation, CopyTarget, Set, Statement};

use super::classify::Class;

/// The class of one statement node, without its children; and whether it is a `DELETE` or an
/// `UPDATE` with no `WHERE`.
pub(super) fn shallow(statement: &Statement) -> (Class, bool) {
    use Statement as S;
    let class = match statement {
        // Replacing a definition loses the old one: as destructive as dropping it.
        S::CreateView(view) if view.or_replace || view.or_alter => Class::Destructive,
        S::CreateFunction(function) if function.or_replace || function.or_alter => {
            Class::Destructive
        }
        S::CreateTrigger(trigger) if trigger.or_replace || trigger.or_alter => Class::Destructive,
        S::CreateProcedure { or_alter: true, .. } => Class::Destructive,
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
        S::Insert(_)
        | S::Merge(_)
        | S::Lock(_)
        | S::LockTables { .. }
        | S::RefreshMaterializedView(_) => Class::Write,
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
        | S::CreateFunction(_)
        | S::CreateTrigger(_)
        | S::CreateProcedure { .. }
        | S::CreateSequence { .. }
        | S::CreateDomain(_)
        | S::CreateType { .. }
        | S::CreatePolicy(_)
        | S::CreateRule(_)
        | S::CreateCollation(_)
        | S::CreateAggregate(_)
        | S::CreateMacro { .. }
        | S::Comment { .. } => Class::Ddl,
        S::AlterTable(alter) if alter.operations.iter().all(adds) => Class::Ddl,
        S::AlterTable(_)
        | S::AlterView(_)
        | S::AlterIndex { .. }
        | S::AlterSchema(_)
        | S::AlterFunction(_)
        | S::AlterType(_)
        | S::AlterCollation(_)
        | S::AlterPolicy(_)
        | S::AlterTrigger(_)
        | S::Drop { .. }
        | S::DropFunction(_)
        | S::DropDomain(_)
        | S::DropProcedure { .. }
        | S::DropPolicy(_)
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
