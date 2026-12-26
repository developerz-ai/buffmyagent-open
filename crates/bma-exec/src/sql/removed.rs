//! What a write took away that its text does not say. A statement runs what its database's owner
//! attached to it: triggers, defaults, functions behind views, casts and operators. So on a write
//! connection every `write` and `ddl` statement is looked at before it commits ([`super::pg_look`],
//! [`super::my_look`]). Its text ([`super::says`]) only says what is expected. What else went and
//! nobody agreed to is rolled back and answered as `X_SQL_REMOVES`, with what it was, and the caller
//! asks a person. Any other class is not looked at: a person is asked about the text itself.
//!
//! What they agree to comes back as `removes`. It holds to the tables, each with how it may go, and
//! not to the rows, which move on. MySQL tells no table, so there it is what nobody can see.
//!
//! A server that cannot be looked at counts as one where something went (`Removed::blind`). It is
//! asked about before the statement runs, and a person can agree to that too.

use std::collections::BTreeSet;

use bma_broker::{Needles, Refusal};
use bma_canon::SqlRemoves;
use bma_types::Code;

use super::classify::Class;
use super::collect::scrub_text;
use super::says::Says;
use crate::message::{Dialect, ExecRequest, MAX_REMOVED, Removes, SqlRequest};
use crate::output;
use crate::result::{ExecFlag, ExecResult, Removed, RemovedTable};

/// What a call is looked at for.
#[derive(Clone, Copy, Debug)]
pub struct Look<'a> {
    /// What a person agreed to.
    pub agreed: Option<&'a Removes>,
    /// What its text does.
    pub says: &'a Says,
}

impl Removed {
    /// Nobody can say what went, or `None`: a person agreed to that.
    #[must_use]
    pub fn blind(agreed: Option<&Removes>) -> Option<Self> {
        (!agreed.is_some_and(|agreed| agreed.unseen)).then(|| Self {
            unseen: true,
            ..Self::default()
        })
    }

    /// `tables` that went and are not agreed to, or `None`: the statement may commit. All that
    /// went is named, so the next question is the whole one.
    #[must_use]
    pub fn beyond(mut tables: Vec<RemovedTable>, agreed: Option<&Removes>) -> Option<Self> {
        let may_go = |gone: &RemovedTable| {
            agreed.is_some_and(|agreed| {
                agreed.tables.iter().any(|one| {
                    one.schema == gone.schema && one.table == gone.table && one.how == gone.how
                })
            })
        };
        if tables.iter().all(may_go) {
            return None;
        }
        tables.sort();
        let more = tables.len().saturating_sub(MAX_REMOVED) as u64;
        tables.truncate(MAX_REMOVED);
        Some(Self {
            tables,
            more,
            ..Self::default()
        })
    }
}

/// Checks that `removes` has the shape its dialect tells and that a statement of `class` is looked
/// at, and gives what the request's hash covers.
///
/// # Errors
///
/// `X_BROKER_REQUEST_INVALID` with cause `removes`.
pub(super) fn canonical(sql: &SqlRequest, class: Class) -> Result<Option<SqlRemoves>, Refusal> {
    let Some(removes) = &sql.removes else {
        return Ok(None);
    };
    match (sql.dialect, removes.tables.len(), removes.unseen) {
        // Nobody would hold the statement to it.
        _ if !looked_at(sql.dialect, class) => {}
        (_, 0, true) => return Ok(Some(SqlRemoves::Unseen)),
        (Dialect::Postgres, 1..=MAX_REMOVED, false) => {
            let tables: BTreeSet<_> = removes
                .tables
                .iter()
                .map(|one| bma_canon::RemovedTable {
                    schema: one.schema.clone(),
                    table: one.table.clone(),
                    how: one.how.as_str().to_owned(),
                })
                .collect();
            return Ok(Some(SqlRemoves::Tables(tables)));
        }
        _ => {}
    }
    Err(Refusal::from(Code::BrokerRequestInvalid).with_cause("removes"))
}

fn looked_at(dialect: Dialect, class: Class) -> bool {
    match dialect {
        Dialect::Postgres => matches!(class, Class::Write | Class::Ddl),
        // A `ddl` statement commits itself, and runs no code of the database.
        Dialect::Mysql => class == Class::Write,
    }
}

/// The look a call needs.
pub(super) fn look<'a>(sql: &'a SqlRequest, class: Class, says: &'a Says) -> Option<Look<'a>> {
    looked_at(sql.dialect, class).then_some(Look {
        agreed: sql.removes.as_ref(),
        says,
    })
}

/// The answer of a call that was rolled back for `removed`.
pub(super) fn refused(
    request: &ExecRequest,
    needles: &Needles,
    mut removed: Removed,
    hash: Option<String>,
) -> ExecResult {
    let cause = match (removed.kept, removed.unseen) {
        (true, _) => "it removed something, and a part of that could not be undone",
        (false, true) => "nobody can see here what this write removes",
        (false, false) => "it would also have removed something",
    };
    let refusal = Refusal::from(Code::SqlRemoves).with_cause(cause);
    let mut result = output::refused(request, &refusal, hash);
    for one in &mut removed.tables {
        result.redactions += scrub_text(&mut one.schema, needles);
        result.redactions += scrub_text(&mut one.table, needles);
    }
    if !removed.tables.is_empty() {
        result.flags.push(ExecFlag::UntrustedContent);
    }
    if result.redactions > 0 {
        result.flags.push(ExecFlag::Redacted);
    }
    result.removed = Some(removed);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Gone, RemovableTable};

    fn gone(table: &str, how: Gone, rows: u64) -> RemovedTable {
        RemovedTable {
            schema: "public".into(),
            table: table.into(),
            how,
            rows: (how == Gone::Deleted).then_some(rows),
        }
    }

    fn agreed(tables: &[(&str, Gone)]) -> Removes {
        let tables = tables
            .iter()
            .map(|(table, how)| RemovableTable {
                schema: "public".into(),
                table: (*table).into(),
                how: *how,
            })
            .collect();
        Removes {
            tables,
            unseen: false,
        }
    }

    #[test]
    fn a_yes_holds_to_the_tables_and_to_how_they_go() {
        let orders = agreed(&[("orders", Gone::Deleted)]);
        let one = |how| vec![gone("orders", how, 900)];
        assert_eq!(Removed::beyond(Vec::new(), None), None);
        assert_eq!(Removed::beyond(one(Gone::Deleted), Some(&orders)), None);
        for how in [Gone::Emptied, Gone::Dropped] {
            assert!(Removed::beyond(one(how), Some(&orders)).is_some());
        }
        let two = vec![
            gone("orders", Gone::Deleted, 1),
            gone("items", Gone::Deleted, 1),
        ];
        let asked = Removed::beyond(two, Some(&orders)).unwrap();
        let names: Vec<_> = asked.tables.iter().map(|one| one.table.as_str()).collect();
        assert_eq!(names, ["items", "orders"], "the whole question again");
    }

    #[test]
    fn a_yes_to_what_nobody_can_see_allows_nothing_that_was_seen() {
        let whatever = Removes {
            tables: Vec::new(),
            unseen: true,
        };
        assert!(Removed::blind(None).unwrap().unseen);
        assert!(Removed::blind(Some(&agreed(&[("orders", Gone::Deleted)]))).is_some());
        assert_eq!(Removed::blind(Some(&whatever)), None);
        let seen = vec![gone("orders", Gone::Deleted, 1)];
        assert!(Removed::beyond(seen, Some(&whatever)).is_some());
    }

    #[test]
    fn more_tables_than_can_be_named_are_counted() {
        let many = (0..70).map(|n| gone(&format!("t{n:02}"), Gone::Dropped, 0));
        let removed = Removed::beyond(many.collect(), None).unwrap();
        assert_eq!((removed.tables.len(), removed.more), (MAX_REMOVED, 6));
    }
}
