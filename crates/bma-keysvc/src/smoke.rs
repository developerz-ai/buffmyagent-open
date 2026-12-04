//! [`smoke`]: the checks `bin/keysvc-smoke` runs against a key service, fake or real. It writes
//! only under the prefix it is given and deletes what it wrote, whatever happened.

use zeroize::Zeroizing;

use crate::KeyService;
use crate::error::KeyError;
use crate::name::ObjectName;
use crate::types::{DeleteIf, Fetched, Generation, Precondition, RootVersion};

/// One check and how it went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmokeStep {
    /// What was checked.
    pub name: &'static str,
    /// How it went.
    pub outcome: Outcome,
}

/// How one check went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// As expected.
    Passed,
    /// The service answered, but not as expected: what was wrong.
    Wrong(&'static str),
    /// The service failed.
    Failed(KeyError),
}

/// Every check run, in order. The run stops at the first that does not pass; cleanup runs anyway
/// and is the last step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmokeReport {
    /// The checks.
    pub steps: Vec<SmokeStep>,
    /// The root key version the service wraps under now.
    pub root: Option<RootVersion>,
}

impl SmokeReport {
    /// True when every check passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        !self.steps.is_empty() && self.steps.iter().all(|s| s.outcome == Outcome::Passed)
    }
}

const AAD: &[u8] = b"{\"ctx\":\"bma-keysvc/smoke\"}";
const OTHER_AAD: &[u8] = b"{\"ctx\":\"bma-keysvc/smoke-other\"}";

/// Runs the checks under `prefix`, which must end in `/` and be a valid name with it removed
/// (`smoke/<random>/`), else [`KeyError::Invalid`] before anything is written. Wrap and unwrap
/// with additional data, a wrong one refused, create-only twice, compare-and-swap with a stale
/// and a fresh generation, the three conditional reads, a listing in pages of one, a delete
/// with a stale generation (refused), then with the current one, then again.
pub fn smoke(service: &dyn KeyService, prefix: &str) -> Result<SmokeReport, KeyError> {
    let base = prefix.strip_suffix('/').ok_or(KeyError::Invalid)?;
    ObjectName::new(base)?;
    let first = ObjectName::new(&format!("{prefix}first"))?;
    let second = ObjectName::new(&format!("{prefix}second"))?;
    let absent = ObjectName::new(&format!("{prefix}absent"))?;
    let mut report = SmokeReport::default();
    let run = Run {
        service,
        first: &first,
        second: &second,
        absent: &absent,
        prefix,
    };
    // Each outcome is in the report: the result only says where the run stopped.
    let _stopped = run.checks(&mut report);
    let cleanup = [&first, &second]
        .into_iter()
        .try_for_each(|name| service.delete(name, DeleteIf::Any));
    let _cleaned = record(&mut report, "cleanup", cleanup.map_err(Outcome::Failed));
    Ok(report)
}

struct Run<'a> {
    service: &'a dyn KeyService,
    first: &'a ObjectName,
    second: &'a ObjectName,
    absent: &'a ObjectName,
    prefix: &'a str,
}

type Check = Result<(), Outcome>;

/// Records one check and hands its result on.
fn record<T>(
    report: &mut SmokeReport,
    name: &'static str,
    result: Result<T, Outcome>,
) -> Result<T, Outcome> {
    let outcome = match &result {
        Ok(_) => Outcome::Passed,
        Err(outcome) => outcome.clone(),
    };
    report.steps.push(SmokeStep { name, outcome });
    result
}

fn expect(holds: bool, wrong: &'static str) -> Check {
    if holds {
        Ok(())
    } else {
        Err(Outcome::Wrong(wrong))
    }
}

fn conflict<T>(result: Result<T, KeyError>, wrong: &'static str) -> Check {
    match result {
        Err(KeyError::Conflict) => Ok(()),
        Err(other) => Err(Outcome::Failed(other)),
        Ok(_) => Err(Outcome::Wrong(wrong)),
    }
}

impl Run<'_> {
    fn checks(&self, report: &mut SmokeReport) -> Check {
        let s = self.service;
        record(report, "ready", s.ready().map_err(Outcome::Failed))?;
        report.root = Some(record(
            report,
            "current root",
            s.current_root().map_err(Outcome::Failed),
        )?);
        let key = Zeroizing::new(random_key().map_err(Outcome::Failed)?);
        let wrapped = record(
            report,
            "wrap",
            s.wrap(&key[..], AAD).map_err(Outcome::Failed),
        )?;
        let opened = s.unwrap(&wrapped, AAD).map_err(Outcome::Failed);
        let roundtrip =
            opened.and_then(|o| expect(o[..] == key[..], "unwrap returned other bytes"));
        record(report, "unwrap", roundtrip)?;
        let refused = match s.unwrap(&wrapped, OTHER_AAD) {
            Err(KeyError::Invalid) => Ok(()),
            Err(other) => Err(Outcome::Failed(other)),
            Ok(_) => Err(Outcome::Wrong(
                "unwrap with other additional data succeeded",
            )),
        };
        record(report, "wrong additional data refused", refused)?;
        let created = self.create_only(report)?;
        let swapped = self.compare_and_swap(report, created)?;
        record(
            report,
            "conditional read",
            self.conditional(created, swapped),
        )?;
        record(report, "list", self.listing(swapped))?;
        record(report, "delete", self.delete(created, swapped))
    }

    fn create_only(&self, report: &mut SmokeReport) -> Result<Generation, Outcome> {
        let s = self.service;
        let created = s.put(self.first, b"one", Precondition::CreateOnly);
        let checked = created.map_err(Outcome::Failed).and_then(|created| {
            conflict(
                s.put(self.first, b"two", Precondition::CreateOnly),
                "a second create-only write succeeded",
            )?;
            Ok(created)
        });
        record(report, "create only", checked)
    }

    fn compare_and_swap(
        &self,
        report: &mut SmokeReport,
        created: Generation,
    ) -> Result<Generation, Outcome> {
        let s = self.service;
        let swapped = s.put(self.first, b"two", Precondition::Matches(created));
        let swapped = swapped.map_err(Outcome::Failed).and_then(|g| {
            expect(g != created, "a write kept its generation")?;
            conflict(
                s.put(self.first, b"three", Precondition::Matches(created)),
                "a write with a stale generation succeeded",
            )?;
            Ok(g)
        });
        record(report, "compare and swap", swapped)
    }

    fn conditional(&self, created: Generation, swapped: Generation) -> Check {
        let s = self.service;
        let unchanged = s
            .get_if_changed(self.first, swapped)
            .map_err(Outcome::Failed)?;
        expect(
            unchanged == Fetched::Unchanged,
            "a read at the current generation was not Unchanged",
        )?;
        let changed = s
            .get_if_changed(self.first, created)
            .map_err(Outcome::Failed)?;
        let fresh =
            matches!(&changed, Fetched::Changed(o) if o.bytes == b"two" && o.generation == swapped);
        expect(
            fresh,
            "a read at a stale generation did not return the new object",
        )?;
        let missing = s
            .get_if_changed(self.absent, created)
            .map_err(Outcome::Failed)?;
        expect(
            missing == Fetched::Missing,
            "a read of an absent object was not Missing",
        )?;
        let plain = s.get(self.first).map_err(Outcome::Failed)?;
        expect(
            plain.is_some_and(|o| o.bytes == b"two" && o.generation == swapped),
            "a plain read returned another object",
        )?;
        let none = s.get(self.absent).map_err(Outcome::Failed)?;
        expect(
            none.is_none(),
            "a plain read of an absent object returned one",
        )
    }

    fn listing(&self, swapped: Generation) -> Check {
        let s = self.service;
        let second = s
            .put(self.second, b"x", Precondition::Any)
            .map_err(Outcome::Failed)?;
        let one = s.list_page(self.prefix, None, 1).map_err(Outcome::Failed)?;
        let token = one.next.as_deref();
        expect(token.is_some(), "a page of one did not say where to go on")?;
        let two = s
            .list_page(self.prefix, token, 1)
            .map_err(Outcome::Failed)?;
        expect(
            two.next.is_none(),
            "the second page of two did not end the listing",
        )?;
        let found: Vec<(&str, Generation)> = one
            .items
            .iter()
            .chain(&two.items)
            .map(|l| (l.name.as_str(), l.generation))
            .collect();
        let want = [
            (self.first.as_str(), swapped),
            (self.second.as_str(), second),
        ];
        expect(found == want, "the listing is not the two objects written")
    }

    fn delete(&self, created: Generation, swapped: Generation) -> Check {
        let s = self.service;
        conflict(
            s.delete(self.first, DeleteIf::Matches(created)),
            "a delete with a stale generation succeeded",
        )?;
        s.delete(self.first, DeleteIf::Matches(swapped))
            .map_err(Outcome::Failed)?;
        s.delete(self.first, DeleteIf::Any)
            .map_err(Outcome::Failed)?;
        let gone = s.get(self.first).map_err(Outcome::Failed)?;
        expect(gone.is_none(), "a deleted object is still read")
    }
}

fn random_key() -> Result<Vec<u8>, KeyError> {
    let mut key = vec![0u8; 32];
    getrandom::fill(&mut key).map_err(|_| KeyError::Unavailable)?;
    Ok(key)
}
