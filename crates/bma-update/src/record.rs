//! `update.json` in the state directory: what this helper remembers between checks. No secret, and
//! not sealed: whoever can write it can write the program too.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::version::Version;

/// The file. Its dot keeps it apart from an org's folder.
pub const RECORD: &str = "update.json";
/// Held while the file is read and written again.
pub const RECORD_LOCK: &str = "update.lock";
/// Held while a new program is downloaded, and while it is tried: one at a time.
pub const DOWNLOAD_LOCK: &str = "update.download.lock";

/// What is remembered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    /// New releases are taken without asking.
    pub auto: bool,
    /// The highest `serial` of a `keys.json` seen.
    pub serial: u64,
    /// The newest `signed_at` of a manifest seen.
    pub signed_at: u64,
    /// The version that manifest names.
    pub newest: Option<Version>,
    /// Below this no work is done, by that manifest.
    pub min_supported: Option<Version>,
    /// Why the last check told nothing. `None` after one that did.
    pub problem: Option<String>,
    /// A verified program beside the installed one, to be tried when the service starts again.
    pub ready: Option<Ready>,
    /// The last version tried, unless it was installed.
    pub tried: Option<Tried>,
}

/// A program ready to be tried.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ready {
    /// Its version.
    pub version: Version,
    /// The SHA-256 of the unpacked program.
    pub sha256: String,
}

/// A trial that did not end in an installed version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tried {
    /// The version.
    pub version: Version,
    /// It ran to its end and did not connect. `false` while it runs, and after a trial that was cut
    /// off by a power cut or a kill.
    pub ended: bool,
    /// When, epoch seconds.
    pub at: u64,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            auto: true,
            serial: 0,
            signed_at: 0,
            newest: None,
            min_supported: None,
            problem: None,
            ready: None,
            tried: None,
        }
    }
}

/// The record of one state directory.
#[derive(Clone, Debug)]
pub struct Records {
    dir: PathBuf,
}

impl Records {
    /// The record in `state_dir`.
    #[must_use]
    pub fn new(state_dir: &Path) -> Self {
        Self {
            dir: state_dir.to_owned(),
        }
    }

    /// The record, or a new one where there is none. A file that does not read is an error and not a
    /// new one: it may have said that updates are off, or which manifest was the last.
    ///
    /// # Errors
    ///
    /// The disk refused, or the file is damaged.
    pub fn read(&self) -> io::Result<Record> {
        match fs::read(self.dir.join(RECORD)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Record::default()),
            Err(error) => Err(error),
        }
    }

    /// Changes the record, one writer at a time, and returns it as written.
    ///
    /// # Errors
    ///
    /// As [`Records::read`].
    pub fn change(&self, change: impl FnOnce(&mut Record)) -> io::Result<Record> {
        let lock = File::create(self.dir.join(RECORD_LOCK))?;
        lock.lock()?;
        let mut record = self.read()?;
        change(&mut record);
        let mut file = tempfile::NamedTempFile::new_in(&self.dir)?;
        file.write_all(&serde_json::to_vec_pretty(&record)?)?;
        file.as_file().sync_all()?;
        file.persist(self.dir.join(RECORD))?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_is_kept_and_a_damaged_one_is_not_taken_for_a_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let records = Records::new(dir.path());
        assert!(
            records.read().unwrap().auto,
            "on until a person turns it off"
        );
        records.change(|record| record.auto = false).unwrap();
        records.change(|record| record.serial = 7).unwrap();
        let kept = records.read().unwrap();
        assert!(!kept.auto && kept.serial == 7);
        fs::write(dir.path().join(RECORD), b"{ \"auto\": fal").unwrap();
        assert!(records.read().is_err());
        assert!(records.change(|record| record.serial = 8).is_err());
    }
}
