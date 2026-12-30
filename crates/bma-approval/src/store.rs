//! One enrolment's trust files in its state directory: `pins.json`, `gates.json` (both sealed)
//! and `consumed.redb`, which also anchors the two files: a file is trusted only when its bytes
//! hash to the anchor this helper recorded when it last wrote it. A deleted file, or an older one
//! copied back, reads as tampered. A crash between a write and its anchor also reads as tampered,
//! which `buffmyagent approvers repair` (or setting the gates again) resolves.

use std::io;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;

use crate::check::Gate;
use crate::consumed::Consumed;
use crate::encoding::sha256_hex;
use crate::gates::{GateSet, MAX_SAFE_INTEGER};
use crate::pins::Pins;
use crate::reason::Refusal;
use crate::sealed::{self, MacKey, Opened, WriteError};

const PINS: &str = "pins.json";
const GATES: &str = "gates.json";

/// The state directory of one enrolment (`enrolments/<org-slug>/`).
#[derive(Clone, Debug)]
pub struct TrustDir {
    dir: PathBuf,
}

impl TrustDir {
    /// The directory; the daemon creates it mode 0700.
    #[must_use]
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// `pins.json`.
    #[must_use]
    pub fn pins_path(&self) -> PathBuf {
        self.dir.join(PINS)
    }

    /// `gates.json`.
    #[must_use]
    pub fn gates_path(&self) -> PathBuf {
        self.dir.join(GATES)
    }

    /// `consumed.redb`.
    #[must_use]
    pub fn consumed_path(&self) -> PathBuf {
        self.dir.join("consumed.redb")
    }

    /// The directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.dir
    }

    fn load<T: DeserializeOwned>(
        &self,
        key: &MacKey,
        name: &str,
        ledger: &Consumed,
    ) -> io::Result<Opened<T>> {
        let file = sealed::read_bytes(&self.dir.join(name))?;
        let Ok(anchor) = ledger.anchor(name) else {
            return Ok(Opened::Tampered);
        };
        Ok(match (file, anchor) {
            (None, None) => Opened::Missing,
            (None, Some(_)) => Opened::Tampered,
            (Some(file), Some(anchor)) if sha256_hex(&file) != anchor => Opened::Tampered,
            (Some(file), _) => sealed::parse(key, &file),
        })
    }

    /// Reads the pins.
    ///
    /// # Errors
    ///
    /// The disk refused.
    pub fn load_pins(&self, key: &MacKey, ledger: &Consumed) -> io::Result<Opened<Pins>> {
        self.load(key, PINS, ledger)
    }

    /// Reads the gate set.
    ///
    /// # Errors
    ///
    /// The disk refused.
    pub fn load_gates(&self, key: &MacKey, ledger: &Consumed) -> io::Result<Opened<GateSet>> {
        self.load(key, GATES, ledger)
    }

    /// Both files as a [`Gate`].
    ///
    /// # Errors
    ///
    /// The disk refused.
    pub fn gate(&self, key: &MacKey, ledger: &Consumed) -> io::Result<Gate> {
        Ok(Gate::new(
            self.load_pins(key, ledger)?,
            self.load_gates(key, ledger)?,
        ))
    }

    /// Writes the pins and anchors them.
    ///
    /// # Errors
    ///
    /// The disk or the ledger refused.
    pub fn save_pins(
        &self,
        key: &MacKey,
        ledger: &Consumed,
        pins: &Pins,
    ) -> Result<(), WriteError> {
        let sha = sealed::write(key, &self.pins_path(), pins)?;
        ledger
            .set_anchor(PINS, &sha)
            .map_err(|_| WriteError::Anchor)
    }

    /// Writes the gate set and anchors it.
    ///
    /// # Errors
    ///
    /// The disk or the ledger refused.
    pub fn save_gates(
        &self,
        key: &MacKey,
        ledger: &Consumed,
        gates: &GateSet,
    ) -> Result<(), WriteError> {
        let sha = sealed::write(key, &self.gates_path(), gates)?;
        ledger
            .set_anchor(GATES, &sha)
            .map_err(|_| WriteError::Anchor)
    }

    /// Replaces the pins the caller read (`previous`) with `next`, only if `pins.json` still holds
    /// `previous`: a revoke or a suspend is never lost to a change computed from an older read.
    /// Use it for every pin change after enrolment.
    ///
    /// # Errors
    ///
    /// [`WriteError::Stale`] when the file moved; the disk or the ledger refused.
    pub fn replace_pins(
        &self,
        key: &MacKey,
        ledger: &Consumed,
        previous: &Pins,
        next: &Pins,
    ) -> Result<(), WriteError> {
        let file = sealed::read_bytes(&self.pins_path())?.ok_or(WriteError::Stale)?;
        if !matches!(sealed::parse::<Pins>(key, &file), Opened::Ok(held) if held == *previous) {
            return Err(WriteError::Stale);
        }
        let write = || sealed::write(key, &self.pins_path(), next).ok();
        match ledger.replace_anchored(PINS, &self.pins_path(), Some(&sha256_hex(&file)), write) {
            Ok(true) => Ok(()),
            Ok(false) => Err(WriteError::Stale),
            Err(_) => Err(WriteError::Anchor),
        }
    }

    /// Replaces the gate set the caller read (`previous`) with `next`, only if `gates.json` still
    /// holds `previous` and `next.rev` is greater: two changes computed from one set cannot both
    /// land, and `rev` never goes back, nor past what JSON holds exactly. Use it for every change
    /// after enrolment.
    ///
    /// # Errors
    ///
    /// [`WriteError::Spent`] when `rev` is at its end ([`GateSet::validate`]);
    /// [`WriteError::Stale`] when the file moved or `rev` does not increase; the disk or the ledger
    /// refused.
    pub fn replace_gates(
        &self,
        key: &MacKey,
        ledger: &Consumed,
        previous: &GateSet,
        next: &GateSet,
    ) -> Result<(), WriteError> {
        if next.rev >= MAX_SAFE_INTEGER {
            return Err(WriteError::Spent);
        }
        let file = sealed::read_bytes(&self.gates_path())?.ok_or(WriteError::Stale)?;
        let holds_previous =
            matches!(sealed::parse::<GateSet>(key, &file), Opened::Ok(held) if held == *previous);
        if next.rev <= previous.rev || !holds_previous {
            return Err(WriteError::Stale);
        }
        let write = || sealed::write(key, &self.gates_path(), next).ok();
        match ledger.replace_anchored(GATES, &self.gates_path(), Some(&sha256_hex(&file)), write) {
            Ok(true) => Ok(()),
            Ok(false) => Err(WriteError::Stale),
            Err(_) => Err(WriteError::Anchor),
        }
    }

    /// Opens the ledger.
    ///
    /// # Errors
    ///
    /// It cannot be opened: gated calls refuse until it can.
    pub fn consumed(&self) -> Result<Consumed, Refusal> {
        Consumed::open(&self.consumed_path())
    }
}
