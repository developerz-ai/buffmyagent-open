//! Writing a confirmed enrolment to this machine (`buffmyagent enroll`, step 9 of `105/04`) and
//! removing one (`buffmyagent unenroll`). The keys go to the keystore; `enrolment.json`,
//! `pins.json` and `gates.json` are written by `bma_pairing::files::write` under the new MAC key,
//! anchored in a new `consumed.redb`; `writers.json` by [`Trust::save_writers`].

use std::fs;

use bma_approval::sealed;
use bma_capability::Dirs;
use bma_pairing::enrol::Checked;
use bma_pairing::files::{self as pairing_files, EnrolmentRecord};
use bma_pairing::is_org_slug;
use bma_types::Code;

use crate::keystore::{EnrolmentKeys, KeyMaterial, KeyStore};
use crate::state::Layout;
use crate::trust::{Trust, Writers};

/// What a confirmed enrolment writes.
pub struct NewEnrolment<'a> {
    /// The three keys, already generated (their public halves went to the app).
    pub material: &'a KeyMaterial,
    /// The checked, accepted answer: the pins and gates to write.
    pub checked: &'a Checked,
    /// `enrolment.json`.
    pub record: &'a EnrolmentRecord,
    /// Vault writers to trust, when the pairing named any.
    pub writers: Option<&'a Writers>,
}

/// Writes keys and files of `new`. A slug already enrolled is refused: `unenroll` it first. When
/// a key or a file cannot be written, the keys stored and the directories this run made are
/// removed again. The slug is claimed first (see [`claim`]): two installs of one slug never mix.
///
/// # Errors
///
/// `X_HELPER_ENROLMENT_INVALID` for a bad slug, an existing enrolment, a directory open to others
/// or a disk that refused; `X_HELPER_BUSY` while another install of the slug runs; the
/// keystore's refusal.
pub fn install(
    layout: &Layout,
    store: &dyn KeyStore,
    new: &NewEnrolment<'_>,
) -> Result<Dirs, Code> {
    let record = new.record;
    if !is_org_slug(&record.org_slug) || record.org.parse::<bma_types::OrgId>().is_err() {
        return Err(Code::HelperEnrolmentInvalid);
    }
    // Held to the end: a second install of this slug meanwhile is refused and touches nothing.
    let _claim = claim(layout, &record.org_slug)?;
    let dirs = layout
        .dirs(&record.org_slug)
        .ok_or(Code::HelperEnrolmentInvalid)?;
    let existed = [dirs.enrolment.exists(), dirs.state.exists()];
    let dirs = layout.prepare(&record.org_slug)?;
    if dirs.enrolment.join("enrolment.json").exists() {
        return Err(Code::HelperEnrolmentInvalid);
    }
    let written = new
        .material
        .store(store, &record.org, &record.helper_id)
        .and_then(|()| write_files(&dirs, new));
    if let Err(code) = written {
        // Nothing half-written stays: the keys and the directories this run made go. A
        // directory that was there before is left as it was found.
        let _ = KeyMaterial::delete(store, &record.org, &record.helper_id);
        for (dir, was_there) in [&dirs.enrolment, &dirs.state].into_iter().zip(existed) {
            if !was_there {
                let _ = fs::remove_dir_all(dir);
            }
        }
        return Err(code);
    }
    Ok(dirs)
}

/// Takes `<config>/enrolments/<slug>.lock` (`flock`, never waiting): the one install of `slug`
/// running on this machine. Released when the returned file drops; the file itself stays, empty.
///
/// # Errors
///
/// `X_HELPER_BUSY` when another install of `slug` holds it; `X_HELPER_ENROLMENT_INVALID` for a
/// directory refused or a disk that refused.
fn claim(layout: &Layout, slug: &str) -> Result<fs::File, Code> {
    layout.check()?;
    let enrolments = layout.config_dir.join(crate::state::ENROLMENTS);
    crate::state::private_dir(&layout.config_dir)?;
    crate::state::private_dir(&enrolments)?;
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = options
        .open(enrolments.join(format!("{slug}.lock")))
        .map_err(|_| Code::HelperEnrolmentInvalid)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(Code::HelperBusy),
        Err(fs::TryLockError::Error(_)) => Err(Code::HelperEnrolmentInvalid),
    }
}

fn write_files(dirs: &Dirs, new: &NewEnrolment<'_>) -> Result<(), Code> {
    let keys = new.material.keys()?;
    let trust = Trust::open(&dirs.enrolment, keys.filemac)?;
    pairing_files::write(
        trust.dir(),
        trust.key(),
        trust.ledger(),
        new.checked,
        new.record,
    )
    .map_err(|_| Code::HelperEnrolmentInvalid)?;
    if let Some(writers) = new.writers {
        trust.save_writers(writers)?;
    }
    Ok(())
}

/// Removes the enrolment of `slug`: its keys, then its directories. Returns its record when it
/// could still be read (the caller tells the app to revoke that helper).
///
/// # Errors
///
/// `X_HELPER_ENROLMENT_INVALID` for a bad slug or a disk that refused.
pub fn remove(
    layout: &Layout,
    store: &dyn KeyStore,
    slug: &str,
) -> Result<Option<EnrolmentRecord>, Code> {
    layout.check()?;
    let dirs = layout.dirs(slug).ok_or(Code::HelperEnrolmentInvalid)?;
    let record = sealed::read_bytes(&dirs.enrolment.join("enrolment.json"))
        .ok()
        .flatten()
        .and_then(|file| {
            sealed::body_unverified(&file)
                .and_then(|body| serde_json::from_slice::<EnrolmentRecord>(body).ok())
        });
    if let Some(record) = &record {
        KeyMaterial::delete(store, &record.org, &record.helper_id)?;
    }
    for dir in [&dirs.enrolment, &dirs.state] {
        match fs::remove_dir_all(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Code::HelperEnrolmentInvalid),
        }
    }
    Ok(record)
}

/// The id of this machine's first enrolment, by slug: a release that goes out in steps counts a
/// machine by it. Read before its MAC is checked, which is enough for that.
#[must_use]
pub fn first_helper(layout: &Layout) -> Option<String> {
    let slug = layout.enrolled().ok()?.into_iter().next()?;
    names(&layout.dirs(&slug)?).ok().map(|(_, helper)| helper)
}

/// `org` and `helper_id` of `enrolment.json` before its MAC is checked: they name the keys that
/// check it. A changed name finds other keys (or none), and the MAC check after refuses it.
fn names(dirs: &Dirs) -> Result<(String, String), Code> {
    let file = sealed::read_bytes(&dirs.enrolment.join("enrolment.json"))
        .ok()
        .flatten()
        .ok_or(Code::HelperEnrolmentInvalid)?;
    let body = sealed::body_unverified(&file).ok_or(Code::HelperEnrolmentInvalid)?;
    let record: EnrolmentRecord =
        serde_json::from_slice(body).map_err(|_| Code::HelperEnrolmentInvalid)?;
    Ok((record.org, record.helper_id))
}

/// The directories and keys of the enrolment `slug`, checked (0700, owner) and read from `store`.
/// `enrolment.json` is not verified here: open it with the returned MAC key.
///
/// # Errors
///
/// `X_HELPER_ENROLMENT_INVALID` for a directory open to others or a missing key; the keystore's.
pub fn open_keys(
    layout: &Layout,
    slug: &str,
    store: &dyn KeyStore,
) -> Result<(Dirs, EnrolmentKeys), Code> {
    let dirs = layout.prepare(slug)?;
    let (org, helper) = names(&dirs)?;
    let keys = KeyMaterial::load(store, &org, &helper)?.keys()?;
    Ok((dirs, keys))
}
