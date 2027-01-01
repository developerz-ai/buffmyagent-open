//! [`Updater`]: looks at the channel, and decides whether there is something for this helper.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{Mutex, Notify};

use crate::error::UpdateError;
use crate::manifest::{Manifest, Target};
use crate::package::Package;
use crate::record::{Record, Records};
use crate::release::Release;
use crate::source::{Net, Source};
use crate::verify::{Expect, chain, keys};
use crate::version::Version;

/// The target name of this build, as a manifest lists it. `None`: no release is made for it.
pub const TARGET: Option<&str> = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    Some("x86_64-unknown-linux-musl")
} else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    Some("aarch64-unknown-linux-musl")
} else if cfg!(target_os = "macos") {
    Some("universal-apple-darwin")
} else if cfg!(all(windows, target_arch = "x86_64")) {
    Some("x86_64-pc-windows-msvc")
} else if cfg!(all(windows, target_arch = "aarch64")) {
    Some("aarch64-pc-windows-msvc")
} else {
    None
};

/// The cloud may ask for a look as often as it likes; the channel is asked at most this often for
/// it.
const ASKED: Duration = Duration::from_secs(60);

/// What an updater is made with.
#[derive(Clone)]
pub struct Config {
    /// What releases are held against.
    pub release: Release,
    /// The installed program, links followed.
    pub exe: PathBuf,
    /// The helper's state directory.
    pub state_dir: PathBuf,
    /// The running version.
    pub current: Version,
    /// The network.
    pub net: Net,
    /// The times of the loop and of a trial.
    pub times: Times,
}

/// How long things take. A test shortens them.
#[derive(Clone, Copy, Debug)]
pub struct Times {
    /// Between a start and the first look, at most.
    pub first: Duration,
    /// Between two looks.
    pub every: Duration,
    /// How often an update that is ready asks whether the helper is idle.
    pub idle: Duration,
    /// How long a new version has to connect.
    pub connect: Duration,
    /// How long after a trial that ended without a connection the same version is tried again.
    pub again: Duration,
}

impl Default for Times {
    fn default() -> Self {
        Self {
            first: Duration::from_secs(5 * 60),
            every: Duration::from_secs(6 * 60 * 60),
            idle: Duration::from_secs(10),
            connect: Duration::from_secs(5 * 60),
            // Whether a version connects is also for the network and the cloud to say, so one trial
            // does not settle it. A trial keeps the helper offline for up to five minutes, which
            // nobody minds twice a week; and a release that is bad is taken back within days.
            again: Duration::from_secs(3 * 24 * 60 * 60),
        }
    }
}

/// A newer release, verified but for the program itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// Its version, above the running one.
    pub version: Version,
    /// Whether the rollout has reached this helper.
    pub reached: bool,
    pub(crate) target: Target,
}

/// The update client of this process.
pub struct Updater {
    pub(crate) config: Config,
    pub(crate) records: Records,
    /// The cloud asked for a look: the loop does not wait for its time.
    pub(crate) look: Notify,
    /// When the cloud's last look was, and what it found.
    asked: Mutex<Option<(Instant, Option<Version>)>>,
    /// The manifest says that this version does no work any more.
    too_old: AtomicBool,
}

impl Updater {
    /// An updater. Reads the record, so a helper that was too old before a restart still is.
    #[must_use]
    pub fn new(config: Config) -> Self {
        let records = Records::new(&config.state_dir);
        let updater = Self {
            records,
            look: Notify::new(),
            asked: Mutex::default(),
            too_old: AtomicBool::new(false),
            config,
        };
        if let Ok(record) = updater.records.read() {
            updater.judge(&record);
        }
        updater
    }

    /// The running version.
    #[must_use]
    pub const fn current(&self) -> Version {
        self.config.current
    }

    /// The channel this build is on.
    #[must_use]
    pub fn channel(&self) -> &str {
        &self.config.release.channel
    }

    /// The record of this helper.
    #[must_use]
    pub const fn records(&self) -> &Records {
        &self.records
    }

    /// The package that installed this helper, if one did.
    #[must_use]
    pub fn package(&self) -> Option<Package> {
        Package::of(&self.config.exe)
    }

    /// Whether this build takes releases at all.
    #[must_use]
    pub const fn takes_releases(&self) -> bool {
        self.config.release.root.is_some()
    }

    /// Whether new releases are taken without asking.
    #[must_use]
    pub fn auto(&self) -> bool {
        self.takes_releases()
            && self.package().is_none()
            && self.records.read().is_ok_and(|record| record.auto)
    }

    /// The signed manifest says that this version is too old to work.
    #[must_use]
    pub fn too_old(&self) -> bool {
        self.too_old.load(Ordering::Relaxed)
    }

    /// Fetches the channel's files, verifies them and remembers what they said. The release they
    /// name, when it is above the running version: a lower one is never offered, whoever signed it.
    /// `helper` is this helper's id, for a release that goes out in steps.
    ///
    /// # Errors
    ///
    /// Nothing could be fetched, or what came is not to be trusted. The record says why, for
    /// `doctor`.
    pub async fn check(&self, helper: Option<&str>) -> Result<Option<Offer>, UpdateError> {
        let looked = self.look_at_channel().await;
        let problem = looked.as_ref().err().map(ToString::to_string);
        let record = self.records.change(|record| {
            record.problem = problem;
            if let Ok(manifest) = &looked {
                record.signed_at = record.signed_at.max(manifest.signed_at);
                record.newest = Some(manifest.version);
                record.min_supported = Some(manifest.min_supported);
            }
        })?;
        self.judge(&record);
        let manifest = looked?;
        if manifest.version <= self.config.current {
            return Ok(None);
        }
        let target = TARGET.and_then(|target| manifest.targets.get(target));
        Ok(Some(Offer {
            version: manifest.version,
            // One that may not work until it is updated does not wait for its turn.
            reached: manifest.reached(helper) || self.too_old(),
            target: target.ok_or(UpdateError::NoTarget)?.clone(),
        }))
    }

    async fn look_at_channel(&self) -> Result<Manifest, UpdateError> {
        let release = &self.config.release;
        let root = release.root.as_ref().ok_or(UpdateError::NoKey)?;
        let source = Source::new(release, &self.config.net).map_err(UpdateError::Fetch)?;
        let files = source.files().await.map_err(UpdateError::Fetch)?;
        let seen = self.records.read()?;
        let expect = Expect {
            root,
            product: &release.product,
            channel: &release.channel,
            serial: seen.serial,
            signed_at: seen.signed_at,
            now: now(),
        };
        // Remembered whatever comes of the manifest: from the moment the root's word for a new key is
        // here, the key before it signs nothing any more.
        let serial = keys(&files, &expect)?.serial;
        if serial > seen.serial {
            self.records
                .change(|record| record.serial = record.serial.max(serial))?;
        }
        Ok(chain(&files, &expect)?.1)
    }

    /// The cloud's `update.check`: a look at the channel now, and the loop woken to act on it. That
    /// is all the cloud can ask for; what is newer, and where it is, only the signed files say.
    ///
    /// # Errors
    ///
    /// [`UpdateError::NoKey`]. A look that fails otherwise tells the cloud of no version.
    pub async fn asked(&self) -> Result<Option<Version>, UpdateError> {
        if !self.takes_releases() {
            return Err(UpdateError::NoKey);
        }
        // Held during the look: who asks meanwhile waits for what this look finds.
        let mut asked = self.asked.lock().await;
        if let Some((_, found)) = asked.filter(|(at, _)| at.elapsed() < ASKED) {
            return Ok(found);
        }
        let found = match self.check(None).await {
            Ok(offer) => offer.map(|offer| offer.version),
            Err(why) => {
                tracing::warn!(code = %why.code(), "the update channel was not read: {why}");
                None
            }
        };
        *asked = Some((Instant::now(), found));
        self.look.notify_one();
        Ok(found)
    }

    fn judge(&self, record: &Record) {
        let too_old = self.takes_releases()
            && record
                .min_supported
                .is_some_and(|least| self.config.current < least);
        self.too_old.store(too_old, Ordering::Relaxed);
    }
}

/// Where the new program waits, beside the installed one: a rename puts it in place.
#[must_use]
pub fn beside(exe: &Path, mark: &str) -> PathBuf {
    let mut name = exe.file_stem().unwrap_or_default().to_os_string();
    name.push(format!(".{mark}{}", std::env::consts::EXE_SUFFIX));
    exe.with_file_name(name)
}

/// Epoch seconds.
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}
