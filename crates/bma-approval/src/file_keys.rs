//! The MAC key of each enrolment's sealed files, for the crates that read and write a sealed file
//! of their own ([`crate::sealed`]: `stdio.json`, `local.json`, `grants.json`) without holding the
//! keystore. Whoever opened the enrolment's keys installs it by the enrolment's directory: the
//! daemon when it opens an enrolment, a `buffmyagent` command that writes one of those files.
//! With none installed, such a file reads as tampered and nothing writes it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use crate::sealed::MacKey;

type Keys = Mutex<HashMap<PathBuf, Arc<MacKey>>>;

fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Installs the MAC key of the enrolment whose directory is `enrolment_dir`, replacing any before.
pub fn install(enrolment_dir: &Path, key: Arc<MacKey>) {
    if let Ok(mut all) = keys().lock() {
        all.insert(enrolment_dir.to_path_buf(), key);
    }
}

/// The MAC key installed for `enrolment_dir`.
#[must_use]
pub fn for_dir(enrolment_dir: &Path) -> Option<Arc<MacKey>> {
    keys()
        .lock()
        .ok()
        .and_then(|all| all.get(enrolment_dir).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_found_only_by_its_own_directory() {
        let dir = Path::new("/nonexistent/enrolments/acme");
        assert!(for_dir(dir).is_none());
        install(dir, Arc::new(MacKey::new([3; 32])));
        let key = for_dir(dir).unwrap();
        let sealed = crate::sealed::seal(&key, b"{}");
        assert_eq!(crate::sealed::open(&key, &sealed), Some(&b"{}"[..]));
        assert!(for_dir(Path::new("/nonexistent/enrolments/other")).is_none());
    }
}
