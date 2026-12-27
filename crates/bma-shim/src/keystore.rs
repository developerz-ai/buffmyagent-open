//! [`Keystore`]: where a person's sign-in lives. [`OsKeystore`] is the operating system's own
//! store (Secret Service on Linux, the Keychain on macOS, Credential Manager on Windows); the
//! value never touches a file. [`MemoryKeystore`] is for tests.
//!
//! An entry is named `shim/<origin>` under the service `buffmyagent` (slice step 4).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use bma_types::Code;
use zeroize::Zeroizing;

/// The keystore service every helper entry is filed under.
pub const SERVICE: &str = "buffmyagent";

/// The content type a value has in the Secret Service: bytes, as every release has stored it. The
/// store crate's own default is `text/plain`, and KeePassXC then fills in placeholders such as
/// `{USERNAME}` when it reads the value back.
#[cfg(target_os = "linux")]
const STORED_AS: (&str, &str) = ("password-content-type", "application/octet-stream");

/// The entry name for the shim's sign-in at `origin`.
#[must_use]
pub fn entry_name(origin: &str) -> String {
    format!("shim/{origin}")
}

/// A store of small secrets by name. Calls block: run them off the async threads.
pub trait Keystore: Send + Sync {
    /// The value, `None` when there is no entry.
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, Code>;
    /// Writes the value, replacing any.
    fn set(&self, name: &str, value: &str) -> Result<(), Code>;
    /// Removes the entry. No entry is not an error.
    fn delete(&self, name: &str) -> Result<(), Code>;
}

/// The operating system's store.
pub struct OsKeystore {
    store: Arc<keyring_core::CredentialStore>,
    service: String,
}

impl OsKeystore {
    /// Opens this system's store. [`Code::HelperKeystoreUnavailable`] when there is none (a
    /// Linux machine with no Secret Service running, for one). Blocks, and on Linux runs the
    /// D-Bus client's own runtime: call it from `spawn_blocking`, never from an async task.
    pub fn open() -> Result<Self, Code> {
        Self::open_in(SERVICE)
    }

    /// [`OsKeystore::open`] with entries filed under `service` instead of [`SERVICE`]: the
    /// helper daemon keeps its keys under `com.buffmyagent.helper` (`105/06`). Blocks, as `open`.
    pub fn open_in(service: &str) -> Result<Self, Code> {
        Ok(Self {
            store: platform_store()?,
            service: service.to_owned(),
        })
    }

    #[cfg(target_os = "linux")]
    fn entry(&self, name: &str) -> Result<keyring_core::Entry, Code> {
        let marked = HashMap::from([STORED_AS]);
        keyring_core::Entry::new_in_store_with_modifiers(&self.store, &self.service, name, &marked)
            .map_err(unavailable)
    }

    #[cfg(not(target_os = "linux"))]
    fn entry(&self, name: &str) -> Result<keyring_core::Entry, Code> {
        keyring_core::Entry::new_in_store(&self.store, &self.service, name).map_err(unavailable)
    }
}

impl Keystore for OsKeystore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, Code> {
        match self.entry(name)?.get_password() {
            Ok(value) => Ok(Some(Zeroizing::new(value))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(error) => Err(unavailable(error)),
        }
    }

    fn set(&self, name: &str, value: &str) -> Result<(), Code> {
        self.entry(name)?.set_password(value).map_err(unavailable)
    }

    fn delete(&self, name: &str) -> Result<(), Code> {
        match self.entry(name)?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(error) => Err(unavailable(error)),
        }
    }
}

/// Logs the kind of failure, never its payload: some variants carry the stored bytes.
fn unavailable(error: keyring_core::Error) -> Code {
    let kind = match error {
        keyring_core::Error::NoStorageAccess(_) => "no access",
        keyring_core::Error::PlatformFailure(_) => "platform failure",
        keyring_core::Error::BadEncoding(_) | keyring_core::Error::BadDataFormat(..) => "bad value",
        _ => "other",
    };
    tracing::warn!(kind, "keystore refused");
    Code::HelperKeystoreUnavailable
}

#[cfg(target_os = "linux")]
fn platform_store() -> Result<Arc<keyring_core::CredentialStore>, Code> {
    let store = zbus_secret_service_keyring_store::Store::new().map_err(unavailable)?;
    Ok(store)
}

#[cfg(target_os = "macos")]
fn platform_store() -> Result<Arc<keyring_core::CredentialStore>, Code> {
    let store = apple_native_keyring_store::keychain::Store::new().map_err(unavailable)?;
    Ok(store)
}

#[cfg(windows)]
fn platform_store() -> Result<Arc<keyring_core::CredentialStore>, Code> {
    let store = windows_native_keyring_store::Store::new().map_err(unavailable)?;
    Ok(store)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn platform_store() -> Result<Arc<keyring_core::CredentialStore>, Code> {
    Err(Code::HelperKeystoreUnavailable)
}

/// A keystore in memory, for tests and for a forwarder that must not touch the system's.
#[derive(Default)]
pub struct MemoryKeystore {
    entries: Mutex<HashMap<String, Zeroizing<String>>>,
}

impl MemoryKeystore {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl Keystore for MemoryKeystore {
    fn get(&self, name: &str) -> Result<Option<Zeroizing<String>>, Code> {
        let entries = self
            .entries
            .lock()
            .map_err(|_| Code::HelperKeystoreUnavailable)?;
        Ok(entries.get(name).cloned())
    }

    fn set(&self, name: &str, value: &str) -> Result<(), Code> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| Code::HelperKeystoreUnavailable)?;
        entries.insert(name.to_owned(), Zeroizing::new(value.to_owned()));
        Ok(())
    }

    fn delete(&self, name: &str) -> Result<(), Code> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| Code::HelperKeystoreUnavailable)?;
        entries.remove(name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the app asks of a store when it builds an entry: service, name, modifiers.
    type Asked = (String, String, HashMap<String, String>);

    /// Notes how an entry is asked for and builds none.
    #[derive(Default)]
    struct Noting(Mutex<Vec<Asked>>);

    impl keyring_core::api::CredentialStoreApi for Noting {
        fn vendor(&self) -> String {
            "noting".to_owned()
        }

        fn id(&self) -> String {
            "noting".to_owned()
        }

        fn build(
            &self,
            service: &str,
            user: &str,
            modifiers: Option<&HashMap<&str, &str>>,
        ) -> keyring_core::Result<keyring_core::Entry> {
            let modifiers = modifiers.into_iter().flatten();
            self.0.lock().unwrap().push((
                service.to_owned(),
                user.to_owned(),
                modifiers
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            ));
            Err(keyring_core::Error::NoEntry)
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    #[test]
    fn an_entry_is_named_and_marked_as_every_release_stored_it() {
        let noting = Arc::new(Noting::default());
        let store = OsKeystore {
            store: Arc::<Noting>::clone(&noting),
            service: SERVICE.to_owned(),
        };
        assert!(store.entry("shim/https://app.example.com").is_err());
        let marked = if cfg!(target_os = "linux") {
            HashMap::from([(
                "password-content-type".to_owned(),
                "application/octet-stream".to_owned(),
            )])
        } else {
            HashMap::new()
        };
        let asked = noting.0.lock().unwrap();
        assert_eq!(
            asked.as_slice(),
            [(
                "buffmyagent".to_owned(),
                "shim/https://app.example.com".to_owned(),
                marked
            )]
        );
    }

    #[test]
    fn memory_store_round_trips_and_deleting_nothing_is_fine() {
        let store = MemoryKeystore::new();
        let name = entry_name("https://app.example.com");
        assert_eq!(name, "shim/https://app.example.com");
        assert!(store.get(&name).unwrap().is_none());
        store.set(&name, "value").unwrap();
        assert_eq!(store.get(&name).unwrap().unwrap().as_str(), "value");
        store.delete(&name).unwrap();
        store.delete(&name).unwrap();
        assert!(store.get(&name).unwrap().is_none());
    }
}
