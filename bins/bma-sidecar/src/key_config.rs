//! The managed vault's settings (plan 104 slice 25), from the same map as [`crate::Config`].
//! Every one is optional: without `KEY_SERVICE` the vault is off, the sidecar serves secretless
//! calls as before, a managed item is refused and every vault route answers
//! `X_SECRET_SOURCE_UNAVAILABLE`. With it, each setting it needs is required and named when missing.
//!
//! | Variable | Meaning |
//! |---|---|
//! | `KEY_SERVICE` | `gcp` (Google Cloud KMS and Cloud Storage) or `fake` (a directory, development and tests only, and only in a binary built with the `fake-keys` feature: the release image has none and refuses it). Unset: no managed vault |
//! | `BROKER_KEYS_PROJECT`, `_LOCATION`, `_KEY_RING`, `_KEY`, `_BUCKET`, `_AUDIENCE`, `_TOKEN_FILE` | `gcp`: required. `docs/key-service.md` |
//! | `BROKER_KEYS_IMPERSONATE`, `BROKER_KEYS_OBJECT_PREFIX` | `gcp`: optional |
//! | `KEY_SERVICE_FAKE_DIR` | `fake`: an absolute directory. Its root key is on that disk |
//! | `BROKER_ENV` | `development` or `test` allows `KEY_SERVICE=fake` in a `fake-keys` build. Unset, or anything else, is production: `fake` refuses to start |
//! | `ENTRY_KEY_IDS` | Comma-separated ids of the entry keys this sidecar opens (`entry/<id>`), 1 to 8 |
//! | `ENTRY_ROOT_PUBLIC_KEY` | The offline root's Ed25519 public key, 64 hex characters |

use std::collections::BTreeMap;
use std::path::PathBuf;

use bma_keysvc::gcp::GcpConfig;
use bma_managed::EntryKeys;
use bma_vault::managed::names::segment;

use crate::config::ConfigError;

/// The most entry keys one sidecar holds: the current one and the overlap of a rotation.
pub const MAX_ENTRY_KEYS: usize = 8;

/// Which key service the vault runs on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyServiceConfig {
    /// Google Cloud KMS and Cloud Storage.
    Gcp(GcpConfig),
    /// The file-backed fake in this directory. Development and tests only.
    Fake(PathBuf),
}

/// What the managed vault needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultConfig {
    /// The key service.
    pub service: KeyServiceConfig,
    /// The entry keys this sidecar opens and the root that signed their certificates.
    pub entry: EntryKeys,
}

impl VaultConfig {
    /// The vault's settings, or `None` when `KEY_SERVICE` is unset.
    ///
    /// # Errors
    ///
    /// A key service that is not `gcp` or `fake`, `fake` in a build without the `fake-keys`
    /// feature or outside development and test, or the first setting the chosen service needs
    /// that is missing or malformed.
    pub fn from_vars(vars: &BTreeMap<String, String>) -> Result<Option<Self>, ConfigError> {
        Self::parse(vars, cfg!(feature = "fake-keys"))
    }

    /// [`Self::from_vars`], with whether this binary holds the fake key service as an argument,
    /// so the refusal of a release build is tested in a build that has it.
    fn parse(
        vars: &BTreeMap<String, String>,
        fake_built: bool,
    ) -> Result<Option<Self>, ConfigError> {
        let get = |name: &str| vars.get(name).map(|v| v.trim()).filter(|v| !v.is_empty());
        let need = |name: &'static str| get(name).ok_or(ConfigError::MissingKeySetting(name));
        let service = match get("KEY_SERVICE") {
            None => return Ok(None),
            Some("gcp") => KeyServiceConfig::Gcp(GcpConfig {
                project: need("BROKER_KEYS_PROJECT")?.to_owned(),
                location: need("BROKER_KEYS_LOCATION")?.to_owned(),
                key_ring: need("BROKER_KEYS_KEY_RING")?.to_owned(),
                key: need("BROKER_KEYS_KEY")?.to_owned(),
                bucket: need("BROKER_KEYS_BUCKET")?.to_owned(),
                audience: need("BROKER_KEYS_AUDIENCE")?.to_owned(),
                token_file: PathBuf::from(need("BROKER_KEYS_TOKEN_FILE")?),
                impersonate: get("BROKER_KEYS_IMPERSONATE").map(str::to_owned),
                object_prefix: get("BROKER_KEYS_OBJECT_PREFIX")
                    .unwrap_or_default()
                    .to_owned(),
            }),
            // The release image: no environment turns the fake on.
            Some("fake") if !fake_built => return Err(ConfigError::FakeKeyServiceNotBuilt),
            Some("fake") => {
                // Production never sets BROKER_ENV, so a stray KEY_SERVICE=fake cannot start there.
                if !matches!(get("BROKER_ENV"), Some("development" | "test")) {
                    return Err(ConfigError::FakeKeyService);
                }
                let dir = PathBuf::from(need("KEY_SERVICE_FAKE_DIR")?);
                if !dir.is_absolute() {
                    return Err(ConfigError::BadKeySetting("KEY_SERVICE_FAKE_DIR"));
                }
                KeyServiceConfig::Fake(dir)
            }
            Some(_) => return Err(ConfigError::BadKeySetting("KEY_SERVICE")),
        };
        let key_ids: Vec<String> = need("ENTRY_KEY_IDS")?
            .split(',')
            .map(|id| id.trim().to_owned())
            .filter(|id| !id.is_empty())
            .collect();
        let ids_ok = (1..=MAX_ENTRY_KEYS).contains(&key_ids.len())
            && key_ids.iter().all(|id| segment(id).is_ok());
        if !ids_ok {
            return Err(ConfigError::BadKeySetting("ENTRY_KEY_IDS"));
        }
        let root_public = hex32(need("ENTRY_ROOT_PUBLIC_KEY")?)
            .ok_or(ConfigError::BadKeySetting("ENTRY_ROOT_PUBLIC_KEY"))?;
        Ok(Some(Self {
            service,
            entry: EntryKeys {
                key_ids,
                root_public,
            },
        }))
    }
}

/// 64 lowercase or uppercase hex characters as 32 bytes. Digits only: `u8::from_str_radix`
/// alone would take a sign (`+f`).
fn hex32(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(digits.chunks(2)) {
        let pair = std::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An absolute directory on the system the tests run on: `/tmp/keys` names no drive, so it is
    /// not one on Windows.
    const FAKE_DIR: &str = if cfg!(windows) {
        r"C:\tmp\keys"
    } else {
        "/tmp/keys"
    };

    fn vars(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    const ROOT: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const GCP: &[(&str, &str)] = &[
        ("KEY_SERVICE", "gcp"),
        ("BROKER_KEYS_PROJECT", "keys-staging"),
        ("BROKER_KEYS_LOCATION", "europe-west1"),
        ("BROKER_KEYS_KEY_RING", "vault"),
        ("BROKER_KEYS_KEY", "root"),
        ("BROKER_KEYS_BUCKET", "keys-bucket"),
        ("BROKER_KEYS_AUDIENCE", "//iam.googleapis.com/projects/1/x"),
        ("BROKER_KEYS_TOKEN_FILE", "/var/run/token"),
        ("ENTRY_KEY_IDS", "entry-2026, entry-2027"),
        ("ENTRY_ROOT_PUBLIC_KEY", ROOT),
    ];

    #[test]
    fn no_key_service_is_no_vault_whatever_else_is_set() {
        assert_eq!(VaultConfig::from_vars(&vars(&[])), Ok(None));
        let stray = vars(&[("ENTRY_KEY_IDS", "a"), ("KEY_SERVICE_FAKE_DIR", "/x")]);
        assert_eq!(VaultConfig::from_vars(&stray), Ok(None));
    }

    #[test]
    fn gcp_needs_every_setting_and_names_the_missing_one() {
        let config = VaultConfig::from_vars(&vars(GCP)).unwrap().unwrap();
        assert_eq!(config.entry.key_ids, ["entry-2026", "entry-2027"]);
        assert_eq!(config.entry.root_public[..2], [0x00, 0x11]);
        let KeyServiceConfig::Gcp(gcp) = config.service else {
            panic!("not gcp");
        };
        assert_eq!(
            (gcp.bucket.as_str(), gcp.impersonate),
            ("keys-bucket", None)
        );
        for (missing, _) in GCP.iter().skip(1) {
            let mut vars = vars(GCP);
            vars.remove(*missing);
            assert_eq!(
                VaultConfig::from_vars(&vars),
                Err(ConfigError::MissingKeySetting(missing)),
            );
        }
    }

    #[test]
    fn the_fake_starts_only_in_development_or_test() {
        let base = [
            ("KEY_SERVICE", "fake"),
            ("KEY_SERVICE_FAKE_DIR", FAKE_DIR),
            ("ENTRY_KEY_IDS", "entry-dev"),
            ("ENTRY_ROOT_PUBLIC_KEY", ROOT),
        ];
        for env in [None, Some("production"), Some("prod"), Some("Development")] {
            let mut vars = vars(&base);
            if let Some(env) = env {
                vars.insert("BROKER_ENV".into(), env.into());
            }
            assert_eq!(
                VaultConfig::from_vars(&vars),
                Err(ConfigError::FakeKeyService),
                "{env:?}"
            );
        }
        for env in ["development", "test"] {
            let mut vars = vars(&base);
            vars.insert("BROKER_ENV".into(), env.into());
            let config = VaultConfig::from_vars(&vars).unwrap().unwrap();
            assert_eq!(config.service, KeyServiceConfig::Fake(FAKE_DIR.into()));
        }
    }

    #[test]
    fn a_build_without_the_fake_refuses_it_whatever_the_environment_says() {
        for env in [None, Some("development"), Some("test"), Some("production")] {
            let mut vars = vars(&[
                ("KEY_SERVICE", "fake"),
                ("KEY_SERVICE_FAKE_DIR", FAKE_DIR),
                ("ENTRY_KEY_IDS", "entry-dev"),
                ("ENTRY_ROOT_PUBLIC_KEY", ROOT),
            ]);
            if let Some(env) = env {
                vars.insert("BROKER_ENV".into(), env.into());
            }
            assert_eq!(
                VaultConfig::parse(&vars, false),
                Err(ConfigError::FakeKeyServiceNotBuilt),
                "{env:?}"
            );
        }
        // The real key service and no key service are untouched by the build.
        assert!(VaultConfig::parse(&vars(GCP), false).unwrap().is_some());
        assert_eq!(VaultConfig::parse(&vars(&[]), false), Ok(None));
    }

    #[test]
    fn malformed_settings_are_named() {
        let bad = |name: &'static str, value: &str| {
            let mut vars = vars(GCP);
            vars.insert(name.into(), value.into());
            assert_eq!(
                VaultConfig::from_vars(&vars),
                Err(ConfigError::BadKeySetting(name)),
                "{name}={value}"
            );
        };
        bad("KEY_SERVICE", "vault");
        bad("ENTRY_KEY_IDS", "a/b");
        bad("ENTRY_KEY_IDS", "a,b,c,d,e,f,g,h,i");
        bad("ENTRY_ROOT_PUBLIC_KEY", "abc");
        bad("ENTRY_ROOT_PUBLIC_KEY", &"zz".repeat(32));
        // 64 characters that `from_str_radix` alone would read as 32 bytes.
        bad("ENTRY_ROOT_PUBLIC_KEY", &"+f".repeat(32));
    }
}
