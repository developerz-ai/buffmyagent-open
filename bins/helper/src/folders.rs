//! Where the helper's own folders and its socket are. The variables that say so are looked for in this
//! order, and one that is nowhere leaves the default:
//!
//! | Command | Order |
//! |---|---|
//! | one that acts on the installed helper (`service::acts_on_it`: `update`, `uninstall`, `service stop` and the like) | the service's definition alone, when there is a service |
//! | every other | this shell, then the service's definition |
//!
//! So a shell that has not the variables the service was set up with acts on the same helper all the
//! same, and a second helper with folders of its own can still be named.

use std::path::PathBuf;

use bma_cli::cmd::service::{self, Vars};

use crate::var;

/// The answer for one command.
pub(crate) struct Folders {
    defined: Vars,
    shell: bool,
}

impl Folders {
    /// For the command `args`.
    ///
    /// # Errors
    ///
    /// A sentence: the definition does not read, and this command goes by it.
    pub(crate) fn find(args: &[String]) -> Result<Self, String> {
        let home = var("HOME").map(PathBuf::from);
        let config = var("XDG_CONFIG_HOME").map(PathBuf::from);
        let on_it = service::acts_on_it(args);
        // Windows is asked with a program of its own, and its service has no variables: only for a
        // command that needs to know.
        let defined = match service::folder(home.as_deref(), config) {
            Some(folder) if on_it || !cfg!(windows) => service::defined(&folder),
            _ => Ok(None),
        };
        match defined {
            Ok(Some(defined)) => Ok(Self {
                defined,
                shell: !on_it,
            }),
            Err(why) if on_it => Err(why),
            Ok(None) | Err(_) => Ok(Self {
                defined: Vars::new(),
                shell: true,
            }),
        }
    }

    /// The service that is defined runs with these.
    pub(crate) fn of_the_service(&self) -> Self {
        Self {
            defined: self.defined.clone(),
            shell: false,
        }
    }

    /// One of `service::FOLDERS`.
    pub(crate) fn var(&self, name: &str) -> Option<String> {
        let shell = || var(name).filter(|_| self.shell);
        shell().or_else(|| self.defined.get(name).cloned())
    }

    fn named(&self, name: &str) -> Option<PathBuf> {
        self.var(name).map(PathBuf::from)
    }

    pub(crate) fn config(&self) -> PathBuf {
        if let Some(dir) = self.named("BMA_CONFIG_DIR") {
            return dir;
        }
        if cfg!(windows) {
            var("APPDATA")
                .map_or_else(home, PathBuf::from)
                .join("BuffMyAgent")
        } else if cfg!(target_os = "macos") {
            home().join("Library/Application Support/BuffMyAgent")
        } else {
            self.named("XDG_CONFIG_HOME")
                .unwrap_or_else(|| home().join(".config"))
                .join("buffmyagent")
        }
    }

    pub(crate) fn state(&self) -> PathBuf {
        if let Some(dir) = self.named("BMA_STATE_DIR") {
            return dir;
        }
        // macOS: `state/` inside the config folder (105/06's layout), never the config folder itself,
        // which a case-insensitive disk would make one folder with the enrolments.
        if cfg!(target_os = "macos") {
            return self.config().join("state");
        }
        let base = if cfg!(windows) {
            var("LOCALAPPDATA").map_or_else(home, PathBuf::from)
        } else {
            self.named("XDG_STATE_HOME")
                .unwrap_or_else(|| home().join(".local/state"))
        };
        base.join("buffmyagent")
    }

    pub(crate) fn socket(&self) -> PathBuf {
        self.named("BMA_DAEMON_SOCKET").unwrap_or_else(|| {
            let runtime = var("XDG_RUNTIME_DIR").map(PathBuf::from);
            bma_daemon::ipc::default_socket(runtime.as_deref(), &self.state())
        })
    }
}

fn home() -> PathBuf {
    var("HOME").map_or_else(std::env::temp_dir, PathBuf::from)
}
