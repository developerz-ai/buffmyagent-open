//! What the person allowed at this machine, as `stdio.json` keeps it: the exceptions ([`Allowed`]),
//! and what they agreed to where the rules hold less, or nothing.

use std::path::PathBuf;

use bma_sandbox::{Exception, Open};
use bma_types::ConnectionId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::local::Local;

/// One exception, as `stdio.json` keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Allowed {
    /// The one connection it is for.
    pub connection: ConnectionId,
    /// What it opens, as the person typed it.
    pub what: Exception,
    /// Where its path led when they were asked, with every link in its way followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub led: Option<PathBuf>,
}

impl Allowed {
    /// `what` for `connection`, as it is now: made before the person is asked, so that they are
    /// asked about the place that is opened.
    #[must_use]
    pub fn new(connection: ConnectionId, what: Exception) -> Self {
        Self {
            connection,
            led: what.path().map(bma_sandbox::leads),
            what,
        }
    }

    /// What it opens: the place it led to when the person was asked, and only while it still leads
    /// there. A server may write where the path lies, and would turn it to what nobody allowed.
    #[must_use]
    pub fn opens(&self) -> Option<Exception> {
        let Some(path) = self.what.path() else {
            return Some(self.what.clone());
        };
        let led = self.led.as_ref()?;
        (bma_sandbox::leads(path) == *led).then(|| self.what.at(led.clone()))
    }
}

impl Local {
    /// What the person opened for `connection`'s server, where it still leads there.
    #[must_use]
    pub fn exceptions(&self, connection: ConnectionId) -> Vec<Exception> {
        let own = self.file.reach.iter();
        own.filter(|allowed| allowed.connection == connection)
            .filter_map(Allowed::opens)
            .collect()
    }

    /// Another one whenever the person changed what `connection`'s server may reach.
    pub(crate) fn allowed_mark(&self, connection: ConnectionId) -> [u8; 32] {
        let said = (
            self.exceptions(connection),
            self.file.unprotected,
            self.mode(connection),
        );
        Sha256::digest(serde_json::to_vec(&said).unwrap_or_default()).into()
    }

    /// Every exception.
    #[must_use]
    pub fn reach(&self) -> &[Allowed] {
        &self.file.reach
    }

    /// What this machine leaves open and the person agreed to.
    #[must_use]
    pub fn agreed(&self) -> &[Open] {
        &self.file.agreed
    }

    /// Servers may run where nothing keeps them from the person's keys.
    #[must_use]
    pub fn unprotected(&self) -> bool {
        self.file.unprotected
    }
}
