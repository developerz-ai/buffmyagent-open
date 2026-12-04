//! `buffmyagent egress grants [on|off <connection>]` and `egress activity`: the team switch and
//! the local activity counters (`105/18`, `bma_egress::grants`, `bma_egress::activity`). Neither
//! is ever sent to the cloud; the daemon reads the switch on every call. `grants on` asks the
//! person at this machine first (`cmd::confirm`); `grants off` only narrows and does not. The
//! switch is sealed like `local.json` (`bma_egress::seal`): the daemon must be stopped to change
//! or list it.

use std::path::Path;
use std::str::FromStr;

use bma_egress::{Grants, WriteError};
use bma_types::{Code, ConnectionId};

use crate::cmd::common::{org_flag, out, refused};
use crate::cmd::confirm::{Confirm, Terminal};
use crate::cmd::local::{enrolment_dir, sealed_enrolment, write_refused};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "egress",
        usage: &[
            "buffmyagent egress grants                     print the connections teammates may run here",
            "buffmyagent egress grants on|off <connection> let teammates run a connection on this PC, or stop it",
            "buffmyagent egress activity                   calls and bytes per connection and host, 24 h and 30 days",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Turns the team switch of `id` on once a person at this machine confirmed it
/// (`cmd::confirm`): teammates' calls then run on this PC. Turning it off does not ask.
///
/// # Errors
///
/// `X_HELPER_APPROVAL_REFUSED` when the write was not confirmed; nothing is written then.
pub(crate) fn grant_confirmed(
    dir: &Path,
    id: ConnectionId,
    confirm: &dyn Confirm,
) -> Result<Result<bool, WriteError>, Code> {
    confirm.confirm(&[format!(
        "{}: teammates may run connection {id} on this PC",
        bma_egress::GRANTS_FILE
    )])?;
    Ok(bma_egress::grants::set(dir, id, true))
}

/// Runs `egress`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
    if !matches!(
        rest.as_slice(),
        ["grants"] | ["grants", "on" | "off", _] | ["activity"]
    ) {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    // The switch is sealed (`bma_egress::seal`); the activity counters are not.
    let (dir, _seal) = if rest.as_slice() == ["activity"] {
        match enrolment_dir(env, org) {
            Ok(dir) => (dir, None),
            Err(status) => return status,
        }
    } else {
        match sealed_enrolment(env, org).await {
            Ok((dir, seal)) => (dir, Some(seal)),
            Err(status) => return status,
        }
    };
    match rest.as_slice() {
        ["grants"] => {
            let grants = Grants::load(&dir);
            if grants.unreadable() {
                return refused(
                    "grants.json could not be read: nothing is on until it is fixed",
                    Code::HelperEnrolmentInvalid,
                );
            }
            for id in grants.connections() {
                out(&format!("on {id}"));
            }
            exit::OK
        }
        ["grants", word, connection] => {
            let Ok(id) = ConnectionId::from_str(connection) else {
                return write_refused(bma_egress::GRANTS_FILE, &WriteError::Invalid);
            };
            let set = if *word == "on" {
                match grant_confirmed(&dir, id, &Terminal::of(env)) {
                    Ok(set) => set,
                    Err(code) => {
                        return refused("the grant was not confirmed at this machine", code);
                    }
                }
            } else {
                bma_egress::grants::set(&dir, id, false)
            };
            match set {
                Ok(true) => {
                    out("done");
                    exit::OK
                }
                Ok(false) => {
                    out("unchanged");
                    exit::OK
                }
                Err(error) => write_refused(bma_egress::GRANTS_FILE, &error),
            }
        }
        ["activity"] => {
            for row in bma_egress::activity::summary(&dir, now()) {
                out(&format!(
                    "{} {}  24h: {} calls {} bytes  30d: {} calls {} bytes",
                    row.connection,
                    row.host,
                    row.calls_24h,
                    row.bytes_24h,
                    row.calls_30d,
                    row.bytes_30d
                ));
            }
            exit::OK
        }
        _ => exit::USAGE,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    struct Answer(bool);

    impl Confirm for Answer {
        fn confirm(&self, _what: &[String]) -> Result<(), Code> {
            if self.0 {
                Ok(())
            } else {
                Err(Code::HelperApprovalRefused)
            }
        }
    }

    #[test]
    fn a_grant_is_written_only_once_confirmed_at_the_machine() {
        let dir = tempfile::tempdir().unwrap();
        let key = bma_approval::sealed::MacKey::new([7; 32]);
        let _seal = bma_egress::seal::open_in(dir.path(), key).unwrap();
        let id = ConnectionId::from_str("0192f0c0-3333-7000-8000-000000000001").unwrap();
        let refused = grant_confirmed(dir.path(), id, &Answer(false));
        assert_eq!(refused.unwrap_err(), Code::HelperApprovalRefused);
        assert!(!dir.path().join(bma_egress::GRANTS_FILE).exists());
        assert!(
            grant_confirmed(dir.path(), id, &Answer(true))
                .unwrap()
                .unwrap()
        );
        assert!(Grants::load(dir.path()).is_on(id));
    }
}
