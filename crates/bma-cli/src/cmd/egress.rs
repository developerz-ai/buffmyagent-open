//! `buffmyagent egress grants [on|off <connection>]` and `egress activity`: the team switch and
//! the local activity counters (`105/18`, `bma_egress::grants`, `bma_egress::activity`). Neither
//! is ever sent to the cloud; the daemon reads the switch on every call.

use std::str::FromStr;

use bma_egress::{Grants, WriteError};
use bma_types::{Code, ConnectionId};

use crate::cmd::common::{org_flag, out, refused};
use crate::cmd::local::{enrolment_dir, write_refused};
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
    let dir = match enrolment_dir(env, org) {
        Ok(dir) => dir,
        Err(status) => return status,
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
            let set = ConnectionId::from_str(connection)
                .map_err(|_| WriteError::Invalid)
                .and_then(|id| bma_egress::grants::set(&dir, id, *word == "on"));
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
