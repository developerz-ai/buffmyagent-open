//! `buffmyagent db discover|test <connection>|role postgres|mysql` (`105/07`, `bma_dbbridge`).
//!
//! - `discover` lists the databases listening on this machine. It prints and sends nothing.
//! - `role` prints the least-privilege statements to stdout and their new passwords, once, to
//!   stderr: a pipe into `psql` or `mysql` never sends a password. The helper never creates a
//!   role and never stores or logs the passwords.
//! - `test` prints what this machine decides for a connection: the local mark, the no-TLS tick,
//!   the team switch, the owner. The probe itself (server version, `is_superuser`, `can_create`,
//!   `can_write_any`) needs the sealed login, which only the app holds: it runs as `db.probe`
//!   when the person presses "Test connection" in the app.

use std::io::Write;
use std::str::FromStr;

use bma_dbbridge::discover::{Places, discover};
use bma_egress::{Grants, LocalMarks, Owner};
use bma_exec::message::Dialect;
use bma_types::{Code, ConnectionId};

use crate::cmd::common::{org_flag, out, refused};
use crate::cmd::local::sealed_enrolment;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "db",
        usage: &[
            "buffmyagent db discover              list databases listening on this machine (prints, sends nothing)",
            "buffmyagent db test <connection>     what this machine allows for a database connection",
            "buffmyagent db role postgres|mysql   print least-privilege roles with new passwords, once",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `db`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
    match rest.as_slice() {
        ["discover"] => {
            let found = tokio::task::spawn_blocking(|| discover(&Places::default())).await;
            let Ok(found) = found else {
                return refused("discovery stopped", Code::HelperBusy);
            };
            if found.is_empty() {
                out("no database found listening on this machine");
            }
            for row in found {
                let version = row.version.as_deref().unwrap_or("version needs a login");
                let tls = match row.tls {
                    Some(true) => "  TLS offered",
                    Some(false) => "  no TLS",
                    None => "",
                };
                let refusal = row
                    .refused
                    .map(|cause| format!("  cannot be used: {cause}"))
                    .unwrap_or_default();
                let open = if row.world_writable {
                    "  in a directory anyone here may write to"
                } else {
                    ""
                };
                out(&format!(
                    "{} {} ({version}){tls}{open}{refusal}",
                    row.dialect, row.address
                ));
            }
            exit::OK
        }
        ["role", dialect @ ("postgres" | "mysql")] => {
            let dialect = if *dialect == "mysql" {
                Dialect::Mysql
            } else {
                Dialect::Postgres
            };
            match bma_dbbridge::roles::roles(dialect) {
                Ok(roles) => {
                    // Straight from the zeroized buffers, no copy made here: the statements to
                    // stdout (safe to pipe into the client), the passwords to stderr.
                    let statements = std::io::stdout()
                        .lock()
                        .write_all(roles.statements.as_bytes());
                    let passwords = std::io::stderr()
                        .lock()
                        .write_all(roles.passwords.as_bytes());
                    if statements.is_err() || passwords.is_err() {
                        return refused("the roles could not be written", Code::HelperBusy);
                    }
                    exit::OK
                }
                Err(code) => refused("no random source", code),
            }
        }
        ["test", connection] => {
            let Ok(id) = ConnectionId::from_str(connection) else {
                eprintln!("buffmyagent: not a connection id");
                return exit::USAGE;
            };
            let (dir, _seal) = match sealed_enrolment(env, org).await {
                Ok(found) => found,
                Err(status) => return status,
            };
            let marks = LocalMarks::load(&dir);
            let yes = |on: bool| if on { "yes" } else { "no" };
            out(&format!("marked local here: {}", yes(marks.is_marked(id))));
            if let Some(mark) = marks.entries().into_iter().find(|m| m.connection == id) {
                let hosts = if mark.hosts.is_empty() {
                    "none: no private address is reached".to_owned()
                } else {
                    mark.hosts.join(", ")
                };
                out(&format!("hosts marked for it: {hosts}"));
            }
            out(&format!(
                "no TLS on my network: {} (recorded; the helper still requires TLS on a private address)",
                yes(marks.no_tls(id))
            ));
            out(&format!(
                "teammates may run it here: {}",
                yes(Grants::load(&dir).is_on(id))
            ));
            let owner = match Owner::load(&dir) {
                Owner::Known(_) => "recorded at pairing",
                Owner::Unknown => "not recorded: pair a passkey here",
            };
            out(&format!("owner: {owner}"));
            out("the probe runs from the app: press Test connection on the connection's page");
            exit::OK
        }
        _ => {
            eprintln!("{}", usage());
            exit::USAGE
        }
    }
}
