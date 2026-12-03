//! `buffmyagent db discover|test <connection>|role postgres|mysql` (`105/07`, `bma_dbbridge`).
//!
//! - `discover` lists the databases listening on this machine. It prints and sends nothing.
//! - `role` prints the least-privilege statements with new passwords, once, to stdout only: the
//!   helper never creates a role and never stores or logs the passwords.
//! - `test` prints what this machine decides for a connection: the local mark, the no-TLS tick,
//!   the team switch, the owner. The probe itself (server version, `is_superuser`, `can_create`,
//!   `can_write_any`) needs the sealed login, which only the app holds: it runs as `db.probe`
//!   when the person presses "Test connection" in the app.

use std::str::FromStr;

use bma_dbbridge::discover::{Places, discover};
use bma_egress::{Grants, LocalMarks, Owner};
use bma_exec::message::Dialect;
use bma_types::{Code, ConnectionId};

use crate::cmd::common::{org_flag, out, refused};
use crate::cmd::local::enrolment_dir;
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
                out(&format!(
                    "{} {} ({version}){tls}{refusal}",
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
            match bma_dbbridge::roles::statements(dialect) {
                Ok(text) => {
                    out(&text);
                    out(
                        "-- These passwords are shown once and kept nowhere: save them in your vault.",
                    );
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
            let dir = match enrolment_dir(env, org) {
                Ok(dir) => dir,
                Err(status) => return status,
            };
            let marks = LocalMarks::load(&dir);
            let yes = |on: bool| if on { "yes" } else { "no" };
            out(&format!("marked local here: {}", yes(marks.is_marked(id))));
            out(&format!("no TLS on my network: {}", yes(marks.no_tls(id))));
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
