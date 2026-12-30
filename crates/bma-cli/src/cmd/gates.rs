//! `buffmyagent gates show|set <file>|strict on|off [--org <slug>]`: thin wrappers over
//! `bma_approval::local`. Every change is compare-and-swap on the stored set
//! (`TrustDir::replace_gates`) with `rev` one above it. Runs with the daemon stopped. `set` and
//! `strict off` are shown and confirmed on the controlling terminal first (`cmd::confirm`).

use bma_approval::GateSet;
use bma_approval::local::{gates_set, gates_strict};
use bma_approval::sealed::{Opened, WriteError};
use bma_types::Code;

use crate::cmd::common::{org_flag, out, pick_org, refused, trust};
use crate::cmd::confirm::{Confirm, Terminal};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "gates",
        usage: &[
            "buffmyagent gates show           print the local gate set",
            "buffmyagent gates set <file>     replace the local gate set with a file's rules",
            "buffmyagent gates strict on|off  refuse or honour consent relayed by the cloud",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `gates`, asking the controlling terminal before a change that relaxes a gate.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    run_with(args, env, &Terminal::of(env)).await
}

/// Runs `gates` with `confirm` asked before `set` or `strict off` is written (`cmd::confirm`).
pub async fn run_with(args: &[&str], env: &Env, confirm: &dyn Confirm) -> i32 {
    let (org, rest) = org_flag(args);
    if !matches!(
        rest.as_slice(),
        ["show"] | ["set", _] | ["strict", "on" | "off"]
    ) {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let slug = match pick_org(env, org) {
        Ok(slug) => slug,
        Err(code) => return refused("name the enrolment with --org <slug>", code),
    };
    let (trust, _) = match trust(env, &slug).await {
        Ok(opened) => opened,
        Err(Code::HelperBusy) => return refused("stop the daemon first", Code::HelperBusy),
        Err(code) => return refused("the enrolment could not be opened", code),
    };
    let dir = trust.dir();
    let Ok(Opened::Ok(current)) = dir.load_gates(trust.key(), trust.ledger()) else {
        return refused(
            "gates.json failed its check: set it again with `gates set`",
            Code::HelperGateSignature,
        );
    };
    let next = match rest.as_slice() {
        ["show"] => {
            out(&serde_json::to_string_pretty(&current).unwrap_or_default());
            return exit::OK;
        }
        ["set", file] => {
            let parsed = std::fs::read(file)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<GateSet>(&bytes).ok());
            let Some(replacement) = parsed else {
                return refused("the file is not a gate set", Code::HelperGateSignature);
            };
            match gates_set(&current, replacement) {
                Ok(next) => next,
                Err(error) => {
                    return refused(
                        &format!("not a valid gate set: {}", error.0),
                        Code::HelperGateSignature,
                    );
                }
            }
        }
        ["strict", word] => gates_strict(&current, *word == "on"),
        _ => return exit::USAGE,
    };
    if next == current {
        return exit::OK;
    }
    let what = match rest.as_slice() {
        ["set", file] => {
            let mut lines = vec![format!(
                "{slug}: the local gate set becomes {} rules from {file}",
                next.rules.len()
            )];
            lines.extend(next.rules.iter().map(|rule| {
                format!(
                    "  {} ({}): {:?} {:?}",
                    rule.id, rule.class, rule.level, rule.tier
                )
            }));
            Some(lines)
        }
        ["strict", "off"] => Some(vec![format!(
            "{slug}: consent the cloud relays from a client is honoured again"
        )]),
        _ => None,
    };
    if let Some(what) = what
        && let Err(code) = confirm.confirm(&what)
    {
        return refused("nothing was written", code);
    }
    match dir.replace_gates(trust.key(), trust.ledger(), &current, &next) {
        Ok(()) => {
            out(&format!("gate set rev {} {}", next.rev, next.sha256()));
            exit::OK
        }
        Err(why @ WriteError::Spent) => refused(&why.to_string(), Code::HelperGateSignature),
        Err(_) => refused(
            "gates.json changed meanwhile; try again",
            Code::HelperGateSignature,
        ),
    }
}
