//! `buffmyagent approvers list|remove <device>|repair [--org <slug>]`: thin wrappers over
//! `bma_approval::local`. A person at the machine is trusted by contract. The daemon holds the
//! ledger while it runs, so these run with it stopped.

use bma_approval::local::{
    approvers_list, approvers_remove, approvers_repair_confirm, approvers_repair_preview,
};
use bma_approval::sealed::Opened;
use bma_daemon::exec::SystemClock;
use bma_resolve::Clock;
use bma_types::Code;

use crate::cmd::local::{org_flag, out, pick_org, refused, trust};
use crate::cmd::prompt::yes;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "approvers",
        usage: &[
            "buffmyagent approvers list       list the approver keys this helper trusts",
            "buffmyagent approvers remove <device>  revoke one approver here, for good",
            "buffmyagent approvers repair     re-seal pins.json after reading what it holds",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `approvers`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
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
    let pins = match dir.load_pins(trust.key(), trust.ledger()) {
        Ok(Opened::Ok(pins)) => Some(pins),
        Ok(Opened::Missing) => Some(bma_approval::Pins::default()),
        _ => None,
    };
    match (rest.as_slice(), pins) {
        (["list"], Some(pins)) => {
            for row in approvers_list(&pins) {
                out(&format!(
                    "{}  {}  {}  {:?}  {}",
                    row.device, row.user, row.name, row.tiers, row.state
                ));
            }
            exit::OK
        }
        (["remove", device], Some(pins)) => {
            let mut next = pins.clone();
            if !approvers_remove(&mut next, device, SystemClock.now()) {
                return refused("no such approver", Code::HelperKeyNotPinned);
            }
            match dir.replace_pins(trust.key(), trust.ledger(), &pins, &next) {
                Ok(()) => exit::OK,
                Err(_) => refused(
                    "pins.json changed meanwhile; try again",
                    Code::HelperGateSignature,
                ),
            }
        }
        (["list" | "remove", ..], None) => refused(
            "pins.json failed its check: run `buffmyagent approvers repair`",
            Code::HelperGateSignature,
        ),
        (["repair"], _) => {
            let preview = match approvers_repair_preview(dir) {
                Ok(pins) => pins,
                Err(error) => return refused(&error.to_string(), Code::HelperGateSignature),
            };
            for row in approvers_list(&preview) {
                eprintln!("{}  {}  {}  {}", row.device, row.user, row.name, row.state);
            }
            if !yes("Trust exactly these approvers? [y/N] ").await {
                return refused("nothing changed", Code::HelperApprovalRefused);
            }
            match approvers_repair_confirm(dir, trust.key(), trust.ledger(), &preview) {
                Ok(()) => exit::OK,
                Err(error) => refused(&error.to_string(), Code::HelperGateSignature),
            }
        }
        _ => {
            eprintln!("{}", usage());
            exit::USAGE
        }
    }
}
