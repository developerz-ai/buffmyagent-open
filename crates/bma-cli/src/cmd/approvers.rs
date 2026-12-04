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

use crate::cmd::common::{org_flag, out, pick_org, refused, trust};
use crate::cmd::confirm::{Confirm, Terminal};
use crate::cmd::printable::printable;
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

/// Runs `approvers`, asking the controlling terminal before `repair` seals anything.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    run_with(args, env, &Terminal::of(env)).await
}

/// Runs `approvers` with `confirm` asked before `repair` seals (`cmd::confirm`).
pub async fn run_with(args: &[&str], env: &Env, confirm: &dyn Confirm) -> i32 {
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
                    printable(&row.device),
                    printable(&row.user),
                    printable(&row.name),
                    row.tiers,
                    row.state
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
            let mut what = vec![format!("{slug}: trust exactly these approvers")];
            what.extend(repair_lines(&preview));
            if let Err(code) = confirm.confirm(&what) {
                return refused("nothing changed", code);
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

/// What `approvers repair` shows before it seals: the passkey relying party and app origins,
/// then each device and each of its keys by id and tier, every field made printable. A key whose
/// SPKI is not base64url shows as such.
#[must_use]
pub fn repair_lines(pins: &bma_approval::Pins) -> Vec<String> {
    let mut lines = vec![format!("rp_id {}", printable(&pins.rp_id))];
    lines.extend(
        pins.origins
            .iter()
            .map(|origin| format!("origin {}", printable(origin))),
    );
    for pin in &pins.pins {
        let state = if pin.revoked_at.is_some() {
            "revoked"
        } else if pin.suspended {
            "suspended"
        } else {
            "active"
        };
        lines.push(format!(
            "{}  {}  {}  {state}",
            printable(&pin.device),
            printable(&pin.user),
            printable(&pin.name)
        ));
        for key in &pin.keys {
            let id = key.id().unwrap_or_else(|| "(not a key)".to_owned());
            lines.push(format!("    key {id}  tier {:?}", key.tier));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use bma_approval::{Pin, PinKey, Pins, Tier};

    use super::repair_lines;

    #[test]
    fn repair_shows_key_ids_and_tiers_and_strips_control_characters() {
        let pins = Pins {
            pins: vec![Pin {
                device: "dev\u{1b}[2Kice".to_owned(),
                user: "person-1".to_owned(),
                name: "a\rphone".to_owned(),
                keys: vec![PinKey {
                    tier: Tier::High,
                    spki: "AAEC".to_owned(),
                }],
                hpke: None,
                added_by: "pair".to_owned(),
                revoked_at: None,
                suspended: false,
                last_nonces: Vec::new(),
            }],
            origins: vec!["https://app.example.com\u{1b}[2K".to_owned()],
            rp_id: "app.example.com".to_owned(),
        };
        let lines = repair_lines(&pins);
        assert_eq!(lines[0], "rp_id app.example.com");
        assert_eq!(lines[1], "origin https://app.example.com");
        let lines = &lines[2..];
        assert_eq!(lines[0], "device  person-1  aphone  active");
        // SHA-256 of the bytes 00 01 02.
        assert_eq!(
            lines[1],
            "    key ae4b3280e56e2faf83f414a6e3dabe9d5fbe18976544c05fed121accb85b53fc  tier High"
        );
    }
}
