//! `buffmyagent self-test`: what this machine can do, with no network.
//!
//! | Check | How |
//! |---|---|
//! | keystore round trip | write, read and delete a canary account |
//! | seal and open | a canary sealed to a fresh vault key opens for its helper and not for another |
//! | gate set loads | each enrolment's `gates.json` and `pins.json` pass their MAC |
//! | socket reachable | the daemon answers `status` |
//!
//! `--without-daemon` stops after the first two. A new version is asked for them before it is tried
//! (`bma_update::trial`), while the old one still holds the enrolments: this form stays.

use bma_daemon::sealed::{For, open, seal};
use bma_types::Code;
use bma_vault::OsRandom;
use bma_vault::hpke::{Decapsulator, KeyPair};

use crate::cmd::common::{ask_daemon, keystore, layout, out, trust};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "self-test",
        usage: &[
            "buffmyagent self-test [--without-daemon]  check keystore, sealing, gates and socket, offline",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

async fn keystore_round_trip(env: &Env) -> Result<(), Code> {
    let store = keystore(env).await.or_else(|code| {
        if cfg!(target_os = "linux") {
            bma_daemon::keystore::FileKeys::open(&env.config_dir).map(|keys| {
                std::sync::Arc::new(keys) as std::sync::Arc<dyn bma_daemon::keystore::KeyStore>
            })
        } else {
            Err(code)
        }
    })?;
    tokio::task::spawn_blocking(move || {
        let account = format!("self-test/{}", std::process::id());
        let canary = b"self-test canary";
        store.put(&account, canary)?;
        let back = store.get(&account)?;
        store.delete(&account)?;
        if back.as_deref().map(Vec::as_slice) == Some(canary.as_slice()) {
            Ok(())
        } else {
            Err(Code::HelperKeystoreUnavailable)
        }
    })
    .await
    .map_err(|_| Code::HelperKeystoreUnavailable)?
}

fn seal_and_open() -> Result<(), Code> {
    let vault = KeyPair::generate(&mut OsRandom)?;
    let to = For {
        ctx: "bma-helper/v1/self-test",
        org: "self-test",
        helper: "self-test",
    };
    let sealed = seal(vault.public_key(), to, b"canary", &mut OsRandom)?;
    let opened = open(&vault, to, &sealed)?;
    let other = For {
        helper: "another",
        ..to
    };
    if opened.as_slice() == b"canary" && open(&vault, other, &sealed).is_err() {
        Ok(())
    } else {
        Err(Code::SecretDecryptFailed)
    }
}

fn row(name: &str, result: Result<(), Code>) -> (bool, String) {
    match result {
        Ok(()) => (true, format!("ok    {name}")),
        Err(code) => (false, format!("fail  {name} ({code})")),
    }
}

/// Runs `self-test`. Exit 1 when a check fails.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let alone = args == ["--without-daemon"];
    if !args.is_empty() && !alone {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let mut rows = vec![
        row("keystore round trip", keystore_round_trip(env).await),
        row("seal and open a canary", seal_and_open()),
    ];
    if alone {
        return said(&rows);
    }
    let running = ask_daemon(env, "doctor").await;
    let running = running.map_err(|_| Code::HelperOffline);
    rows.push(row(
        "daemon socket reachable",
        running.as_ref().map(|_| ()).map_err(|c| *c),
    ));
    for slug in layout(env).enrolled().unwrap_or_default() {
        let loaded = match &running {
            Ok(answer) => answer["enrolments"]
                .as_array()
                .and_then(|all| all.iter().find(|r| r["org"] == slug.as_str()))
                .filter(|r| r["pins"] == "ok" && r["gates"] == "ok")
                .map(|_| ())
                .ok_or(Code::HelperGateSignature),
            Err(_) => trust(env, &slug).await.and_then(|(trust, _)| {
                let gate = trust.gate();
                (gate.pins().is_some() && gate.gates().is_some())
                    .then_some(())
                    .ok_or(Code::HelperGateSignature)
            }),
        };
        rows.push(row(&format!("{slug} gate set loads"), loaded));
    }
    said(&rows)
}

fn said(rows: &[(bool, String)]) -> i32 {
    for (_, line) in rows {
        out(line);
    }
    if rows.iter().all(|(ok, _)| *ok) {
        exit::OK
    } else {
        exit::REFUSED
    }
}
