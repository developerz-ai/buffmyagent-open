//! `buffmyagent fingerprint [--org <slug>]`: the pairing's four words again and the vault key's
//! fingerprint, which the secrets UI asks a person to compare before sharing a secret.

use bma_approval::sealed::Opened;
use bma_approval::store::TrustDir;
use bma_daemon::install::open_keys;
use bma_types::Code;
use bma_vault::hpke::Decapsulator;

use crate::cmd::common::{keystore, layout, org_flag, out, pick_org, refused};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "fingerprint",
        usage: &["buffmyagent fingerprint          print the pairing words and the vault key's fingerprint"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `fingerprint`. Reads only `enrolment.json` and the keys: it works with the daemon running.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let (org, rest) = org_flag(args);
    if !rest.is_empty() {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    let slug = match pick_org(env, org) {
        Ok(slug) => slug,
        Err(code) => return refused("name the enrolment with --org <slug>", code),
    };
    let store = match keystore(env).await {
        Ok(store) => store,
        Err(code) => return refused("the keystore cannot be reached", code),
    };
    let layout = layout(env);
    let shown = tokio::task::spawn_blocking(move || {
        let (dirs, keys) = open_keys(&layout, &slug, store.as_ref())?;
        let Ok(Opened::Ok(record)) =
            bma_pairing::files::read(&TrustDir::new(&dirs.enrolment), &keys.filemac)
        else {
            return Err(Code::HelperEnrolmentInvalid);
        };
        bma_pairing::files::fingerprint(&record, keys.vault.public_key())
            .ok_or(Code::HelperEnrolmentInvalid)
    })
    .await
    .unwrap_or(Err(Code::HelperEnrolmentInvalid));
    match shown {
        Ok((words, vault)) => {
            out(&format!("pairing words: {}", words.join(" ")));
            out(&format!("vault key: {vault}"));
            exit::OK
        }
        Err(code) => refused("the enrolment could not be read", code),
    }
}
