//! `buffmyagent enroll [--code-file <path>] [--assume-phrase "<four words>"] [--name <name>]`:
//! joins this machine to one org (`105/04` flow). The I/O around the sans-I/O client of
//! `bma-pairing`: keys made here and kept in the keystore, every call signed, nothing pinned
//! until the answer checks out and the person says the four words match.
//!
//! | Step | Here |
//! |---|---|
//! | 1-2 | make identity, vault and MAC keys; `enrol-start`, signed |
//! | 3 | print the URL and code (or use `--code-file`), poll at the server's interval, slower once it says too often |
//! | 8 | check the answer, print the four words, ask `[y/N]` (or compare `--assume-phrase`) |
//! | 9 | on yes: write the keys and files, mint the first token, `enrol-confirm`; on no: `enrol-deny` |

use std::time::Duration;

use bma_daemon::exec::SystemClock;
use bma_daemon::install::{NewEnrolment, install};
use bma_daemon::keystore::{KeyMaterial, open_for_new};
use bma_daemon::rest::Rest;
use bma_daemon::tokens::{Mint, RestMint, nonce16};
use bma_pairing::enrol::{self, Approved, Checked, Enrolment, Machine, Polled, Started};
use bma_pairing::files::EnrolmentRecord;
use bma_pairing::wire::REFUSALS;
use bma_pairing::{Answer, accept};
use bma_resolve::Clock;
use bma_types::Code;
use bma_vault::hpke::Decapsulator;
use std::sync::Arc;

use crate::cmd::common::{layout, refused};
use crate::cmd::origin::same_origin;
use crate::cmd::printable::say;
use crate::cmd::prompt::yes;
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "enroll",
        usage: &["buffmyagent enroll [--code-file <path>] [--assume-phrase \"<words>\"]  join this machine to an org"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

#[derive(Default)]
struct Flags<'a> {
    code_file: Option<&'a str>,
    assume: Option<&'a str>,
    name: Option<&'a str>,
}

fn flags<'a>(args: &'a [&'a str]) -> Option<Flags<'a>> {
    let mut flags = Flags::default();
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let value = Some(*words.next()?);
        match *word {
            "--code-file" => flags.code_file = value,
            "--assume-phrase" => flags.assume = value,
            "--name" => flags.name = value,
            _ => return None,
        }
    }
    Some(flags)
}

/// Runs `enroll`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let Some(flags) = flags(args) else {
        eprintln!("{}", usage());
        return exit::USAGE;
    };
    match enroll(env, &flags).await {
        Ok(slug) => {
            say(&format!(
                "Enrolled in {slug}. Start the helper with `buffmyagent run`."
            ));
            exit::OK
        }
        Err(code) => refused("the enrolment did not complete", code),
    }
}

async fn post<T: serde::de::DeserializeOwned>(rest: &Rest, call: &enrol::Call) -> Result<T, Code> {
    let body = rest.signed(call).await?;
    serde_json::from_slice(&body).map_err(|_| Code::HelperEnrolmentInvalid)
}

/// The longest wait between two polls.
const SLOWEST_POLL: Duration = Duration::from_secs(30);
/// What a poll the app rate limited adds to the wait, as RFC 8628's `slow_down` does.
const SLOW_DOWN: Duration = Duration::from_secs(5);

async fn poll(rest: &Rest, enrolment: &Enrolment<'_>, started: &Started) -> Result<Approved, Code> {
    let mut interval = Duration::from_secs(started.interval.max(1)).min(SLOWEST_POLL);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(started.expires_in.min(3600));
    loop {
        let call = enrolment.poll(SystemClock.now(), &nonce16()?);
        match post::<Polled>(rest, &call).await {
            Ok(Polled::Approved(approved)) => return Ok(*approved),
            Ok(Polled::Pending) => {}
            Err(Code::RateLimited) => interval = (interval + SLOW_DOWN).min(SLOWEST_POLL),
            Err(code) => return Err(code),
        }
        if tokio::time::Instant::now() + interval > deadline {
            return Err(Code::HelperEnrolmentExpired);
        }
        tokio::time::sleep(interval).await;
    }
}

async fn enroll(env: &Env, flags: &Flags<'_>) -> Result<String, Code> {
    let options = bma_daemon::settings::options();
    let rest = Rest::new(&env.origin, &options.net)?;
    let material = KeyMaterial::generate()?;
    let keys = material.keys()?;
    let vault_public = keys.vault.public_key().to_vec();
    let identity = Arc::new(keys.identity);
    let code = match flags.code_file {
        Some(path) => Some(
            std::fs::read_to_string(path)
                .map_err(|_| Code::HelperEnrolmentInvalid)?
                .trim()
                .to_owned(),
        ),
        None => None,
    };
    let machine = Machine {
        platform: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        version: bma_daemon::hello::HELPER_VERSION.to_owned(),
        name: flags.name.unwrap_or("this computer").to_owned(),
    };
    let start = enrol::start(
        &identity,
        &vault_public,
        &machine,
        code.as_deref(),
        SystemClock.now(),
        &nonce16()?,
    );
    let started: Started = post(&rest, &start).await?;
    let enrolment = Enrolment {
        key: &identity,
        vault_public: &vault_public,
        origin: &env.origin,
        enrolment_id: &started.enrolment_id,
    };
    if code.is_none() {
        let shown = started.display_code().ok_or(Code::HelperEnrolmentInvalid)?;
        if !same_origin(&env.origin, &started.verification_uri) {
            say("buffmyagent: the app sent a page on another origin; nothing was opened");
            return Err(Code::HelperEnrolmentInvalid);
        }
        say(&format!(
            "Open {} and enter the code {shown}.",
            started.verification_uri
        ));
    }
    let approved = poll(&rest, &enrolment, &started).await?;
    let checked = match code {
        Some(_) => Some(enrolment.check_preapproved(&approved).map_err(|r| r.code)?),
        None => confirm_words(enrolment.check(&approved).map_err(|r| r.code)?, flags).await,
    };
    let Some(checked) = checked_or_deny(&rest, &enrolment, checked).await? else {
        return Err(Code::HelperEnrolmentInvalid);
    };
    let slug = checked.approved.org_slug.clone();
    write(env, material, checked.clone(), &started.enrolment_id).await?;
    let mint = RestMint {
        rest: rest.clone(),
        identity: Arc::clone(&identity),
        helper_id: checked.approved.helper_id.clone(),
        clock: Arc::new(SystemClock),
    };
    if let Err(code) = mint.mint().await {
        undo(env, &slug).await;
        return Err(code);
    }
    let confirmed = match nonce16() {
        Ok(nonce) => {
            rest.signed(&enrolment.confirm(SystemClock.now(), &nonce))
                .await
        }
        Err(code) => Err(code),
    };
    if let Err(code) = confirmed {
        undo(env, &slug).await;
        if !REFUSALS.contains(&code) {
            // No refusal of the app's: a transport failure, a timeout or a server error. The
            // confirm may have reached it with the answer lost: never claim it did not.
            say(
                "buffmyagent: the app's answer to the confirmation was lost: this helper may be \
                 enrolled there. Check it in the web app and revoke it if it is listed.",
            );
        }
        return Err(code);
    }
    Ok(slug)
}

/// Best effort: removes what [`write`] wrote when a later step failed, so no half enrolment
/// stays. Its own failure is said, never hidden.
async fn undo(env: &Env, slug: &str) {
    let dir = env.config_dir.clone();
    let layout = layout(env);
    let slug = slug.to_owned();
    let removed = tokio::task::spawn_blocking(move || {
        let store = bma_daemon::keystore::open(&dir)?;
        bma_daemon::install::remove(&layout, store.as_ref(), &slug).map(|_| ())
    })
    .await;
    if !matches!(removed, Ok(Ok(()))) {
        say("buffmyagent: the partial enrolment could not be removed: run `buffmyagent unenroll`");
    }
}

async fn confirm_words(checked: Checked, flags: &Flags<'_>) -> Option<Checked> {
    let words = checked.phrase.join(" ");
    say(&format!("Pairing words: {words}"));
    let answer = match flags.assume {
        Some(assumed) => Answer::AssumePhrase(assumed),
        None if yes("Same words in your browser? [y/N] ").await => Answer::Yes,
        None => Answer::No,
    };
    accept(checked, answer).ok()
}

/// On no, tells the app and forgets the keys (they were never stored).
async fn checked_or_deny(
    rest: &Rest,
    enrolment: &Enrolment<'_>,
    checked: Option<Checked>,
) -> Result<Option<Checked>, Code> {
    if checked.is_none() {
        let _ = rest
            .signed(&enrolment.deny(SystemClock.now(), &nonce16()?))
            .await;
    }
    Ok(checked)
}

async fn write(
    env: &Env,
    material: KeyMaterial,
    checked: Checked,
    enrolment_id: &str,
) -> Result<(), Code> {
    let approved = &checked.approved;
    let record = EnrolmentRecord {
        helper_id: approved.helper_id.clone(),
        org: approved.org.clone(),
        org_slug: approved.org_slug.clone(),
        enrolment_id: enrolment_id.to_owned(),
        origin: env.origin.clone(),
        identity_key: material.keys()?.identity.id(),
        pairing_digest: checked.digest.clone(),
        phrase_confirmed: checked.phrase_confirmed,
        // The person whose passkey approved: the helper's owner (`bma_egress::Owner`).
        owner: EnrolmentRecord::owner_of(&checked),
    };
    let dir = env.config_dir.clone();
    let layout = layout(env);
    tokio::task::spawn_blocking(move || {
        let store = open_for_new(&dir)?;
        let new = NewEnrolment {
            material: &material,
            checked: &checked,
            record: &record,
            writers: None,
        };
        install(&layout, store.as_ref(), &new).map(|_| ())
    })
    .await
    .map_err(|_| Code::HelperKeystoreUnavailable)?
}
