//! `buffmyagent unenroll <org-slug>`: deletes this machine's keys and files of one enrolment.
//! The daemon must be stopped first. The app's revoke call for a helper is not in the wire of
//! `105/04` yet: revoke the helper in the web app too (printed).

use bma_daemon::install::remove;
use bma_pairing::is_org_slug;
use bma_types::Code;

use crate::cmd::common::{daemon_running, keystore, layout, refused};
use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "unenroll",
        usage: &["buffmyagent unenroll <org>       remove one enrolment's keys and files here"],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `unenroll`.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    let [slug] = args else {
        eprintln!("{}", usage());
        return exit::USAGE;
    };
    if !is_org_slug(slug) {
        eprintln!("{}", usage());
        return exit::USAGE;
    }
    if daemon_running(env).await {
        return refused(
            "stop the daemon first: `buffmyagent service stop`, or end `buffmyagent run`",
            Code::HelperBusy,
        );
    }
    let store = match keystore(env).await {
        Ok(store) => store,
        Err(code) => return refused("the keystore cannot be reached", code),
    };
    let (layout, slug) = (layout(env), (*slug).to_owned());
    let removed = tokio::task::spawn_blocking(move || remove(&layout, store.as_ref(), &slug))
        .await
        .unwrap_or(Err(Code::HelperEnrolmentInvalid));
    match removed {
        Ok(_) => {
            eprintln!("Removed from this machine. Revoke this helper in the web app too.");
            exit::OK
        }
        Err(code) => refused("the enrolment could not be removed", code),
    }
}
