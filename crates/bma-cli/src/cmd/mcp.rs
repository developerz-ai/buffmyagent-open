//! `buffmyagent mcp`: the stdio shim (105/08).
//!
//! | Form | Does |
//! |---|---|
//! | `mcp` | serves a desktop client on stdio with this machine's sign-in |
//! | `mcp login` | signs this machine in through the browser, keeps the grant in the OS keystore |
//! | `mcp logout` | revokes and removes it |
//! | `mcp --run <handle>` | relays stdio to the daemon's socket for one headless run; holds no token |
//!
//! Stdout carries protocol lines only; every message for a person goes to stderr. Rust's stdio
//! never translates line endings, so Windows reads and writes the same bytes as Unix.

use std::sync::Arc;

use bma_shim::{
    App, Credentials, Ended, Fixed, Forwarder, Keystore, OAuth, OsKeystore, SignIn, SignedOut,
    login, logout,
};
use bma_types::Code;
use tokio::io::BufReader;

use crate::{Command, Env, exit, usage};

inventory::submit! {
    Command {
        name: "mcp",
        usage: &[
            "buffmyagent mcp                 serve MCP on stdio for a desktop client",
            "buffmyagent mcp login           sign this machine in, in the browser",
            "buffmyagent mcp logout          sign this machine out",
            "buffmyagent mcp --run <handle>  serve MCP on stdio inside a headless run",
        ],
        run: |args, env| Box::pin(run(args, env)),
    }
}

/// Runs `mcp` with `args`, the words after it.
pub async fn run(args: &[&str], env: &Env) -> i32 {
    match args {
        [] => serve(env).await,
        ["login"] => outcome(
            sign_in(env).await,
            "Signed in. Desktop clients can now use `buffmyagent mcp`.",
        ),
        ["logout"] => match sign_out(env).await {
            Ok(SignedOut::RemovedHereOnly) => outcome(
                Ok(()),
                "Signed out on this machine. The hub did not confirm the revocation: revoke this connection in the web app to end it there too.",
            ),
            Ok(SignedOut::Revoked | SignedOut::WasNot) => {
                outcome(Ok(()), "Signed out on this machine.")
            }
            Err(code) => outcome(Err(code), ""),
        },
        ["--run", handle] => outcome(run_mode(env, handle).await, ""),
        _ => {
            eprintln!("{}", usage());
            exit::USAGE
        }
    }
}

fn outcome(result: Result<(), Code>, done: &str) -> i32 {
    match result {
        Ok(()) => {
            if !done.is_empty() {
                eprintln!("{done}");
            }
            exit::OK
        }
        Err(code) => {
            eprintln!("buffmyagent: {}", explain(code));
            exit::REFUSED
        }
    }
}

/// One sentence per refusal a person can act on, with the code for support.
fn explain(code: Code) -> String {
    let text = match code {
        Code::HelperKeystoreUnavailable => {
            "this system's keystore cannot be reached (on Linux, start a Secret Service such as GNOME Keyring or KeePassXC)"
        }
        Code::HelperSignInFailed => {
            "the sign-in did not complete; run `buffmyagent mcp login` again"
        }
        Code::HelperRunHandleRefused => {
            "the run handle was refused: it belongs to another run, or the run ended"
        }
        Code::HelperUnsupported => "run mode is not available on this system yet",
        Code::HelperOffline => "the helper daemon could not be reached at its socket",
        _ => "the hub could not be reached",
    };
    format!("{text} ({code})")
}

fn sign_in_for(env: &Env, keystore: Arc<dyn Keystore>) -> Result<SignIn, Code> {
    let app = App::new(&env.origin)?;
    Ok(SignIn::new(OAuth::new(app), keystore, &env.state_dir))
}

async fn sign_in(env: &Env) -> Result<(), Code> {
    let sign_in = sign_in_for(env, Arc::new(open_keystore().await?))?;
    login(&sign_in, |url| {
        eprintln!(
            "Open this address in a browser to sign in (it is valid for 5 minutes):\n\n  {url}\n"
        );
        open_browser(url);
    })
    .await
}

/// Signs this machine out, at the hub and here.
pub(crate) async fn sign_out(env: &Env) -> Result<SignedOut, Code> {
    let sign_in = sign_in_for(env, Arc::new(open_keystore().await?))?;
    logout(&sign_in).await
}

async fn serve(env: &Env) -> i32 {
    let app = match App::new(&env.origin) {
        Ok(app) => app,
        Err(code) => {
            eprintln!("buffmyagent: BMA_ORIGIN is not an https origin ({code})");
            return exit::USAGE;
        }
    };
    let sign_in = match open_keystore().await {
        Ok(keystore) => Some(Arc::new(SignIn::new(
            OAuth::new(app.clone()),
            Arc::new(keystore),
            &env.state_dir,
        ))),
        Err(code) => {
            tracing::warn!(%code, "no keystore: serving signed out");
            None
        }
    };
    let credentials: Arc<dyn Credentials> = match &sign_in {
        Some(sign_in) => sign_in.clone(),
        None => Arc::new(Fixed::new(None)),
    };
    let forwarder = Arc::new(Forwarder::new(app, credentials));
    let input = BufReader::new(tokio::io::stdin());
    let ended = bma_shim::serve(input, tokio::io::stdout(), forwarder).await;
    if let Some(sign_in) = sign_in {
        sign_in.settled().await;
    }
    match ended {
        Ok(Ended::Closed | Ended::SignedOut) => exit::OK,
        Err(error) => {
            tracing::warn!(kind = %error.kind(), "stdio closed with an error");
            exit::REFUSED
        }
    }
}

/// The OS keystore, opened off the async threads: the Secret Service client runs its own runtime
/// and blocks on it.
async fn open_keystore() -> Result<OsKeystore, Code> {
    tokio::task::spawn_blocking(OsKeystore::open)
        .await
        .map_err(|_| Code::HelperKeystoreUnavailable)?
}

#[cfg(unix)]
async fn run_mode(env: &Env, handle: &str) -> Result<(), Code> {
    tracing::debug!("joining the run through the daemon's socket");
    // The handle is for the daemon alone: not for whoever made this folder first.
    if let Err(why) = bma_daemon::ipc::check_place(&env.daemon_socket) {
        if why == bma_daemon::ipc::Unanswered::NotOurs {
            let why = crate::cmd::common::unanswered(env, why);
            crate::cmd::printable::say(&format!("buffmyagent: {why}"));
        }
        return Err(Code::HelperOffline);
    }
    bma_shim::run_mode::connect(
        &env.daemon_socket,
        handle,
        tokio::io::stdin(),
        tokio::io::stdout(),
    )
    .await
}

#[cfg(not(unix))]
async fn run_mode(_env: &Env, _handle: &str) -> Result<(), Code> {
    Err(Code::HelperUnsupported)
}

/// Opens `url` in the person's browser, best effort: the address is on stderr either way.
fn open_browser(url: &str) {
    let mut command = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        std::process::Command::new("xdg-open")
    };
    let opened = command
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    if opened.is_err() {
        tracing::debug!("no browser opener; the address is printed above");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> Env {
        Env {
            origin: "http://plain.example.com".to_owned(),
            config_dir: "target/bma-cli-test/config".into(),
            state_dir: "target/bma-cli-test".into(),
            daemon_socket: "target/bma-cli-test/none.sock".into(),
            home: None,
            in_run: false,
        }
    }

    #[tokio::test]
    async fn an_unknown_form_is_a_usage_error() {
        assert_eq!(run(&["frobnicate"], &env()).await, exit::USAGE);
        assert_eq!(run(&["--run"], &env()).await, exit::USAGE);
        assert_eq!(crate::run(&["nope".to_owned()], &env()).await, exit::USAGE);
    }

    #[tokio::test]
    async fn a_plain_http_origin_is_refused_before_anything_starts() {
        assert_eq!(run(&[], &env()).await, exit::USAGE);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn run_mode_with_no_daemon_is_refused_as_offline() {
        assert_eq!(run(&["--run", "handle"], &env()).await, exit::REFUSED);
    }

    #[test]
    fn every_refusal_names_its_code() {
        for code in [
            Code::HelperKeystoreUnavailable,
            Code::HelperSignInFailed,
            Code::HostDns,
        ] {
            assert!(explain(code).ends_with(&format!("({code})")));
        }
    }
}
