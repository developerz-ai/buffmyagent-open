//! What a vendor's CLI says when it fails, and which of it means "this does not exist". Anything
//! else is unavailable, so that a fallback is tried. The texts of `bws` are those 1.0.0 printed
//! against a local server; those of `op`, which is closed, are from public reports of 2.x. Unix
//! only: the fakes are `/bin/sh` scripts.
#![cfg(unix)]
// A resolver crate's tests read the values it resolves; helpers outside #[test] unwrap too.
#![allow(clippy::disallowed_methods, clippy::unwrap_used)]

mod fake_cli;

use std::fs;

use bma_resolve::{BwRegion, BwSource, Source, bw, locate};
use bma_types::Code;
use fake_cli::{Dir, Refused, TestClock, fake_op, op_token, soon, token};

const SAY_AND_FAIL: &str = "/bin/cat \"$D/said\" >&2\nexit 1";

/// The code a read answers when `bws` fails with `errors`, one numbered line each.
fn bw_says(name: &str, errors: &[&str]) -> Code {
    let dir = Dir::new(name);
    let version = "case \"$1\" in --version) echo 'bws 1.0.0'; exit 0;; esac";
    let script = dir.script("bws", &format!("{version}\n{SAY_AND_FAIL}"));
    let lines: Vec<String> = errors
        .iter()
        .enumerate()
        .map(|(at, error)| format!("   {at}: {error}\n"))
        .collect();
    let said = format!(
        "Error: \n{}\nLocation:\n   crates/bws/src/main.rs:106\n\nBacktrace omitted. Run with RUST_BACKTRACE=1 environment variable to display it.\nRun with RUST_BACKTRACE=full to include source snippets.\n",
        lines.concat()
    );
    fs::write(dir.file("said"), said).unwrap();
    let cli = locate(&[script], bw::MAJOR, &dir.scratch()).unwrap();
    let source = BwSource::new(cli, BwRegion::Us, TestClock::at(1_900_000_000)).unwrap();
    let path = "0192f0c0-aaaa-7000-8000-000000000001/db-password/value";
    source
        .fetch(path, &token("0.not-a-real-token"), soon())
        .refused()
}

/// The code a read of `path` answers when `op` fails with `said`.
fn op_says(name: &str, path: &str, said: &str) -> Code {
    let dir = Dir::new(name);
    let source = fake_op(&dir, SAY_AND_FAIL);
    fs::write(dir.file("said"), format!("{said}\n")).unwrap();
    source.fetch(path, &token(&op_token()), soon()).refused()
}

const SERVER: &str = "Received error message from server:";
const MISSING: &str = r#"{"object":"error","message":"Resource not found.","validationErrors":null,"exceptionMessage":null,"exceptionStackTrace":null,"innerExceptionMessage":null}"#;

#[test]
fn bws_a_404_with_bitwardens_own_error_does_not_exist() {
    assert_eq!(
        bw_says("bw-404", &[&format!("{SERVER} [404 Not Found] {MISSING}")]),
        Code::SecretNotFound
    );
}

#[test]
fn bws_any_other_failure_is_unavailable_whatever_digits_or_words_it_holds() {
    let sent = "error sending request for url (https://api.bitwarden.com/identity/connect/token)";
    let refused = "error sending request for url (http://127.0.0.1:14043/identity/connect/token)";
    let cases: [&[&str]; 5] = [
        // The digits in an id, and in a port.
        &[
            "Received error message from server: [503 Service Unavailable] try later, request 8404712",
        ],
        &[
            refused,
            "client error (Connect)",
            "tcp connect error: Connection refused (os error 111)",
        ],
        // The name of the server, not of a secret.
        &[sent, "client error (Connect)", "dns error: host not found"],
        // The sign-in at a wrong address: the same status, and not Bitwarden's answer.
        &[
            "Received error message from server: [404 Not Found] <html><h1>404 Not Found</h1></html>",
        ],
        &["Received error message from server: [404 Not Found] "],
    ];
    for (at, errors) in cases.iter().enumerate() {
        assert_eq!(
            bw_says(&format!("bw-other-{at}"), errors),
            Code::SecretSourceUnavailable,
            "{errors:?}"
        );
    }
}

#[test]
fn op_a_missing_vault_item_or_field_does_not_exist() {
    let read = "[ERROR] 2026/10/26 10:00:00 could not read secret 'op://shop/portal/password':";
    let cases = [
        r#"could not get item shop/portal: "shop" isn't a vault in this account. Specify the vault with its ID or name."#,
        r#"could not get item shop/portal: "portal" isn't an item in the "shop" vault. Specify the item with its UUID, name, or domain."#,
        r#""portal" isn't an item in the "shop" vault"#,
        "item 'shop/portal' does not have a field 'password'",
        "could not find field or file password on item portal in vault shop",
        "could not find item portal in vault shop, because it has been deleted or archived.",
    ];
    for (at, cause) in cases.iter().enumerate() {
        assert_eq!(
            op_says(
                &format!("op-missing-{at}"),
                "shop/portal/password",
                &format!("{read} {cause}")
            ),
            Code::SecretNotFound,
            "{cause}"
        );
    }
}

#[test]
fn op_a_name_that_reads_like_a_refusal_is_a_name() {
    let path = "shop/not%20found/password";
    let read = "[ERROR] 2026/10/26 10:00:00 could not read secret 'op://shop/not found/password':";
    let cases = [
        "error initializing client: authorization timeout",
        "could not get item shop/not found: unexpected failure",
        "error initializing client: Get \"/api/v2/account/keysets\": dial tcp: lookup my.1password.com: host not found",
        "error initializing client: 404 page not found",
    ];
    for (at, cause) in cases.iter().enumerate() {
        assert_eq!(
            op_says(&format!("op-name-{at}"), path, &format!("{read} {cause}")),
            Code::SecretSourceUnavailable,
            "{cause}"
        );
    }
    // And one that is missing is still missing.
    let missing =
        r#"could not get item shop/not found: "not found" isn't an item in the "shop" vault."#;
    assert_eq!(
        op_says("op-name-missing", path, &format!("{read} {missing}")),
        Code::SecretNotFound
    );
}
