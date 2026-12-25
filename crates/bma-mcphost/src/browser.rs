//! Full Chrome in a server under the rules of [`crate::reach`]. It makes a Unix socket to lock its
//! profile, and before Linux 7.1 no socket can be opened alone, so it ends at once. What the agent
//! gets of that is Chrome's own words about a socket. [`explained`] puts ours before them, with the
//! browser that needs no socket.

use bma_sandbox::Exception;
use bma_types::ConnectionId;
use serde_json::{Value, json};

use crate::local::Local;
use crate::pin::Runner;
use crate::rpc::Reply;

/// The file of Chrome's that names itself in the line it ends with.
const LOCK: &str = "process_singleton_posix";
/// What the system said to it.
const DENIED: &str = "Permission denied";

const NOTE: &str = "From the helper on this computer, not from the server: full Chrome ended \
    because it makes a Unix socket to lock its profile, and servers here reach none. \
    chrome-headless-shell needs no socket: the server can be told its path as the browser to \
    start. `buffmyagent stdio reach` on this computer tells its person how, and what letting full \
    Chrome start would open.";

/// Whether the rules close every socket to the server of `connection`.
pub(crate) fn no_socket(local: &Local, connection: ConnectionId, runner: Runner) -> bool {
    let allowed = |each: &Exception| matches!(each, Exception::Socket(_) | Exception::OwnSockets);
    runner != Runner::Docker
        && !bma_sandbox::sockets_one_by_one()
        && bma_sandbox::here().is_ok()
        && !local.exceptions(connection).iter().any(allowed)
}

/// `reply` with our words first, when Chrome failed at its socket. What the server said decides only
/// that they are added, and changes nothing in them.
pub(crate) fn explained(mut reply: Reply, no_socket: impl FnOnce() -> bool) -> Reply {
    let Ok(result) = &mut reply else { return reply };
    if result.get("isError").and_then(Value::as_bool) != Some(true) {
        return reply;
    }
    let Some(content) = result.get_mut("content").and_then(Value::as_array_mut) else {
        return reply;
    };
    let at_the_lock = content
        .iter()
        .filter_map(|item| item.get("text").and_then(Value::as_str))
        .any(|text| text.contains(LOCK) && text.contains(DENIED));
    if at_the_lock && no_socket() {
        content.insert(0, json!({ "type": "text", "text": NOTE }));
    }
    reply
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONNECTION: &str = "0192f0c0-3333-7000-8000-000000000003";
    /// Chrome's last words, on Linux 7.0.
    const ENDED: &str = "[FATAL:chrome/browser/process_singleton_posix.cc:297] Check failed: . \
        socket() failed: Permission denied (13)";

    fn said(text: &str, is_error: bool) -> Reply {
        Ok(json!({ "isError": is_error, "content": [{ "type": "text", "text": text }] }))
    }

    fn texts(reply: &Reply) -> Vec<&str> {
        let content = reply.as_ref().unwrap()["content"].as_array().unwrap();
        content
            .iter()
            .map(|item| item["text"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn an_agent_reads_why_full_chrome_ended_before_its_own_words() {
        assert_eq!(texts(&explained(said(ENDED, true), || true)), [NOTE, ENDED]);
        assert!(NOTE.contains("chrome-headless-shell"));
        // Never the command that opens every socket: its price is in the question for the person.
        assert!(!NOTE.contains("--own-sockets"));
    }

    #[test]
    fn nothing_is_added_to_any_other_answer() {
        for (text, is_error, no_socket) in [
            (ENDED, false, true),
            (ENDED, true, false),
            ("process_singleton_posix: File exists", true, true),
            ("cat: Permission denied", true, true),
        ] {
            let reply = said(text, is_error);
            assert_eq!(explained(reply.clone(), || no_socket), reply, "{text}");
        }
        for reply in [
            Ok(json!({ "isError": true })),
            Err(json!({ "message": ENDED })),
        ] {
            assert_eq!(explained(reply.clone(), || true), reply);
        }
    }

    #[test]
    fn a_server_that_was_allowed_a_socket_or_runs_in_a_container_is_none_of_this() {
        let connection = CONNECTION.parse().unwrap();
        let mut local = Local::default();
        let closed = bma_sandbox::here().is_ok() && !bma_sandbox::sockets_one_by_one();
        assert_eq!(no_socket(&local, connection, Runner::Npx), closed);
        assert!(!no_socket(&local, connection, Runner::Docker));
        local.file.reach = vec![crate::reach::Allowed {
            connection,
            what: Exception::OwnSockets,
        }];
        assert!(!no_socket(&local, connection, Runner::Npx));
    }
}
