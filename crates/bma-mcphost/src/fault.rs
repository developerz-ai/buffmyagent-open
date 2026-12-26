//! [`Fault`]: why a call to a stdio server ended without a reply, and the refusal each one is.

use std::time::Duration;

use bma_broker::Refusal;
use bma_types::Code;
use tokio::sync::oneshot;

use crate::rpc::Outcome;

/// The longest a server that closed its input is waited for, to hear whether it ended.
const ITS_END: Duration = Duration::from_secs(1);

/// Why a call ended without a reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The server printed a line over [`crate::rpc::MAX_LINE`].
    TooLong,
    /// The server's output ended: it exited or closed it.
    Exited,
    /// The deadline passed.
    Timeout,
    /// The request was cancelled.
    Cancelled,
    /// The request could not be written.
    Write,
    /// The server sent requests faster than it read their refusals.
    Flood,
    /// A request that may act was written, and ended without its reply.
    Unknown,
}

impl From<Fault> for Refusal {
    fn from(fault: Fault) -> Self {
        match fault {
            Fault::TooLong => Refusal::from(Code::HostResponseTooLarge).with_cause("line"),
            Fault::Exited => Refusal::from(Code::HostUnreachable).with_cause("server_exited"),
            Fault::Timeout => Refusal::from(Code::HelperTimeout).with_cause("deadline"),
            Fault::Cancelled => Refusal::from(Code::HelperTimeout).with_cause("cancelled"),
            Fault::Write => Refusal::from(Code::HostUnreachable).with_cause("server_stdin"),
            Fault::Flood => Refusal::from(Code::HostUnreachable).with_cause("server_requests"),
            Fault::Unknown => Refusal::from(Code::HelperOffline).with_cause("outcome_unknown"),
        }
    }
}

/// Why a line could not be written. A server that closed its input has ended, as a rule: then its
/// end, which `told` brings, says more than the broken pipe.
pub(crate) async fn unwritten(told: oneshot::Receiver<Outcome>) -> Fault {
    match tokio::time::timeout(ITS_END, told).await {
        Ok(Ok(Err(fault))) => fault,
        _ => Fault::Write,
    }
}

#[cfg(unix)]
#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use bma_capability::Cancel;
    use serde_json::json;
    use tokio::process::ChildStdin;

    use super::*;
    use crate::rpc::Rpc;

    /// What a request to a server that reads nothing any more comes to. Nobody waits for its answer
    /// then.
    async fn asked(ends: bool) -> Fault {
        let (_, writer) = std::io::pipe().unwrap();
        let stdin = std::process::ChildStdin::from(OwnedFd::from(writer));
        let rpc = Rpc::new(ChildStdin::from_std(stdin).unwrap());
        let nothing = json!({});
        let request = rpc.request("initialize", &nothing, ITS_END * 10, Cancel::never());
        let end = async {
            tokio::time::sleep(ITS_END / 20).await;
            if ends {
                rpc.fail_all(Fault::Exited);
            }
        };
        let fault = tokio::join!(request, end).0.unwrap_err();
        assert!(rpc.pending.lock().unwrap().is_empty(), "{fault:?}");
        fault
    }

    #[tokio::test]
    async fn a_server_that_ended_before_it_read_a_line_is_told_as_ended() {
        assert_eq!(asked(true).await, Fault::Exited);
        assert_eq!(asked(false).await, Fault::Write);
    }
}
