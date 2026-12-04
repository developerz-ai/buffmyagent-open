//! [`Fault`]: why a call to a stdio server ended without a reply, and the refusal each one is.

use bma_broker::Refusal;
use bma_types::Code;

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
