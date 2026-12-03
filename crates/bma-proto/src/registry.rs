//! Every message type of v1: which way it travels, which slice owns its body, and how strictly
//! the body is read. A plan that adds a type adds its row here and its file under `messages/`.

/// Which way a message travels, and on which tunnel frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Node to helper, as a tunnel `request`. Answered by a [`crate::Reply`].
    NodeRequest,
    /// Helper to node, as a tunnel `frame`.
    HelperFrame,
}

/// One row of the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageType {
    /// The `t` of the envelope.
    pub t: &'static str,
    pub direction: Direction,
    /// The plan slice that owns the body, as `<plan>/<slice>`.
    pub owner: &'static str,
    /// An unknown field in the body is refused, not ignored.
    pub strict: bool,
    /// Still answered when the helper is below the node's `min_helper_version`.
    pub while_update_required: bool,
}

const fn node(t: &'static str, owner: &'static str) -> MessageType {
    MessageType {
        t,
        direction: Direction::NodeRequest,
        owner,
        strict: false,
        while_update_required: false,
    }
}

const fn strict(t: &'static str, owner: &'static str) -> MessageType {
    MessageType {
        strict: true,
        ..node(t, owner)
    }
}

const fn always(t: &'static str, owner: &'static str) -> MessageType {
    MessageType {
        while_update_required: true,
        ..node(t, owner)
    }
}

const fn helper(t: &'static str, owner: &'static str) -> MessageType {
    MessageType {
        direction: Direction::HelperFrame,
        ..node(t, owner)
    }
}

/// The registry, in the order of the protocol's tables.
pub const MESSAGES: &[MessageType] = &[
    always("ping", "105/06"),
    strict("exec", "104/09"),
    strict("exec.batch", "104/19"),
    strict("exec.cancel", "104/19"),
    node("watch.set", "104/21"),
    node("watch.remove", "104/21"),
    node("chunk", "105/02"),
    node("handle.read", "105/10"),
    node("handle.stat", "105/10"),
    node("handle.search", "105/10"),
    node("handle.drop", "105/10"),
    node("secret.evict", "105/06"),
    node("db.probe", "105/07"),
    node("mcp.resolve", "105/09"),
    node("mcp.list", "105/09"),
    node("mcp.call", "105/09"),
    node("mcp.stop", "105/09"),
    node("oauth.exchange", "104/11"),
    node("oauth.refresh", "104/11"),
    node("oauth.forget", "104/11"),
    node("run.start", "107/14"),
    node("run.resume", "107/14"),
    node("run.stop", "107/14"),
    node("run.log", "107/14"),
    node("gate.run", "107/14"),
    node("library.changed", "107/13"),
    always("kill", "105/14"),
    // Device statements: the bytes are 106/01 and 108/01's, the checks 105/05 and 108/08's.
    node("gate.change", "106/01"),
    node("approver.add", "108/01"),
    node("approver.revoke", "108/01"),
    always("resume", "106/01"),
    always("update.check", "105/16"),
    helper("hello", "105/02"),
    helper("status", "105/02"),
    helper("run.beat", "107/14"),
    helper("run.event", "107/14"),
    helper("run.exited", "107/14"),
    helper("gate.result", "107/14"),
    helper("watch.fired", "104/21"),
];

/// The row for `t`, if v1 has one.
#[must_use]
pub fn lookup(t: &str) -> Option<&'static MessageType> {
    MESSAGES.iter().find(|kind| kind.t == t)
}
