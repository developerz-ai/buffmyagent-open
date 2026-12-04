//! The marked-block replace (markers from `103/14`). Pure, tested, and called by nothing.
//!
//! It exists for one owner decision (`13-path-containment-and-prompt-files.md`, option C): if a
//! prompt-file class is ever added, it writes only through this function, which changes the
//! bytes between the markers and no other byte. Until then no class can name a prompt file.

/// The line that opens the block.
pub const START_MARKER: &str = "<!-- buffmyagent:start -->";
/// The line that closes the block.
pub const END_MARKER: &str = "<!-- buffmyagent:end -->";

/// Why a block was not replaced. The text is returned unchanged by not being returned at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlockError {
    /// No start or no end marker.
    #[error("the marked block is missing")]
    Missing,
    /// A marker appears more than once.
    #[error("a block marker appears more than once")]
    Doubled,
    /// The end marker comes before the start marker.
    #[error("the block markers are out of order")]
    Misordered,
    /// The new body holds a marker, which would double it on the next update.
    #[error("the new block body holds a marker")]
    BodyHasMarker,
}

/// Replaces the text between the markers in `text` with `body`. Everything up to and including
/// the start marker, and from the end marker on, is byte-identical in the result.
pub fn replace_block(text: &str, body: &str) -> Result<String, BlockError> {
    if body.contains(START_MARKER) || body.contains(END_MARKER) {
        return Err(BlockError::BodyHasMarker);
    }
    let start = only(text, START_MARKER)?;
    let end = only(text, END_MARKER)?;
    let inner = start + START_MARKER.len();
    if end < inner {
        return Err(BlockError::Misordered);
    }
    let mut out = String::with_capacity(text.len() - (end - inner) + body.len());
    out.push_str(&text[..inner]);
    out.push_str(body);
    out.push_str(&text[end..]);
    Ok(out)
}

/// The one offset of `marker` in `text`.
fn only(text: &str, marker: &str) -> Result<usize, BlockError> {
    let mut found = text.match_indices(marker).map(|(at, _)| at);
    match (found.next(), found.next()) {
        (Some(at), None) => Ok(at),
        (None, _) => Err(BlockError::Missing),
        (Some(_), Some(_)) => Err(BlockError::Doubled),
    }
}
