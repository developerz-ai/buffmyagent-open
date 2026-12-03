//! Helper egress mode (`105/18`): which connections a person marked local at this machine, the
//! team switch, activity. Slice `105/06` lands only [`LocalMarks`], the reader the daemon needs to
//! pick an executor; slice 18 adds the commands that write `local.json`, the grants and the
//! activity log on top. It registers no message type: no tunnel message writes a mark.

mod marks;

pub use marks::{LOCAL_FILE, Loaded, LocalMarks};

bma_capability::unsupported!("bma-egress", []);
