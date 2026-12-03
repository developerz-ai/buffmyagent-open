//! The result handle store on the helper (`105/10`).
//!
//! A result too large to answer inline stays on the helper behind a handle (`h_` and 26 base32
//! characters). The executor writes it through [`Store`] as its `HandleSink`; the app reads it
//! back through `handle.stat`, `handle.read`, `handle.search` and `handle.drop`.
//!
//! | Module | Holds |
//! |---|---|
//! | [`settings`] | Bounds (24 h, 1 GiB per enrolment, 256 MiB per handle, 5 s search) and the clock |
//! | `crypt` | AES-256-GCM per 64 KiB chunk, a key per handle from a master key held in memory |
//! | `store`, `write`, `sink` | Files under `<Dirs.state>/handles/` (0700, files 0600), the writer, `HandleSink` |
//! | `quota` | The index of live handles, oldest first, and the byte budget |
//! | `scan` | Line starts and the JSON shape, learned while the body is written |
//! | `source`, `json`, [`read`] | Reading back: chunks, streamed JSON pointers, the four modes |
//! | [`search`] | Literal or bounded pattern search under a deadline |
//! | [`provider`] | The project file provider seam (`104/28` builds the signed URLs) |
//! | `capability`, `shared` | The `handle.*` capability and the one store per enrolment |
//!
//! A read from another project or org answers exactly like an unknown handle, and so does every
//! handle after a restart: the key that sealed it is gone and its file was deleted at open.
//!
//! Handles are scoped to org and project. `HandleSink::put` carries no run or client session, so
//! a run's handles are not dropped by a kill of that run alone (a follow-up on `bma-exec`).

mod budget;
mod capability;
mod crypt;
mod json;
pub mod provider;
mod quota;
pub mod read;
mod scan;
pub mod search;
pub mod settings;
mod shared;
mod sink;
mod source;
mod store;
mod write;

pub use capability::Handles;
pub use provider::{FileProvider, ObjectRef};
pub use scan::Shape;
pub use settings::{Clock, Settings, SystemClock};
pub use shared::{open_for, store_for};
pub use store::{HANDLES_DIR, Store};
pub use write::Writer;

bma_capability::register!(
    "bma-handles",
    ["handle.read", "handle.stat", "handle.search", "handle.drop"],
    |scope| Ok(std::sync::Arc::new(Handles::new(store_for(scope)?)))
);
