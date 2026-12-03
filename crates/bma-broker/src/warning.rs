//! Warnings: what the broker changed or noticed without refusing. The agent keeps working.

use serde::Serialize;

/// One warning, returned with the result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Warning {
    /// A request header the caller may not set was dropped.
    HeaderDropped {
        /// The header's name, lowercase.
        header: String,
    },
    /// A secret of 4 to 7 bytes was scrubbed: false matches are likely.
    ShortSecret,
}
