//! The user agent (slice 22, step 8): truthful, the same on every attempt. A cloud-side request
//! names us and the page with our contact and published addresses; a helper's names the helper.
//! A user agent the caller set is sent as is. Nothing here ever picks another value to get past
//! a block.

use http::header::USER_AGENT;
use http::{HeaderMap, HeaderValue};

use crate::profile::Profile;

/// The page with our contact and the published egress addresses (113 owns it).
pub const EGRESS_PAGE: &str = "https://buffmyagent.com/egress";

/// The default on a cloud-side request: `BuffMyAgent/<version> (+https://<site>/egress)`.
pub const CLOUD_USER_AGENT: &str = concat!(
    "BuffMyAgent/",
    env!("CARGO_PKG_VERSION"),
    " (+https://buffmyagent.com/egress)"
);

/// The default on a helper: `BuffMyAgent-Helper/<version>`.
pub const HELPER_USER_AGENT: &str = concat!("BuffMyAgent-Helper/", env!("CARGO_PKG_VERSION"));

/// The default user agent of a broker running under `profile`.
#[must_use]
pub fn default_user_agent(profile: &Profile) -> &'static str {
    match profile {
        Profile::Cloud { .. } => CLOUD_USER_AGENT,
        Profile::Helper { .. } => HELPER_USER_AGENT,
    }
}

/// The headers every hop starts from: the caller's (already filtered), the encodings the
/// decoder reads, and the default user agent unless the caller set one.
pub(crate) fn base_headers(caller: &HeaderMap, profile: &Profile) -> HeaderMap {
    let mut headers = caller.clone();
    headers.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip, br"),
    );
    if !headers.contains_key(USER_AGENT) {
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static(default_user_agent(profile)),
        );
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cloud_default_names_the_egress_page() {
        assert!(CLOUD_USER_AGENT.starts_with("BuffMyAgent/"));
        assert!(CLOUD_USER_AGENT.ends_with(&format!("(+{EGRESS_PAGE})")));
        assert!(HELPER_USER_AGENT.starts_with("BuffMyAgent-Helper/"));
    }
}
