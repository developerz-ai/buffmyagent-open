//! The credential broker core, shared by the cloud sidecar and the desktop helper.
//!
//! - Binding and URL (104/03): [`BoundUrl`], [`Binding`], [`HostPattern`], [`Scope`]. Pure
//!   functions that decide whether a URL may carry a credential.
//! - Dial, screening and redirects (104/04): [`Broker::fetch`] is the only HTTP client in the
//!   workspace. It resolves through [`Resolve`], screens every address with [`Profile`]
//!   ([`classify`]), dials the screened address with [`Trust`], and re-checks every redirect.
//! - Secret memory, injection, redaction, limits, taint (104/05): [`SecretBytes`],
//!   [`Injection`], [`Needles`] and [`Redactor`], the header rules, [`Limits`], [`Flag`], and
//!   [`SafeFields`] for the binaries' logs.
//! - Pools (104/19): [`pool`], one generic keyed pool with its bounds, breakers and metrics, and
//!   [`Broker::fetch_pooled`], which reuses a connection only inside one security scope.
//! - Capabilities and transports (104/23): [`CapabilitySet`] declares what the sidecar, the
//!   helper and the browser extension can do, and [`transport::drive`] is the hop loop both the
//!   native transport and the browser's `fetch` run under. The modules marked native in the
//!   source are not compiled for wasm32.
//! - Sealed credential forms (104/27): [`InjectPlan`] resolves a sealed item's [`InjectRule`]s
//!   against its fields and [`transport::drive`] writes them into every hop ([`Call::plan`]);
//!   [`placeholder`] judges what an agent wrote; [`check_shown_host`] is the setup page's host
//!   check.
//! - Bring your own proxy (104/20): [`ProxyHop`], dialed by [`Broker::fetch_via`] and pooled
//!   by its [`ProxyHop::pool_key`]; the [`proxy`] module holds the `CONNECT` and SOCKS5 tunnels
//!   and the target screen.

// Shared by every build, the browser's (wasm32) included: the URL, binding, scope, injection,
// redaction, limits, taint and SigV4 rules, the capability sets and the transport-independent
// hop loop (104/23).
mod addr;
mod binding;
mod call;
mod call_needles;
pub mod capability;
mod decode;
mod error;
mod escape_forms;
mod forms;
mod headers;
mod inject;
pub mod inject_plan;
pub mod json_walk;
mod limits;
pub mod method;
mod names;
pub mod need;
mod pipe;
pub mod placeholder;
mod profile;
mod redact;
mod redirect;
mod scope;
mod secret;
mod shown_host;
pub mod sigv4;
pub mod sigv4_presign;
mod taint;
pub mod totp;
pub mod transport;
mod url;
mod warning;
mod web_forms;

// Native only: name resolution, sockets, TLS, pools, proxies, tokio and the log filter. None of
// it is compiled for wasm32, where the browser's `fetch` is the transport.
#[cfg(not(target_arch = "wasm32"))]
mod body;
#[cfg(not(target_arch = "wasm32"))]
mod client;
#[cfg(not(target_arch = "wasm32"))]
mod dial;
#[cfg(not(target_arch = "wasm32"))]
mod exchange;
#[cfg(not(target_arch = "wasm32"))]
mod fetch;
#[cfg(not(target_arch = "wasm32"))]
mod fetched;
#[cfg(not(target_arch = "wasm32"))]
mod lock;
#[cfg(target_arch = "wasm32")]
#[path = "lock_wasm.rs"]
mod lock;
#[cfg(not(target_arch = "wasm32"))]
mod log;
#[cfg(not(target_arch = "wasm32"))]
pub mod pool;
#[cfg(not(target_arch = "wasm32"))]
pub mod proxy;
#[cfg(not(target_arch = "wasm32"))]
mod resolve;
#[cfg(not(target_arch = "wasm32"))]
mod scrub;
#[cfg(not(target_arch = "wasm32"))]
pub mod sent;

pub use self::url::{BoundUrl, Host, MAX_URL_BYTES};
pub use addr::{AddrClass, classify};
pub use binding::{Binding, HostPattern};
pub use call::{Call, Credential};
pub use call_needles::{Login, needles_for};
pub use capability::{Capability, CapabilitySet};
pub use decode::Decoder;
pub use error::Refusal;
pub use headers::{filter_request, filter_response};
pub use inject::{Injection, Outgoing};
pub use inject_plan::{Fields, InjectPlan, InjectRule, RequestParts};
pub use limits::{Limits, LimitsInput};
pub use names::{is_internal_name, is_login_text};
pub use need::{Need, browser_forbidden, target_needs};
pub use pipe::{Pipe, decode_whole};
pub use profile::{Cidr, Profile};
pub use redact::{MIN_SECRET, Needles, REDACTED, Redactor, SHORT_SECRET, WEB_FORMS_MAX};
pub use redirect::{MAX_REDIRECTS, Next, next_hop};
pub use scope::{Mode, Scope};
pub use secret::SecretBytes;
pub use shown_host::check_shown_host;
pub use taint::{Flag, TaintFacts, flags};
pub use transport::{SESSION_HEADER, USER_AGENT_VALUE};
pub use warning::Warning;

#[cfg(not(target_arch = "wasm32"))]
pub use body::Body;
#[cfg(not(target_arch = "wasm32"))]
pub use dial::{CONNECT_DEADLINE, Connect, Connecting, Direct, Trust};
#[cfg(not(target_arch = "wasm32"))]
pub use fetch::{Broker, Fetched};
#[cfg(not(target_arch = "wasm32"))]
pub use log::{SafeFields, is_dropped};
#[cfg(not(target_arch = "wasm32"))]
pub use proxy::{ProxyHop, ProxyKind, ProxyLogin, ProxyParams, ProxySpec};
#[cfg(not(target_arch = "wasm32"))]
pub use resolve::{DNS_DEADLINE, HickoryResolve, Lookup, Resolve, Screened, screen};
#[cfg(not(target_arch = "wasm32"))]
pub use scrub::{INLINE_BUILD_MAX, PreparedScrub};

/// The limits module's defaults and ceilings.
pub mod limit {
    pub use crate::limits::*;
}
