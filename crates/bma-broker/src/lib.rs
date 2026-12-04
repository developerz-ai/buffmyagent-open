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
//! - Bring your own proxy (104/20): [`ProxyHop`], dialed by [`Broker::fetch_via`] and pooled
//!   by its [`ProxyHop::pool_key`]; the [`proxy`] module holds the `CONNECT` and SOCKS5 tunnels
//!   and the target screen.

mod addr;
mod binding;
mod body;
mod client;
mod decode;
mod dial;
mod error;
mod exchange;
mod fetch;
mod fetched;
mod headers;
mod inject;
pub mod inject_plan;
mod limits;
mod lock;
mod log;
pub mod method;
pub mod pool;
pub mod placeholder;
mod profile;
pub mod proxy;
mod redact;
mod redirect;
mod resolve;
mod scope;
mod secret;
pub mod sent;
pub mod sigv4;
pub mod sigv4_presign;
mod taint;
pub mod totp;
mod url;
mod warning;

pub use self::url::{BoundUrl, Host, MAX_URL_BYTES};
pub use addr::{AddrClass, classify};
pub use binding::{Binding, HostPattern};
pub use body::Body;
pub use decode::Decoder;
pub use dial::{CONNECT_DEADLINE, Connect, Connecting, Direct, Trust};
pub use error::Refusal;
pub use fetch::{Broker, Call, Credential, Fetched, USER_AGENT_VALUE};
pub use fetched::SESSION_HEADER;
pub use headers::{filter_request, filter_response};
pub use inject::{Injection, Outgoing};
pub use inject_plan::{Fields, InjectPlan, InjectRule, RequestParts};
pub use limits::{Limits, LimitsInput};
pub use log::{SafeFields, is_dropped};
pub use profile::{Cidr, Profile};
pub use proxy::{ProxyHop, ProxyKind, ProxyLogin, ProxyParams, ProxySpec};
pub use redact::{MIN_SECRET, Needles, REDACTED, Redactor, SHORT_SECRET};
pub use redirect::{MAX_REDIRECTS, Next, next_hop};
pub use resolve::{DNS_DEADLINE, HickoryResolve, Lookup, Resolve, Screened, screen};
pub use scope::{Mode, Scope};
pub use secret::SecretBytes;
pub use taint::{Flag, TaintFacts, flags};
pub use warning::Warning;

/// The limits module's defaults and ceilings.
pub mod limit {
    pub use crate::limits::*;
}
