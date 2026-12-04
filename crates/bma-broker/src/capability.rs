//! [`CapabilitySet`]: what each place a broker runs can do (104/23). One table, here, for the
//! cloud sidecar, the desktop helper and the browser extension; `proto/capabilities.v1.json`
//! is the same table for the app's setup page, and `tests/capability_table.rs` holds them equal.
//!
//! The app asks the JSON whether a connection can use a mode. The executor asks again, here:
//! [`CapabilitySet::check`] refuses a call that needs anything outside its set with
//! `X_HELPER_UNSUPPORTED` and `meta.capability` naming the row. The native executor and the
//! WebAssembly core call the same function, so the reduced set is declared once, by the core.

use std::time::Duration;

use bma_types::Code;

use crate::error::Refusal;

/// One row of the table. [`Capability::name`] is the row's key in `capabilities.v1.json` and the
/// value of `meta.capability` on a refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    /// Which connection kinds run.
    Kinds,
    /// An `mcp_http` event stream read for longer than the set allows.
    EventStreams,
    /// The executor resolves, screens and pins the address. Without it an IP literal is refused.
    AddressPinning,
    /// Every redirect is re-checked and may be followed. Without it any redirect is refused.
    RedirectRecheck,
    /// Loopback and private targets.
    PrivateTargets,
    /// A hop through the connection's own proxy.
    ProxyHop,
    /// Which sealed injection kinds the executor can write.
    InjectionKinds,
    /// Headers the browser forbids a script to set are refused, not dropped.
    BrowserHeaderRules,
    /// A user agent the caller sets.
    UserAgent,
    /// Client certificates.
    ClientCertificates,
    /// Vendor adapters (`op://`, `bw://`): a subprocess.
    VendorAdapters,
    /// Connection and session pools.
    Pools,
    /// Watches.
    Watches,
    /// `exec.batch`.
    Batches,
    /// The response byte and time caps.
    ResponseCap,
}

impl Capability {
    /// Every row, in table order.
    pub const ALL: [Capability; 15] = [
        Capability::Kinds,
        Capability::EventStreams,
        Capability::AddressPinning,
        Capability::RedirectRecheck,
        Capability::PrivateTargets,
        Capability::ProxyHop,
        Capability::InjectionKinds,
        Capability::BrowserHeaderRules,
        Capability::UserAgent,
        Capability::ClientCertificates,
        Capability::VendorAdapters,
        Capability::Pools,
        Capability::Watches,
        Capability::Batches,
        Capability::ResponseCap,
    ];

    /// The row's key in `capabilities.v1.json` and in `meta.capability`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Capability::Kinds => "kinds",
            Capability::EventStreams => "event_streams",
            Capability::AddressPinning => "address_pinning",
            Capability::RedirectRecheck => "redirect_recheck",
            Capability::PrivateTargets => "private_targets",
            Capability::ProxyHop => "proxy_hop",
            Capability::InjectionKinds => "injection_kinds",
            Capability::BrowserHeaderRules => "browser_header_rules",
            Capability::UserAgent => "user_agent",
            Capability::ClientCertificates => "client_certificates",
            Capability::VendorAdapters => "vendor_adapters",
            Capability::Pools => "pools",
            Capability::Watches => "watches",
            Capability::Batches => "batches",
            Capability::ResponseCap => "response_cap",
        }
    }

    /// The refusal of a call that needs this row: `X_HELPER_UNSUPPORTED`, `meta.capability`.
    #[must_use]
    pub fn refusal(self) -> Refusal {
        Refusal::from(Code::HelperUnsupported).with_meta("capability", self.name())
    }
}

/// A list row: everything, or only the names given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Every value.
    All,
    /// Only these.
    Only(&'static [&'static str]),
}

impl Admit {
    /// True when `name` is admitted.
    #[must_use]
    pub fn admits(&self, name: &str) -> bool {
        match self {
            Admit::All => true,
            Admit::Only(names) => names.contains(&name),
        }
    }
}

/// Where loopback and private targets may be dialed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateTargets {
    /// Never.
    No,
    /// Only for a connection its owner marked local at this PC (`105/18`).
    WithLocalMark,
}

/// How long watches run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Watches {
    /// As long as the executor runs.
    Yes,
    /// Only while the browser runs.
    WhileBrowserRuns,
}

/// The capabilities of one place a broker runs. See the module comment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilitySet {
    /// The set's name in `capabilities.v1.json`: `sidecar`, `helper` or `extension`.
    pub name: &'static str,
    /// Connection kinds.
    pub kinds: Admit,
    /// The longest `mcp_http` event stream, or `None` for the call's own deadline.
    pub event_stream_max: Option<Duration>,
    /// Resolve, screen and pin addresses; IP literal targets.
    pub address_pinning: bool,
    /// Re-check and follow redirects.
    pub redirect_recheck: bool,
    /// Loopback and private targets.
    pub private_targets: PrivateTargets,
    /// The connection's own proxy.
    pub proxy_hop: bool,
    /// Sealed injection kinds, by their `kind` tag.
    pub injection_kinds: Admit,
    /// A header the browser forbids a script to set refuses the call.
    pub browser_header_rules: bool,
    /// A caller-set user agent.
    pub user_agent: bool,
    /// Client certificates.
    pub client_certificates: bool,
    /// Vendor adapters, by reference scheme.
    pub vendor_adapters: Admit,
    /// Connection and session pools.
    pub pools: bool,
    /// Watches.
    pub watches: Watches,
    /// `exec.batch`.
    pub batches: bool,
    /// The response body cap, after decoding.
    pub response_max_bytes: u64,
    /// The time cap of the whole call, or `None` for the request's own deadline ceiling.
    pub response_max_time: Option<Duration>,
}

const MIB: u64 = 1024 * 1024;

/// The cloud sidecar. `s3_presign` (104/28) dials nothing, so it needs no other row: it signs
/// with a managed secret here, or a private one on a helper (which admits every kind). The
/// extension does not list it: its core runs `http` only, and a link it signed would pass no gate
/// the extension can show.
pub const SIDECAR: CapabilitySet = CapabilitySet {
    name: "sidecar",
    kinds: Admit::Only(&["http", "sql", "mcp_http", "s3_presign"]),
    event_stream_max: None,
    address_pinning: true,
    redirect_recheck: true,
    private_targets: PrivateTargets::No,
    proxy_hop: true,
    injection_kinds: Admit::All,
    browser_header_rules: false,
    user_agent: true,
    client_certificates: true,
    vendor_adapters: Admit::Only(&["op", "bw"]),
    pools: true,
    watches: Watches::Yes,
    batches: true,
    response_max_bytes: 64 * MIB,
    response_max_time: None,
};

/// The desktop helper.
pub const HELPER: CapabilitySet = CapabilitySet {
    name: "helper",
    kinds: Admit::All,
    private_targets: PrivateTargets::WithLocalMark,
    ..SIDECAR
};

/// The Chrome extension: the WebAssembly core over the browser's `fetch`.
pub const EXTENSION: CapabilitySet = CapabilitySet {
    name: "extension",
    kinds: Admit::Only(&["http", "mcp_http"]),
    event_stream_max: Some(Duration::from_secs(60)),
    address_pinning: false,
    redirect_recheck: false,
    private_targets: PrivateTargets::No,
    proxy_hop: false,
    injection_kinds: Admit::Only(&[
        "bearer",
        "basic",
        "header",
        "query",
        "oauth_access_token",
        "aws_sigv4",
    ]),
    browser_header_rules: true,
    user_agent: false,
    client_certificates: false,
    vendor_adapters: Admit::Only(&[]),
    pools: false,
    watches: Watches::WhileBrowserRuns,
    batches: true,
    response_max_bytes: 8 * MIB,
    response_max_time: Some(Duration::from_secs(120)),
};

/// The three sets, in the order `capabilities.v1.json` lists them.
pub const SETS: [&CapabilitySet; 3] = [&SIDECAR, &HELPER, &EXTENSION];
