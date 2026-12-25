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
    /// Which ways out (`egress.mode`) the executor takes.
    EgressModes,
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
    /// Which certificate roots prove the bound host. No call needs a row of it: a person reads
    /// it before a secret is bound to a place.
    TlsRoots,
}

impl Capability {
    /// Every row, in table order.
    pub const ALL: [Capability; 17] = [
        Capability::Kinds,
        Capability::EventStreams,
        Capability::AddressPinning,
        Capability::RedirectRecheck,
        Capability::PrivateTargets,
        Capability::ProxyHop,
        Capability::EgressModes,
        Capability::InjectionKinds,
        Capability::BrowserHeaderRules,
        Capability::UserAgent,
        Capability::ClientCertificates,
        Capability::VendorAdapters,
        Capability::Pools,
        Capability::Watches,
        Capability::Batches,
        Capability::ResponseCap,
        Capability::TlsRoots,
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
            Capability::EgressModes => "egress_modes",
            Capability::InjectionKinds => "injection_kinds",
            Capability::BrowserHeaderRules => "browser_header_rules",
            Capability::UserAgent => "user_agent",
            Capability::ClientCertificates => "client_certificates",
            Capability::VendorAdapters => "vendor_adapters",
            Capability::Pools => "pools",
            Capability::Watches => "watches",
            Capability::Batches => "batches",
            Capability::ResponseCap => "response_cap",
            Capability::TlsRoots => "tls_roots",
        }
    }

    /// The refusal of a call that needs this row: `X_HELPER_UNSUPPORTED`, `meta.capability`.
    #[must_use]
    pub fn refusal(self) -> Refusal {
        Refusal::from(Code::HelperUnsupported).with_meta("capability", self.name())
    }
}

/// A list row: the names of what runs, and nothing that is only planned.
pub type Names = &'static [&'static str];

/// Where loopback and private targets may be dialed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateTargets {
    /// Never.
    No,
    /// Only for a connection its owner marked local at this PC (`105/18`).
    WithLocalMark,
}

/// The certificate roots a place trusts for the bound host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsRoots {
    /// The roots compiled into the executor, and no other: neither the machine's owner nor a
    /// company's policy can add one.
    Bundled,
    /// The browser's: its own, and those the system or a company's policy adds. Whoever can
    /// install a root on the machine can read what the browser sends.
    Browser,
}

/// The capabilities of one place a broker runs. See the module comment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilitySet {
    /// The set's name in `capabilities.v1.json`: `sidecar`, `helper` or `extension`.
    pub name: &'static str,
    /// Connection kinds.
    pub kinds: Names,
    /// The longest `mcp_http` event stream, zero for none, or `None` for the call's own deadline.
    pub event_stream_max: Option<Duration>,
    /// Resolve, screen and pin addresses; IP literal targets.
    pub address_pinning: bool,
    /// Re-check and follow redirects.
    pub redirect_recheck: bool,
    /// Loopback and private targets.
    pub private_targets: PrivateTargets,
    /// The connection's own proxy.
    pub proxy_hop: bool,
    /// The ways out, by `egress.mode`.
    pub egress_modes: Names,
    /// Sealed injection kinds and the rules of a sealed form, by their `kind` tag.
    pub injection_kinds: Names,
    /// A header the browser forbids a script to set refuses the call.
    pub browser_header_rules: bool,
    /// A caller-set user agent.
    pub user_agent: bool,
    /// Client certificates.
    pub client_certificates: bool,
    /// Vendor adapters, by reference scheme.
    pub vendor_adapters: Names,
    /// Connection and session pools.
    pub pools: bool,
    /// Watches.
    pub watches: bool,
    /// `exec.batch`.
    pub batches: bool,
    /// The response body cap, after decoding.
    pub response_max_bytes: u64,
    /// The time cap of the whole call, or `None` for the request's own deadline ceiling.
    pub response_max_time: Option<Duration>,
    /// The certificate roots.
    pub tls_roots: TlsRoots,
}

const MIB: u64 = 1024 * 1024;

/// The cloud sidecar. `s3_presign` (104/28) dials nothing, so it needs no other row: it signs
/// with a managed secret here, or a private one on a helper. The
/// extension does not list it: its core runs `http` only, and a link it signed would pass no gate
/// the extension can show.
pub const SIDECAR: CapabilitySet = CapabilitySet {
    name: "sidecar",
    kinds: &["http", "sql", "mcp_http", "s3_presign"],
    event_stream_max: None,
    address_pinning: true,
    redirect_recheck: true,
    private_targets: PrivateTargets::No,
    proxy_hop: true,
    egress_modes: &["cloud", "proxy"],
    injection_kinds: &[
        "bearer",
        "basic",
        "header",
        "query",
        "aws_sigv4",
        "oauth_access_token",
        "sql_password",
        "proxy_basic",
        "socks5_userpass",
        "path",
        "json_body",
        "form_body",
        "sql_login",
        "totp",
    ],
    browser_header_rules: false,
    user_agent: true,
    client_certificates: false,
    vendor_adapters: &["op", "bw"],
    pools: true,
    watches: false,
    batches: true,
    response_max_bytes: 64 * MIB,
    response_max_time: None,
    tls_roots: TlsRoots::Bundled,
};

/// The desktop helper.
pub const HELPER: CapabilitySet = CapabilitySet {
    name: "helper",
    private_targets: PrivateTargets::WithLocalMark,
    egress_modes: &["cloud", "helper", "proxy"],
    batches: false,
    ..SIDECAR
};

/// The helper on a system where a program it starts can be ended with all that it started, or not.
const fn helper_where(process_trees_end: bool) -> CapabilitySet {
    CapabilitySet {
        vendor_adapters: if process_trees_end {
            HELPER.vendor_adapters
        } else {
            &[]
        },
        ..HELPER
    }
}

/// The helper as it is built for this system. [`HELPER`] is what the setup page reads; on Windows
/// a vendor's CLI is not started yet, so `op://` and `bw://` are refused by name.
pub const HELPER_HERE: CapabilitySet = helper_where(cfg!(unix));

/// The Chrome extension: the WebAssembly core over the browser's `fetch`.
pub const EXTENSION: CapabilitySet = CapabilitySet {
    name: "extension",
    kinds: &["http"],
    event_stream_max: Some(Duration::ZERO),
    address_pinning: false,
    redirect_recheck: false,
    private_targets: PrivateTargets::No,
    proxy_hop: false,
    egress_modes: &["cloud", "helper"],
    // No `query`: the page's own timing records keep the address of every request. No
    // `oauth_access_token`: the token set is refreshed and split by the native custody only.
    injection_kinds: &["bearer", "basic", "header", "aws_sigv4"],
    browser_header_rules: true,
    user_agent: false,
    client_certificates: false,
    vendor_adapters: &[],
    pools: false,
    watches: false,
    batches: false,
    response_max_bytes: 8 * MIB,
    response_max_time: Some(Duration::from_secs(120)),
    tls_roots: TlsRoots::Browser,
};

/// The three sets, in the order `capabilities.v1.json` lists them.
pub const SETS: [&CapabilitySet; 3] = [&SIDECAR, &HELPER, &EXTENSION];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::need::Need;

    #[test]
    fn a_helper_that_cannot_end_a_process_tree_starts_no_vendor_cli_and_lacks_nothing_else() {
        let there = helper_where(false);
        for scheme in ["op", "bw"] {
            assert!(
                helper_where(true)
                    .admits(&Need::VendorAdapter(scheme))
                    .is_ok()
            );
            let refused = there.admits(&Need::VendorAdapter(scheme));
            assert_eq!(refused, Err(Capability::VendorAdapters));
        }
        let vendor_adapters = HELPER.vendor_adapters;
        let otherwise = CapabilitySet {
            vendor_adapters,
            ..there
        };
        assert_eq!(otherwise, HELPER);
    }
}
