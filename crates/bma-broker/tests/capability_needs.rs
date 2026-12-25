//! `CapabilitySet::check` and `target_needs`: what each place refuses, and the row it names.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use bma_broker::capability::{EXTENSION, HELPER, SIDECAR};
use bma_broker::{BoundUrl, Capability, Limits, Need, Profile, browser_forbidden, target_needs};
use bma_types::Code;

fn refused_row(needs: &[Need<'_>]) -> Option<String> {
    EXTENSION.check(needs).err().map(|refusal| {
        assert_eq!(refusal.code, Code::HelperUnsupported);
        refusal
            .meta
            .iter()
            .find(|(name, _)| *name == "capability")
            .map(|(_, value)| value.clone())
            .unwrap()
    })
}

#[test]
fn the_extension_refuses_each_missing_capability_by_name() {
    let cases = [
        (Need::Kind("sql"), Capability::Kinds),
        (Need::Kind("mcp_http"), Capability::Kinds),
        (
            Need::EventStream(Duration::from_secs(1)),
            Capability::EventStreams,
        ),
        (Need::IpLiteral, Capability::AddressPinning),
        (Need::PrivateTarget, Capability::PrivateTargets),
        (Need::ProxyHop, Capability::ProxyHop),
        (Need::Injection("sql_password"), Capability::InjectionKinds),
        (Need::Injection("query"), Capability::InjectionKinds),
        (
            Need::Injection("oauth_access_token"),
            Capability::InjectionKinds,
        ),
        (Need::Header("user-agent"), Capability::UserAgent),
        (Need::Header("origin"), Capability::BrowserHeaderRules),
        (Need::VendorAdapter("op"), Capability::VendorAdapters),
        (Need::Pool, Capability::Pools),
        (Need::Batch, Capability::Batches),
    ];
    for (need, row) in cases {
        assert_eq!(
            refused_row(&[need]).as_deref(),
            Some(row.name()),
            "{need:?}"
        );
        assert!(
            SIDECAR.check(&[need]).is_ok() || need == Need::PrivateTarget,
            "{need:?}"
        );
    }
}

#[test]
fn the_extension_admits_what_its_row_lists() {
    for need in [
        Need::Kind("http"),
        Need::Egress("helper"),
        Need::Injection("bearer"),
        Need::Injection("aws_sigv4"),
        Need::Header("x-api-version"),
    ] {
        assert_eq!(refused_row(&[need]), None, "{need:?}");
    }
}

#[test]
fn private_targets_follow_the_helpers_local_mark_and_never_the_sidecar() {
    assert!(SIDECAR.check(&[Need::PrivateTarget]).is_err());
    assert!(HELPER.check(&[Need::PrivateTarget]).is_ok());
}

#[test]
fn no_place_claims_what_nothing_runs() {
    for set in [&SIDECAR, &HELPER, &EXTENSION] {
        for (need, row) in [
            (Need::Kind("imap"), "kinds"),
            (Need::Kind("cf_publish"), "kinds"),
            (Need::Egress("relay"), "egress_modes"),
            (Need::Watch, "watches"),
            (Need::ClientCertificate, "client_certificates"),
        ] {
            let refusal = set.check(&[need]).unwrap_err();
            assert_eq!(refusal.code, Code::HelperUnsupported);
            assert_eq!(refusal.meta, vec![("capability", row.to_owned())]);
        }
    }
    assert!(SIDECAR.check(&[Need::Egress("helper")]).is_err());
    assert!(SIDECAR.check(&[Need::Batch]).is_ok());
    assert!(HELPER.check(&[Need::Batch]).is_err());
}

#[test]
fn a_target_needs_pinning_when_it_is_a_literal_and_more_when_it_is_private() {
    let needs = |url: &str| target_needs(&BoundUrl::parse(url).unwrap());
    assert!(needs("https://api.example.com/").is_empty());
    // A documentation range is not public either: a literal is always refused for want of
    // pinning, and a non-public one names the private row first.
    assert!(needs("https://203.0.113.10/").contains(&Need::IpLiteral));
    assert_eq!(
        needs("https://127.0.0.1/"),
        vec![Need::PrivateTarget, Need::IpLiteral]
    );
    assert_eq!(
        needs("https://[::1]/"),
        vec![Need::PrivateTarget, Need::IpLiteral]
    );
    assert_eq!(needs("https://printer.local/"), vec![Need::PrivateTarget]);
    assert_eq!(needs("https://metadata/"), vec![Need::PrivateTarget]);
}

#[test]
fn browser_forbidden_headers_are_the_fetch_standards() {
    for name in [
        "cookie",
        "host",
        "origin",
        "referer",
        "sec-fetch-mode",
        "proxy-x",
        "x-http-method-override",
    ] {
        assert!(browser_forbidden(name), "{name}");
    }
    for name in ["authorization", "x-api-key", "content-type", "accept"] {
        assert!(!browser_forbidden(name), "{name}");
    }
}

#[test]
fn the_extension_caps_responses_at_8_mib_and_120_seconds() {
    let wide = Limits {
        max_response_bytes: 64 << 20,
        deadline: Duration::from_secs(600),
        ..Limits::default()
    };
    let capped = EXTENSION.clamp(wide);
    assert_eq!(capped.max_response_bytes, 8 << 20);
    assert_eq!(capped.deadline, Duration::from_secs(120));
    assert_eq!(SIDECAR.clamp(wide), wide);
    let narrow = Limits::default();
    assert_eq!(EXTENSION.clamp(narrow).deadline, narrow.deadline);
    assert_eq!(Profile::Extension.capabilities().name, "extension");
    assert_eq!(
        Profile::Helper {
            local_marked: false
        }
        .capabilities()
        .name,
        "helper"
    );
    assert_eq!(
        Profile::Cloud { deny: vec![] }.capabilities().name,
        "sidecar"
    );
}

// Asked through the profile, as every call asks: each system's own run proves its half.
#[test]
fn the_helper_starts_a_vendor_cli_only_where_it_can_end_all_that_it_started() {
    let helper = Profile::Helper {
        local_marked: false,
    };
    for scheme in ["op", "bw"] {
        let answer = helper.capabilities().check(&[Need::VendorAdapter(scheme)]);
        assert_eq!(answer.is_ok(), cfg!(unix), "{scheme}");
        if let Err(refusal) = answer {
            assert_eq!(refusal.code, Code::HelperUnsupported);
        }
    }
}

#[test]
fn the_extension_profile_dials_public_addresses_only() {
    let extension = Profile::Extension;
    assert!(!extension.admits("127.0.0.1".parse().unwrap(), true));
    assert!(!extension.admits("10.0.0.1".parse().unwrap(), true));
    assert!(!extension.admits("169.254.169.254".parse().unwrap(), true));
}
