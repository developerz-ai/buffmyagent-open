//! `proto/capabilities.v1.json` is the capability table in code (`bma_broker::capability`),
//! written out, and its hash is current. The app reads the JSON at setup (103) and asks it,
//! not the extension, whether a connection can use a mode; the executor checks the same table.
//!
//! `BMA_PROTO_WRITE=1 cargo test -p bma-broker --test capability_table` rewrites both after a
//! deliberate change to the table.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;

use bma_broker::capability::{Capability, CapabilitySet, PrivateTargets, SETS, TlsRoots};
use bma_broker::need::BROWSER_FORBIDDEN;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn proto_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto")
}

fn millis(duration: Option<std::time::Duration>) -> Value {
    duration.map_or(Value::Null, |d| json!(d.as_millis() as u64))
}

fn set(set: &CapabilitySet) -> Value {
    json!({
        "kinds": set.kinds,
        "event_streams": { "max_ms": millis(set.event_stream_max) },
        "address_pinning": set.address_pinning,
        "redirect_recheck": set.redirect_recheck,
        "private_targets": match set.private_targets {
            PrivateTargets::No => "no",
            PrivateTargets::WithLocalMark => "with_local_mark",
        },
        "proxy_hop": set.proxy_hop,
        "egress_modes": set.egress_modes,
        "injection_kinds": set.injection_kinds,
        "browser_header_rules": set.browser_header_rules,
        "user_agent": set.user_agent,
        "client_certificates": set.client_certificates,
        "vendor_adapters": set.vendor_adapters,
        "pools": set.pools,
        "watches": set.watches,
        "batches": set.batches,
        "response_cap": {
            "max_bytes": set.response_max_bytes,
            "max_ms": millis(set.response_max_time),
        },
        "tls_roots": match set.tls_roots {
            TlsRoots::Bundled => "bundled",
            TlsRoots::Browser => "browser",
        },
    })
}

fn render() -> String {
    let sets: serde_json::Map<String, Value> =
        SETS.iter().map(|s| (s.name.to_owned(), set(s))).collect();
    let document = json!({
        "about": "The capability sets of the places a broker runs (plan 104 slice 23). Generated from bma_broker::capability; copied by hash into the app, which asks it whether a connection can use a mode. The executor refuses a call outside its set with X_HELPER_UNSUPPORTED and meta.capability, one of `capabilities`.",
        "v": 1,
        "capabilities": Capability::ALL.map(Capability::name),
        "browser_forbidden_headers": BROWSER_FORBIDDEN,
        "browser_forbidden_prefixes": ["proxy-", "sec-"],
        "sets": sets,
    });
    let mut text = serde_json::to_string_pretty(&document).unwrap();
    text.push('\n');
    text
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn the_json_is_the_code_table_and_its_hash_is_current() {
    let path = proto_dir().join("capabilities.v1.json");
    let hash_path = proto_dir().join("capabilities.v1.sha256");
    let generated = render();
    if std::env::var_os("BMA_PROTO_WRITE").is_some() {
        // Written beside and renamed over: the other test reads the file at the same time, and
        // must never see it half written.
        let replace = |to: &std::path::Path, text: &str| {
            let beside = to.with_extension("writing");
            fs::write(&beside, text).unwrap();
            fs::rename(&beside, to).unwrap();
        };
        replace(&path, &generated);
        let hash = format!("{}\n", sha256_hex(generated.as_bytes()));
        replace(&hash_path, &hash);
    }
    let committed = fs::read_to_string(&path).unwrap();
    assert!(
        committed == generated,
        "proto/capabilities.v1.json is stale: BMA_PROTO_WRITE=1 cargo test -p bma-broker --test capability_table"
    );
    let pinned = fs::read_to_string(&hash_path).unwrap();
    assert_eq!(pinned.trim(), sha256_hex(committed.as_bytes()));
}

#[test]
fn the_json_says_what_the_spec_table_says() {
    // Read back from the committed file, not from the code: a planted change to either side
    // fails one of the two tests.
    let text = fs::read_to_string(proto_dir().join("capabilities.v1.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let ext = &doc["sets"]["extension"];
    assert_eq!(ext["kinds"], json!(["http"]));
    assert_eq!(ext["event_streams"]["max_ms"], json!(0));
    assert_eq!(ext["address_pinning"], json!(false));
    assert_eq!(ext["redirect_recheck"], json!(false));
    assert_eq!(ext["private_targets"], json!("no"));
    assert_eq!(ext["proxy_hop"], json!(false));
    assert_eq!(
        ext["injection_kinds"],
        json!(["bearer", "basic", "header", "aws_sigv4"])
    );
    assert_eq!(ext["egress_modes"], json!(["cloud", "helper"]));
    assert_eq!(ext["tls_roots"], json!("browser"));
    assert_eq!(ext["user_agent"], json!(false));
    assert_eq!(ext["client_certificates"], json!(false));
    assert_eq!(ext["vendor_adapters"], json!([]));
    assert_eq!(ext["pools"], json!(false));
    assert_eq!(ext["batches"], json!(false));
    assert_eq!(
        ext["response_cap"],
        json!({ "max_bytes": 8 << 20, "max_ms": 120_000 })
    );
    let sidecar = &doc["sets"]["sidecar"];
    // 104/28 adds `s3_presign`: signing dials nothing, so no other row applies to it.
    assert_eq!(
        sidecar["kinds"],
        json!(["http", "sql", "mcp_http", "s3_presign"])
    );
    assert_eq!(sidecar["private_targets"], json!("no"));
    assert_eq!(sidecar["response_cap"]["max_bytes"], json!(64 << 20));
    let helper = &doc["sets"]["helper"];
    assert_eq!(helper["kinds"], sidecar["kinds"]);
    assert_eq!(helper["egress_modes"], json!(["cloud", "helper", "proxy"]));
    assert_eq!(sidecar["egress_modes"], json!(["cloud", "proxy"]));
    assert_eq!(sidecar["batches"], json!(true));
    assert_eq!(helper["batches"], json!(false));
    for set in [sidecar, helper, ext] {
        // Nothing runs these yet: a row says what runs, not what is planned.
        assert_eq!(set["watches"], json!(false));
        assert_eq!(set["client_certificates"], json!(false));
        for planned in ["imap", "cf_publish"] {
            assert!(!set["kinds"].as_array().unwrap().contains(&json!(planned)));
        }
    }
    for set in [sidecar, helper] {
        assert_eq!(set["tls_roots"], json!("bundled"));
    }
    assert_eq!(helper["private_targets"], json!("with_local_mark"));
    assert_eq!(helper["vendor_adapters"], json!(["op", "bw"]));
}
