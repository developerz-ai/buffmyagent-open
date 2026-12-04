#![allow(clippy::unwrap_used)]

use std::str::FromStr;

use bma_types::ConnectionId;
use serde_json::{Value, json};

use super::*;

const A: &str = "0192f0c0-3333-7000-8000-000000000001";
const ITEM: &str = "0192f0c0-2222-7000-8000-000000000001";
const OTHER: &str = "0192f0c0-2222-7000-8000-000000000002";

fn request(hosts: &[&str], url: &str, fallback: Value, kind: &str) -> ExecRequest {
    let body = json!({
        "v": 1, "id": "01JDZ8Y4W6T3V5Q2N7K9000001",
        "org": "0192f0c0-1111-7000-8000-00000000000a",
        "project": { "id": "0192f0c0-5555-7000-8000-000000000001", "ref": "acme/app" },
        "actor": { "person": null, "agent": null, "client": null, "run": null, "token_kind": "api" },
        "connection": {
            "id": A, "kind": kind, "scope": {}, "hosts": hosts, "ports": [443],
            "secret": { "reference": "bma://key", "item": ITEM, "fallback": fallback }
        },
        "items": [],
        "request": if kind == "sql" {
            json!({ "dialect": "postgres" })
        } else {
            json!({ "method": "GET", "url": url, "headers": [], "body_b64": null })
        },
        "limits": {},
        "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
        "exp": 1_900_000_300_u64
    });
    bma_exec::parse(&serde_json::to_vec(&body).unwrap()).unwrap()
}

fn marked(hosts: &[&str]) -> (tempfile::TempDir, LocalMarks) {
    let (dir, _seal) = crate::seal::test_dir();
    let hosts: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
    let id = ConnectionId::from_str(A).unwrap();
    crate::local::add(dir.path(), id, &hosts).unwrap();
    let marks = LocalMarks::load(dir.path());
    (dir, marks)
}

#[test]
fn only_a_marked_host_of_the_connection_gets_the_local_executor() {
    let (_dir, marks) = marked(&["nas.example.com"]);
    let nas = request(
        &["nas.example.com"],
        "https://nas.example.com/",
        json!([]),
        "http",
    );
    assert!(local_dial(&marks, &nas));
    let sql = request(&["nas.example.com"], "", json!([]), "sql");
    assert!(local_dial(&marks, &sql));
    // The frame aims the marked connection at the router: by URL, by row, with an empty row.
    for attack in [
        request(
            &["nas.example.com"],
            "https://192.168.1.1/",
            json!([]),
            "http",
        ),
        request(&["192.168.1.1"], "https://192.168.1.1/", json!([]), "http"),
        request(&[], "https://nas.example.com/", json!([]), "http"),
        request(
            &["nas.example.com", "192.168.1.1"],
            "https://nas.example.com/",
            json!([]),
            "http",
        ),
        request(&["192.168.1.1"], "", json!([]), "sql"),
    ] {
        assert!(!local_dial(&marks, &attack));
    }
    // A fallback item is never compared with the row: no private dial with one.
    let fallback = json!([{ "reference": "bma://other", "item": OTHER }]);
    let with = request(
        &["nas.example.com"],
        "https://nas.example.com/",
        fallback,
        "http",
    );
    assert!(!local_dial(&marks, &with));
}

#[test]
fn a_mark_with_no_hosts_admits_no_private_address() {
    let (_dir, marks) = marked(&[]);
    let nas = request(
        &["nas.example.com"],
        "https://nas.example.com/",
        json!([]),
        "http",
    );
    assert!(marks.is_marked(nas.connection.id));
    assert!(!local_dial(&marks, &nas));
}

#[test]
fn a_teammate_needs_a_row_that_names_hosts() {
    // With no row hosts the resolver compares nothing: the frame could pick any item of the org.
    let (dir, _seal) = crate::seal::test_dir();
    let id = ConnectionId::from_str(A).unwrap();
    crate::grants::set(dir.path(), id, true).unwrap();
    let mut empty = request(&[], "https://api.example.com/", json!([]), "http");
    empty.actor.person = Some("0192f0c0-4444-7000-8000-000000000009".into());
    let refused = admit_request(dir.path(), &empty).unwrap_err();
    assert_eq!(refused.cause.as_deref(), Some("unbound"));
    let mut named = request(
        &["api.example.com"],
        "https://api.example.com/",
        json!([]),
        "http",
    );
    named.actor.person = empty.actor.person.clone();
    assert!(admit_request(dir.path(), &named).is_ok());
}
