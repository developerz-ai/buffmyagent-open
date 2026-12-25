//! `POST /v1/cancel` for one membership of a person, over the wire: the calls in flight on the
//! membership that ended stop and are counted, those on another go on, and a membership beside a
//! grant or an agent is refused with nothing stopped.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::str::FromStr;

use bma_exec::work::{Entered, WorkFacts};
use bma_sidecar::AppState;
use bma_types::{ConnectionId, OrgId};
use common::*;
use http::StatusCode;
use serde_json::json;

const PERSON: &str = "0192f0c0-4444-7000-8000-000000000004";
const ENDED: &str = "0192f0c0-7777-7000-8000-000000000001";
const NEW: &str = "0192f0c0-7777-7000-8000-000000000002";

/// A call of [`PERSON`] in flight, on `membership`.
fn in_flight(state: &AppState, membership: Option<&str>) -> Entered {
    state.exec.pools().works.enter(WorkFacts {
        org: OrgId::from_str(ORG).unwrap(),
        connection: ConnectionId::from_str(ITEM).unwrap(),
        items: Vec::new(),
        actor: format!("user:{PERSON}"),
        person: Some(PERSON.into()),
        membership: membership.map(Into::into),
        grant: None,
        project: PROJECT.into(),
        run: None,
    })
}

#[tokio::test]
async fn a_cancel_for_a_membership_leaves_the_calls_of_another() {
    let (state, router, _) = lone();
    let ended = in_flight(&state, Some(ENDED));
    let unnamed = in_flight(&state, None);
    let new = in_flight(&state, Some(NEW));
    let person = format!("user:{PERSON}");
    let send = |body: serde_json::Value| {
        let request = post("/v1/cancel", Some(TOKEN), body.to_string());
        let router = router.clone();
        async move { call(&router, request).await }
    };
    for wrong in [
        json!({ "org": ORG, "grant": ITEM, "membership": ENDED }),
        json!({ "org": ORG, "actor": format!("agent:{PERSON}"), "membership": ENDED }),
        json!({ "org": ORG, "actor": person, "membership": "m" }),
    ] {
        let (status, body) = send(wrong.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{wrong}");
        assert_eq!(as_json(&body)["cause"], "cancel", "{wrong}");
    }
    assert!(ended.stop.fired().is_none() && unnamed.stop.fired().is_none());
    let (status, body) = send(json!({ "org": ORG, "actor": person, "membership": ENDED })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(as_json(&body), json!({ "cancelled": 2 }));
    assert!(ended.stop.fired().is_some() && unnamed.stop.fired().is_some());
    assert!(new.stop.fired().is_none());
    // An app that names no membership: all of the person's calls, as ever.
    let (_, body) = send(json!({ "org": ORG, "actor": person })).await;
    assert_eq!(as_json(&body), json!({ "cancelled": 3 }));
    assert!(new.stop.fired().is_some());
}
