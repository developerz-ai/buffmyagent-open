//! `Executor::with_profile`: two executors of one enrolment, one replay record. A request id run
//! on one is a replay on the other, and the sibling keeps every part but the profile.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod exec_support;

use std::sync::Arc;

use bma_broker::{Broker, Direct, Lookup, Profile, Resolve, Trust};
use bma_types::Code;
use exec_support::{bytes, executor, http_request};

/// Answers every name with nothing: the call is refused at the dial, after the id was recorded.
struct NoNames;

impl Resolve for NoNames {
    fn lookup<'a>(&'a self, _name: &'a str) -> Lookup<'a> {
        Box::pin(async { Err(Code::HostDns) })
    }
}

fn broker(profile: Profile) -> Broker {
    Broker {
        resolver: Arc::new(NoNames),
        connect: Arc::new(Direct),
        trust: Trust::bundled().unwrap(),
        profile,
    }
}

#[tokio::test]
async fn an_id_run_on_one_profile_is_a_replay_on_the_other() {
    let plain = executor(
        broker(Profile::Helper {
            local_marked: false,
        }),
        "h",
    );
    let local = plain.with_profile(Profile::Helper { local_marked: true });
    assert_eq!(
        local.parts().broker.profile,
        Profile::Helper { local_marked: true }
    );
    assert_eq!(local.parts().replica, "h");

    let request = bytes(&http_request(
        "https://api.example.com/v1",
        &["api.example.com"],
    ));
    let first = plain.run_json(&request).await;
    assert_ne!(first.code, Some(Code::BrokerRequestReplayed));
    let again = local.run_json(&request).await;
    assert_eq!(again.code, Some(Code::BrokerRequestReplayed));

    // And the other way round, with a fresh id.
    let request = bytes(&http_request(
        "https://api.example.com/v1",
        &["api.example.com"],
    ));
    let _ = local.run_json(&request).await;
    assert_eq!(
        plain.run_json(&request).await.code,
        Some(Code::BrokerRequestReplayed)
    );
}
