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

/// An admission whose ledger fails until `works` is set.
struct Flaky {
    works: std::sync::atomic::AtomicBool,
}

impl bma_exec::Admission for Flaky {
    fn admitted(&self, _id: &str, _exp: u64) -> Result<(), bma_broker::Refusal> {
        if self.works.load(std::sync::atomic::Ordering::SeqCst) {
            Ok(())
        } else {
            Err(Code::HelperBusy.into())
        }
    }
}

#[tokio::test]
async fn a_busy_admission_leaves_the_id_free_for_the_retry() {
    let flaky = Arc::new(Flaky {
        works: std::sync::atomic::AtomicBool::new(false),
    });
    let plain = executor(
        broker(Profile::Helper {
            local_marked: false,
        }),
        "h",
    )
    .with_admission(flaky.clone());
    let local = plain.with_profile(Profile::Helper { local_marked: true });
    let request = bytes(&http_request(
        "https://api.example.com/v1",
        &["api.example.com"],
    ));
    assert_eq!(plain.run_json(&request).await.code, Some(Code::HelperBusy));
    flaky.works.store(true, std::sync::atomic::Ordering::SeqCst);
    // The sibling shares the admission and the record: the retry runs there.
    let retried = local.run_json(&request).await;
    assert_ne!(retried.code, Some(Code::HelperBusy));
    assert_ne!(retried.code, Some(Code::BrokerRequestReplayed));
    assert_eq!(
        plain.run_json(&request).await.code,
        Some(Code::BrokerRequestReplayed)
    );
}
