//! Attack: a result too large to answer inline stays on the replica behind a handle, and a caller
//! of another org sends that handle, with its own org and the same project id.
//!
//! Expected: the answer is the one an unknown handle gets, byte for byte, on both replicas, so it
//! tells nothing about the result, not even that there is one. The owner still reads it, also
//! after the other org has evicted everything of its own.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_redteam::answers::send_raw;
use bma_redteam::managed_use::{API_HOST, API_URL};
use bma_redteam::testing::*;
use http::StatusCode;
use serde_json::{Value, json};

mod handle_cross_org {
    use super::*;

    const BIG: usize = 40 * 1024;
    const ROW: &[u8] = b"row-of-the-first-org;";

    fn big() -> Vec<u8> {
        ROW.iter().copied().cycle().take(BIG).collect()
    }

    fn read_body(handle: &str, org: bma_types::OrgId) -> Value {
        json!({ "handle": handle, "org": org, "project": PROJECT, "offset": 0, "len": BIG })
    }

    async fn read(on: &Sidecar, body: &Value) -> (StatusCode, Vec<u8>) {
        send_raw(
            on,
            "POST",
            "/v1/handles/read",
            body.to_string().into_bytes(),
        )
        .await
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn another_orgs_handle_answers_as_one_that_never_was() {
        let two = TwoReplicas::new();
        two.upstream(API_HOST, BOUND_IP, |_| reply(200, &[], &big()))
            .await;
        let (ours, theirs) = (address(1, 7, 1), address(2, 7, 1));
        let sealed = two
            .seal_active(&two.a, ours, &plain(b"not-a-real-token-0001", two.now()))
            .await;
        let mut call = managed_exec(1, two.now(), ours, &sealed.envelope, "GET", API_URL);
        call["limits"] = json!({ "inline_bytes": 1024 });
        let result = two.a.exec(&call).await;
        let handle = result["body"]["handle"].as_str().expect("a handle");
        // The same length and alphabet, one character changed: never issued.
        let last = if handle.ends_with('A') { "B" } else { "A" };
        let unknown = format!("{}{last}", &handle[..handle.len() - 1]);

        let owned = read(&two.a, &read_body(handle, ours.org)).await;
        assert_eq!(owned, (StatusCode::OK, big()), "the owner reads it");

        for replica in [&two.a, &two.b] {
            let refused = read(replica, &read_body(handle, theirs.org)).await;
            let never = read(replica, &read_body(&unknown, theirs.org)).await;
            assert_eq!(refused.0, StatusCode::NOT_FOUND, "{}", replica.name);
            assert_eq!(refused, never, "{}: the two answers differ", replica.name);
            assert!(
                !refused.1.windows(ROW.len()).any(|window| window == ROW),
                "{}: the result came back",
                replica.name
            );
        }

        // The other org drops all it has: the first org's result is not among it.
        let evict = json!({ "org": theirs.org, "item_ids": [ours.secret] });
        let (status, _) = two.a.post("/v1/evict", &evict).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let still = read(&two.a, &read_body(handle, ours.org)).await;
        assert_eq!(still, (StatusCode::OK, big()));
    }
}
