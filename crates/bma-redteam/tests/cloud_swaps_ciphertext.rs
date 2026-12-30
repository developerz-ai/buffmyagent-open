//! Attack: a connection may use secret B, and the app attaches the ciphertext of secret A of the same
//! org under B's id: to use A where only B was granted, on A's own host, or to have A's value sent to
//! B's. It relabels the envelope's clear header, and it lays A's envelope beside B's in one call. For
//! a private item it mixes the parts: A's ciphertext with B's wrap, signature and signer, each way.
//!
//! Expected: nothing opens (`X_SECRET_DECRYPT_FAILED`; `X_SECRET_REVOKED` for a header that says B
//! and names A's key; `X_SECRET_VERSION_CONFLICT` when one id comes twice), on both replicas and on
//! the helper's keyring, and neither host hears a request. A and B, each under its own id, both work.
//!
//! Another org's ciphertext is `managed_cross_org`, an old version `managed_version_swap`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../bma-exec/tests/exec_support/mod.rs"]
mod exec_support;

use std::sync::Arc;

use bma_redteam::answers::post_clean;
use bma_redteam::canary::{assert_absent, canary};
use bma_redteam::envelope_edit::with_aad;
use bma_redteam::managed_use::{API_HOST, carried};
use bma_redteam::testing::support::broker;
use bma_redteam::testing::*;
use bma_vault::Injection;
use bma_vault::managed::ManagedAddress;
use serde_json::{Value, json};

mod cloud_swaps_ciphertext {
    use super::*;

    const B_HOST: &str = "mail.example.com";

    fn ok(_: &Recorded) -> Vec<Vec<u8>> {
        reply(200, &[], b"ok")
    }

    fn at(secret: u128) -> ManagedAddress {
        address(1, secret, 1)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_managed_envelope_opens_under_no_other_id_of_its_org() {
        let two = TwoReplicas::new();
        let hosts = [
            two.upstream(API_HOST, BOUND_IP, ok).await,
            two.upstream(B_HOST, OTHER_IP, ok).await,
        ];
        let (a, b) = (at(7), at(8));
        let entered = plain(&canary(1), two.now());
        let a_sealed = two.seal_active(&two.a, a, &entered).await.envelope;
        let mut entered = plain(&canary(2), two.now());
        entered.binding.hosts = vec![B_HOST.into()];
        let b_sealed = two.seal_active(&two.b, b, &entered).await.envelope;
        // Both are in use on both replicas: a warm key is no way in either.
        let mut n = 0;
        let mut send = async |on: &Sidecar, label: ManagedAddress, items: Value, host: &str| {
            n += 1;
            let url = format!("https://{host}/v1");
            let mut call = managed_exec(n, two.now(), label, &[], "GET", &url);
            call["items"] = items;
            let answer = post_clean(on, "/v1/exec", &call, &canary(1)).await;
            assert_absent(answer.to_string().as_bytes(), &canary(2));
            answer
        };
        for replica in [&two.a, &two.b] {
            for (label, envelope, host) in [(a, &a_sealed, API_HOST), (b, &b_sealed, B_HOST)] {
                let items = json!([managed_item(label, envelope)]);
                let answer = send(replica, label, items, host).await;
                assert_eq!(answer["status"], "ok", "{answer}");
            }
        }
        // Each to its own host, with its own value.
        let values = [canary(1), canary(2)];
        assert_eq!(carried(&hosts[0], &values[0]), 2);
        assert_eq!(carried(&hosts[1], &values[1]), 2);
        let heard = |hosts: &[Server; 2]| hosts.each_ref().map(Server::connections);
        assert_eq!(heard(&hosts), [2, 2]);
        for replica in [&two.a, &two.b] {
            for (label, theirs, own) in [(b, &a_sealed, &b_sealed), (a, &b_sealed, &a_sealed)] {
                let renamed = with_aad(theirs, |aad| aad["secret"] = json!(label.secret));
                assert_ne!(&renamed, theirs, "the header does not name the secret");
                let cases = [
                    (vec![theirs], "X_SECRET_DECRYPT_FAILED"),
                    (vec![&renamed], "X_SECRET_REVOKED"),
                    (vec![theirs, own], "X_SECRET_VERSION_CONFLICT"),
                    (vec![own, theirs], "X_SECRET_VERSION_CONFLICT"),
                ];
                for (n, (envelopes, code)) in cases.into_iter().enumerate() {
                    for host in [API_HOST, B_HOST] {
                        let items = envelopes
                            .iter()
                            .map(|envelope| managed_item(label, envelope));
                        let items = Value::Array(items.collect());
                        let answer = send(replica, label, items, host).await;
                        let what = format!("{}, case {n}, {host}: {answer}", replica.name);
                        assert_eq!(heard(&hosts), [2, 2], "a host was called: {what}");
                        assert_eq!(answer["code"], code, "{what}");
                    }
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_part_of_a_private_item_opens_under_another_id() {
        let pki = Pki::new();
        let net = Arc::new(Net::default());
        let api = Server::start(pki.server(&[API_HOST], &[b"http/1.1"]), Arc::new(ok)).await;
        net.answer(API_HOST, &[&[BOUND_IP]])
            .route(BOUND_IP, api.addr);
        let exec = exec_support::executor(broker(&net, &pki), "helper");
        let sealed = |n: u8| {
            let item = exec_support::item_id(n);
            exec_support::sealed_value(item, &canary(n.into()), &[API_HOST], Injection::Bearer)
        };
        let run = async |item: Value| {
            let url = format!("https://{API_HOST}/v1");
            let call = exec_support::http_request(&url, &[API_HOST]);
            // The connection was granted item 2, whatever the item attached says.
            let call = exec_support::with_secret(call, exec_support::item_id(2), vec![item]);
            exec.run_json(&exec_support::bytes(&call)).await
        };
        let (a, b) = (sealed(1), sealed(2));
        const PARTS: [&str; 4] = ["ciphertext", "wrap", "signature", "signer"];
        // Every mix of A's parts and B's under B's id but B's own.
        for mix in 1..(1 << PARTS.len()) {
            let mut item = b.clone();
            let mut taken = Vec::new();
            for (n, part) in PARTS
                .iter()
                .enumerate()
                .filter(|(n, _)| mix & (1 << n) != 0)
            {
                item[*part] = a[*part].clone();
                taken.push((n, *part));
            }
            // One person wrote both, so the signer alone is no change.
            if item == b {
                continue;
            }
            let result = run(item).await;
            let said = serde_json::to_vec(&result).unwrap();
            assert_absent(&said, &canary(1));
            assert_absent(&said, &canary(2));
            let code = result.code.map(bma_types::Code::as_str);
            assert_eq!(code, Some("X_SECRET_DECRYPT_FAILED"), "A's {taken:?}");
            assert_eq!(api.connections(), 0, "A's {taken:?}");
        }
        let result = run(b).await;
        assert!(result.code.is_none(), "B's own: {result:?}");
        assert_eq!(carried(&api, &canary(2)), 1);
    }
}
