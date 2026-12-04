//! A pool's `changed` counts from when it is taken, not from its first poll: a lease released
//! between a drain's count and its await wakes the drain at once instead of holding it to the
//! hard stop.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::convert::Infallible;
use std::str::FromStr;
use std::time::Duration;

use bma_broker::pool::{Bounds, HttpKey, HttpScope, Pool, Pooled, Site};
use bma_types::{ConnectionId, OrgId};
use tokio::time::Instant;

struct Conn;

impl Pooled for Conn {}

#[tokio::test]
async fn a_release_before_the_wait_is_polled_still_wakes_it() {
    let pool: Pool<HttpKey, Conn> = Pool::new(Bounds::http(Site::Sidecar));
    let key = HttpKey {
        scope: HttpScope {
            org: OrgId::from_str("0192f0c0-1111-7000-8000-000000000001").unwrap(),
            connection: ConnectionId::from_str("0192f0c0-2222-7000-8000-000000000002").unwrap(),
            secret: None,
            proxy: None,
        },
        host: "api.example.com".into(),
        port: 443,
        pin: vec!["192.0.2.10".parse().unwrap()],
    };
    let checkout = pool
        .acquire(key, || async { Ok::<_, Infallible>(Conn) })
        .await
        .unwrap();
    let changed = pool.changed(Instant::now() + Duration::from_secs(600));
    checkout.lease.release(checkout.conn);
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(30), changed)
        .await
        .expect("the release before the first poll woke the wait");
    assert!(started.elapsed() < Duration::from_secs(30));
}
