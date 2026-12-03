//! [`HttpPool`]: outbound HTTP connections kept alive by security scope. A key is the org, the
//! connection, the secret version, the proxy (or none), the host TLS verified, the port and the
//! pinned addresses. A pin is the screened answer for a host, kept [`PIN_FOR`]; after that the
//! next call resolves and screens again, and connections of an old pin close when idle.
//!
//! The pool holds connections only: [`Broker::fetch_pooled`](crate::Broker::fetch_pooled) writes
//! the credential into each request and never into a connection.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use bma_types::Code;
use http::Response;
use hyper::body::Incoming;
use tokio::time::Instant;

use super::{Acquire, Bounds, DrainScope, HttpKey, HttpScope, Lease, Pool, Snapshot};
use crate::binding::Binding;
use crate::client::{Sender, Wire, handshake};
use crate::dial::dial;
use crate::error::Refusal;
use crate::fetch::Broker;
use crate::resolve::{Screened, screen};
use crate::url::{BoundUrl, Host};

/// How long a screened answer is reused before the host is resolved and screened again.
pub const PIN_FOR: Duration = Duration::from_secs(5 * 60);

/// Pins kept at most; past it expired ones are dropped, then all.
const MAX_PINS: usize = 4096;

#[derive(Clone, PartialEq, Eq, Hash)]
struct PinKey {
    scope: HttpScope,
    host: Host,
    port: u16,
}

#[derive(Clone)]
struct Pin {
    screened: Screened,
    at: Instant,
}

/// A pooled connection held by a response until its body is read.
pub(crate) struct Held {
    pub lease: Lease<HttpKey, Sender>,
    pub sender: Sender,
}

/// Outbound HTTP connections by security scope.
pub struct HttpPool {
    pool: Pool<HttpKey, Sender>,
    pins: Mutex<HashMap<PinKey, Pin>>,
    pin_for: Duration,
}

impl HttpPool {
    /// An empty pool within `bounds`, pins kept [`PIN_FOR`].
    #[must_use]
    pub fn new(bounds: Bounds) -> Self {
        Self::with_pin_for(bounds, PIN_FOR)
    }

    /// An empty pool whose pins last `pin_for`.
    #[must_use]
    pub fn with_pin_for(bounds: Bounds, pin_for: Duration) -> Self {
        Self {
            pool: Pool::new(bounds),
            pins: Mutex::new(HashMap::new()),
            pin_for,
        }
    }

    /// Closes idle connections in `scope` and marks busy ones to close on release. Their pins
    /// go too, so the next call screens again. Answers how many are still in use.
    pub fn drain(&self, scope: &DrainScope) -> usize {
        self.pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|key, _| {
                !scope.matches_parts(
                    key.scope.org,
                    key.scope.connection,
                    key.scope.secret.map(|s| s.item).into_iter(),
                )
            });
        self.pool.drain(scope)
    }

    /// Connections in `scope` still in use.
    #[must_use]
    pub fn in_use(&self, scope: &DrainScope) -> usize {
        self.pool.in_use(scope)
    }

    /// Waits until a connection is released or closed, or `until` passes.
    pub async fn changed(&self, until: Instant) {
        self.pool.changed(until).await;
    }

    /// The pool's numbers.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        self.pool.snapshot()
    }

    /// The screened addresses of `url` for `scope`: the pin while it is fresh, else a new
    /// resolve and screen.
    async fn pin(
        &self,
        scope: &HttpScope,
        url: &BoundUrl,
        binding: &Binding,
        broker: &Broker,
    ) -> Result<Screened, Refusal> {
        let key = PinKey {
            scope: scope.clone(),
            host: url.host().clone(),
            port: url.port(),
        };
        let now = Instant::now();
        let fresh = {
            let pins = self.pins.lock().unwrap_or_else(PoisonError::into_inner);
            pins.get(&key)
                .filter(|pin| now.duration_since(pin.at) < self.pin_for)
                .map(|pin| pin.screened.clone())
        };
        if let Some(screened) = fresh {
            return Ok(screened);
        }
        let screened = screen(url, binding, &broker.profile, broker.resolver.as_ref()).await?;
        let mut pins = self.pins.lock().unwrap_or_else(PoisonError::into_inner);
        if pins.len() >= MAX_PINS {
            pins.retain(|_, pin| now.duration_since(pin.at) < self.pin_for);
            if pins.len() >= MAX_PINS {
                pins.clear();
            }
        }
        let pin = Pin {
            screened: screened.clone(),
            at: now,
        };
        pins.insert(key, pin);
        Ok(screened)
    }

    /// One hop on a pooled connection: the pin, a ready connection of the key (reused or newly
    /// dialed), then `wire`. Answers the response, the connection it holds, and whether the dial
    /// used a private address.
    pub(crate) async fn exchange(
        &self,
        broker: &Broker,
        scope: &HttpScope,
        url: &BoundUrl,
        binding: &Binding,
        wire: Wire<'_>,
    ) -> Result<(Response<Incoming>, Held, bool), Refusal> {
        let screened = self.pin(scope, url, binding, broker).await?;
        let key = HttpKey {
            scope: scope.clone(),
            host: url.host().to_string(),
            port: url.port(),
            pin: screened.addrs.clone(),
        };
        let mut held = None;
        // A reused connection that is not ready is closed and one more is taken.
        for _ in 0..2 {
            let addrs: &[IpAddr] = &screened.addrs;
            let open = || async {
                let dialed = dial(url, addrs, &broker.trust, broker.connect.as_ref()).await?;
                handshake(dialed).await
            };
            let mut checkout = self
                .pool
                .acquire(key.clone(), open)
                .await
                .map_err(full_or_open)?;
            if !checkout.reused || checkout.conn.ready().await {
                held = Some(Held {
                    lease: checkout.lease,
                    sender: checkout.conn,
                });
                break;
            }
        }
        let Some(mut held) = held else {
            return Err(Code::HostUnreachable.into());
        };
        let response = held.sender.send(wire).await?;
        Ok((response, held, screened.private))
    }
}

/// A full pool is `X_HOST_TIMEOUT` with `meta.pool` and the retry time; an open that failed
/// keeps its code.
fn full_or_open(error: Acquire<Code>) -> Refusal {
    match error {
        Acquire::Full { retry_after } => full(retry_after),
        Acquire::Open(code) => code.into(),
    }
}

/// The refusal of a full pool.
#[must_use]
pub(crate) fn full(retry_after: Duration) -> Refusal {
    Refusal::from(Code::HostTimeout)
        .with_meta("pool", "true")
        .with_meta("retry_after_ms", retry_after.as_millis().to_string())
}
