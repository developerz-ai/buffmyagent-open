//! One enrolment's tunnel: dialled with its own `bmh_` token, its requests answered by
//! [`crate::dispatch`], `hello` sent after every connect and `status` every 60 s.

use std::sync::{Arc, Weak};

use bma_capability::Cancel;
use bma_tunnel::{Config, Handlers, Refusal as TunnelRefusal, State, Tunnel};
use bma_types::Code;
use futures_util::future::BoxFuture;
use serde_json::Value;

use crate::dispatch;
use crate::enrolment::EnrolmentCtx;
use crate::hello::{self, STATUS_EVERY};
use crate::net::Net;
use crate::tokens::TunnelTokens;

struct Side(Weak<EnrolmentCtx>);

impl Handlers for Side {
    fn on_request(
        &self,
        frame: Value,
        mut cancel: bma_tunnel::Cancel,
    ) -> BoxFuture<'static, Value> {
        let ctx = self.0.upgrade();
        Box::pin(async move {
            let Some(ctx) = ctx else {
                return dispatch::refused("unknown", &Code::HelperOffline.into());
            };
            let (source, ours) = Cancel::pair();
            let mut work = std::pin::pin!(dispatch::handle(&ctx, frame, ours));
            let mut fired = false;
            loop {
                tokio::select! {
                    answer = &mut work => break answer,
                    () = cancel.cancelled(), if !fired => { fired = true; source.cancel(); }
                }
            }
        })
    }

    fn on_frame(&self, frame: Value) {
        if let Some(ctx) = self.0.upgrade() {
            tokio::spawn(async move { hello::on_frame(&ctx, frame).await });
        }
    }

    fn refusal(&self, request: &Value, why: TunnelRefusal) -> Value {
        let t = request
            .get("t")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let code = match why {
            TunnelRefusal::Busy => Code::HelperBusy,
            TunnelRefusal::TooLarge => Code::HelperFrameTooLarge,
            TunnelRefusal::Failed => Code::HelperUnsupported,
        };
        dispatch::refused(t, &code.into())
    }
}

/// Starts `ctx`'s tunnel on the current runtime.
///
/// # Errors
///
/// The origin is not an https origin, or the TLS config cannot be built.
pub fn connect(ctx: &Arc<EnrolmentCtx>, net: &Net) -> Result<(), Code> {
    let config = Config::new(net.link(&ctx.origin)?, net.tunnel_tls()?);
    let handle = Tunnel::connect(
        config,
        Arc::new(TunnelTokens(Arc::clone(ctx.tokens()))),
        Arc::new(Side(Arc::downgrade(ctx))),
    );
    let mut states = handle.watch();
    if ctx.tunnel.set(handle).is_err() {
        return Err(Code::HelperBusy);
    }
    let weak = Arc::downgrade(ctx);
    tokio::spawn(async move {
        let mut status = tokio::time::interval(STATUS_EVERY);
        status.tick().await;
        states.mark_changed();
        loop {
            tokio::select! {
                changed = states.changed() => {
                    if changed.is_err() { break; }
                    let state = *states.borrow_and_update();
                    let Some(ctx) = weak.upgrade() else { break };
                    match state {
                        State::Online { .. } => {
                            ctx.link.online();
                            hello::send_hello(&ctx);
                        }
                        State::Stopped => break,
                        _ => {}
                    }
                }
                _ = status.tick() => {
                    let Some(ctx) = weak.upgrade() else { break };
                    ctx.trust().purge(bma_resolve::Clock::now(&crate::exec::SystemClock));
                    ctx.transfers.sweep();
                    hello::send_status(&ctx);
                }
            }
        }
    });
    Ok(())
}

/// One word for the tunnel's state, for `status` and `doctor`.
#[must_use]
pub fn state_word(ctx: &EnrolmentCtx) -> &'static str {
    match ctx.tunnel().map(bma_tunnel::TunnelHandle::state) {
        None => "none",
        Some(State::Connecting) => "connecting",
        Some(State::Online { .. }) => "online",
        Some(State::Backoff { .. }) => "backoff",
        Some(State::AuthFailed { .. }) => "auth_failed",
        Some(State::Stopped) => "stopped",
    }
}
