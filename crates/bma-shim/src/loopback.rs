//! The loopback redirect (RFC 8252): a listener on `127.0.0.1` and a port the system picks, open
//! for one callback and at most 5 minutes, then closed. Only `mcp login` opens it; the helper's
//! daemon listens on nothing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Query, State};
use axum::response::Html;
use axum::routing::get;
use bma_types::Code;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

/// How long the listener waits for the browser.
pub const CALLBACK_WINDOW: Duration = Duration::from_secs(5 * 60);

/// How long open connections may take to finish once the listener stops taking new ones.
const CLOSE_WINDOW: Duration = Duration::from_secs(2);

/// The callback path.
pub const CALLBACK_PATH: &str = "/callback";

/// A bound listener, not yet serving.
pub struct Loopback {
    listener: TcpListener,
    port: u16,
}

type Params = HashMap<String, String>;
type Slot = Arc<Mutex<Option<oneshot::Sender<Params>>>>;

impl Loopback {
    /// Binds `127.0.0.1:0`.
    pub async fn bind() -> Result<Self, Code> {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|_| Code::HelperSignInFailed)?;
        let port = listener
            .local_addr()
            .map_err(|_| Code::HelperSignInFailed)?
            .port();
        Ok(Self { listener, port })
    }

    /// `http://127.0.0.1:<port>/callback`.
    #[must_use]
    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}{CALLBACK_PATH}", self.port)
    }

    /// Serves until the first callback or `within`, then closes. Answers the code when the
    /// callback carries `state` and a code; [`Code::HelperSignInFailed`] for anything else.
    pub async fn wait(self, state: &str, within: Duration) -> Result<Zeroizing<String>, Code> {
        let (sender, received) = oneshot::channel::<Params>();
        let slot: Slot = Arc::new(Mutex::new(Some(sender)));
        let (stop, stopped) = oneshot::channel::<()>();
        let router = Router::new()
            .route(CALLBACK_PATH, get(callback))
            .with_state(slot);
        let server = axum::serve(self.listener, router).with_graceful_shutdown(async move {
            let _ = stopped.await;
        });
        let mut server = tokio::spawn(async move { server.await });
        let outcome = tokio::time::timeout(within, received).await;
        let _ = stop.send(());
        // A connection that never finishes its request would hold the graceful stop open.
        if tokio::time::timeout(CLOSE_WINDOW, &mut server)
            .await
            .is_err()
        {
            server.abort();
            let _ = server.await;
        }
        let params = match outcome {
            Ok(Ok(params)) => params,
            Ok(Err(_)) | Err(_) => return Err(Code::HelperSignInFailed),
        };
        let echoed = params.get("state").map_or(&b""[..], |s| s.as_bytes());
        let state_matches: bool = echoed.ct_eq(state.as_bytes()).into();
        if !state_matches || params.contains_key("error") {
            return Err(Code::HelperSignInFailed);
        }
        params
            .get("code")
            .filter(|code| !code.is_empty())
            .map(|code| Zeroizing::new(code.clone()))
            .ok_or(Code::HelperSignInFailed)
    }
}

async fn callback(State(slot): State<Slot>, Query(params): Query<Params>) -> Html<&'static str> {
    let sender = slot.lock().ok().and_then(|mut held| held.take());
    let refused = params.contains_key("error");
    if let Some(sender) = sender {
        let _ = sender.send(params);
    }
    Html(if refused { PAGE_REFUSED } else { PAGE_DONE })
}

const PAGE_DONE: &str = "<!doctype html><meta charset=utf-8><title>BuffMyAgent</title>\
<p>Sign-in received. You can close this tab and go back to the terminal.</p>";

const PAGE_REFUSED: &str = "<!doctype html><meta charset=utf-8><title>BuffMyAgent</title>\
<p>Sign-in was not completed. Go back to the terminal and run <code>buffmyagent mcp login</code> again.</p>";
