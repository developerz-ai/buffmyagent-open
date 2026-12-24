//! A fake control plane for the shim's tests: `/mcp` with the six tools, the authorization
//! server's metadata, token and revoke endpoints, on TLS at `app.example.com`, resolved to
//! loopback by a scripted resolver. It parses ids the lossy way a real server does, so a test can
//! see the shim put the client's bytes back.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod browser;
pub mod io;
mod pki;

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use bma_broker::{Broker, Connect, Connecting, Lookup, Profile, Resolve};
use bma_shim::App;
use bma_types::Code;
use serde_json::{Value, json};
use tokio::net::TcpStream;

pub use pki::{Answer, Pki, Recorded};

pub const HOST: &str = "app.example.com";

/// What the fake knows and what it saw.
#[derive(Default)]
pub struct State {
    /// Access tokens `/mcp` accepts.
    pub access: HashSet<String>,
    /// Refresh tokens and whether each was spent.
    pub refresh: HashMap<String, bool>,
    /// Codes the token endpoint redeems once.
    pub codes: HashSet<String>,
    /// The scope the token endpoint grants.
    pub granted_scope: String,
    /// Grants handed out so far, to name the next tokens.
    pub minted: usize,
    /// A spent refresh token came back.
    pub replayed: bool,
    /// Metadata says client ID metadata documents are taken (default) or not.
    pub no_documents: bool,
    /// Metadata publishes a registration endpoint.
    pub registration: bool,
    /// A refresh answers this OAuth error instead.
    pub refresh_error: Option<&'static str>,
    /// The token endpoint answers this many milliseconds after it did its work.
    pub token_delay_ms: u64,
    /// What the revocation endpoint answers; 0 is 200.
    pub revoke_status: u16,
    /// `/mcp` answers pretty-printed JSON.
    pub pretty: bool,
    /// Metadata publishes no revocation endpoint.
    pub no_revocation: bool,
    pub requests: Vec<Recorded>,
}

impl State {
    pub fn on(&self, path: &str) -> Vec<Recorded> {
        self.requests
            .iter()
            .filter(|r| r.target.split('?').next() == Some(path))
            .cloned()
            .collect()
    }
}

pub struct FakeApp {
    pub origin: String,
    pub addr: SocketAddr,
    pub state: Arc<Mutex<State>>,
    pki: Arc<Pki>,
}

impl FakeApp {
    pub async fn start() -> Self {
        let pki = Arc::new(Pki::new());
        let state = Arc::new(Mutex::new(State {
            granted_scope: "hub:read hub:write".to_owned(),
            ..State::default()
        }));
        let origin_cell: Arc<Mutex<String>> = Arc::default();
        let (seen, origin_for) = (state.clone(), origin_cell.clone());
        let handler: pki::Handler = Arc::new(move |request: &Recorded| {
            let mut state = seen.lock().unwrap();
            state.requests.push(request.clone());
            let origin = origin_for.lock().unwrap().clone();
            answer(&mut state, &origin, request)
        });
        let addr = pki::serve(pki.server(HOST), handler).await;
        let origin = format!("https://{HOST}:{}", addr.port());
        *origin_cell.lock().unwrap() = origin.clone();
        Self {
            origin,
            addr,
            state,
            pki,
        }
    }

    /// The app as the shim reaches it: `app.example.com` resolves to this server.
    pub fn app(&self) -> App {
        let broker = Broker {
            resolver: Arc::new(Loopback),
            connect: Arc::new(Loopback),
            trust: self.pki.trust(),
            profile: Profile::Helper { local_marked: true },
        };
        App::with_broker(&self.origin, broker, true).unwrap()
    }

    pub fn accept(&self, token: &str) {
        self.state.lock().unwrap().access.insert(token.to_owned());
    }

    pub fn requests(&self, path: &str) -> Vec<Recorded> {
        self.state.lock().unwrap().on(path)
    }
}

struct Loopback;

impl Resolve for Loopback {
    fn lookup<'a>(&'a self, name: &'a str) -> Lookup<'a> {
        let answer = (name == HOST).then(|| vec![IpAddr::from([127, 0, 0, 1])]);
        Box::pin(async move { answer.ok_or(Code::HostDns) })
    }
}

impl Connect for Loopback {
    fn connect(&self, addr: SocketAddr) -> Connecting {
        Box::pin(TcpStream::connect(addr))
    }
}

fn json_answer(status: u16, body: Value) -> Answer {
    let headers = vec![("content-type".to_owned(), "application/json".to_owned())];
    (status, headers, serde_json::to_vec(&body).unwrap())
}

fn metadata(state: &State, origin: &str) -> Value {
    let mut metadata = json!({
        "issuer": origin,
        "authorization_endpoint": format!("{origin}/oauth/consent"),
        "token_endpoint": format!("{origin}/oauth/token"),
        "revocation_endpoint": format!("{origin}/oauth/revoke"),
        "client_id_metadata_document_supported": !state.no_documents,
    });
    if state.no_revocation {
        metadata
            .as_object_mut()
            .unwrap()
            .remove("revocation_endpoint");
    }
    if state.registration {
        metadata["registration_endpoint"] = json!(format!("{origin}/oauth/register"));
    }
    metadata
}

fn answer(state: &mut State, origin: &str, request: &Recorded) -> Answer {
    let path = request.target.split('?').next().unwrap_or_default();
    match (request.method.as_str(), path) {
        ("POST", "/mcp") => mcp(state, request),
        ("GET", "/.well-known/oauth-authorization-server") => {
            json_answer(200, metadata(state, origin))
        }
        ("POST", "/oauth/token") => {
            let (status, mut headers, body) = token(state, request);
            headers.push((pki::DELAY_MS.to_owned(), state.token_delay_ms.to_string()));
            (status, headers, body)
        }
        ("POST", "/oauth/revoke") => (state.revoke_status.max(200), vec![], vec![]),
        ("POST", "/oauth/register") if state.registration => {
            json_answer(201, json!({ "client_id": "registered-client-1" }))
        }
        _ => (404, vec![], vec![]),
    }
}

/// The fake `/mcp`: lossy ids, the six tools, 202 for a notification.
fn mcp(state: &mut State, request: &Recorded) -> Answer {
    if !request.bearer().is_some_and(|t| state.access.contains(t)) {
        return (401, vec![], vec![]);
    }
    let body = request.json();
    let Some(id) = body.get("id").cloned() else {
        return (202, vec![], vec![]);
    };
    let method = body["method"].as_str().unwrap_or_default();
    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "fake", "version": "1" },
        }),
        "tools/list" => json!({ "tools": bma_shim::signed_out::SURFACE.iter()
            .map(|name| json!({ "name": name, "inputSchema": { "type": "object" } }))
            .collect::<Vec<_>>() }),
        "tools/call" => json!({
            "content": [{ "type": "text", "text": format!("called {}", body["params"]["name"]) }],
        }),
        "ping" => json!({}),
        _ => {
            return json_answer(
                200,
                json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": "no" } }),
            );
        }
    };
    let answer = json!({ "jsonrpc": "2.0", "id": id, "result": result });
    if state.pretty {
        let headers = vec![("content-type".to_owned(), "application/json".to_owned())];
        return (200, headers, serde_json::to_vec_pretty(&answer).unwrap());
    }
    json_answer(200, answer)
}

fn form(body: &[u8]) -> HashMap<String, String> {
    let text = String::from_utf8_lossy(body);
    text.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (decode(k), decode(v)))
        .collect()
}

pub fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' && at + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
            at += 3;
        } else {
            out.push(if bytes[at] == b'+' { b' ' } else { bytes[at] });
            at += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// The fake token endpoint: a code once, a refresh token once, rotating.
fn token(state: &mut State, request: &Recorded) -> Answer {
    let form = form(&request.body);
    let grant_type = form.get("grant_type").map(String::as_str);
    let ok = match grant_type {
        Some("authorization_code") => {
            form.get("code")
                .is_some_and(|code| state.codes.remove(code))
                && form.contains_key("code_verifier")
        }
        Some("refresh_token") if state.refresh_error.is_some() => {
            return json_answer(400, json!({ "error": state.refresh_error }));
        }
        Some("refresh_token") => match form
            .get("refresh_token")
            .and_then(|t| state.refresh.get_mut(t))
        {
            Some(spent) if !*spent => {
                *spent = true;
                true
            }
            Some(_) => {
                state.replayed = true;
                false
            }
            None => false,
        },
        _ => false,
    };
    if !ok {
        return json_answer(400, json!({ "error": "invalid_grant" }));
    }
    state.minted += 1;
    let (access, refresh) = (
        format!("access-token-{}", state.minted),
        format!("refresh-token-{}", state.minted),
    );
    state.access.insert(access.clone());
    state.refresh.insert(refresh.clone(), false);
    json_answer(
        200,
        json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": 600,
            "refresh_token": refresh,
            "scope": state.granted_scope,
        }),
    )
}
