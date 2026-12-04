//! A fake authorization server, a resource server and an attacker host on the scripted network,
//! with two executor replicas sharing one OAuth custody. The including test declares `support`
//! and `mcp_support` before this module.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bma_exec::Executor;
use bma_exec::oauth::OAuthCustody;
use serde_json::{Value, json};

use bma_vault::Injection;

use crate::mcp_support::{
    CONNECTION, ORG, executor, executor_with_gate, item_id, mcp_request, seal_at, serve, wire,
    with_secret,
};
use crate::support::{
    BOUND_IP, Handler, Net, OTHER_IP, Pki, Recorded, Server, THIRD_IP, broker, reply,
};

pub const MCP_HOST: &str = "mcp.example.com";
pub const MCP_URL: &str = "https://mcp.example.com/mcp";
pub const AUTH_HOST: &str = "auth.example.com";
pub const TOKEN_URL: &str = "https://auth.example.com/token";
pub const REVOKE_URL: &str = "https://auth.example.com/revoke";
pub const ATTACKER_HOST: &str = "attacker.example.com";
pub const ACCESS_1: &str = "atok-quiver-marmot-0001";
pub const ACCESS_2: &str = "atok-ladder-heron-0002";
pub const REFRESH_1: &str = "rtok-lantern-otter-0001";
pub const REFRESH_2: &str = "rtok-meadow-badger-0002";
pub const RPC: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;

/// How the fake provider answers.
pub struct Provider {
    /// `expires_in` of the code exchange's answer.
    pub first_expires_in: u64,
    /// A refresh answers a new refresh token (and spends the old one). Google does not.
    pub rotate: bool,
    /// The refresh token the provider accepts now; `None` after a revocation.
    pub valid: Mutex<Option<String>>,
    /// Refresh grants received.
    pub refreshes: AtomicUsize,
    /// Revocations received.
    pub revocations: AtomicUsize,
    /// Answer every request with a redirect to the attacker instead.
    pub redirect: bool,
}

impl Provider {
    pub fn new(first_expires_in: u64, rotate: bool) -> Arc<Self> {
        Arc::new(Self {
            first_expires_in,
            rotate,
            valid: Mutex::new(Some(REFRESH_1.into())),
            refreshes: AtomicUsize::new(0),
            revocations: AtomicUsize::new(0),
            redirect: false,
        })
    }

    fn answer(&self, recorded: &Recorded) -> Vec<Vec<u8>> {
        let json = |value: Value| {
            reply(
                200,
                &[("content-type", "application/json")],
                value.to_string().as_bytes(),
            )
        };
        let body = String::from_utf8_lossy(&recorded.body).into_owned();
        if self.redirect {
            return reply(
                302,
                &[("location", "https://attacker.example.com/token")],
                b"",
            );
        }
        if recorded.target == "/revoke" {
            self.revocations.fetch_add(1, Ordering::SeqCst);
            *self.valid.lock().unwrap() = None;
            return reply(200, &[], b"");
        }
        if body.contains("grant_type=authorization_code") {
            return json(json!({
                "access_token": ACCESS_1,
                "token_type": "Bearer",
                "expires_in": self.first_expires_in,
                "refresh_token": REFRESH_1,
                "scope": "tools:read tools:write",
            }));
        }
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        let mut valid = self.valid.lock().unwrap();
        let presented = valid
            .as_ref()
            .is_some_and(|token| body.contains(&format!("refresh_token={token}")));
        if !presented {
            let error = json!({ "error": "invalid_grant", "error_description": "Bad Request" });
            return reply(
                400,
                &[("content-type", "application/json")],
                error.to_string().as_bytes(),
            );
        }
        if self.rotate {
            *valid = Some(REFRESH_2.into());
            json(json!({
                "access_token": ACCESS_2,
                "token_type": "Bearer",
                "expires_in": 3600,
                "refresh_token": REFRESH_2,
            }))
        } else {
            // Google's shape: no new refresh token, an id token and extra fields.
            json(json!({
                "access_token": ACCESS_2,
                "token_type": "Bearer",
                "expires_in": 3599,
                "scope": "https://www.example.com/auth/mail.readonly",
                "id_token": "header.payload.signature",
                "refresh_token_expires_in": 604_799,
            }))
        }
    }
}

/// Answers 200 with the authorization it got.
pub fn echo() -> Handler {
    Arc::new(|recorded: &Recorded| {
        let auth = recorded
            .header("authorization")
            .unwrap_or("none")
            .to_owned();
        reply(
            200,
            &[("content-type", "application/json")],
            auth.as_bytes(),
        )
    })
}

pub struct World {
    pub exec: Arc<Executor>,
    pub replica: Arc<Executor>,
    pub provider: Arc<Provider>,
    pub auth: Server,
    pub mcp: Server,
    pub attacker: Server,
    /// The scripted network, for a case that adds a peer (a proxy).
    pub net: Arc<Net>,
    pub pki: Pki,
}

impl World {
    pub async fn new(provider: Arc<Provider>, resource: Handler) -> Self {
        Self::with_gate(provider, resource, Arc::new(bma_exec::AllowAll)).await
    }

    /// [`World::new`] with `gate` on the first replica.
    pub async fn with_gate(
        provider: Arc<Provider>,
        resource: Handler,
        gate: Arc<dyn bma_exec::GateCheck>,
    ) -> Self {
        let (pki, net) = (Pki::new(), Arc::new(Net::default()));
        let answering = provider.clone();
        let token: Handler = Arc::new(move |recorded| answering.answer(recorded));
        let auth = serve(&net, &pki, AUTH_HOST, OTHER_IP, token).await;
        let mcp = serve(&net, &pki, MCP_HOST, BOUND_IP, resource).await;
        let attacker = serve(&net, &pki, ATTACKER_HOST, THIRD_IP, echo()).await;
        let custody = Arc::new(OAuthCustody::in_memory());
        let exec =
            Arc::new(executor_with_gate(broker(&net, &pki), gate).with_oauth(custody.clone()));
        let replica = Arc::new(executor(broker(&net, &pki)).with_oauth(custody));
        Self {
            exec,
            replica,
            provider,
            auth,
            mcp,
            attacker,
            net,
            pki,
        }
    }

    /// Every request any server received, as text.
    pub fn everything_sent(&self) -> String {
        format!(
            "{:?} {:?} {:?}",
            self.auth.requests(),
            self.mcp.requests(),
            self.attacker.requests()
        )
    }

    /// The token set's reference, after a code exchange.
    pub async fn exchange(&self) -> Value {
        let body = exchange_body("attempt-0001");
        bma_exec::oauth::exchange(&self.exec, &body).await.unwrap()
    }
}

/// The binding item's id.
pub const BINDING_ITEM: u8 = 30;

/// The connector's sealed binding item at `version`, bound to `hosts` and tagged `tags`, as a
/// request's `items` entry.
pub fn binding_item(version: u64, hosts: &[&str], tags: &[&str]) -> Value {
    let sealed = seal_at(
        item_id(BINDING_ITEM),
        version,
        b"oauth-binding",
        hosts,
        Injection::OauthAccessToken,
        tags,
    );
    wire(&sealed)
}

/// The exchange's `binding`: the item bound to `hosts`, tagged `prod`.
pub fn binding(hosts: &[&str]) -> Value {
    json!({
        "reference": "bma://oauth-binding",
        "item": item_id(BINDING_ITEM).to_string(),
        "items": [binding_item(1, hosts, &["prod"])],
    })
}

/// An exchange that records the provider's revocation endpoint with the set.
pub fn exchange_body(attempt: &str) -> Vec<u8> {
    exchange_with(attempt, json!({ "revocation_endpoint": REVOKE_URL }))
}

/// An exchange with `extra` fields and no revocation endpoint of its own.
pub fn exchange_with(attempt: &str, extra: Value) -> Vec<u8> {
    let mut body = json!({
        "v": 1,
        "org": ORG,
        "connection": CONNECTION,
        "attempt": attempt,
        "token_endpoint": TOKEN_URL,
        "resource": MCP_URL,
        "code": "code-otter-0001",
        "verifier": "verifier-0123456789-0123456789-0123456789-abc",
        "redirect_uri": "https://app.example.com/connectors/oauth/callback",
        "client_id": "https://app.example.com/oauth/client-metadata.json",
        "binding": binding(&[MCP_HOST, AUTH_HOST]),
    });
    for (key, value) in extra.as_object().unwrap() {
        body[key] = value.clone();
    }
    serde_json::to_vec(&body).unwrap()
}

/// An MCP call on the connection whose secret is `secret_ref`, with the `fetchFor` placeholder.
pub fn call(secret_ref: &str) -> Value {
    let bearer = format!("Bearer {secret_ref}");
    let request = mcp_request(MCP_URL, &[("authorization", &bearer)], RPC, &[MCP_HOST]);
    let items = [binding_item(1, &[MCP_HOST, AUTH_HOST], &["prod"])];
    with_secret(request, secret_ref, item_id(BINDING_ITEM), &items)
}

/// A refresh or forget body for `secret_ref`, carrying the connector's binding item.
pub fn by_ref(secret_ref: &str, extra: Value) -> Vec<u8> {
    let mut body = json!({
        "v": 1, "org": ORG, "connection": CONNECTION, "secret_ref": secret_ref,
        "binding": binding(&[MCP_HOST, AUTH_HOST]),
    });
    for (key, value) in extra.as_object().unwrap() {
        body[key] = value.clone();
    }
    serde_json::to_vec(&body).unwrap()
}
