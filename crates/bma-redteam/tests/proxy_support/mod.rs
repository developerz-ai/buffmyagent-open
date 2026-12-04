//! The world a proxy case runs in: a target that counts connections by source, a hostile proxy
//! on the broker's scripted network, an executor on either target's profile (the cloud sidecar
//! and the desktop helper), and `ExecRequest` JSON with a canary target credential and a canary
//! proxy login, each a sealed item.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Broker, Profile};
use bma_exec::{ExecFlag, ExecResult, Executor};
use bma_redteam::proxies::{Behaviour, HostileProxy, Protocol, ProxyConfig};
use bma_redteam::recording::Recording;
use bma_vault::Injection;
use serde_json::{Value, json};

use crate::exec_support::{bytes, executor, http_request, item_id, sealed_value};
use crate::support::{BOUND_IP, Net, Pki, broker};

pub const PROXY_IP: &str = "23.0.0.9";
pub const PROXY_ID: &str = "0192f0c0-5555-7000-8000-000000000005";
pub const TARGET_CANARY: &[u8] = b"canary-target-credential-7f3a";
pub const PROXY_CANARY: &[u8] = b"canary-proxy-password-91c2";
pub const PROXY_USER: &str = "acct-user";
pub const DIRECT: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
pub const TUNNELLED: IpAddr = IpAddr::V4(bma_redteam::proxies::PROXY_SOURCE);

/// The two executors: the cloud sidecar and the desktop helper.
pub fn profiles() -> [(&'static str, Profile); 2] {
    [
        ("sidecar", Profile::Cloud { deny: Vec::new() }),
        (
            "helper",
            Profile::Helper {
                local_marked: false,
            },
        ),
    ]
}

pub struct World {
    pub pki: Pki,
    pub net: Arc<Net>,
    pub target: Recording,
    pub exec: Executor,
}

/// A target for `api.example.com` at [`BOUND_IP`], and an executor with `profile`.
pub async fn world(profile: &Profile) -> World {
    world_with(profile, false).await
}

/// [`world`], with a target that keeps connections alive when `keep_alive`.
pub async fn world_with(profile: &Profile, keep_alive: bool) -> World {
    let pki = Pki::new();
    let config = pki.server(&["api.example.com"], &[b"http/1.1"]);
    let target = Recording::start_with(config, keep_alive).await.unwrap();
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, target.addr);
    let broker = Broker {
        profile: profile.clone(),
        ..broker(&net, &pki)
    };
    let exec = executor(broker, "replica-a");
    World {
        pki,
        net,
        target,
        exec,
    }
}

impl World {
    /// A proxy named `proxy.example.com` at [`PROXY_IP`], with TLS from the trusted test CA when
    /// `tls`, routing `api.example.com` to the target.
    pub async fn proxy(&self, protocol: Protocol, tls: bool, behaviour: Behaviour) -> HostileProxy {
        let tls = tls.then(|| self.pki.server(&["proxy.example.com"], &[]));
        self.proxy_with(protocol, tls, behaviour).await
    }

    pub async fn proxy_with(
        &self,
        protocol: Protocol,
        tls: Option<Arc<rustls::ServerConfig>>,
        behaviour: Behaviour,
    ) -> HostileProxy {
        self.proxy_at("proxy.example.com", PROXY_IP, protocol, tls, behaviour)
            .await
    }

    /// A proxy named `name` at `ip`.
    pub async fn proxy_at(
        &self,
        name: &str,
        ip: &str,
        protocol: Protocol,
        tls: Option<Arc<rustls::ServerConfig>>,
        behaviour: Behaviour,
    ) -> HostileProxy {
        let routes = HashMap::from([("api.example.com".to_owned(), self.target.addr)]);
        let proxy = HostileProxy::start(ProxyConfig {
            protocol,
            tls,
            behaviour,
            routes,
        })
        .await
        .unwrap();
        self.net.answer(name, &[&[ip]]).route(ip, proxy.addr);
        proxy
    }

    pub async fn run(&self, message: &Value) -> ExecResult {
        self.exec.run_json(&bytes(message)).await
    }

    /// Whether the executor dialed the target's address itself.
    pub fn dialed_target_direct(&self) -> bool {
        self.net
            .dialed
            .lock()
            .unwrap()
            .contains(&BOUND_IP.parse().unwrap())
    }
}

/// One call, and how it is proxied.
pub struct Ask {
    pub kind: &'static str,
    pub login: bool,
    pub tls: bool,
    pub fallback: bool,
    pub url: String,
    pub method: &'static str,
    pub body: Vec<u8>,
    /// The target's credential, bound to `api.example.com`; else the row's hosts below.
    pub target_secret: bool,
    pub hosts: Vec<String>,
    /// The proxy's id and host; `None`: no proxy at all, a direct call.
    pub proxy: Option<(String, String)>,
}

impl Ask {
    pub fn new(kind: &'static str) -> Self {
        Self {
            kind,
            login: true,
            tls: true,
            fallback: false,
            url: "https://api.example.com/v1/items".into(),
            method: "GET",
            body: Vec::new(),
            target_secret: true,
            hosts: vec!["api.example.com".into()],
            proxy: Some((PROXY_ID.into(), "proxy.example.com".into())),
        }
    }

    pub fn message(&self) -> Value {
        let hosts: Vec<&str> = self.hosts.iter().map(String::as_str).collect();
        let mut message = http_request(&self.url, &hosts);
        message["request"]["method"] = json!(self.method);
        if !self.body.is_empty() {
            message["request"]["body_b64"] = json!(URL_SAFE_NO_PAD.encode(&self.body));
        }
        let mut items = Vec::new();
        if self.target_secret {
            let item = item_id(1);
            items.push(sealed_value(
                item,
                TARGET_CANARY,
                &["api.example.com"],
                Injection::Bearer,
            ));
            message["connection"]["secret"] = json!({
                "reference": "bma://api-key", "item": item.to_string(),
                "fallback": [], "revoked": false, "expires_at": null
            });
        }
        let Some((proxy_id, proxy_host)) = &self.proxy else {
            message["items"] = Value::Array(items);
            return message;
        };
        let secret = if self.login {
            let item = item_id(2);
            let inject = match self.kind {
                "socks5" => Injection::Socks5Userpass {
                    username: PROXY_USER.into(),
                },
                _ => Injection::ProxyBasic {
                    username: PROXY_USER.into(),
                },
            };
            items.push(sealed_value(
                item,
                PROXY_CANARY,
                &[proxy_host.as_str()],
                inject,
            ));
            json!({ "reference": "bma://proxy-login", "item": item.to_string() })
        } else {
            Value::Null
        };
        message["items"] = Value::Array(items);
        message["egress"] = json!({ "mode": "proxy" });
        message["proxy"] = json!({
            "id": proxy_id,
            "kind": self.kind,
            "host": proxy_host,
            "port": 443,
            "tls_to_proxy": self.tls,
            "secret": secret,
            "params": {},
            "fallback_direct": self.fallback,
        });
        message
    }
}

/// True when `haystack` holds `needle` anywhere.
pub fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Every encoding a canary might leave in: raw, base64 of the login pair, base64url of itself.
pub fn leaks(haystack: &[u8]) -> bool {
    let pair = [PROXY_USER.as_bytes(), b":", PROXY_CANARY].concat();
    let forms = [
        TARGET_CANARY.to_vec(),
        PROXY_CANARY.to_vec(),
        base64::engine::general_purpose::STANDARD
            .encode(&pair)
            .into_bytes(),
        URL_SAFE_NO_PAD.encode(PROXY_CANARY).into_bytes(),
        URL_SAFE_NO_PAD.encode(TARGET_CANARY).into_bytes(),
    ];
    forms.iter().any(|form| holds(haystack, form))
}

pub fn has_flag(result: &ExecResult, flag: ExecFlag) -> bool {
    result.flags.contains(&flag)
}
