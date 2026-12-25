//! Hostile local servers and a scripted network for the broker's tests.
//!
//! - [`Pki`]: a test certificate authority, its [`Trust`], and server certificates.
//! - [`Server`]: a TLS server on loopback that records every connection and request and answers
//!   with bytes a test scripts, split into chunks the test chooses.
//! - [`Net`]: a [`Resolve`] that answers from a script and a [`Connect`] that routes each
//!   screened address to a test server, recording what was dialed.

#![allow(
    dead_code,
    unused_imports,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

mod server;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bma_broker::{
    Binding, BoundUrl, Broker, Call, Connect, Connecting, Credential, Fetched, HostPattern,
    Injection, Limits, Lookup, Profile, Refusal, Resolve, Scope, SecretBytes,
};
use bma_types::Code;
use bytes::Bytes;
use http::Method;
use tokio::net::TcpStream;

pub use server::{Handler, PAUSE, Pki, Recorded, Server, chunked, h2_echo_server, reply};

/// A scripted network: names answer from a queue (the last answer repeats), addresses route to
/// test servers.
#[derive(Default)]
pub struct Net {
    names: Mutex<HashMap<String, VecDeque<Vec<IpAddr>>>>,
    routes: Mutex<HashMap<IpAddr, SocketAddr>>,
    silent: Mutex<Vec<IpAddr>>,
    rest: Mutex<Option<(IpAddr, SocketAddr)>>,
    pub dialed: Mutex<Vec<IpAddr>>,
    pub lookups: AtomicUsize,
}

impl Net {
    pub fn answer(&self, name: &str, answers: &[&[&str]]) -> &Self {
        let queue = answers
            .iter()
            .map(|a| a.iter().map(|ip| ip.parse().unwrap()).collect())
            .collect();
        self.names.lock().unwrap().insert(name.to_owned(), queue);
        self
    }

    /// An address that never answers a connection.
    pub fn silent(&self, ip: &str) -> &Self {
        self.silent.lock().unwrap().push(ip.parse().unwrap());
        self
    }

    pub fn route(&self, ip: &str, to: SocketAddr) -> &Self {
        self.routes.lock().unwrap().insert(ip.parse().unwrap(), to);
        self
    }

    /// Everything not scripted leads to one server: any other name resolves to `ip`, any other
    /// address routes to `to`. For a case that says a server was never reached: that proves
    /// nothing about a name that would not have resolved.
    pub fn rest(&self, ip: &str, to: SocketAddr) -> &Self {
        *self.rest.lock().unwrap() = Some((ip.parse().unwrap(), to));
        self
    }
}

impl Resolve for Net {
    fn lookup<'a>(&'a self, name: &'a str) -> Lookup<'a> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let mut names = self.names.lock().unwrap();
        let answer = names.get_mut(name).and_then(|queue| {
            if queue.len() > 1 {
                queue.pop_front()
            } else {
                queue.front().cloned()
            }
        });
        let rest = self.rest.lock().unwrap().map(|(ip, _)| vec![ip]);
        Box::pin(async move { answer.or(rest).ok_or(Code::HostDns) })
    }
}

impl Connect for Net {
    fn connect(&self, addr: SocketAddr) -> Connecting {
        self.dialed.lock().unwrap().push(addr.ip());
        let rest = self.rest.lock().unwrap().map(|(_, to)| to);
        let route = self
            .routes
            .lock()
            .unwrap()
            .get(&addr.ip())
            .copied()
            .or(rest);
        let silent = self.silent.lock().unwrap().contains(&addr.ip());
        Box::pin(async move {
            if silent {
                std::future::pending::<()>().await;
            }
            match route {
                Some(to) => TcpStream::connect(to).await,
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "no route",
                )),
            }
        })
    }
}

/// A cloud broker on `net`, trusting `pki`.
pub fn broker(net: &Arc<Net>, pki: &Pki) -> Broker {
    Broker {
        resolver: net.clone(),
        connect: net.clone(),
        trust: pki.trust(),
        profile: Profile::Cloud { deny: Vec::new() },
    }
}

pub fn binding(hosts: &[&str]) -> Binding {
    Binding::new(
        hosts
            .iter()
            .map(|h| HostPattern::parse(h).unwrap())
            .collect(),
        vec![],
        false,
    )
}

/// A `GET` with no credential, default limits.
pub fn call<'a>(url: &str, binding: &'a Binding, scope: &'a Scope) -> Call<'a> {
    Call {
        method: Method::GET,
        url: BoundUrl::parse(url).unwrap(),
        headers: Vec::new(),
        body: Bytes::new(),
        binding,
        scope,
        credential: None,
        approval: false,
        plan: None,
        gate_matched: false,
        limits: Limits::default(),
        session_tainted: false,
        time: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
    }
}

/// Public addresses the scripted network uses. Never dialed for real: [`Net`] routes them.
pub const BOUND_IP: &str = "23.0.0.1";
pub const OTHER_IP: &str = "23.0.0.2";
pub const THIRD_IP: &str = "23.0.0.3";

/// `api.example.com` routed to a server answering with `handler`.
pub async fn single(handler: Handler) -> (Arc<Net>, Pki, Server) {
    let pki = Pki::new();
    let server = Server::start(pki.server(&["api.example.com"], &[b"http/1.1"]), handler).await;
    let net = Arc::new(Net::default());
    net.answer("api.example.com", &[&[BOUND_IP]])
        .route(BOUND_IP, server.addr);
    (net, pki, server)
}

/// A call to `url` bound to `api.example.com` with `injection` and `secret`, changed by `edit`,
/// against a server answering with `handler`.
pub async fn run_with(
    handler: Handler,
    injection: Injection,
    secret: &[u8],
    url: &str,
    edit: impl FnOnce(&mut Call<'_>),
) -> (Result<Fetched, Refusal>, Server) {
    let (net, pki, server) = single(handler).await;
    let secret = SecretBytes::new(secret.to_vec());
    let (hosts, scope) = (binding(&["api.example.com"]), Scope::default());
    let mut request = call(url, &hosts, &scope);
    request.credential = Some(Credential {
        injection: &injection,
        secret: &secret,
    });
    edit(&mut request);
    (broker(&net, &pki).fetch(request).await, server)
}
