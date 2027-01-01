//! Fetching a release's files, through the broker's client: HTTPS, the bundled roots, public
//! addresses, and no host but the ones the build names, after a redirect too. Whatever arrives is
//! only bytes until `verify` has looked at it.

use std::sync::Arc;
use std::time::SystemTime;

use bma_broker::{
    Binding, BoundUrl, Broker, Call, Direct, HickoryResolve, HostPattern, Limits, LimitsInput,
    Mode, Profile, Scope, Trust,
};
use bma_types::Code;
use bytes::Bytes;
use http::Method;

use crate::manifest::Target;
use crate::release::Release;
use crate::verify::Files;

/// The longest `keys.json`, `manifest.json` or signature read.
const SMALL: u64 = 64 * 1024;
/// How long one file may take, in milliseconds: the broker's longest.
const DEADLINE_MS: u64 = 600_000;

/// How release files are reached.
#[derive(Clone)]
pub struct Net {
    /// The TLS roots.
    pub trust: Trust,
    /// A test's server on this machine may answer.
    pub loopback: bool,
}

/// The place a channel's files are fetched from.
pub(crate) struct Source {
    broker: Broker,
    binding: Binding,
    base: String,
}

impl Source {
    pub(crate) fn new(release: &Release, net: &Net) -> Result<Self, Code> {
        let hosts = release.hosts.iter().map(|host| HostPattern::parse(host));
        let port = BoundUrl::parse(&release.base)?.port();
        Ok(Self {
            broker: Broker {
                resolver: Arc::new(HickoryResolve::from_system()?),
                connect: Arc::new(Direct),
                trust: net.trust.clone(),
                profile: Profile::Helper {
                    local_marked: net.loopback,
                },
            },
            binding: Binding::new(hosts.collect::<Result<_, _>>()?, vec![port], net.loopback),
            base: release.base.clone(),
        })
    }

    /// The channel's four files.
    pub(crate) async fn files(&self) -> Result<Files, Code> {
        let small = |name: &str| self.fetch(format!("{}/{name}", self.base), SMALL);
        Ok(Files {
            keys: small("keys.json").await?,
            keys_sig: small("keys.json.sig").await?,
            manifest: small("manifest.json").await?,
            manifest_sig: small("manifest.json.sig").await?,
        })
    }

    /// The file `target` names. One that goes on past the size named there is not read to its end.
    pub(crate) async fn program(&self, target: &Target) -> Result<Bytes, Code> {
        self.fetch(target.url.clone(), target.size).await
    }

    async fn fetch(&self, url: String, most: u64) -> Result<Bytes, Code> {
        let url = BoundUrl::parse(&url)?;
        let scope = Scope {
            methods: vec![Method::GET],
            path_prefixes: Vec::new(),
            mode: Mode::Read,
        };
        let call = Call {
            method: Method::GET,
            url,
            headers: Vec::new(),
            body: Bytes::new(),
            binding: &self.binding,
            scope: &scope,
            credential: None,
            approval: false,
            plan: None,
            gate_matched: false,
            limits: Limits::from(LimitsInput {
                max_response_bytes: Some(most),
                deadline_ms: Some(DEADLINE_MS),
                ..LimitsInput::default()
            }),
            session_tainted: false,
            time: SystemTime::now(),
        };
        let fetched = self.broker.fetch(call).await.map_err(|why| why.code)?;
        if fetched.status != 200 {
            return Err(Code::HostUnreachable);
        }
        fetched.body.collect().await
    }
}
