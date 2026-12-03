//! [`Net`]: how the daemon reaches the control plane and upstreams. One set of roots (rustls with
//! the bundled webpki roots) for the broker and the tunnel.
//!
//! A debug build may take a test certificate authority and a loopback control plane
//! ([`Net::for_tests`], set only by `bins/helper` under `cfg(debug_assertions)`). That function
//! does not exist in a release build, so no release binary can be pointed at a fake cloud.

use std::sync::Arc;

use bma_broker::{Profile, Trust};
use bma_tunnel::LinkUrl;
use bma_types::Code;
use rustls::{ClientConfig, RootCertStore};

/// Network settings of the daemon.
#[derive(Clone)]
pub struct Net {
    roots: Option<Arc<RootCertStore>>,
    loopback: bool,
    link: Option<LinkUrl>,
}

impl std::fmt::Debug for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Net")
            .field("test_roots", &self.roots.is_some())
            .field("loopback", &self.loopback)
            .finish_non_exhaustive()
    }
}

impl Default for Net {
    fn default() -> Self {
        Self::production()
    }
}

impl Net {
    /// The bundled roots, public addresses only, the link derived from the origin.
    #[must_use]
    pub const fn production() -> Self {
        Self {
            roots: None,
            loopback: false,
            link: None,
        }
    }

    /// Debug builds only: trust the certificates in `pem` as roots instead of the bundled ones,
    /// let the control plane be on a loopback address, and dial `link` (a `ws://` loopback URL)
    /// for the tunnel.
    ///
    /// # Errors
    ///
    /// `X_HOST_TLS` for a PEM with no certificate, `X_HOST_URL_INVALID` for a bad link.
    #[cfg(debug_assertions)]
    pub fn for_tests(pem: &[u8], link: Option<&str>) -> Result<Self, Code> {
        use rustls::pki_types::CertificateDer;
        use rustls::pki_types::pem::PemObject;
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem) {
            roots
                .add(cert.map_err(|_| Code::HostTls)?)
                .map_err(|_| Code::HostTls)?;
        }
        if roots.is_empty() {
            return Err(Code::HostTls);
        }
        Ok(Self {
            roots: Some(Arc::new(roots)),
            loopback: true,
            link: link.map(LinkUrl::parse).transpose()?,
        })
    }

    fn root_store(&self) -> RootCertStore {
        match &self.roots {
            Some(roots) => (**roots).clone(),
            None => RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            },
        }
    }

    /// The broker's roots.
    ///
    /// # Errors
    ///
    /// `X_HOST_TLS`.
    pub fn trust(&self) -> Result<Trust, Code> {
        Trust::with_roots(self.root_store())
    }

    /// The tunnel's TLS config, on the same roots as the broker.
    ///
    /// # Errors
    ///
    /// `X_HOST_TLS`.
    pub fn tunnel_tls(&self) -> Result<Arc<ClientConfig>, Code> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| Code::HostTls)?
            .with_root_certificates(self.root_store())
            .with_no_client_auth();
        Ok(Arc::new(config))
    }

    /// The profile of the broker that calls the control plane: public addresses only, except a
    /// test's loopback control plane.
    #[must_use]
    pub const fn app_profile(&self) -> Profile {
        Profile::Helper {
            local_marked: self.loopback,
        }
    }

    /// The control plane may be on a private or loopback address (tests only).
    #[must_use]
    pub const fn app_private(&self) -> bool {
        self.loopback
    }

    /// The tunnel's URL for `origin`.
    ///
    /// # Errors
    ///
    /// The origin is not an `https` origin.
    pub fn link(&self, origin: &str) -> Result<LinkUrl, Code> {
        match &self.link {
            Some(link) => Ok(link.clone()),
            None => LinkUrl::for_origin(origin),
        }
    }
}
