//! What the custody messages hand the executor besides their own fields: a sealed reference as
//! the resolver takes it, and the way out a message names.

use bma_resolve::SecretControl;

use crate::egress::Way;
use crate::oauth::message::{
    ClientSecret, ExchangeRequest, ForgetRequest, RefreshRequest, SealedRef,
};
use crate::secret::WireRef;

impl SealedRef {
    pub(crate) fn wire(&self) -> WireRef<'_> {
        WireRef {
            reference: &self.reference,
            item: self.item,
            control: SecretControl {
                revoked: self.revoked,
                expires_at: self.expires_at,
            },
            items: &self.items,
        }
    }
}

impl ClientSecret {
    pub(crate) fn wire(&self) -> WireRef<'_> {
        WireRef {
            reference: &self.reference,
            item: self.item,
            control: SecretControl {
                revoked: self.revoked,
                expires_at: self.expires_at,
            },
            items: &self.items,
        }
    }
}

/// The way out a message names: the same `egress`, `proxy` and `items` as `ExecRequest`.
macro_rules! way_of {
    ($($message:ty),+) => {$(
        impl $message {
            pub(crate) fn way(&self) -> Way<'_> {
                Way {
                    org: self.org,
                    connection: self.connection,
                    egress: self.egress,
                    proxy: self.proxy.as_ref(),
                    items: &self.items,
                }
            }
        }
    )+};
}

way_of!(ExchangeRequest, RefreshRequest, ForgetRequest);
