//! `secret.evict`: forget these items now. Answered `{}`.

use bma_types::ItemId;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// The body of `secret.evict`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SecretEvict {
    #[schemars(with = "Vec<crate::schema::Uuid>")]
    pub item_ids: Vec<ItemId>,
}
