//! [`ToolsCache`]: `tools/list` results for 60 s, keyed by the text of `params` (a cursor names its
//! own page). Time is tokio's, so a test moves it with `tokio::time::pause` and `advance`.

use std::collections::HashMap;
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;

/// How long a `tools/list` answer is served from memory.
pub const TOOLS_TTL: Duration = Duration::from_secs(60);

/// Pages kept at most. The surface is six tools: one page in practice.
const MAX_PAGES: usize = 16;

/// The cache. Each shim process holds one, for its one principal.
#[derive(Default)]
pub struct ToolsCache {
    pages: Mutex<HashMap<String, (Instant, String)>>,
}

impl ToolsCache {
    /// An empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The result for `params`, when stored less than [`TOOLS_TTL`] ago.
    pub async fn get(&self, params: &str) -> Option<String> {
        let pages = self.pages.lock().await;
        let (at, result) = pages.get(params)?;
        (at.elapsed() < TOOLS_TTL).then(|| result.clone())
    }

    /// Stores `result` for `params`. Past [`MAX_PAGES`], expired pages go first, then all.
    pub async fn put(&self, params: &str, result: String) {
        let mut pages = self.pages.lock().await;
        if pages.len() >= MAX_PAGES {
            pages.retain(|_, (at, _)| at.elapsed() < TOOLS_TTL);
            if pages.len() >= MAX_PAGES {
                pages.clear();
            }
        }
        pages.insert(params.to_owned(), (Instant::now(), result));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_page_lives_sixty_seconds() {
        let cache = ToolsCache::new();
        cache.put("null", "{\"tools\":[]}".to_owned()).await;
        tokio::time::advance(Duration::from_secs(59)).await;
        assert_eq!(cache.get("null").await.unwrap(), "{\"tools\":[]}");
        assert!(cache.get("{\"cursor\":\"2\"}").await.is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(cache.get("null").await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn the_cache_stays_bounded() {
        let cache = ToolsCache::new();
        for page in 0..40 {
            cache.put(&page.to_string(), "1".to_owned()).await;
        }
        assert!(cache.pages.lock().await.len() <= MAX_PAGES);
        assert!(cache.get("39").await.is_some());
    }
}
