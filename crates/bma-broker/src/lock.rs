//! Memory locking for secrets, counted per page. `mlock` works on whole pages and does not
//! nest: unlocking one secret's pages would unlock a neighbour's that shares a page. So each
//! page is locked once, counted, and unlocked when the last secret on it is dropped.

use std::collections::BTreeMap;
use std::sync::{Mutex, Once, PoisonError};

static PAGES: Mutex<BTreeMap<usize, (usize, region::LockGuard)>> = Mutex::new(BTreeMap::new());
static LOCK_REFUSED: Once = Once::new();

/// The pages one secret holds a count on. Dropping it releases them.
pub(crate) struct Pinned {
    pages: Vec<usize>,
}

/// Locks the pages under `bytes`. Best effort: a system that refuses (over its locked-memory
/// limit, for instance) is logged once and the value stays in pageable memory.
pub(crate) fn pin(bytes: &[u8]) -> Option<Pinned> {
    if bytes.is_empty() {
        return None;
    }
    let size = region::page::size();
    let start = bytes.as_ptr() as usize / size * size;
    let end = bytes.as_ptr() as usize + bytes.len();
    let pages: Vec<usize> = (start..end).step_by(size).collect();
    let mut table = PAGES.lock().unwrap_or_else(PoisonError::into_inner);
    let mut taken = Vec::new();
    for page in &pages {
        if let Some((count, _)) = table.get_mut(page) {
            *count += 1;
        } else if let Ok(guard) = region::lock(*page as *const u8, size) {
            table.insert(*page, (1, guard));
        } else {
            release(&mut table, &taken);
            // Logged after the table is released: a subscriber may hold secrets of its own.
            drop(table);
            LOCK_REFUSED.call_once(|| {
                tracing::warn!(target: "bma_broker::secret", "memory lock refused; secrets stay in pageable memory");
            });
            return None;
        }
        taken.push(*page);
    }
    Some(Pinned { pages })
}

fn release(table: &mut BTreeMap<usize, (usize, region::LockGuard)>, pages: &[usize]) {
    for page in pages {
        if let Some((count, _)) = table.get_mut(page) {
            *count -= 1;
            if *count == 0 {
                // Dropping the guard unlocks the page.
                table.remove(page);
            }
        }
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        let mut table = PAGES.lock().unwrap_or_else(PoisonError::into_inner);
        release(&mut table, &self.pages);
    }
}

/// How many secrets hold `page` locked. For tests.
#[cfg(test)]
fn holders(page: usize) -> usize {
    PAGES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&page)
        .map_or(0, |(count, _)| *count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shared_page_stays_locked_until_its_last_secret_is_dropped() {
        let buffer = Box::new([7u8; 64]);
        let (first, second) = buffer.split_at(32);
        let page = first.as_ptr() as usize / region::page::size() * region::page::size();
        // A system may refuse to lock memory at all (a low RLIMIT_MEMLOCK): then there is
        // nothing to count, and the value is kept unlocked by design.
        let Some(a) = pin(first) else { return };
        let b = pin(second).expect("the page is already locked");
        assert_eq!(holders(page), 2);
        drop(a);
        assert_eq!(holders(page), 1);
        drop(b);
        assert_eq!(holders(page), 0);
    }
}
