//! Shared paginated `StateStore` scan helper for `gamja-console`.

use contracts::StateStore;
use transport::PooledStateClient;

/// Iterate up to `max_pages` batches from `StateStore::list(prefix, ...)` and invoke
/// `on_entry(key, value_bytes)` for each loadable entry.
pub(crate) fn load_state_entries<F>(
    state: Option<&PooledStateClient>,
    prefix: &str,
    max_pages: usize,
    mut on_entry: F,
) where
    F: FnMut(&str, &[u8]),
{
    let Some(state) = state else {
        return;
    };
    let mut after: Option<String> = None;
    for _ in 0..max_pages {
        let Ok(page) = state.list(prefix, after.as_deref(), contracts::state::MAX_STATE_BATCH)
        else {
            break;
        };
        for key in page.keys {
            if let Ok(Some(raw)) = state.load(&key) {
                on_entry(&key, &raw);
            }
        }
        if page.next_cursor.is_none() {
            break;
        }
        after = page.next_cursor;
    }
}
