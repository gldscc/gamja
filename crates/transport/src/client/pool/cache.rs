use super::AgentPool;
use arc_swap::ArcSwapOption;
use model::Result;
use std::sync::Arc;

pub(in crate::client) type CachedClient<C> = Arc<ArcSwapOption<(u64, Arc<C>)>>;

fn same_cached_slot<C>(
    left: &Option<Arc<(u64, Arc<C>)>>,
    right: &Option<Arc<(u64, Arc<C>)>>,
) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

pub(in crate::client) fn resolve_cached<C>(
    pool: &AgentPool,
    cache: &CachedClient<C>,
    build: impl FnOnce() -> Result<C>,
) -> Result<Arc<C>> {
    let generation = pool.generation();
    let mut current = cache.load();
    if let Some((cached_gen, client)) = current.as_ref().map(|arc| (&arc.0, &arc.1))
        && *cached_gen == generation
    {
        return Ok(Arc::clone(client));
    }
    let client = Arc::new(build()?);
    let candidate = Arc::new((generation, Arc::clone(&client)));
    loop {
        if let Some(existing) = current.as_ref()
            && existing.0 >= generation
        {
            return Ok(Arc::clone(&existing.1));
        }
        let prev = cache.compare_and_swap(&*current, Some(Arc::clone(&candidate)));
        if same_cached_slot(&prev, &current) {
            return Ok(client);
        }
        current = prev;
    }
}
