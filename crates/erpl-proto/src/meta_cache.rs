//! Shared in-process metadata cache.
//!
//! See `docs/plan-metadata-cache.md`. Function interfaces, DDIC structure
//! layouts, data-element scales, and DDIC table-type row types cannot change
//! within a session (spec META-6), so they are safe to share across every
//! `Connection` in a process rather than refetched per connection.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::meta::FunctionMeta;
use crate::structure::{RowType, StructureMeta};

#[derive(Default)]
struct MetaCacheInner {
    functions: HashMap<String, Arc<FunctionMeta>>,
    structures: HashMap<String, Arc<StructureMeta>>,
    element_scales: HashMap<String, u32>,
    row_types: HashMap<String, Option<RowType>>,
}

/// A handle to a metadata cache, cheap to clone and safe to share across
/// threads.
///
/// `Arc<RwLock<..>>` rather than a concurrent-map dependency: reads (cache
/// hits) take a read lock, clone the `Arc`/`Copy` value, and release; writes
/// (misses) take a brief write lock. Cached values are already `Arc`, so a hit
/// never holds the lock across the caller's work. There is no single-flight
/// for a concurrent miss on the same key in v1 -- two connections missing
/// together both fetch and both insert, which is merely redundant (same
/// interface, last write wins), not incorrect.
#[derive(Clone, Default)]
pub struct MetaCache(Arc<RwLock<MetaCacheInner>>);

/// Entry counts reported by [`MetaCache::stats`], for metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetaCacheStats {
    pub functions: usize,
    pub structures: usize,
    pub element_scales: usize,
    pub row_types: usize,
}

impl MetaCache {
    /// A fresh, unshared cache. Every opener uses one of these by default, so
    /// per-connection behaviour is unchanged unless a caller opts into
    /// sharing.
    pub fn new() -> Self {
        Self::default()
    }

    /// The process-wide cache for one system's dictionary (issue #75).
    ///
    /// Every connection to the same system shares one cache; connections to
    /// different systems never do. [`MetaCache::shared`] is keyed by name
    /// alone, so a process talking to two systems whose interface for a name
    /// differs described one system's function with the other's layout --
    /// silently, whenever it happened to fit. `key` identifies the dictionary:
    /// [`crate::ConnectionParams::metadata_key`] for a direct or wsRFC
    /// connection, prefixed by the caller for a route the parameters do not
    /// capture.
    pub fn for_system(key: &str) -> Self {
        static BY_SYSTEM: OnceLock<std::sync::Mutex<HashMap<String, MetaCache>>> = OnceLock::new();
        let mut map = BY_SYSTEM
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(key.to_string()).or_default().clone()
    }

    /// A process-global cache, for callers that want sharing without setting
    /// up a [`crate::pool::Pool`].
    ///
    /// Keyed by name only, so it is right only for a process that talks to a
    /// single system; prefer [`MetaCache::for_system`].
    pub fn shared() -> Self {
        static SHARED: OnceLock<MetaCache> = OnceLock::new();
        SHARED.get_or_init(MetaCache::default).clone()
    }

    /// Drops every cached entry.
    pub fn clear(&self) {
        let mut inner = self.write();
        inner.functions.clear();
        inner.structures.clear();
        inner.element_scales.clear();
        inner.row_types.clear();
    }

    /// Evicts one function's cached interface. The explicit escape hatch for
    /// "I just transported X", and what the self-heal path uses on a
    /// metadata-mismatch-shaped decode error (spec: `docs/plan-metadata-cache.md`).
    pub fn invalidate_function(&self, name: &str) {
        self.write().functions.remove(&name.to_ascii_uppercase());
    }

    /// Evicts one structure's cached layout.
    pub fn invalidate_structure(&self, name: &str) {
        self.write().structures.remove(&name.to_ascii_uppercase());
    }

    /// Entry counts across the four maps.
    pub fn stats(&self) -> MetaCacheStats {
        let inner = self.read();
        MetaCacheStats {
            functions: inner.functions.len(),
            structures: inner.structures.len(),
            element_scales: inner.element_scales.len(),
            row_types: inner.row_types.len(),
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, MetaCacheInner> {
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write(&self) -> RwLockWriteGuard<'_, MetaCacheInner> {
        self.0.write().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn get_function(&self, key: &str) -> Option<Arc<FunctionMeta>> {
        self.read().functions.get(key).cloned()
    }

    pub(crate) fn put_function(&self, key: String, meta: Arc<FunctionMeta>) {
        self.write().functions.insert(key, meta);
    }

    pub(crate) fn get_structure(&self, key: &str) -> Option<Arc<StructureMeta>> {
        self.read().structures.get(key).cloned()
    }

    pub(crate) fn put_structure(&self, key: String, meta: Arc<StructureMeta>) {
        self.write().structures.insert(key, meta);
    }

    pub(crate) fn get_element_scale(&self, key: &str) -> Option<u32> {
        self.read().element_scales.get(key).copied()
    }

    pub(crate) fn put_element_scale(&self, key: String, scale: u32) {
        self.write().element_scales.insert(key, scale);
    }

    pub(crate) fn get_row_type(&self, key: &str) -> Option<Option<RowType>> {
        self.read().row_types.get(key).cloned()
    }

    pub(crate) fn put_row_type(&self, key: String, row_type: Option<RowType>) {
        self.write().row_types.insert(key, row_type);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn function(name: &str) -> Arc<FunctionMeta> {
        Arc::new(FunctionMeta {
            basxml: false,
            name: name.to_string(),
            parameters: Vec::new(),
        })
    }

    #[test]
    fn clear_drops_every_entry() {
        let cache = MetaCache::new();
        cache.put_function("FOO".into(), function("FOO"));
        cache.put_element_scale("BAR".into(), 2);
        cache.put_row_type("BAZ".into(), None);
        assert_ne!(cache.stats(), MetaCacheStats::default());

        cache.clear();
        assert_eq!(cache.stats(), MetaCacheStats::default());
    }

    #[test]
    fn invalidate_function_drops_only_that_entry_case_insensitively() {
        let cache = MetaCache::new();
        cache.put_function("FOO".into(), function("FOO"));
        cache.put_function("BAR".into(), function("BAR"));

        cache.invalidate_function("foo");

        assert!(cache.get_function("FOO").is_none());
        assert!(cache.get_function("BAR").is_some());
    }

    /// Issue #75: two systems' dictionaries must not share entries. A layout
    /// cached from one system and used for the other decodes silently wrong
    /// whenever it happens to fit, which self-heal cannot notice.
    #[test]
    fn each_system_has_its_own_shared_cache() {
        let a = MetaCache::for_system("issue75-a.example:00");
        let b = MetaCache::for_system("issue75-b.example:00");
        a.put_function("Z_ISSUE75".into(), function("Z_ISSUE75"));

        assert!(a.get_function("Z_ISSUE75").is_some());
        assert!(b.get_function("Z_ISSUE75").is_none(), "system B saw system A's interface");
        // Shared, per system: a second handle for A sees what the first put.
        assert!(MetaCache::for_system("issue75-a.example:00").get_function("Z_ISSUE75").is_some());
    }

    #[test]
    fn shared_returns_the_same_instance_every_time() {
        let a = MetaCache::shared();
        let before = a.stats().functions;
        a.put_function("META_CACHE_SHARED_TEST_MARKER".into(), function("X"));

        let b = MetaCache::shared();
        assert_eq!(b.stats().functions, before + 1);
    }

    #[test]
    fn stats_reports_entry_counts_per_map() {
        let cache = MetaCache::new();
        cache.put_function("FOO".into(), function("FOO"));
        cache.put_element_scale("BAR".into(), 2);
        cache.put_row_type("BAZ".into(), None);

        let stats = cache.stats();
        assert_eq!(stats.functions, 1);
        assert_eq!(stats.element_scales, 1);
        assert_eq!(stats.row_types, 1);
        assert_eq!(stats.structures, 0);
    }
}
