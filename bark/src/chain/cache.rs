//! Caches for the answers of the chain source backend.
//!
//! Each key has its own lock. Concurrent calls for one key wait for a single backend
//! query and share its answer. Calls for different keys run in parallel.

use std::collections::HashMap;
use std::future::Future;
use std::hash::Hash;
use std::sync::Arc;
use std::time::Duration;

use bark_runtime::Instant;

/// When a cache reaches this many keys, it removes the entries that are no longer valid.
const PRUNE_THRESHOLD: usize = 1024;

struct Entry<V> {
	value: V,
	fetched_at: Instant,
}

type Slot<V> = Arc<tokio::sync::Mutex<Option<Entry<V>>>>;

pub struct ChainQueryCache<K, V> {
	ttl: Duration,
	slots: parking_lot::Mutex<HashMap<K, Slot<V>>>,
}

impl<K: Eq + Hash + Clone, V: Clone> ChainQueryCache<K, V> {
	/// An answer stays valid for `ttl`, or until [ChainQueryCache::clear].
	pub fn new(ttl: Duration) -> Self {
		ChainQueryCache {
			ttl,
			slots: parking_lot::Mutex::new(HashMap::new()),
		}
	}

	fn is_valid(&self, entry: &Entry<V>) -> bool {
		entry.fetched_at.elapsed() < self.ttl
	}

	/// Returns the valid answer for `key`, or runs `fetch` and stores its answer.
	///
	/// An answer is stored only if `fetch` succeeds and `cacheable` accepts it.
	pub async fn get_or_fetch<F, Fut, E>(
		&self,
		key: K,
		cacheable: impl FnOnce(&V) -> bool,
		fetch: F,
	) -> Result<V, E>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = Result<V, E>>,
	{
		let slot = self.slot(key);
		let mut entry = slot.lock().await;

		if let Some(entry) = entry.as_ref() {
			if self.is_valid(entry) {
				return Ok(entry.value.clone());
			}
		}

		Self::fetch_into(&mut entry, cacheable, fetch).await
	}

	/// Runs `fetch` even if a valid answer exists, and stores its answer.
	///
	/// Concurrent calls for `key` wait for this query and then receive its answer.
	pub async fn refresh<F, Fut, E>(
		&self,
		key: K,
		cacheable: impl FnOnce(&V) -> bool,
		fetch: F,
	) -> Result<V, E>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = Result<V, E>>,
	{
		let slot = self.slot(key);
		let mut entry = slot.lock().await;
		Self::fetch_into(&mut entry, cacheable, fetch).await
	}

	/// Runs `fetch` and stores its answer in `entry`, or empties `entry` if `cacheable`
	/// rejects the answer.
	async fn fetch_into<F, Fut, E>(
		entry: &mut Option<Entry<V>>,
		cacheable: impl FnOnce(&V) -> bool,
		fetch: F,
	) -> Result<V, E>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = Result<V, E>>,
	{
		let value = fetch().await?;
		*entry = if cacheable(&value) {
			Some(Entry {
				value: value.clone(),
				fetched_at: Instant::now(),
			})
		} else {
			None
		};
		Ok(value)
	}

	/// Stores `value` as the answer for `key`, as if a query that starts now returned it.
	pub async fn insert(&self, key: K, value: V) {
		let slot = self.slot(key);
		*slot.lock().await = Some(Entry {
			value,
			fetched_at: Instant::now(),
		});
	}

	/// Removes all entries. A query in progress stores its answer in a removed entry, so
	/// later calls do not receive it.
	pub fn clear(&self) {
		self.slots.lock().clear();
	}

	fn slot(&self, key: K) -> Slot<V> {
		let mut slots = self.slots.lock();
		if let Some(slot) = slots.get(&key) {
			return slot.clone();
		}

		if slots.len() >= PRUNE_THRESHOLD {
			self.prune(&mut slots);
		}
		let slot = Slot::default();
		slots.insert(key, slot.clone());
		slot
	}

	/// Removes the entries that are no longer valid. A slot that is locked has a query in
	/// progress and stays.
	fn prune(&self, slots: &mut HashMap<K, Slot<V>>) {
		slots.retain(|_, slot| match slot.try_lock() {
			Ok(entry) => entry.as_ref().is_some_and(|e| self.is_valid(e)),
			Err(_) => true,
		});
	}
}

/// Holds the last value fetched from the chain source.
///
/// Reads never query the backend. [InfallibleChainQueryCache::refresh] queries it when the
/// last fetched value is older than the TTL.
pub struct InfallibleChainQueryCache<V> {
	value: parking_lot::RwLock<V>,
	cache: ChainQueryCache<(), V>,
}

impl<V: Clone> InfallibleChainQueryCache<V> {
	/// [InfallibleChainQueryCache::get] returns `initial` until the first refresh succeeds.
	pub fn new(ttl: Duration, initial: V) -> Self {
		InfallibleChainQueryCache {
			value: parking_lot::RwLock::new(initial),
			cache: ChainQueryCache::new(ttl),
		}
	}

	/// The last fetched value, or the fallback of the last failed refresh.
	pub fn get(&self) -> V {
		self.value.read().clone()
	}

	/// Runs `fetch` unless the last fetched value is still valid. Concurrent calls share a
	/// single query.
	///
	/// If `fetch` fails, [InfallibleChainQueryCache::get] returns `fallback` if it is `Some`,
	/// or keeps its value otherwise. The next refresh runs its query again.
	pub async fn refresh<F, Fut, E>(&self, fallback: Option<V>, fetch: F) -> Result<V, E>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = Result<V, E>>,
	{
		self.cache.get_or_fetch((), |_| true, || async move {
			let result = fetch().await;
			match &result {
				Ok(value) => *self.value.write() = value.clone(),
				Err(_) => if let Some(fallback) = fallback {
					*self.value.write() = fallback;
				},
			}
			result
		}).await
	}

	/// Makes the next refresh run its query. [InfallibleChainQueryCache::get] keeps its value.
	pub fn clear(&self) {
		self.cache.clear();
	}
}
