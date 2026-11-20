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
	/// An answer is stored only if `fetch` succeeds.
	pub async fn get_or_fetch<F, Fut, E>(&self, key: K, fetch: F) -> Result<V, E>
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

		let value = fetch().await?;
		*entry = Some(Entry {
			value: value.clone(),
			fetched_at: Instant::now(),
		});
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
