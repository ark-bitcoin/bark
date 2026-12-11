//! The chain tip that a source shares with its readers and its watcher.

use std::future::Future;
use std::time::Duration;

use tokio::sync::watch;

use bark_runtime::Instant;
use bitcoin_ext::BlockRef;

/// When the tip was fetched last, for how long it stays fresh, and how often
/// [SharedTip::invalidate] was called.
struct Freshness {
	fetched: Option<(Instant, Duration)>,
	generation: u64,
}

/// The chain tip of one source.
///
/// Readers get the tip from here, and a [TipWatcher](super::TipWatcher) refreshes it. A fresh
/// tip is served without a backend query. Concurrent fetches share one backend query. Every
/// fetched tip that differs from the last one is published to the subscribers.
pub(crate) struct SharedTip {
	ttl: Duration,
	tx: watch::Sender<Option<BlockRef>>,
	freshness: parking_lot::Mutex<Freshness>,
	fetch_lock: tokio::sync::Mutex<()>,
}

impl SharedTip {
	/// A tip fetched by [SharedTip::get_or_fetch] stays fresh for `ttl`.
	pub fn new(ttl: Duration) -> Self {
		SharedTip {
			ttl,
			tx: watch::channel(None).0,
			freshness: parking_lot::Mutex::new(Freshness { fetched: None, generation: 0 }),
			fetch_lock: tokio::sync::Mutex::new(()),
		}
	}

	/// The last fetched tip, however long ago. `None` if no fetch succeeded yet.
	pub fn last(&self) -> Option<BlockRef> {
		*self.tx.borrow()
	}

	/// Subscribes to tip changes. The receiver sees the current tip as already seen.
	pub fn subscribe(&self) -> watch::Receiver<Option<BlockRef>> {
		self.tx.subscribe()
	}

	/// Returns the tip if it is fresh, or runs `fetch` and publishes its answer. A fresh tip
	/// is returned without waiting for a fetch in progress.
	pub async fn get_or_fetch<F, Fut>(&self, fetch: F) -> anyhow::Result<BlockRef>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = anyhow::Result<BlockRef>>,
	{
		if let Some(tip) = self.fresh() {
			return Ok(tip);
		}
		let _fetching = self.fetch_lock.lock().await;
		if let Some(tip) = self.fresh() {
			return Ok(tip);
		}
		self.fetch_and_publish(self.ttl, fetch).await
	}

	/// Runs `fetch` even if the tip is fresh, and publishes its answer. The answer stays fresh
	/// for `fresh_for`.
	pub async fn refresh<F, Fut>(&self, fresh_for: Duration, fetch: F) -> anyhow::Result<BlockRef>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = anyhow::Result<BlockRef>>,
	{
		let _fetching = self.fetch_lock.lock().await;
		self.fetch_and_publish(fresh_for, fetch).await
	}

	/// Makes the next [SharedTip::get_or_fetch] fetch the tip. A fetch in progress does not
	/// make the tip fresh. [SharedTip::last] keeps its value.
	pub fn invalidate(&self) {
		let mut freshness = self.freshness.lock();
		freshness.fetched = None;
		freshness.generation += 1;
	}

	fn fresh(&self) -> Option<BlockRef> {
		let (fetched_at, fresh_for) = self.freshness.lock().fetched?;
		if fetched_at.elapsed() < fresh_for {
			self.last()
		} else {
			None
		}
	}

	async fn fetch_and_publish<F, Fut>(&self, fresh_for: Duration, fetch: F) -> anyhow::Result<BlockRef>
	where
		F: FnOnce() -> Fut,
		Fut: Future<Output = anyhow::Result<BlockRef>>,
	{
		let generation = self.freshness.lock().generation;
		let tip = fetch().await?;

		self.tx.send_if_modified(|current| {
			if *current != Some(tip) {
				*current = Some(tip);
				true
			} else {
				false
			}
		});

		let mut freshness = self.freshness.lock();
		if freshness.generation == generation {
			freshness.fetched = Some((Instant::now(), fresh_for));
		}
		Ok(tip)
	}
}

#[cfg(test)]
mod test {
	use super::*;

	use std::sync::atomic::{AtomicUsize, Ordering};

	use bitcoin::hashes::Hash;
	use bitcoin::BlockHash;
	use bitcoin_ext::BlockHeight;

	const LONG: Duration = Duration::from_secs(3600);

	fn block(height: u32) -> BlockRef {
		BlockRef {
			height: BlockHeight::new(height),
			hash: BlockHash::from_byte_array([height as u8; 32]),
		}
	}

	#[tokio::test]
	async fn serves_a_fresh_tip() {
		let tip = SharedTip::new(LONG);
		let calls = AtomicUsize::new(0);

		for _ in 0..3 {
			let answer = tip.get_or_fetch(|| async {
				calls.fetch_add(1, Ordering::SeqCst);
				Ok(block(1))
			}).await.unwrap();
			assert_eq!(answer, block(1));
		}
		assert_eq!(calls.load(Ordering::SeqCst), 1);
	}

	#[tokio::test]
	async fn refresh_sets_how_long_the_tip_stays_fresh() {
		let tip = SharedTip::new(Duration::ZERO);

		tip.get_or_fetch(|| async { Ok(block(1)) }).await.unwrap();
		let answer = tip.get_or_fetch(|| async { Ok(block(2)) }).await.unwrap();
		assert_eq!(answer, block(2));

		tip.refresh(LONG, || async { Ok(block(3)) }).await.unwrap();
		let answer = tip.get_or_fetch(|| async { panic!("the tip is fresh") }).await.unwrap();
		assert_eq!(answer, block(3));
	}

	#[tokio::test]
	async fn concurrent_calls_share_one_fetch() {
		let tip = SharedTip::new(LONG);
		let calls = AtomicUsize::new(0);

		let fetches = (0..16).map(|_| {
			tip.get_or_fetch(|| async {
				calls.fetch_add(1, Ordering::SeqCst);
				// Let the other calls reach the lock while this fetch runs.
				for _ in 0..10 {
					tokio::task::yield_now().await;
				}
				Ok(block(5))
			})
		});
		for answer in futures::future::join_all(fetches).await {
			assert_eq!(answer.unwrap(), block(5));
		}
		assert_eq!(calls.load(Ordering::SeqCst), 1);
	}

	#[tokio::test]
	async fn fresh_tip_is_served_during_a_refresh() {
		let tip = SharedTip::new(LONG);
		tip.get_or_fetch(|| async { Ok(block(1)) }).await.unwrap();

		let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
		let refresh = tip.refresh(LONG, || async {
			done_rx.await.ok();
			Ok(block(2))
		});
		futures::pin_mut!(refresh);
		assert!(futures::poll!(&mut refresh).is_pending());

		let answer = tip.get_or_fetch(|| async { panic!("the tip is fresh") }).await.unwrap();
		assert_eq!(answer, block(1));

		done_tx.send(()).unwrap();
		assert_eq!(refresh.await.unwrap(), block(2));
		assert_eq!(tip.last(), Some(block(2)));
	}

	#[tokio::test]
	async fn tip_fetched_during_invalidate_is_not_fresh() {
		let tip = SharedTip::new(LONG);

		let answer = tip.get_or_fetch(|| async {
			tip.invalidate();
			Ok(block(1))
		}).await.unwrap();
		assert_eq!(answer, block(1));
		assert_eq!(tip.last(), Some(block(1)));

		let answer = tip.get_or_fetch(|| async { Ok(block(2)) }).await.unwrap();
		assert_eq!(answer, block(2));
	}

	#[tokio::test]
	async fn invalidate_and_failed_fetch_keep_the_last_tip() {
		let tip = SharedTip::new(LONG);
		assert_eq!(tip.last(), None);

		tip.refresh(LONG, || async { Ok(block(1)) }).await.unwrap();
		tip.invalidate();
		assert_eq!(tip.last(), Some(block(1)));

		let answer = tip.get_or_fetch(|| async { anyhow::bail!("backend down") }).await;
		assert!(answer.is_err());
		assert_eq!(tip.last(), Some(block(1)));

		// The failed fetch did not make the tip fresh.
		let answer = tip.get_or_fetch(|| async { Ok(block(2)) }).await.unwrap();
		assert_eq!(answer, block(2));
	}

	#[tokio::test]
	async fn subscribers_see_only_changed_tips() {
		let tip = SharedTip::new(Duration::ZERO);
		tip.refresh(LONG, || async { Ok(block(1)) }).await.unwrap();

		let mut rx = tip.subscribe();
		assert!(!rx.has_changed().unwrap());

		tip.refresh(LONG, || async { Ok(block(1)) }).await.unwrap();
		assert!(!rx.has_changed().unwrap());

		tip.refresh(LONG, || async { Ok(block(2)) }).await.unwrap();
		assert!(rx.has_changed().unwrap());
		assert_eq!(*rx.borrow_and_update(), Some(block(2)));
	}
}
