//! Watch blockchain tip changes.

mod polling;
mod shared;
mod source;
#[cfg(all(feature = "bitcoind-rpc", not(target_arch = "wasm32")))]
mod zmq;

use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use tokio::sync::watch;

use bark_runtime::CancellationToken;
use bitcoin_ext::{BlockHeight, BlockRef};

pub(crate) use shared::SharedTip;
pub use source::TipSource;

use polling::PollingTipWatcher;
#[cfg(all(feature = "bitcoind-rpc", not(target_arch = "wasm32")))]
use zmq::ZmqTipWatcher;

/// How much longer than its poll or reconcile interval the watcher keeps a refreshed tip fresh.
/// A refresh that fails or runs late lets the tip expire, and readers fetch it again.
const REFRESH_MARGIN: Duration = Duration::from_secs(10);

/// Keeps the tip of a source fresh, and tells its subscribers about each new tip.
///
/// The watcher holds no tip of its own. It refreshes a [SharedTip], and its subscribers also
/// see the new tips that other readers of the [SharedTip] fetch.
#[derive(Clone)]
pub struct TipWatcher {
	/// Cancelled to stop the watcher task, and by the task itself when it stops.
	shutdown: CancellationToken,
	/// Stops the watcher task once the last clone is dropped.
	_shutdown_on_drop: Arc<ShutdownGuard>,
	rx: watch::Receiver<Option<BlockRef>>,
}

struct ShutdownGuard(CancellationToken);

impl Drop for ShutdownGuard {
	fn drop(&mut self) {
		self.0.cancel();
	}
}

/// The tip in `rx`. The watcher refreshes the tip before it hands out a receiver, so the tip
/// is always set.
fn current_tip(rx: &watch::Receiver<Option<BlockRef>>) -> BlockRef {
	rx.borrow().expect("the tip watcher fetched a tip before it started")
}

impl TipWatcher {
	fn new(shutdown: CancellationToken, tip: &SharedTip) -> Self {
		let guard = ShutdownGuard(shutdown.clone());
		Self { shutdown, _shutdown_on_drop: Arc::new(guard), rx: tip.subscribe() }
	}

	pub async fn start_poll<S: TipSource + 'static>(
		source: Arc<S>,
		poll_interval: Duration,
	) -> anyhow::Result<Self> {
		Self::start_poll_shared(source, Arc::new(SharedTip::new(Duration::ZERO)), poll_interval).await
	}

	/// Starts a polling watcher that refreshes `tip` from `source`.
	pub(crate) async fn start_poll_shared<S: TipSource + 'static>(
		source: Arc<S>,
		tip: Arc<SharedTip>,
		poll_interval: Duration,
	) -> anyhow::Result<Self> {
		let fresh_for = poll_interval + REFRESH_MARGIN;
		tip.refresh(fresh_for, || source.tip_ref()).await?;
		let shutdown = CancellationToken::new();
		let watcher = Self::new(shutdown.clone(), &tip);
		let proc = PollingTipWatcher {
			source,
			tip,
			poll_interval,
			fresh_for,
			shutdown,
		};

		bark_runtime::spawn(proc.run());
		Ok(watcher)
	}

	/// Start a watcher that follows the chain tip of `source`.
	///
	/// bitcoind announces the hash of each new block on `zmq_endpoint`.
	/// Each announcement makes the watcher read the tip from `source`.
	///
	/// The watcher also reads the tip after each `reconcile_interval`
	/// without an announcement. This read corrects the tip after a lost
	/// announcement.
	#[cfg(all(feature = "bitcoind-rpc", not(target_arch = "wasm32")))]
	pub async fn start_zmq<S: TipSource + 'static>(
		source: Arc<S>,
		zmq_endpoint: &str,
		reconcile_interval: Duration,
	) -> anyhow::Result<Self> {
		let tip = Arc::new(SharedTip::new(Duration::ZERO));
		Self::start_zmq_shared(source, tip, zmq_endpoint, reconcile_interval).await
	}

	/// Starts a ZMQ watcher that refreshes `tip` from `source`.
	#[cfg(all(feature = "bitcoind-rpc", not(target_arch = "wasm32")))]
	pub(crate) async fn start_zmq_shared<S: TipSource + 'static>(
		source: Arc<S>,
		tip: Arc<SharedTip>,
		zmq_endpoint: &str,
		reconcile_interval: Duration,
	) -> anyhow::Result<Self> {
		let socket = zmq::connect(zmq_endpoint).await?;
		let fresh_for = reconcile_interval + REFRESH_MARGIN;
		tip.refresh(fresh_for, || source.tip_ref()).await?;
		let shutdown = CancellationToken::new();
		let watcher = Self::new(shutdown.clone(), &tip);

		let proc = ZmqTipWatcher {
			source,
			tip,
			reconcile_interval,
			fresh_for,
			shutdown,
			socket,
		};

		bark_runtime::spawn(proc.run());
		Ok(watcher)
	}

	pub fn tip(&self) -> BlockRef {
		current_tip(&self.rx)
	}

	/// Whether the watcher task still runs: it stops on [TipWatcher::stop]
	/// or when its backend connection breaks.
	pub fn is_running(&self) -> bool {
		!self.shutdown.is_cancelled()
	}

	/// Subscribe to tip changes.
	///
	/// The subscription keeps the watcher task alive.
	pub fn subscribe(&self) -> TipSubscription {
		TipSubscription {
			rx: self.rx.clone(),
			shutdown: self.shutdown.clone(),
			_shutdown_on_drop: self._shutdown_on_drop.clone(),
		}
	}

	/// Wait until the tip reaches the given height.
	///
	/// Errors when the watcher task has stopped.
	pub async fn wait_for_height(&self, height: BlockHeight) -> anyhow::Result<BlockRef> {
		// watch::Receiver::wait_for needs a mutable receiver,
		// so we subscribe with our own copy
		let mut subscription = self.rx.clone();
		futures::select! {
			tip = subscription.wait_for(|tip| tip.is_some_and(|t| t.height >= height)).fuse() => {
				Ok((*tip?).expect("wait_for only returns a set tip"))
			},
			_ = self.shutdown.cancelled().fuse() => anyhow::bail!("tip watcher stopped"),
		}
	}

	pub fn stop(&self) {
		self.shutdown.cancel();
	}
}

/// A subscription to tip changes handed out by [TipWatcher::subscribe].
///
/// Keeps the watcher task alive for as long as it is held.
#[derive(Clone)]
pub struct TipSubscription {
	rx: watch::Receiver<Option<BlockRef>>,
	shutdown: CancellationToken,
	_shutdown_on_drop: Arc<ShutdownGuard>,
}

impl TipSubscription {
	/// The current tip.
	pub fn tip(&self) -> BlockRef {
		current_tip(&self.rx)
	}

	/// Wait for the tip to change and return the new tip.
	///
	/// Errors when the watcher task has stopped, e.g. after
	/// [TipWatcher::stop] or when its backend connection broke.
	pub async fn changed(&mut self) -> anyhow::Result<BlockRef> {
		futures::select! {
			res = self.rx.changed().fuse() => res?,
			_ = self.shutdown.cancelled().fuse() => anyhow::bail!("tip watcher stopped"),
		}
		// borrow_and_update marks the returned value as seen, so the next
		// call only wakes for a tip newer than the one returned here.
		Ok(self.rx.borrow_and_update().expect("the tip watcher fetched a tip before it started"))
	}
}

#[cfg(test)]
mod test {
	use super::*;

	use bitcoin::hashes::Hash;
	use bitcoin::BlockHash;

	struct FixedTip;

	impl TipSource for FixedTip {
		async fn tip_ref(&self) -> anyhow::Result<BlockRef> {
			Ok(BlockRef { height: BlockHeight::new(1), hash: BlockHash::all_zeros() })
		}
	}

	#[tokio::test]
	async fn subscribers_learn_that_the_watcher_stopped() {
		let tip = Arc::new(SharedTip::new(Duration::ZERO));
		let watcher = TipWatcher::start_poll_shared(Arc::new(FixedTip), tip.clone(), Duration::from_secs(3600))
			.await.unwrap();
		let mut subscription = watcher.subscribe();
		assert_eq!(subscription.tip(), tip.last().unwrap());
		assert!(watcher.is_running());

		watcher.stop();
		assert!(!watcher.is_running());
		assert!(subscription.changed().await.is_err());
		assert!(watcher.wait_for_height(BlockHeight::new(2)).await.is_err());
	}
}
