use std::borrow::Borrow;
use std::sync::Arc;
use std::time::Duration;

use bark_runtime::Instant;
use bitcoin::{Amount, Block, BlockHash, FeeRate, Network, OutPoint, Transaction, Txid};
use log::warn;
use tokio::sync::RwLock;

use bitcoin_ext::{BlockHeight, BlockRef, FeeRateExt, TxStatus};

use crate::daemon::tip_watcher::{TipSource, TipWatcher};

use super::cache::ChainQueryCache;
#[cfg(feature = "onchain-bdk")]
use super::ChainSourceClient;
use super::{
	BroadcastError, ChainSource, FeeRates, MempoolAncestorInfo, TxsSpendingInputsResult,
};

/// How long the chain source serves a tip, a block hash, a transaction status or a spend
/// status from its cache.
///
/// The cache removes duplicate queries within one sync pass. A broadcast, a new tip and
/// [CachedChainSource::invalidate_caches] also invalidate the cached statuses. The tip
/// itself can be up to this old.
const CHAIN_CACHE_TTL: Duration = Duration::from_secs(10);

/// How long the chain source keeps a found transaction in its cache.
const TX_CACHE_TTL: Duration = Duration::from_secs(60 * 60);

/// Fee estimates change on the scale of minutes, so refreshing more often
/// than this buys nothing while costing one HTTP round trip per sync tick.
const FEE_RATES_CACHE_TTL: Duration = Duration::from_secs(30);

/// A [ChainSource] that keeps recent answers of the backend and the fee rates.
///
/// The wallet sends all its chain queries and broadcasts through one
/// [CachedChainSource].
///
/// Behavior notes:
/// - [CachedChainSource::update_fee_rates] refreshes internal fee estimates; if backend
///   estimates fail and a fallback fee is provided, it will be used for all tiers.
/// - [CachedChainSource::fee_rates] returns the last cached [FeeRates].
/// - The tip, block hashes, transaction statuses, spend statuses and mempool ancestry are
///   cached for up to 10 seconds. A broadcast and a new tip invalidate all of them except
///   the tip, and [CachedChainSource::invalidate_caches] invalidates all of them.
///   Transactions are cached for up to an hour. Concurrent calls for one value share
///   a single backend query.
pub struct CachedChainSource {
	source: ChainSource,
	fee_rates: RwLock<FeeRates>,
	/// `None` until the first successful (or fallback) `update_fee_rates`.
	/// `Some(t)` makes subsequent calls within `FEE_RATES_CACHE_TTL` a no-op.
	fee_rates_fetched_at: RwLock<Option<Instant>>,
	/// The last tip the chain source saw, however long ago.
	last_tip: parking_lot::Mutex<Option<BlockRef>>,
	tip_cache: ChainQueryCache<(), BlockRef>,
	block_ref_cache: ChainQueryCache<BlockHeight, BlockRef>,
	tx_cache: ChainQueryCache<Txid, Option<Transaction>>,
	tx_status_cache: ChainQueryCache<Txid, TxStatus>,
	outpoint_spent_cache: ChainQueryCache<OutPoint, bool>,
	mempool_ancestor_cache: ChainQueryCache<Txid, MempoolAncestorInfo>,
}

impl CachedChainSource {
	/// Wraps `source`.
	///
	/// The fee rates are `fallback_fee`, or [FeeRate::BROADCAST_MIN] if it is `None`, until
	/// the first call to [CachedChainSource::update_fee_rates].
	pub fn new(source: ChainSource, fallback_fee: Option<FeeRate>) -> Self {
		let fee = fallback_fee.unwrap_or(FeeRate::BROADCAST_MIN);
		Self {
			source,
			fee_rates: RwLock::new(FeeRates { fast: fee, regular: fee, slow: fee }),
			fee_rates_fetched_at: RwLock::new(None),
			last_tip: parking_lot::Mutex::new(None),
			tip_cache: ChainQueryCache::new(CHAIN_CACHE_TTL),
			block_ref_cache: ChainQueryCache::new(CHAIN_CACHE_TTL),
			tx_cache: ChainQueryCache::new(TX_CACHE_TTL),
			tx_status_cache: ChainQueryCache::new(CHAIN_CACHE_TTL),
			outpoint_spent_cache: ChainQueryCache::new(CHAIN_CACHE_TTL),
			mempool_ancestor_cache: ChainQueryCache::new(CHAIN_CACHE_TTL),
		}
	}

	/// Builds a chain source pointed at an unroutable address, for tests exercising paths that
	/// must not reach the network.
	#[cfg(all(test, feature = "sqlite"))]
	pub(crate) fn offline_for_test(network: Network) -> Self {
		Self::new(ChainSource::offline_for_test(network), None)
	}

	/// The backend client, for the onchain wallet sync. It only reads the chain.
	#[cfg(feature = "onchain-bdk")]
	pub(crate) fn inner(&self) -> &ChainSourceClient {
		self.source.inner()
	}

	/// Checks that the version of the chain source is compatible with Bark.
	pub async fn require_version(&self) -> anyhow::Result<()> {
		self.source.require_version().await
	}

	/// Gets the network that the chain source was validated against.
	pub fn network(&self) -> Network {
		self.source.network()
	}

	/// The ZMQ endpoint of the bitcoind backend, if one was configured.
	pub fn zmq_endpoint(&self) -> Option<&str> {
		self.source.zmq_endpoint()
	}

	/// Gets a cached copy of the calculated network [FeeRates]
	pub async fn fee_rates(&self) -> FeeRates {
		self.fee_rates.read().await.clone()
	}

	/// Gets the current fee rates from the chain source, falling back to user-specified values if
	/// necessary.
	///
	/// No-ops if a previous successful call ran within `FEE_RATES_CACHE_TTL`.
	/// The fallback path overwrites the cached rates but deliberately does
	/// not advance the cache timestamp, so the next call retries the backend
	/// instead of serving the fallback for another full TTL.
	pub async fn update_fee_rates(&self, fallback_fee: Option<FeeRate>) -> anyhow::Result<()> {
		if let Some(fetched_at) = *self.fee_rates_fetched_at.read().await {
			if fetched_at.elapsed() < FEE_RATES_CACHE_TTL {
				return Ok(());
			}
		}
		let (fee_rates, used_fallback) = match (self.source.fetch_fee_rates().await, fallback_fee) {
			(Ok(fee_rates), _) => (fee_rates, false),
			(Err(e), None) => return Err(e),
			(Err(e), Some(fallback)) => {
				warn!("Error getting fee rates, falling back to {} sat/kvB: {}",
					fallback.to_btc_per_kvb(), e,
				);
				(FeeRates { fast: fallback, regular: fallback, slow: fallback }, true)
			}
		};

		*self.fee_rates.write().await = fee_rates;
		if !used_fallback {
			*self.fee_rates_fetched_at.write().await = Some(Instant::now());
		}
		Ok(())
	}

	/// The current tip. It can be up to 10 seconds old.
	pub async fn tip_ref(&self) -> anyhow::Result<BlockRef> {
		self.tip_cache.get_or_fetch((), |_| true, || async {
			let block_ref = self.source.tip_ref().await?;
			self.record_observed_tip(block_ref);
			Ok(block_ref)
		}).await
	}

	/// The current tip height. It can be up to 10 seconds old.
	pub async fn tip(&self) -> anyhow::Result<BlockHeight> {
		Ok(self.tip_ref().await?.height)
	}

	/// The tip the chain source saw last, however long ago. `None` if it
	/// never reached the backend.
	pub async fn last_observed_tip(&self) -> Option<BlockHeight> {
		self.last_tip.lock().map(|block_ref| block_ref.height)
	}

	/// Records an observed tip. A tip other than the last one invalidates the cached
	/// statuses, because the new blocks can confirm or reorg any transaction.
	fn record_observed_tip(&self, block_ref: BlockRef) {
		let mut last_tip = self.last_tip.lock();
		if *last_tip != Some(block_ref) {
			*last_tip = Some(block_ref);
			self.clear_statuses();
		}
	}

	/// Drops the cached block hashes, statuses and mempool ancestry.
	fn clear_statuses(&self) {
		self.block_ref_cache.clear();
		self.tx_status_cache.clear();
		self.outpoint_spent_cache.clear();
		self.mempool_ancestor_cache.clear();
	}

	/// Drop the cached tip, statuses and fee-rate values, forcing the next
	/// call to `tip()`, a status lookup or `update_fee_rates()` to round-trip
	/// the backend. Useful in tests that fabricate chain changes faster than
	/// the TTL so the next observation is deterministic without sleeping.
	///
	/// Cached transactions stay, because a txid always identifies the same
	/// transaction.
	pub async fn invalidate_caches(&self) {
		self.clear_statuses();
		self.tip_cache.clear();
		*self.fee_rates_fetched_at.write().await = None;
	}

	/// Starts a [TipWatcher] tracking the chain tip of this source.
	///
	/// When this source has a ZMQ endpoint configured, block notifications
	/// wake the watcher and `poll_interval` becomes the reconcile interval;
	/// otherwise the tip is polled at `poll_interval`.
	pub async fn tip_watcher(
		self: &Arc<Self>,
		poll_interval: Duration,
	) -> anyhow::Result<TipWatcher> {
		#[cfg(all(feature = "bitcoind-rpc", not(target_arch = "wasm32")))]
		if let Some(zmq) = self.zmq_endpoint() {
			return TipWatcher::start_zmq(self.clone(), zmq, poll_interval).await;
		}
		TipWatcher::start_poll(self.clone(), poll_interval).await
	}

	/// The block at `height` in the current chain.
	pub async fn block_ref(&self, height: BlockHeight) -> anyhow::Result<BlockRef> {
		self.block_ref_cache.get_or_fetch(height, |_| true, || {
			self.source.block_ref(height)
		}).await
	}

	pub async fn block(&self, hash: BlockHash) -> anyhow::Result<Option<Block>> {
		self.source.block(hash).await
	}

	/// Retrieves basic CPFP ancestry information of the given transaction. Confirmed transactions
	/// are ignored as they are not relevant to CPFP.
	pub async fn mempool_ancestor_info(&self, txid: Txid) -> anyhow::Result<MempoolAncestorInfo> {
		self.mempool_ancestor_cache.get_or_fetch(txid, |_| true, || {
			self.source.mempool_ancestor_info(txid)
		}).await
	}

	/// For each provided outpoint, fetches the ID of any confirmed or unconfirmed in which the
	/// outpoint is spent. See [ChainSource::txs_spending_inputs].
	#[deprecated(
		note = "This function is heavily inefficient on bitcoind and should be avoided if possible.",
	)]
	pub async fn txs_spending_inputs<T: IntoIterator<Item = OutPoint>>(
		&self,
		outpoints: T,
		block_scan_start: BlockHeight,
	) -> anyhow::Result<TxsSpendingInputsResult> {
		#[allow(deprecated)]
		self.source.txs_spending_inputs(outpoints, block_scan_start).await
	}

	/// Broadcasts `tx` and invalidates the cached statuses, whatever the outcome.
	pub async fn broadcast_tx(&self, tx: &Transaction) -> anyhow::Result<()> {
		let res = self.source.broadcast_tx(tx).await;
		self.clear_statuses();
		res
	}

	/// Broadcasts `txs` as a package and invalidates the cached statuses, whatever the
	/// outcome.
	pub async fn broadcast_package(&self, txs: &[impl Borrow<Transaction>]) -> Result<(), BroadcastError> {
		let res = self.source.broadcast_package(txs).await;
		self.clear_statuses();
		res
	}

	/// Fetches the transaction with `txid`.
	///
	/// A found transaction stays in the cache for up to an hour, because a txid always
	/// identifies the same transaction. A transaction that is not found is not cached.
	pub async fn get_tx(&self, txid: &Txid) -> anyhow::Result<Option<Transaction>> {
		self.tx_cache.get_or_fetch(*txid, |tx| tx.is_some(), || {
			self.source.get_tx(txid)
		}).await
	}

	/// Returns the block height the tx is confirmed in, if any.
	pub async fn tx_confirmed(&self, txid: Txid) -> anyhow::Result<Option<BlockHeight>> {
		Ok(self.tx_status(txid).await?.confirmed_height())
	}

	/// Returns the status of the given transaction, including the block height if it is confirmed
	///
	/// The status can be up to 10 seconds old. [TxStatus::NotFound] is never served from the
	/// cache, because another party can broadcast the transaction at any moment.
	pub async fn tx_status(&self, txid: Txid) -> anyhow::Result<TxStatus> {
		self.tx_status_cache.get_or_fetch(txid, is_cacheable_status, || {
			self.source.tx_status(txid)
		}).await
	}

	/// Returns the status of the given transaction from the backend, never from the cache.
	///
	/// Use this to check a status again after an earlier lookup, when the answer
	/// decides an action that can not be undone. The answer replaces the cached status.
	pub async fn refresh_tx_status(&self, txid: Txid) -> anyhow::Result<TxStatus> {
		self.tx_status_cache.refresh(txid, is_cacheable_status, || {
			self.source.tx_status(txid)
		}).await
	}

	#[allow(unused)]
	pub async fn txout_value(&self, outpoint: &OutPoint) -> anyhow::Result<Amount> {
		self.source.txout_value(outpoint).await
	}

	/// Whether `outpoint` has been spent by a transaction that is confirmed. See
	/// [ChainSource::outpoint_spent_confirmed].
	///
	/// A `false` answer can be up to 10 seconds old. A `true` answer is never served from the
	/// cache, because a reorg can remove the spend.
	pub async fn outpoint_spent_confirmed(&self, outpoint: OutPoint) -> anyhow::Result<bool> {
		self.outpoint_spent_cache.get_or_fetch(outpoint, |spent| !*spent, || {
			self.source.outpoint_spent_confirmed(outpoint)
		}).await
	}
}

impl TipSource for CachedChainSource {
	async fn tip_ref(&self) -> anyhow::Result<BlockRef> {
		let block_ref = self.source.tip_ref().await?;
		// The tip watcher observes new blocks before any subscriber
		// reacts. Refresh `tip_cache` here so callers of `tip()` cannot
		// serve a height older than what the watcher already knows.
		self.record_observed_tip(block_ref);
		self.tip_cache.insert((), block_ref).await;
		Ok(block_ref)
	}
}

/// Whether the cache can keep `status`. A transaction that is not found can appear at any
/// moment, so that answer is not kept.
fn is_cacheable_status(status: &TxStatus) -> bool {
	!matches!(status, TxStatus::NotFound)
}
