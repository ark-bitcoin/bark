use std::str::FromStr;
use std::sync::Arc;

use anyhow::Context;
use base64::Engine;
use log::{info, warn};
use bip39::Mnemonic;
use bitcoin::hex::FromHex;
use jiff::SignedDuration;

use ark::lightning::{Invoice, Offer, PaymentHash};
use ark::{ProtocolEncoding, VtxoId};

use bark::WalletSeed;
use bark::onchain::OnchainWalletTrait;
use bark::persist::BarkPersister;

use crate::config::Config;
use crate::core::parse_address;
use crate::error::Error;
use crate::{types, Network};

/// Core Bark wallet logic. No binding-specific behavior — pure async over
/// `bark::Wallet`. UniFFI / WASM wrappers layer their own concerns on top
/// (run_async, mailbox processor, JsError conversion, etc).
#[derive(Clone)]
pub struct Wallet {
	inner: bark::Wallet,
	/// Outcome of the seed recovery scan `bark::Wallet::open` ran.
	/// See [`Wallet::recovery_status`].
	recovery_status: types::RecoveryStatus,
	/// NWC as open registered it, or why it is unavailable.
	#[cfg(feature = "nwc")]
	nwc: Result<Arc<crate::core::nwc::Nwc>, Arc<str>>,
	/// Held for the whole of [`Wallet::stop_daemon_wait`], so a call that
	/// overlaps another waits for that stop to finish. Shared by clones.
	stop_wait: Arc<tokio::sync::Mutex<()>>,
}

/// Optional arguments for [`Wallet::open`].
pub struct OpenArgs {
	pub run_daemon: bool,
	#[cfg(feature = "uniffi")]
	pub datadir: Option<std::path::PathBuf>,
	pub persister: Option<Arc<dyn BarkPersister>>,
	#[cfg(not(feature = "wasm-web"))]
	pub lock_manager: Option<Box<dyn bark::lock_manager::LockManager>>,
	pub onchain: Option<Arc<tokio::sync::RwLock<dyn OnchainWalletTrait>>>,
	pub create_if_not_exists: bool,
	pub create_without_server: bool,
	/// Skip the seed recovery that otherwise starts when this open creates
	/// the wallet locally.
	pub skip_recovery: bool,
	/// Where NWC connections are kept. Without one, NWC is unavailable.
	#[cfg(feature = "nwc")]
	pub nwc_store: Option<Arc<dyn crate::core::nwc::NwcStore>>,
}

impl OpenArgs {
	pub(crate) fn into_bark(self) -> bark::OpenWalletArgs {
		bark::OpenWalletArgs {
			run_daemon: self.run_daemon,

			#[cfg(feature = "uniffi")]
			datadir: self.datadir,
			#[cfg(not(feature = "uniffi"))]
			datadir: None,

			persister: self.persister,

			#[cfg(not(feature = "wasm-web"))]
			lock_manager: self.lock_manager,
			#[cfg(feature = "wasm-web")]
			lock_manager: None,

			onchain: self.onchain,
			create_if_not_exists: self.create_if_not_exists,
			create_without_server: self.create_without_server,
			skip_recovery: self.skip_recovery,
			on_recovery_finished: None,
		}
	}
}

/// Parse a [WalletSeed] from a string that is either a BIP-39 mnemonic or a 64-byte hex seed
pub(crate) fn seed_from_str(
	network: bitcoin::Network,
	mnemonic_or_seed: &str,
) -> Result<WalletSeed, Error> {
	let seed_or_phrase = mnemonic_or_seed.trim();

	// Any whitespace, not just ' ': a phrase pasted with newlines used to fall
	// through to the hex branch and fail as "invalid hex seed".
	if seed_or_phrase.split_whitespace().nth(1).is_some() {
		let phrase = seed_or_phrase.split_whitespace().collect::<Vec<_>>().join(" ");
		let mnemonic = Mnemonic::parse(&phrase)
			.context("invalid mnemonic")?;
		Ok(WalletSeed::new_from_mnemonic(network, &mnemonic))
	} else {
		let bytes = <[u8; 64]>::from_hex(seed_or_phrase)
			.context("invalid hex seed, needs to be 64 bytes")?;
		Ok(WalletSeed::new_from_seed(network, &bytes))
	}
}

/// Parse a batch of VTXO id strings, failing on the first malformed one.
pub(crate) fn parse_vtxo_ids(vtxo_ids: &[String]) -> Result<Vec<VtxoId>, Error> {
	vtxo_ids
		.iter()
		.map(|id| {
			id.parse::<VtxoId>()
				.with_context(|| format!("invalid vtxo id: {}", id))
				.map_err(Error::from)
		})
		.collect()
}

/// Put an onchain address on a BIP 321 URI the way bark's own builder does:
/// a mainnet address in the URI path, any other in a `tb=` parameter (the
/// bip321 crate only allows mainnet addresses in the path).
fn add_onchain_address(
	uri: &mut bark::payment_request::BarkBip321Uri,
	address: bitcoin::Address,
	network: bitcoin::Network,
) -> Result<(), Error> {
	if network == bitcoin::Network::Bitcoin {
		uri.set_address(address.into_unchecked()).context("failed to set onchain address")?;
	} else {
		uri.push_tb(address.into_unchecked(), false).context("failed to set onchain address")?;
	}
	Ok(())
}

/// Human-readable one-liner for a VTXO state, for error messages.
fn describe_state(state: &types::VtxoState) -> String {
	match state {
		types::VtxoState::Spendable => "spendable".to_owned(),
		types::VtxoState::Locked { holder: None } => "locked by an unnamed holder".to_owned(),
		types::VtxoState::Locked { holder: Some(h) } => match h {
			types::VtxoLockHolder::Action { id } => format!("locked by action {}", id),
			types::VtxoLockHolder::Movement { id } => format!("locked by movement {}", id),
		},
		types::VtxoState::Spent => "spent".to_owned(),
		types::VtxoState::Exited => "exited".to_owned(),
	}
}

/// One-liner of a recovery report's bucket sizes, for logs.
fn recovery_summary(report: &types::RecoveryReport) -> String {
	format!(
		"{} recovered ({} sats), {} skipped, {} exited, {} not found, {} foreign, \
		 {} failed, {} abandoned, complete={}",
		report.recovered.vtxo_ids.len(),
		report.recovered.total_sats,
		report.skipped.vtxo_ids.len(),
		report.exited.vtxo_ids.len(),
		report.not_found.vtxo_ids.len(),
		report.foreign.vtxo_ids.len(),
		report.failed.vtxo_ids.len(),
		report.abandoned.vtxo_ids.len(),
		report.is_complete,
	)
}

/// Start `inner`'s daemon, through NWC when it is set up so it knows its
/// connections are served.
#[cfg(feature = "nwc")]
fn start_daemon(
	inner: &bark::Wallet,
	nwc: &Result<Arc<crate::core::nwc::Nwc>, Arc<str>>,
) -> anyhow::Result<()> {
	match nwc {
		Ok(nwc) => nwc.start_daemon(inner),
		Err(_) => inner.start_daemon(),
	}
}

/// Wake `inner`'s daemon, through NWC when it is set up so it knows its
/// connections are served.
#[cfg(feature = "nwc")]
fn wake_daemon(
	inner: &bark::Wallet,
	nwc: &Result<Arc<crate::core::nwc::Nwc>, Arc<str>>,
) -> anyhow::Result<()> {
	match nwc {
		Ok(nwc) => nwc.wake_daemon(inner),
		Err(_) => inner.wake_daemon(),
	}
}

#[allow(dead_code)] // some methods are wired only via the uniffi layer
impl Wallet {
	/// Build from an already-constructed `bark::Wallet`. `pub(crate)` so binding
	/// wrappers that construct the inner wallet themselves (e.g. the uniffi
	/// callback-onchain path) can reuse it.
	pub(crate) fn from_inner(inner: bark::Wallet) -> Self {
		Self {
			inner,
			recovery_status: types::RecoveryStatus::NotRun,
			#[cfg(feature = "nwc")]
			nwc: Err(Arc::from("NWC is not set up for this wallet")),
			stop_wait: Arc::new(tokio::sync::Mutex::new(())),
		}
	}

	pub(crate) fn inner(&self) -> &bark::Wallet {
		&self.inner
	}

	// ------------------------------------------------------------------------
	// Construction
	// ------------------------------------------------------------------------

	/// Raw function to create a new wallet
	///
	/// You will almost always want to just use the `open` function instead, as
	/// it creates a wallet if it doesn't yet exist by default.
	pub async fn create(
		network: Network,
		mnemonic_or_seed: String,
		config: Config,
		db: &dyn BarkPersister,
		#[cfg(not(feature = "wasm-web"))]
		lock_manager: &dyn bark::lock_manager::LockManager,
		allow_unreachable_server: bool,
	) -> Result<(), Error> {
		let network = network.into();
		let cfg = config.into_bark(network)?;
		let seed = seed_from_str(network, &mnemonic_or_seed)?;

		#[cfg(feature = "wasm-web")]
		let lock_manager = bark::lock_manager::platform_default(
			Option::<&str>::None, Some(seed.fingerprint()),
		)?;
		#[cfg(feature = "wasm-web")]
		let lock_manager = lock_manager.as_ref();

		bark::Wallet::create(
			network, &seed, &cfg, db, lock_manager, allow_unreachable_server,
		).await?;
		Ok(())
	}

	/// Open a wallet, or create one if it doesn't exist
	pub async fn open(
		network: Network,
		mnemonic_or_seed: String,
		config: Config,
		args: OpenArgs,
	) -> Result<Self, Error> {
		let network = network.into();
		let cfg = config.into_bark(network)?;
		let seed = seed_from_str(network, &mnemonic_or_seed)?;
		#[cfg(feature = "nwc")]
		let mut args = args;
		#[cfg(feature = "nwc")]
		let nwc_store = args.nwc_store.take();
		let mut args = args.into_bark();
		// NWC has to be registered before the daemon starts, since starting
		// it is what starts serving, and `bark::Wallet::open` would start it
		// before NWC exists. So start it here instead, once NWC is in.
		#[cfg(feature = "nwc")]
		let run_daemon = std::mem::replace(&mut args.run_daemon, false);

		// The seed recovery runs inside `bark::Wallet::open` and reports
		// through this callback, so stash its outcome and hand it to callers via
		// [`Self::recovery_status`] once open returns. Keeps the result
		// available without plumbing a foreign callback across the FFI.
		// Upstream calls it exactly once per successful open.
		let slot = Arc::new(std::sync::Mutex::new(None));
		let sink = slot.clone();
		args.on_recovery_finished = Some(Box::new(move |status| {
			let status = types::RecoveryStatus::from(status);
			match &status {
				types::RecoveryStatus::NotRun => info!("[OPEN] Seed recovery not run"),
				types::RecoveryStatus::Failed { message } => {
					warn!("[OPEN] Seed recovery FAILED, funds may be missing: {}", message)
				},
				types::RecoveryStatus::InProgress { report } => warn!(
					"[OPEN] Seed recovery in progress, resumes on every sync: {}",
					recovery_summary(report),
				),
				types::RecoveryStatus::Completed { report } => info!(
					"[OPEN] Seed recovery finished: {}",
					recovery_summary(report),
				),
			}
			*sink.lock().unwrap() = Some(status);
		}));

		let inner = bark::Wallet::open(network, seed, cfg, args).await?;

		// A store that cannot be read leaves NWC unavailable rather than the
		// wallet unopenable, and is not written to.
		#[cfg(feature = "nwc")]
		let nwc = match nwc_store {
			Some(store) => crate::core::nwc::register(&inner, store).await.map_err(|e| {
				warn!("[OPEN] NWC is unavailable: {:#}", e);
				Arc::<str>::from(format!("NWC is unavailable: {:#}", e))
			}),
			None => Err(Arc::from("NWC is not set up for this wallet")),
		};
		#[cfg(feature = "nwc")]
		if run_daemon {
			start_daemon(&inner, &nwc).context("failed to start daemon after opening wallet")?;
		}

		if inner.ark_info().await.ok().flatten().is_some() {
			info!("[OPEN] Server connection established");
		} else {
			warn!(
				"[OPEN] Server connection FAILED - Lightning and Ark operations will not work!"
			);
		}

		// Upstream guarantees the callback fires on every successful open, so
		// an empty slot would be an upstream bug; degrade to `NotRun` rather
		// than fail the open over it.
		let recovery_status = slot
			.lock()
			.unwrap()
			.take()
			.unwrap_or(types::RecoveryStatus::NotRun);
		Ok(Self {
			inner,
			recovery_status,
			#[cfg(feature = "nwc")]
			nwc,
			stop_wait: Arc::new(tokio::sync::Mutex::new(())),
		})
	}

	/// Outcome of the seed recovery as [`Self::open`] saw it. A snapshot: it
	/// does not change after open, see [`Self::pending_recovery`] for the
	/// live state.
	///
	/// Recovery starts on the open that creates the wallet locally, unless
	/// `OpenArgs::skip_recovery` is set. A later open reports `InProgress`
	/// while that recovery is not done, and `NotRun` otherwise. `Failed` means
	/// the recovery could not be started or read back — upstream logs that and
	/// lets open succeed — so funds may be missing. `InProgress` means it
	/// stopped before it was done; every sync resumes it. `Completed` carries
	/// the final report, and `is_complete == false` there means funds may
	/// still be missing.
	pub fn recovery_status(&self) -> types::RecoveryStatus {
		self.recovery_status.clone()
	}

	/// The report of the seed recovery as [`Self::open`] saw it, or `None`
	/// if it did not run or failed. Use [`Self::recovery_status`] to tell
	/// these apart.
	pub fn recovery_report(&self) -> Option<types::RecoveryReport> {
		self.recovery_status.report().cloned()
	}

	/// The wallet's NWC, or why it is unavailable.
	#[cfg(feature = "nwc")]
	pub(crate) fn nwc(&self) -> Result<&Arc<crate::core::nwc::Nwc>, Error> {
		self.nwc.as_ref().map_err(|reason| Error::from(reason.to_string()))
	}

	// ------------------------------------------------------------------------
	// Daemon
	// ------------------------------------------------------------------------

	/// Start the background daemon. No-op when it is running already.
	pub fn start_daemon(&self) -> Result<(), Error> {
		#[cfg(feature = "nwc")]
		start_daemon(&self.inner, &self.nwc)?;
		#[cfg(not(feature = "nwc"))]
		self.inner.start_daemon()?;
		Ok(())
	}

	/// Wake the background daemon: restart it on a new connection to the
	/// Ark server, or start it when it is not running. Call this when the
	/// app returns to the foreground, as the connection may have died while
	/// the app was suspended, without the daemon noticing for over a minute.
	///
	/// This returns at once. The new daemon gives the previous one a few
	/// seconds to finish its work in flight and aborts what is left. While
	/// a [`Self::stop_daemon_wait`] waits, the daemon starts once that is
	/// done.
	pub fn wake_daemon(&self) -> Result<(), Error> {
		#[cfg(feature = "nwc")]
		wake_daemon(&self.inner, &self.nwc)?;
		#[cfg(not(feature = "nwc"))]
		self.inner.wake_daemon()?;
		Ok(())
	}

	/// Stop the background daemon without waiting for its tasks. No-op
	/// without a daemon.
	pub fn stop_daemon(&self) {
		#[cfg(feature = "nwc")]
		if let Ok(nwc) = &self.nwc {
			nwc.stop_daemon(&self.inner);
			return;
		}
		self.inner.stop_daemon();
	}

	/// Stop the background daemon, if running, and wait until it has
	/// finished, e.g. before wiping the wallet's datadir. No-op without a
	/// daemon.
	///
	/// A call made while another one waits waits for that stop to finish, then
	/// stops a daemon started in the meantime. On wasm the daemon is cancelled
	/// but not waited for. A start made while a call waits goes ahead, so
	/// callers that need the daemon to stay stopped must not start it during
	/// teardown.
	pub async fn stop_daemon_wait(&self) -> Result<(), Error> {
		let _stop_wait = self.stop_wait.lock().await;
		#[cfg(feature = "nwc")]
		if let Ok(nwc) = &self.nwc {
			nwc.stop_daemon_wait(&self.inner).await.context("Stop daemon failed")?;
			return Ok(());
		}
		self.inner.stop_daemon_wait().await.context("Stop daemon failed")?;
		Ok(())
	}

	// ------------------------------------------------------------------------
	// Synchronization & Maintenance
	// ------------------------------------------------------------------------

	pub async fn sync(&self) -> Result<(), Error> {
		info!("[SYNC] Starting sync...");
		self.inner.sync().await;
		info!("[SYNC] Sync completed");

		if let Ok(balance) = self.inner.balance().await {
			info!(
				"[SYNC] Balance after sync: spendable={}, pending_board={}",
				balance.spendable.to_sat(),
				balance.pending_board.to_sat()
			);
		}

		if let Ok(vtxos) = self.inner.vtxos().await {
			info!("[SYNC] VTXOs after sync: {} total", vtxos.len());
			for (i, vtxo) in vtxos.iter().enumerate().take(3) {
				info!(
					"[SYNC]   VTXO {}: {} sats, state={:?}",
					i,
					vtxo.vtxo.amount().to_sat(),
					vtxo.state.kind()
				);
			}
		}

		Ok(())
	}

	pub async fn maintenance(&self) -> Result<(), Error> {
		self.inner.maintenance().await?;
		Ok(())
	}

	/// Scan for spendable VTXOs that were force-exited on-chain without the
	/// user asking (e.g. the server's watchman progressing a shared tree) and
	/// route them into the unilateral-exit flow so the funds can be claimed.
	///
	/// This already runs automatically as part of [`Self::sync`]; expose it so
	/// callers can trigger the scan on demand.
	pub async fn sync_force_exited_vtxos(&self) -> Result<(), Error> {
		self.inner.sync_force_exited_vtxos().await?;
		Ok(())
	}

	pub async fn maintenance_delegated(&self) -> Result<(), Error> {
		self.inner.maintenance_delegated().await?;
		Ok(())
	}

	// ------------------------------------------------------------------------
	// Address Generation
	// ------------------------------------------------------------------------

	pub async fn new_address(&self) -> Result<String, Error> {
		let addr = self.inner.new_address().await?;
		Ok(addr.to_string())
	}

	pub async fn new_address_with_index(&self) -> Result<types::AddressWithIndex, Error> {
		let (addr, index) = self.inner.new_address_with_index().await?;
		Ok(types::AddressWithIndex {
			address: addr.to_string(),
			index,
		})
	}

	pub async fn peek_address(&self, index: u32) -> Result<String, Error> {
		let addr = self.inner.peek_address(index).await?;
		Ok(addr.to_string())
	}

	// ------------------------------------------------------------------------
	// Balance & VTXOs
	// ------------------------------------------------------------------------

	pub async fn balance(&self) -> Result<types::Balance, Error> {
		Ok(self.inner.balance().await?.into())
	}

	/// The numbers to show a user, without the breakdown of [`Self::balance`]:
	/// what they can spend, what needs a refresh, what is pending and the
	/// total.
	pub async fn balance_summary(&self) -> Result<types::BalanceSummary, Error> {
		Ok(self.inner.balance().await?.summary().into())
	}

	pub async fn vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		Ok(self
			.inner
			.vtxos()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn get_vtxo_by_id(&self, vtxo_id: String) -> Result<types::Vtxo, Error> {
		let id = vtxo_id.parse().context("invalid vtxo id")?;
		Ok(self.inner.get_vtxo_by_id(id).await?.into())
	}

	pub async fn spendable_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		Ok(self
			.inner
			.spendable_vtxos()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn all_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		Ok(self
			.inner
			.all_vtxos()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn get_expiring_vtxos(
		&self,
		threshold_blocks: u32,
	) -> Result<Vec<types::Vtxo>, Error> {
		// Saturating is lossless: a VTXO's lifetime is itself a u16 block
		// count, so u16::MAX already covers every VTXO.
		let threshold = bitcoin_ext::BlockDelta::try_from(threshold_blocks)
			.unwrap_or(bitcoin_ext::BlockDelta::new(u16::MAX));
		Ok(self
			.inner
			.get_expiring_vtxos(threshold)
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn get_vtxos_to_refresh(&self) -> Result<Vec<types::Vtxo>, Error> {
		Ok(self
			.inner
			.get_vtxos_to_refresh()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	// ------------------------------------------------------------------------
	// VTXO locking
	// ------------------------------------------------------------------------

	/// Reserve VTXOs so wallet-driven flows leave them alone.
	///
	/// A locked VTXO is excluded from coin selection, which means maintenance
	/// and delegated refresh rounds skip it. That makes locking the durable way
	/// to protect a VTXO the caller is handling itself — for example one whose
	/// unilateral exit is in progress, since starting an exit does not by
	/// itself change a VTXO's state.
	///
	/// `holder` records who the reservation belongs to. Pass
	/// [`types::VtxoLockHolder::Action`] with an id the application chooses
	/// (say `"exit:<vtxo-id>"`); that same value is what
	/// [`Self::unlock_vtxos`] matches against, so it is what stops one
	/// subsystem from releasing another's lock. `None` leaves the lock
	/// unattributed and should be avoided when the reason is known.
	///
	/// The batch is atomic: if any VTXO is not spendable — including one
	/// already locked by a *different* holder — nothing is locked. Re-locking
	/// with the identical holder is a no-op success, so retries are safe.
	pub async fn lock_vtxos(
		&self,
		vtxo_ids: Vec<String>,
		holder: Option<types::VtxoLockHolder>,
	) -> Result<(), Error> {
		let ids = parse_vtxo_ids(&vtxo_ids)?;
		if ids.is_empty() {
			return Ok(());
		}

		self.inner
			.lock_vtxos(ids, holder.map(Into::into))
			.await
			.context("Lock VTXOs failed")?;

		info!("Locked {} VTXOs", vtxo_ids.len());
		Ok(())
	}

	/// Release VTXOs locked by [`Self::lock_vtxos`], returning them to the
	/// spendable set.
	///
	/// `expected_holder` guards the release: every VTXO must currently be
	/// locked by that holder, otherwise nothing is unlocked and this returns an
	/// error naming the mismatch. This is what keeps an application's cleanup —
	/// unlocking after cancelling an exit, say — from freeing a VTXO that a
	/// lightning payment or an in-flight round has since locked for itself.
	///
	/// Pass `None` to unlock regardless of holder. That bypasses the guard
	/// entirely, so reserve it for recovery paths where the original holder is
	/// genuinely unknown.
	///
	/// Already-spendable VTXOs are accepted as a no-op, so retries are safe.
	///
	/// # Concurrency
	///
	/// The release itself is atomic per VTXO: upstream only rewrites the state
	/// row when the stored lock holder equals `expected_holder`, so a lock that
	/// another operation took between the holder check and the release is left
	/// alone rather than stolen (upstream treats that as a no-op). The holder
	/// check up front is what turns a mismatch into an error for the caller; a
	/// VTXO that became `Spent` or `Exited` in that window is likewise left
	/// untouched, without an error.
	pub async fn unlock_vtxos(
		&self,
		vtxo_ids: Vec<String>,
		expected_holder: Option<types::VtxoLockHolder>,
	) -> Result<(), Error> {
		use bark::vtxo::{VtxoState, VtxoStateKind};

		let ids = parse_vtxo_ids(&vtxo_ids)?;
		if ids.is_empty() {
			return Ok(());
		}

		match expected_holder {
			Some(expected) => {
				self.ensure_locked_by(&ids, &expected).await?;

				// Holder-checked, atomic per VTXO (see # Concurrency).
				self.inner
					.unlock_vtxos(ids, Some(expected.into()))
					.await
					.context("Unlock VTXOs failed")?;
			},
			// No expected holder: release unconditionally, whoever holds the
			// lock. Upstream's `unlock_vtxos(.., None)` would instead release
			// only locks that carry *no* holder, so drive the state transition
			// directly, as upstream's unlock did before 0.7. Allowing only
			// `Locked` and `Spendable` as prior states keeps a concurrent
			// `Spent`/`Exited` transition from being clobbered, and the batch
			// fails together rather than partially applying.
			None => {
				self.inner
					.set_vtxo_states(
						ids,
						&VtxoState::Spendable,
						&[VtxoStateKind::Locked, VtxoStateKind::Spendable],
					)
					.await
					.context("Unlock VTXOs failed")?;
			},
		}

		info!("Unlocked {} VTXOs", vtxo_ids.len());
		Ok(())
	}

	/// Verify every VTXO is either locked by `expected` or already spendable.
	///
	/// Checks the whole batch before reporting, so the caller sees each
	/// offending VTXO rather than only the first.
	async fn ensure_locked_by(
		&self,
		ids: &[VtxoId],
		expected: &types::VtxoLockHolder,
	) -> Result<(), Error> {
		let mut mismatches = Vec::new();

		for id in ids {
			let vtxo = self
				.inner
				.get_vtxo_by_id(*id)
				.await
				.with_context(|| format!("VTXO not found: {}", id))?;

			match types::VtxoState::from(&vtxo.state) {
				// Unlocking is idempotent, so an already-released VTXO is fine.
				types::VtxoState::Spendable => {},
				types::VtxoState::Locked { holder: Some(h) } if &h == expected => {},
				other => mismatches.push(format!("{} is {}", id, describe_state(&other))),
			}
		}

		if !mismatches.is_empty() {
			return Err(Error::from(anyhow::anyhow!(
				"refusing to unlock {} VTXO(s) not locked by the expected holder: {}",
				mismatches.len(),
				mismatches.join(", "),
			)));
		}

		Ok(())
	}

	// ------------------------------------------------------------------------
	// Offboarding
	// ------------------------------------------------------------------------

	pub async fn offboard_all(
		&self,
		bitcoin_address: String,
	) -> Result<types::OffboardResult, Error> {
		let addr = parse_address(&bitcoin_address, self.inner.network().await?)?;

		Ok(self.inner.offboard_all(addr).await?.into())
	}

	pub async fn offboard_vtxos(
		&self,
		vtxo_ids: Vec<String>,
		bitcoin_address: String,
	) -> Result<types::OffboardResult, Error> {
		let addr = parse_address(&bitcoin_address, self.inner.network().await?)?;

		let ids: Result<Vec<_>, _> = vtxo_ids
			.iter()
			.map(|id| id.parse::<VtxoId>().context("invalid vtxo id"))
			.collect();

		Ok(self.inner.offboard_vtxos(ids?, addr).await?.into())
	}

	// ------------------------------------------------------------------------
	// Lightning (send)
	//
	// `retry_for_secs` is how long the Ark server keeps trying to pay, capped
	// to the server's maximum; `None` leaves it to the server and 0 makes a
	// single attempt.
	// ------------------------------------------------------------------------

	pub async fn pay_lightning_invoice(
		&self,
		invoice: String,
		amount_sats: Option<u64>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::LightningSendStatus, Error> {
		let invoice: Invoice = invoice.parse().context("invalid invoice")?;
		let amount = amount_sats.map(bitcoin::Amount::from_sat);
		let resolved = self
			.inner
			.pay_lightning_invoice_with(invoice, amount, lightning_send_options(wait, retry_for_secs))
			.await?;
		self.lightning_send_status(resolved).await
	}

	pub async fn pay_lightning_offer(
		&self,
		offer: String,
		amount_sats: Option<u64>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::LightningSendStatus, Error> {
		let offer_obj = Offer::from_str(&offer)
			.map_err(|e| anyhow::anyhow!("invalid BOLT12 offer: {e:?}"))?;
		let amount = amount_sats.map(bitcoin::Amount::from_sat);
		let resolved = self
			.inner
			.pay_lightning_offer_with(offer_obj, amount, lightning_send_options(wait, retry_for_secs))
			.await?;
		self.lightning_send_status(resolved).await
	}

	/// Pay to a Lightning Address (`user@domain`). Resolves the address to a
	/// BOLT11 invoice via LNURL-pay and pays it. `comment` is forwarded as
	/// the LNURL-pay comment field; the endpoint may reject or truncate it.
	///
	/// Available on every target: `bark` resolves LNURL over its HTTP client,
	/// which on wasm is the browser's `fetch` — so in a browser the endpoint
	/// must allow cross-origin requests, or this fails with a network error.
	pub async fn pay_lightning_address(
		&self,
		lightning_address: String,
		amount_sats: u64,
		comment: Option<String>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::LightningSendStatus, Error> {
		let addr: bark::lnurllib::lightning_address::LightningAddress = lightning_address
			.trim()
			.parse()
			.context("invalid lightning address")?;
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let resolved = self
			.inner
			.pay_lightning_address_with(
				&addr, amount, comment.as_deref(), lightning_send_options(wait, retry_for_secs),
			)
			.await?;
		self.lightning_send_status(resolved).await
	}

	/// Pay a raw LNURL-pay link (`lnurl1…`). Resolves the LNURL-pay endpoint
	/// to a BOLT11 invoice and pays it. Errors if the link decodes to a
	/// non-pay LNURL (auth, withdraw, channel).
	///
	/// Same cross-origin caveat as [`Self::pay_lightning_address`] in
	/// browsers.
	pub async fn pay_lnurl(
		&self,
		lnurl: String,
		amount_sats: u64,
		comment: Option<String>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::LightningSendStatus, Error> {
		let lnurl: bark::lnurllib::lnurl::LnUrl =
			lnurl.trim().parse().context("invalid lnurl")?;
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let resolved = self
			.inner
			.pay_lnurl_with(
				&lnurl, amount, comment.as_deref(), lightning_send_options(wait, retry_for_secs),
			)
			.await?;
		self.lightning_send_status(resolved).await
	}

	/// Resolve the [`types::LightningSendStatus`] for a just-initiated send.
	/// `bark` now returns only the resolved [`Invoice`] from `pay_lightning_*`,
	/// so the send state is read back from the state machine by payment hash.
	pub(crate) async fn lightning_send_status(
		&self,
		invoice: Invoice,
	) -> Result<types::LightningSendStatus, Error> {
		let state = self
			.inner
			.lightning_send_state(invoice.payment_hash())
			.await?;
		Ok(state.into())
	}

	pub async fn check_lightning_payment(
		&self,
		payment_hash: String,
		wait: bool,
	) -> Result<types::LightningSendStatus, Error> {
		let payment_hash_obj =
			PaymentHash::from_str(&payment_hash).context("invalid payment hash")?;
		let state = self
			.inner
			.check_lightning_payment(payment_hash_obj, wait)
			.await?;
		Ok(state.into())
	}

	/// Read-only triage of a payment hash without driving the send forward.
	/// Use this to poll progress after initiating a payment with `wait = false`.
	/// Unlike [`Self::check_lightning_payment`], this never advances the action.
	pub async fn lightning_send_state(
		&self,
		payment_hash: String,
	) -> Result<types::LightningSendStatus, Error> {
		let payment_hash_obj =
			PaymentHash::from_str(&payment_hash).context("invalid payment hash")?;
		let state = self.inner.lightning_send_state(payment_hash_obj).await?;
		Ok(state.into())
	}

	/// Cheap "has this invoice ever been paid?" check, answered from the local
	/// `bark_paid_invoice` fact table without consulting the server.
	pub async fn is_invoice_paid(&self, payment_hash: String) -> Result<bool, Error> {
		let payment_hash_obj =
			PaymentHash::from_str(&payment_hash).context("invalid payment hash")?;
		Ok(self.inner.is_invoice_paid(payment_hash_obj).await?)
	}

	pub async fn pending_lightning_sends(&self) -> Result<Vec<types::LightningSend>, Error> {
		Ok(self
			.inner
			.pending_lightning_sends()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	/// List failed lightning sends whose HTLC revocation also failed.
	pub async fn stuck_failed_lightning_sends(
		&self,
	) -> Result<Vec<types::LightningSend>, Error> {
		Ok(self
			.inner
			.stuck_failed_lightning_sends()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	/// Opt an individual stuck send into auto-exiting its HTLCs as they approach
	/// expiry.
	pub async fn allow_lightning_send_to_exit(
		&self,
		payment_hash: String,
	) -> Result<(), Error> {
		let payment_hash_obj =
			PaymentHash::from_str(&payment_hash).context("invalid payment hash")?;
		self.inner
			.allow_lightning_send_to_exit(payment_hash_obj)
			.await?;
		Ok(())
	}

	// ------------------------------------------------------------------------
	// Lightning (receive)
	// ------------------------------------------------------------------------

	/// Create an invoice for an incoming lightning payment.
	///
	/// `expiry_secs` is how long the invoice can be paid for. It defaults to,
	/// and cannot exceed, the Ark server's invoice expiry; creating the invoice
	/// fails if the server does not honour it. Must be at least 1.
	pub async fn bolt11_invoice(
		&self,
		amount_sats: u64,
		description: Option<String>,
		token: Option<String>,
		expiry_secs: Option<u64>,
	) -> Result<types::LightningInvoice, Error> {
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let invoice = self
			.inner
			.bolt11_invoice_builder()
			.amount(amount)
			.description(description)
			.expiry(invoice_expiry(expiry_secs)?)
			.token(token)
			.build()
			.await?;
		Ok(types::LightningInvoice {
			invoice: invoice.to_string(),
			payment_hash: invoice.payment_hash().to_string(),
			amount_sats,
		})
	}

	/// Create an invoice whose claimed VTXO is delivered to `claim_destination`
	/// (an Ark address), letting the recipient receive while offline.
	///
	/// The claim is signed directly to that address's own policy, so this wallet
	/// never holds a key that can spend the funds and cannot redirect them. It
	/// can still strand them: delivering the signed output to the destination's
	/// mailbox is a separate step only this wallet can perform, and nobody else
	/// can discover or recover that output until it happens. Delivery resumes
	/// automatically on restart, so a crash recovers on its own — but while this
	/// wallet stays offline the destination cannot claim funds already signed to
	/// it. Running this for someone else means they trust you to come back
	/// online and deliver, not that they trust you with custody.
	///
	/// A `claim_destination` owned by this wallet is claimed locally instead of
	/// going through its mailbox.
	///
	/// `expiry_secs` works as in [`Self::bolt11_invoice`].
	pub async fn bolt11_invoice_for_address(
		&self,
		amount_sats: u64,
		claim_destination: String,
		description: Option<String>,
		token: Option<String>,
		expiry_secs: Option<u64>,
	) -> Result<types::LightningInvoice, Error> {
		let addr: ark::Address = claim_destination
			.parse()
			.context("invalid ark address")?;
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let invoice = self
			.inner
			.bolt11_invoice_builder()
			.amount(amount)
			.claim_destination(addr)
			.description(description)
			.expiry(invoice_expiry(expiry_secs)?)
			.token(token)
			.build()
			.await?;
		Ok(types::LightningInvoice {
			invoice: invoice.to_string(),
			payment_hash: invoice.payment_hash().to_string(),
			amount_sats,
		})
	}

	pub async fn try_claim_all_lightning_receives(
		&self,
		wait: bool,
	) -> Result<Vec<types::LightningReceive>, Error> {
		let receives = self.inner.try_claim_all_lightning_receives(wait).await?;
		Ok(receives.into_iter().map(Into::into).collect())
	}

	pub async fn pending_lightning_receives(
		&self,
	) -> Result<Vec<types::LightningReceive>, Error> {
		Ok(self
			.inner
			.pending_lightning_receives()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn claimable_lightning_receive_balance_sats(&self) -> Result<u64, Error> {
		Ok(self
			.inner
			.claimable_lightning_receive_balance()
			.await?
			.to_sat())
	}

	/// Triage a payment hash: settled or in-progress. Errors if no lightning
	/// receive is known for this payment hash.
	pub async fn lightning_receive_state(
		&self,
		payment_hash: String,
	) -> Result<types::LightningReceive, Error> {
		let payment_hash_obj =
			PaymentHash::from_str(&payment_hash).context("invalid payment hash")?;
		Ok(self
			.inner
			.lightning_receive_state(payment_hash_obj)
			.await?
			.into())
	}

	pub async fn try_claim_lightning_receive(
		&self,
		payment_hash: String,
		wait: bool,
	) -> Result<types::LightningReceive, Error> {
		let payment_hash_obj =
			PaymentHash::from_str(&payment_hash).context("invalid payment hash")?;
		let state = self
			.inner
			.try_claim_lightning_receive(payment_hash_obj, wait)
			.await?;
		Ok(state.into())
	}

	pub async fn cancel_lightning_receive(&self, payment_hash: String) -> Result<(), Error> {
		let payment_hash_obj =
			PaymentHash::from_str(&payment_hash).context("invalid payment hash")?;
		self.inner
			.cancel_lightning_receive(payment_hash_obj)
			.await?;
		Ok(())
	}

	/// Force-exit an unfinished lightning receive.
	pub async fn attempt_lightning_receive_exit(
		&self,
		payment_hash: String,
	) -> Result<(), Error> {
		let payment_hash_obj =
			PaymentHash::from_str(&payment_hash).context("invalid payment hash")?;
		self.inner
			.attempt_lightning_receive_exit(payment_hash_obj)
			.await?;
		Ok(())
	}

	// ------------------------------------------------------------------------
	// Arkoor
	// ------------------------------------------------------------------------

	/// Send an out-of-round payment to an Ark address.
	///
	/// An address this bark cannot deliver to (see
	/// [`Self::validate_arkoor_address`]) is rejected up front, leaving the
	/// selected VTXOs spendable, rather than cosigned and then retried forever.
	///
	/// Returns the id of the movement that records the payment.
	pub async fn send_arkoor_payment(
		&self,
		ark_address: String,
		amount_sats: u64,
	) -> Result<u32, Error> {
		let addr: ark::Address = ark_address.parse().context("invalid ark address")?;
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let movement_id = self.inner.send_arkoor_payment(&addr, amount).await?;
		Ok(movement_id.0)
	}

	/// Whether this wallet can pay `address` out-of-round: same network and
	/// server, a VTXO policy arkoor can pay to, and only delivery mechanisms
	/// this bark supports. An address listing no delivery mechanism at all is
	/// valid — that is the receiver's explicit choice, and a send to it
	/// succeeds without attempting delivery.
	///
	/// Errors only when `address` does not parse; a `false` means the parsed
	/// address fails one of the checks above. Requires a server connection.
	pub async fn validate_arkoor_address(&self, address: String) -> Result<bool, Error> {
		let addr: ark::Address = address.parse().context("invalid ark address")?;
		Ok(self.inner.validate_arkoor_address(&addr).await.is_ok())
	}

	// ------------------------------------------------------------------------
	// Onchain send (from offchain balance)
	// ------------------------------------------------------------------------

	/// Send `amount_sats` from the offchain balance to an onchain address,
	/// as an offboard. Returns the offboard txid and its movement id.
	pub async fn send_onchain(
		&self,
		address: String,
		amount_sats: u64,
	) -> Result<types::OffboardResult, Error> {
		let addr = parse_address(&address, self.inner.network().await?)?;
		let amount = bitcoin::Amount::from_sat(amount_sats);
		Ok(self.inner.send_onchain(addr, amount).await?.into())
	}

	// ------------------------------------------------------------------------
	// Payment requests
	// ------------------------------------------------------------------------

	/// Parse any payment string bark understands: a BIP 321 `bitcoin:` URI, a
	/// `lightning:` URI (any case), a BOLT11 invoice, a BOLT12 offer, a
	/// lightning address, an LNURL-pay link or LUD-17 `lnurlp://` URI, an Ark
	/// address, a bitcoin address or a hex output script. Surrounding
	/// whitespace is not trimmed.
	///
	/// Problems with a single option (wrong network, an Ark address of
	/// another server, an amount mismatch) are reported in that option's
	/// `errors`. Errors only when nothing in the string can be paid at all.
	/// Checking an Ark address needs a server connection.
	pub async fn parse_payment_request(
		&self,
		payment: String,
	) -> Result<types::PaymentRequest, Error> {
		Ok(self.inner.parse_payment_request(&payment).await?.into())
	}

	/// Estimate the fee of paying `amount_sats` to `method`.
	pub async fn estimate_payment_fee(
		&self,
		method: types::PaymentMethod,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let method = method.to_bark().context("invalid payment method")?;
		// bark assumes a bitcoin address is on the wallet's network here, so
		// check it like `send_payment` does rather than estimate an unpayable fee.
		if let bark::movement::PaymentMethod::Bitcoin(address) = &method {
			let network = self.inner.network().await?;
			address
				.clone()
				.require_network(network)
				.with_context(|| format!("bitcoin address is not valid on {}", network))?;
		}
		let option = bark::AvailablePaymentMethod { method, errors: vec![] };
		let amount = bitcoin::Amount::from_sat(amount_sats);
		Ok(self.inner.estimate_payment_fee(&option, amount).await?.into())
	}

	/// Pay `method` over the matching rail: Ark, lightning or onchain.
	///
	/// `amount_sats` is required for addresses and LNURL, and for invoices
	/// and offers without an amount. `comment` only reaches lightning
	/// addresses and LNURL. `wait` and `retry_for_secs` only affect
	/// lightning; `retry_for_secs` is as in the `pay_*` methods.
	pub async fn send_payment(
		&self,
		method: types::PaymentMethod,
		amount_sats: Option<u64>,
		comment: Option<String>,
		wait: bool,
		retry_for_secs: Option<u64>,
	) -> Result<types::PaymentResult, Error> {
		let method = method.to_bark().context("invalid payment method")?;
		let amount = amount_sats.map(bitcoin::Amount::from_sat);
		let opts = lightning_send_options(wait, retry_for_secs);
		Ok(self.inner.send_payment_with(&method, amount, comment, opts).await?.into())
	}

	/// Build a BIP 321 `bitcoin:` URI with a new Ark address, a new BOLT11
	/// invoice (when there is an amount) and the caller's onchain address,
	/// as `options` selects.
	pub async fn bip321_uri(
		&self,
		options: types::Bip321UriOptions,
	) -> Result<types::Bip321Uri, Error> {
		let network = self.inner.network().await?;
		// Checked before anything is derived, so a bad address doesn't use
		// up an Ark address or register an invoice.
		let onchain = options
			.onchain_address
			.as_deref()
			.map(|a| parse_address(a, network))
			.transpose()?;
		let amount = options.amount_sats.map(bitcoin::Amount::from_sat);
		let lightning = options.lightning && amount.is_some();

		if !options.ark && !lightning && onchain.is_none() {
			return Err(anyhow::anyhow!(
				"the URI would have no destination: include ark, or lightning with an amount, \
				 or pass an onchain address"
			).into());
		}

		let mut uri = if options.ark || lightning {
			// The builder borrows the wallet mutably; `bark::Wallet` is an
			// `Arc` handle, so a clone is the same wallet.
			let mut wallet = self.inner.clone();
			let mut builder = wallet.bip321_uri().ark(options.ark).lightning_bolt11(lightning);
			if let Some(amount) = amount {
				builder = builder.amount(amount);
			}
			if let Some(label) = options.label {
				builder = builder.label(label);
			}
			if let Some(message) = options.message {
				builder = builder.message(message);
			}
			builder.build().await?
		} else {
			// Not through the builder: it debug-asserts that the URI has a
			// destination before the onchain address is added below.
			let mut uri = bark::payment_request::BarkBip321Uri::new();
			if let Some(amount) = amount {
				uri.set_amount(amount).context("invalid amount")?;
			}
			if let Some(label) = options.label {
				uri.set_label(label);
			}
			if let Some(message) = options.message {
				uri.set_message(message);
			}
			uri
		};

		if let Some(address) = onchain {
			add_onchain_address(&mut uri, address, network)?;
		}
		uri.validate().context("invalid BIP 321 URI")?;

		Ok((&uri).into())
	}

	// ------------------------------------------------------------------------
	// History
	// ------------------------------------------------------------------------

	pub async fn history(&self) -> Result<Vec<types::Movement>, Error> {
		Ok(self
			.inner
			.history()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn history_by_payment_method(
		&self,
		payment_method_type: String,
		payment_method_value: String,
	) -> Result<Vec<types::Movement>, Error> {
		let payment_method = bark::movement::PaymentMethod::from_type_value(
			&payment_method_type,
			&payment_method_value,
		)
		.context("Invalid payment method")?;

		Ok(self
			.inner
			.history_by_payment_method(&payment_method)
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	// ------------------------------------------------------------------------
	// Refresh
	// ------------------------------------------------------------------------

	pub async fn refresh_vtxos(&self, vtxo_ids: Vec<String>) -> Result<Option<String>, Error> {
		let ids: Result<Vec<_>, _> = vtxo_ids
			.iter()
			.map(|id| {
				id.parse::<VtxoId>().context("invalid vtxo id")
			})
			.collect();
		let result = self.inner.refresh_vtxos(ids?).await?;
		Ok(result.map(|s| format!("{:?}", s)))
	}

	pub async fn maintenance_refresh(&self) -> Result<Option<String>, Error> {
		let result = self.inner.maintenance_refresh().await?;
		Ok(result.map(|s| format!("{:?}", s)))
	}

	pub async fn refresh_vtxos_delegated(
		&self,
		vtxo_ids: Vec<String>,
	) -> Result<Option<types::RoundState>, Error> {
		let ids: Result<Vec<_>, _> = vtxo_ids.iter().map(|s| s.parse::<VtxoId>()).collect();
		let ids = ids.context("invalid VTXO id")?;

		let state = self
			.inner
			.refresh_vtxos_delegated(ids)
			.await?;
		Ok(state.map(|s| s.into()))
	}

	/// Schedule a delegated refresh for `scheduled_height` instead of the next
	/// round. The refresh fee is priced against the VTXO's remaining lifetime
	/// at that height, and the server's fee table charges less the closer a
	/// VTXO is to expiry, so scheduling further out never costs more than
	/// refreshing now. The height is used verbatim: one at or below the current
	/// tip just prices higher and becomes eligible for the next round, and the
	/// server rejects a height at or past any input VTXO's expiry.
	pub async fn refresh_vtxos_scheduled(
		&self,
		vtxo_ids: Vec<String>,
		scheduled_height: u32,
	) -> Result<Option<types::RoundState>, Error> {
		let ids: Result<Vec<_>, _> = vtxo_ids.iter().map(|s| s.parse::<VtxoId>()).collect();
		let ids = ids.context("invalid VTXO id")?;

		let state = self
			.inner
			.refresh_vtxos_scheduled(ids, scheduled_height.into())
			.await?;
		Ok(state.map(|s| s.into()))
	}

	// ------------------------------------------------------------------------
	// Recovery
	// ------------------------------------------------------------------------

	/// Recover the given VTXO ids from the server: fetch each one, keep the
	/// ones this wallet owns and that are still spendable, and import them.
	///
	/// Takes known ids only — the full recovery from seed is internal to bark,
	/// starts at wallet open and resumes on every sync (see
	/// [`Self::recovery_status`] and [`Self::pending_recovery`]). Use this to
	/// retry ids a previous recovery reported as `failed` or `abandoned`; a
	/// VTXO an earlier recovery left locked is tried again.
	///
	/// Fails while a recovery from seed is being driven, as both work on the
	/// same locked VTXOs.
	///
	/// `gap_limit` overrides [`Config::vtxo_key_gap_limit`] for the key scan
	/// that decides which of `vtxo_ids` this wallet owns. Widen it to reach ids
	/// a previous scan bucketed as `foreign`.
	pub async fn recover_vtxos(
		&self,
		vtxo_ids: Vec<String>,
		gap_limit: Option<u32>,
	) -> Result<types::RecoveryReport, Error> {
		let ids: Result<Vec<_>, _> = vtxo_ids
			.iter()
			.map(|id| id.parse::<VtxoId>().context("invalid vtxo id"))
			.collect();

		let report = self.inner.recover_vtxos(ids?, gap_limit).await?;
		Ok((&report).into())
	}

	/// The report of the recovery from seed in progress, or `None` once it is
	/// done (or if none ever ran). Its `failed` VTXOs are the ones still
	/// missing: they are kept locked until the server gives their status.
	///
	/// When a recovery resumed after open is done, bark only logs its final
	/// report; it cannot be read here. VTXOs it gave up on (`abandoned`) stay
	/// locked, so they still show in [`Self::vtxos`].
	pub async fn pending_recovery(&self) -> Result<Option<types::RecoveryReport>, Error> {
		let recovery = self.inner.pending_recovery().await?;
		Ok(recovery.map(|r| (&r.report).into()))
	}

	/// Drive the recovery from seed in progress, if any, until it is done or
	/// parks again. Does nothing while another drive holds its lock.
	///
	/// This already runs as part of [`Self::sync`]; expose it so callers can
	/// resume the recovery on demand.
	pub async fn sync_pending_recovery(&self) -> Result<(), Error> {
		self.inner.sync_pending_recovery().await?;
		Ok(())
	}

	// ------------------------------------------------------------------------
	// Info
	// ------------------------------------------------------------------------

	pub async fn properties(&self) -> Result<types::WalletProperties, Error> {
		Ok(self.inner.properties().await?.into())
	}

	pub fn fingerprint(&self) -> String {
		self.inner.fingerprint().to_string()
	}

	pub async fn network(&self) -> Result<types::Network, Error> {
		Ok(self.inner.network().await?.into())
	}

	pub fn config(&self) -> Config {
		let cfg = self.inner.config();
		Config {
			server_address: cfg.server_address.clone(),
			// Credentials are write-only across the FFI: upstream keeps the
			// password in a Secret so it stays out of Debug, and handing it
			// back here put it straight into a printable record.
			#[allow(deprecated)]
			server_access_token: None,
			esplora_address: cfg.esplora_address.clone(),
			bitcoind_address: cfg.bitcoind_address.clone(),
			bitcoind_cookiefile: cfg.bitcoind_cookiefile.as_ref()
				.map(|p| p.to_string_lossy().to_string()),
			bitcoind_user: cfg.bitcoind_user.clone(),
			bitcoind_pass: None,
			vtxo_refresh_expiry_threshold: Some(cfg.vtxo_refresh_expiry_threshold.to_u16()),
			vtxo_exit_margin: Some(cfg.vtxo_exit_margin.to_u16()),
			board_lifetime: Some(cfg.board_lifetime.to_u16()),
			htlc_recv_claim_delta: Some(cfg.htlc_recv_claim_delta.to_u16()),
			fallback_fee_rate: cfg.fallback_fee_rate.map(|r| r.to_sat_per_kwu()),
			round_tx_required_confirmations: Some(cfg.round_tx_required_confirmations.to_u32()),
			daemon_sync_interval_secs: Some(cfg.daemon_sync_interval_secs),
			offboard_required_confirmations: Some(cfg.offboard_required_confirmations.to_u32()),
			daemon_manual_sync: Some(cfg.daemon_manual_sync),
			lightning_receive_claim_retries: Some(cfg.lightning_receive_claim_retries),
			user_agent: cfg.user_agent.clone(),
			vtxo_key_gap_limit: Some(cfg.vtxo_key_gap_limit),
		}
	}

	pub async fn ark_info(&self) -> Option<types::ArkInfo> {
		match self.inner.ark_info().await {
			Ok(Some(info)) => Some((&info).into()),
			_ => None,
		}
	}

	pub async fn next_round_start_time(&self) -> Result<u64, Error> {
		let system_time = self.inner.next_round_start_time().await?;
		Ok(system_time
			.duration_since(std::time::UNIX_EPOCH)
			.expect("next round time should be after Unix epoch")
			.as_secs())
	}

	// ------------------------------------------------------------------------
	// Boarding (requires onchain wallet)
	// ------------------------------------------------------------------------

	/// A board builder, expiring at `expiry_height` when given.
	///
	/// Without one, the board VTXO expires `Config.board_lifetime` blocks from
	/// the tip, capped at the server's VTXO lifetime. An expiry beyond the
	/// server's VTXO lifetime, or too close to the tip to confirm and register
	/// in time, is refused.
	fn board_builder(&self, expiry_height: Option<u32>) -> bark::BoardBuilder<'_> {
		let builder = self.inner.board();
		match expiry_height {
			Some(height) => builder.expiry(height.into()),
			None => builder,
		}
	}

	/// Board `amount_sats` from the onchain wallet. See [`Self::board_builder`]
	/// for `expiry_height`.
	pub async fn board_amount(
		&self,
		amount_sats: u64,
		expiry_height: Option<u32>,
	) -> Result<types::PendingBoard, Error> {
		let amount = bitcoin::Amount::from_sat(amount_sats);
		info!("[BOARD] Boarding {} sats into Ark...", amount_sats);

		let pb = self
			.board_builder(expiry_height)
			.amount(amount)
			.build()
			.await
			.context("Board failed")?;

		let txid = pb.funding_tx.compute_txid();
		let vtxo_id = pb.vtxos.first().map(|v| v.to_string()).unwrap_or_default();
		info!(
			"[BOARD] Board transaction created: {} (VTXO ID: {})",
			txid,
			vtxo_id
		);

		Ok(pb.into())
	}

	/// Board all funds of the onchain wallet. See [`Self::board_builder`] for
	/// `expiry_height`.
	pub async fn board_all(&self, expiry_height: Option<u32>) -> Result<types::PendingBoard, Error> {
		info!("[BOARD] Boarding ALL funds into Ark...");

		let pb = self
			.board_builder(expiry_height)
			.all()
			.build()
			.await
			.context("Board all failed")?;

		let txid = pb.funding_tx.compute_txid();
		let vtxo_id = pb.vtxos.first().map(|v| v.to_string()).unwrap_or_default();
		info!(
			"[BOARD] Board transaction created: {} (VTXO ID: {}, amount: {} sats)",
			txid,
			vtxo_id,
			pb.amount.to_sat()
		);

		Ok(pb.into())
	}

	/// Derive a fresh key and return the address to fund a board with from
	/// elsewhere, e.g. as a payjoin receiver. Persist the returned info and
	/// pass it to [`Self::board_psbt`] with the funding PSBT. See
	/// [`Self::board_builder`] for `expiry_height`.
	pub async fn board_funding_address(
		&self,
		expiry_height: Option<u32>,
	) -> Result<types::BoardFundingInfo, Error> {
		let funding = self
			.board_builder(expiry_height)
			.funding_address()
			.await
			.context("Failed to get board funding address")?;

		info!(
			"[BOARD] Board funding address: {} (expiry height: {})",
			funding.address(), funding.expiry_height(),
		);

		types::BoardFundingInfo::try_from(&funding)
	}

	/// Rebuild the funding info of a funding address made before bark-ffi
	/// returned `user_pubkey`, from the `keypair_index` and `expiry_height`
	/// stored alongside it.
	///
	/// Only for boards funded through the old `board_funding_address`. If the
	/// server's key or exit delta changed since, the rebuilt address won't
	/// match and [`Self::board_psbt`] refuses the PSBT.
	pub async fn legacy_board_funding_address(
		&self,
		keypair_index: u32,
		expiry_height: u32,
	) -> Result<types::BoardFundingInfo, Error> {
		let keypair = self
			.inner
			.peek_keypair(keypair_index)
			.await
			.context("Unknown board keypair index")?;

		#[allow(deprecated)]
		let funding = self
			.inner
			.legacy_board_funding_address(keypair.public_key(), expiry_height.into())
			.await
			.context("Failed to rebuild board funding address")?;

		types::BoardFundingInfo::try_from(&funding)
	}

	/// Board from a funding PSBT paying the address of `funding`, made by
	/// [`Self::board_funding_address`].
	///
	/// A finalized PSBT is broadcast by bark; an unfinalized one leaves the
	/// broadcast to another party and bark waits for the transaction to
	/// appear. The board commits to the PSBT's txid, so if the other party
	/// changes the transaction, call this again with the new PSBT and the
	/// same `funding`.
	///
	/// Fails once `funding` is too close to its expiry height; make a new
	/// funding address then.
	pub async fn board_psbt(
		&self,
		psbt_base64: String,
		funding: types::BoardFundingInfo,
	) -> Result<types::PendingBoard, Error> {
		use bitcoin::base64::prelude::*;
		use bitcoin::psbt::Psbt;

		info!(
			"[BOARD] Boarding from funding PSBT (address: {}, expiry height: {})...",
			funding.address, funding.expiry_height
		);

		let psbt_bytes = BASE64_STANDARD
			.decode(&psbt_base64)
			.context("Invalid base64")?;
		let psbt = Psbt::deserialize(&psbt_bytes).context("Invalid PSBT")?;

		let funding = bark::BoardFundingSession::try_from(funding)?;

		let pb = self
			.inner
			.board_psbt(psbt, &funding)
			.await
			.context("Board psbt failed")?;

		let txid = pb.funding_tx.compute_txid();
		let vtxo_id = pb.vtxos.first().map(|v| v.to_string()).unwrap_or_default();
		info!(
			"[BOARD] Board transaction created: {} (VTXO ID: {}, amount: {} sats)",
			txid,
			vtxo_id,
			pb.amount.to_sat()
		);

		Ok(pb.into())
	}

	pub async fn sync_pending_boards(&self) -> Result<(), Error> {
		info!("[BOARD] Syncing pending boards...");
		self.inner
			.sync_pending_boards()
			.await
			.context("Sync pending boards failed")?;
		info!("[BOARD] Pending boards synced");
		Ok(())
	}

	pub async fn pending_boards(&self) -> Result<Vec<types::PendingBoard>, Error> {
		Ok(self
			.inner
			.pending_boards()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn pending_board_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		Ok(self
			.inner
			.pending_board_vtxos()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn pending_round_input_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		Ok(self
			.inner
			.pending_round_input_vtxos()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn pending_lightning_send_vtxos(&self) -> Result<Vec<types::Vtxo>, Error> {
		Ok(self
			.inner
			.pending_lightning_send_vtxos()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	// ------------------------------------------------------------------------
	// Unilateral Exits (requires onchain wallet)
	// ------------------------------------------------------------------------

	pub async fn start_exit_for_entire_wallet(&self) -> Result<(), Error> {
		info!("[EXIT] Starting unilateral exit for entire wallet...");
		self.inner
			.exit_mgr()
			.start_exit_for_entire_wallet()
			.await
			.context("Start exit failed")?;
		info!("[EXIT] Exit initiated - call sync_exits() periodically to progress");
		Ok(())
	}

	pub async fn sync_exits(&self) -> Result<(), Error> {
		info!("[EXIT] Syncing exits...");
		self.inner
			.sync_exits()
			.await
			.context("Sync exits failed")?;
		info!("[EXIT] Exits synced");
		Ok(())
	}

	pub async fn progress_exits(
		&self,
		fee_rate_sat_per_vb: Option<u64>,
	) -> Result<Vec<types::ExitProgressStatus>, Error> {
		info!("[EXIT] Progressing exits...");

		let fee_rate = checked_fee_rate(fee_rate_sat_per_vb)?;

		let result = self
			.inner
			.exit_mgr()
			.progress_exits_with_cpfp(&self.inner, fee_rate)
			.await
			.context("Progress exits failed")?;

		let statuses = result
			.unwrap_or_default()
			.into_iter()
			.map(Into::into)
			.collect();
		info!("[EXIT] Exits progressed");
		Ok(statuses)
	}

	/// Parse VTXO id strings and load each VTXO from the wallet in bare form.
	///
	/// Ids are parsed up front so a malformed one fails before any lookup runs.
	async fn bare_vtxos_by_id(
		&self,
		vtxo_ids: &[String],
	) -> Result<Vec<ark::Vtxo<ark::vtxo::Bare>>, Error> {
		let ids = parse_vtxo_ids(vtxo_ids)?;

		let mut vtxos = Vec::with_capacity(ids.len());
		for id in ids {
			let vtxo = self
				.inner
				.get_vtxo_by_id(id)
				.await
				.with_context(|| format!("VTXO not found: {}", id))?;
			vtxos.push(vtxo.vtxo.to_bare());
		}

		Ok(vtxos)
	}

	pub async fn start_exit_for_vtxos(&self, vtxo_ids: Vec<String>) -> Result<(), Error> {
		info!("[EXIT] Starting exit for {} VTXOs...", vtxo_ids.len());

		let vtxos = self.bare_vtxos_by_id(&vtxo_ids).await?;

		self.inner
			.exit_mgr()
			.start_exit_for_vtxos(&vtxos)
			.await
			.context("Start exit for VTXOs failed")?;

		info!("[EXIT] Exit initiated for {} VTXOs", vtxo_ids.len());
		Ok(())
	}

	/// Like [`Self::start_exit_for_vtxos`], but skips dust and standardness
	/// checks.
	///
	/// Only use this when the VTXOs are already onchain, or when broadcasting
	/// through a node that accepts non-standard transactions — otherwise the
	/// resulting exit transactions may be unrelayable.
	pub async fn start_exit_for_vtxos_including_non_standard(
		&self,
		vtxo_ids: Vec<String>,
	) -> Result<(), Error> {
		info!(
			"[EXIT] Starting exit (non-standard allowed) for {} VTXOs...",
			vtxo_ids.len(),
		);

		let vtxos = self.bare_vtxos_by_id(&vtxo_ids).await?;

		self.inner
			.exit_mgr()
			.start_exit_for_vtxos_including_non_standard(&vtxos)
			.await
			.context("Start exit for VTXOs failed")?;

		info!("[EXIT] Exit initiated for {} VTXOs", vtxo_ids.len());
		Ok(())
	}

	/// Cancel a unilateral exit that is still in its abortable window.
	///
	/// Starting an exit never changes the VTXO's state, so there is nothing to
	/// undo on the VTXO side: it stays spendable and a fresh exit can be
	/// started later. If the caller locked the VTXO themselves after starting
	/// the exit (see [`Self::lock_vtxos`]), they are responsible for unlocking
	/// it — this method deliberately does not, since it cannot know whether the
	/// lock was theirs.
	///
	/// Cancelling an already-cancelled exit succeeds, so retries are safe.
	///
	/// Expected refusals (already claimed, never exiting, transaction already
	/// broadcast) come back in the returned [`types::ExitCancelResult`] rather
	/// than as errors; `Err` is reserved for genuine faults such as a database
	/// failure or an unreachable chain source.
	pub async fn cancel_exit(
		&self,
		vtxo_id: String,
	) -> Result<types::ExitCancelResult, Error> {
		use bark::exit::ExitError;

		let id = vtxo_id.parse::<VtxoId>().context("invalid vtxo id")?;

		info!("[EXIT] Cancelling exit for VTXO {}...", id);

		match self.inner.exit_mgr().cancel_exit(id).await {
			Ok(()) => {
				info!("[EXIT] Exit cancelled for VTXO {}", id);
				Ok(types::ExitCancelResult::canceled())
			},
			Err(ExitError::NotExiting { .. }) => {
				info!("[EXIT] VTXO {} has no exit to cancel", id);
				Ok(types::ExitCancelResult::refused(
					types::ExitCancelFailure::NotExiting,
				))
			},
			Err(ExitError::CannotCancelExit { state, .. }) => {
				info!("[EXIT] Exit for VTXO {} is past cancellation ({:?})", id, state);
				Ok(types::ExitCancelResult::refused(
					types::ExitCancelFailure::TooLate { state: state.into() },
				))
			},
			Err(ExitError::ExitTxAlreadyBroadcast { txid, .. }) => {
				info!("[EXIT] Exit tx {} for VTXO {} already broadcast", txid, id);
				Ok(types::ExitCancelResult::refused(
					types::ExitCancelFailure::AlreadyBroadcast {
						txid: txid.to_string(),
					},
				))
			},
			Err(e) => Err(Error::from(anyhow::Error::new(e))),
		}
	}

	pub async fn list_claimable_exits(&self) -> Result<Vec<types::ExitVtxo>, Error> {
		let exit_guard = self.inner.exit_mgr();
		let claimable = exit_guard.list_claimable().await;
		Ok(claimable.iter().map(Into::into).collect())
	}

	/// The exits bark is still progressing. A finished exit (claimed, canceled,
	/// or aborted because the VTXO was already spent or swept) leaves this list; use
	/// [`Self::list_finished_exits`] or [`Self::get_exit_status`] for those.
	pub async fn get_exit_vtxos(&self) -> Result<Vec<types::ExitVtxo>, Error> {
		let exit_guard = self.inner.exit_mgr();
		Ok(exit_guard
			.get_exit_vtxos()
			.await
			.iter()
			.map(Into::into)
			.collect())
	}

	/// Status of every exit this wallet ever started, live and finished.
	pub async fn list_all_exits(
		&self,
		include_history: bool,
		include_transactions: bool,
	) -> Result<Vec<types::ExitTransactionStatus>, Error> {
		let statuses = self
			.inner
			.exit_mgr()
			.list_all(include_history, include_transactions)
			.await
			.context("List exits failed")?;
		Ok(statuses.into_iter().map(Into::into).collect())
	}

	/// Status of the exits that are still progressing.
	pub async fn list_live_exits(
		&self,
		include_history: bool,
		include_transactions: bool,
	) -> Result<Vec<types::ExitTransactionStatus>, Error> {
		let statuses = self
			.inner
			.exit_mgr()
			.list_live(include_history, include_transactions)
			.await
			.context("List live exits failed")?;
		Ok(statuses.into_iter().map(Into::into).collect())
	}

	/// Status of the exits in a terminal state: claimed, canceled, or aborted
	/// because the VTXO was already spent or swept. These stay on disk, so a client can
	/// show which transactions and fees an exit involved after the fact.
	pub async fn list_finished_exits(
		&self,
		include_history: bool,
		include_transactions: bool,
	) -> Result<Vec<types::ExitTransactionStatus>, Error> {
		let statuses = self
			.inner
			.exit_mgr()
			.list_finished(include_history, include_transactions)
			.await
			.context("List finished exits failed")?;
		Ok(statuses.into_iter().map(Into::into).collect())
	}

	pub async fn has_pending_exits(&self) -> Result<bool, Error> {
		let exit_guard = self.inner.exit_mgr();
		Ok(exit_guard.has_pending_exits().await)
	}

	/// Sats in VTXOs whose exit has committed on chain but has not been
	/// claimed yet: `balance().pending_exit_sats`.
	pub async fn pending_exits_total_sats(&self) -> Result<u64, Error> {
		let balance = self.inner.balance().await.context("Failed to compute balance")?;
		Ok(balance.pending_exit.to_sat())
	}

	pub async fn all_exits_claimable_at_height(&self) -> Result<Option<u32>, Error> {
		let exit_guard = self.inner.exit_mgr();
		Ok(exit_guard.all_claimable_at_height().await.map(|h| h.to_u32()))
	}

	/// Status of one exit, live or finished. `None` if no exit was ever
	/// started for the VTXO.
	pub async fn get_exit_status(
		&self,
		vtxo_id: String,
		include_history: bool,
		include_transactions: bool,
	) -> Result<Option<types::ExitTransactionStatus>, Error> {
		let vtxo_id_parsed = vtxo_id
			.parse::<VtxoId>()
			.context("invalid vtxo id")?;

		let exit_guard = self.inner.exit_mgr();
		let status = exit_guard
			.get_exit_status(vtxo_id_parsed, include_history, include_transactions)
			.await
			.context("Get exit status failed")?;
		Ok(status.map(Into::into))
	}

	/// Build a PSBT claiming exited VTXOs to `address`.
	///
	/// Draining everything must be asked for with `drain_all`, so an id list a
	/// caller filtered down to nothing is an error rather than a sweep. Ids are
	/// parsed all-or-nothing; well-formed ids that are not claimable are
	/// skipped.
	pub async fn drain_exits(
		&self,
		vtxo_ids: Vec<String>,
		drain_all: bool,
		address: String,
		fee_rate_sat_per_vb: Option<u64>,
	) -> Result<types::ExitClaimTransaction, Error> {
		info!("[EXIT] Draining {} exits to {}...", vtxo_ids.len(), address);

		let addr = parse_address(&address, self.inner.network().await?)?;

		let fee_rate = checked_fee_rate(fee_rate_sat_per_vb)?;

		let exit_guard = self.inner.exit_mgr();
		let claimable = exit_guard.list_claimable().await;

		let to_drain: Vec<_> = match (drain_all, vtxo_ids.is_empty()) {
			(true, true) => claimable,
			(true, false) => return Err(
				"pass either drain_all or a list of vtxo ids, not both".into()
			),
			(false, true) => return Err(
				"no vtxo ids given; pass drain_all to claim every exit".into()
			),
			(false, false) => {
				// All-or-nothing: a malformed id used to be dropped silently.
				let requested_ids: std::collections::HashSet<_> =
					parse_vtxo_ids(&vtxo_ids)?.into_iter().collect();
				claimable
					.into_iter()
					.filter(|ev| requested_ids.contains(&ev.id()))
					.collect()
			},
		};

		if to_drain.is_empty() {
			return Err(anyhow::anyhow!("No claimable exits found").into());
		}

		// Report what the PSBT really spends. An id can stop being claimable
		// between `list_claimable_exits` and this call, so the caller must not
		// assume every requested id made it in. Compare parsed ids, so an id
		// spelled differently from bark's canonical form is not misreported.
		let drained: Vec<VtxoId> = to_drain.iter().map(|ev| ev.id()).collect();
		let skipped_vtxo_ids: Vec<String> = parse_vtxo_ids(&vtxo_ids)?
			.into_iter()
			.filter(|id| !drained.contains(id))
			.map(|id| id.to_string())
			.collect();
		let drained_ids: Vec<String> = drained.iter().map(|id| id.to_string()).collect();

		let psbt = exit_guard
			.drain_exits(&to_drain, &self.inner, addr, fee_rate)
			.await
			.context("Drain exits failed")?;

		let fee_sats = psbt.fee().context("Failed to get fee")?;

		let psbt_bytes = psbt.serialize();
		use bitcoin::base64::prelude::*;
		let psbt_base64 = BASE64_STANDARD.encode(&psbt_bytes);

		info!(
			"[EXIT] Drain PSBT created (fee: {} sats)",
			fee_sats.to_sat()
		);

		Ok(types::ExitClaimTransaction {
			psbt_base64,
			fee_sats: fee_sats.to_sat(),
			vtxo_ids: drained_ids,
			skipped_vtxo_ids,
		})
	}

	pub async fn sign_exit_claim_inputs(&self, psbt_base64: String) -> Result<String, Error> {
		use bitcoin::base64::prelude::*;
		use bitcoin::psbt::Psbt;

		let psbt_bytes = BASE64_STANDARD
			.decode(&psbt_base64)
			.context("Invalid base64")?;
		let mut psbt = Psbt::deserialize(&psbt_bytes).context("Invalid PSBT")?;

		let exit_guard = self.inner.exit_mgr();
		exit_guard
			.sign_exit_claim_inputs(&mut psbt, &self.inner)
			.await
			.context("Sign exit claim inputs failed")?;

		let signed_psbt_bytes = psbt.serialize();
		Ok(BASE64_STANDARD.encode(&signed_psbt_bytes))
	}

	/// The VTXOs an exit query is about: the given ids, or every spendable
	/// VTXO when `None`. `Some(vec![])` stays empty on purpose, so a caller
	/// that filtered its selection down to nothing never gets the whole
	/// wallet.
	async fn exit_query_vtxo_ids(&self, vtxo_ids: Option<Vec<String>>) -> Result<Vec<VtxoId>, Error> {
		match vtxo_ids {
			Some(ids) => parse_vtxo_ids(&ids),
			None => self.spendable_vtxo_ids().await,
		}
	}

	async fn spendable_vtxo_ids(&self) -> Result<Vec<VtxoId>, Error> {
		Ok(self
			.inner
			.spendable_vtxos()
			.await
			.context("Failed to list spendable VTXOs")?
			.into_iter()
			.map(|v| v.vtxo.id())
			.collect())
	}

	/// Sign, without broadcasting, the CPFP child of every exit transaction
	/// that still needs broadcasting to emergency-exit the given VTXOs, for as
	/// long as confirmed onchain funds last.
	///
	/// Mirrors bark-rest `POST /exits/presign`. `vtxo_ids` defaults to every
	/// spendable VTXO; duplicates resolve to their first occurrence.
	/// `fee_rate_sat_per_vb` defaults to the chain's *fast* rate. Syncs the
	/// onchain wallet and exits first, so the plan reflects current funds and
	/// chain state. See [`types::PresignedExits`] for how to execute it.
	///
	/// Nothing is broadcast and no funds are reserved, so a later onchain
	/// spend can invalidate the children. The onchain wallet does reveal the
	/// change addresses the children pay to. Needs the built-in onchain
	/// wallet: a custom (callback) onchain wallet cannot presign and fails.
	pub async fn presign_emergency_exit(
		&self,
		vtxo_ids: Option<Vec<String>>,
		fee_rate_sat_per_vb: Option<u64>,
	) -> Result<types::PresignedExits, Error> {
		let ids = self.exit_query_vtxo_ids(vtxo_ids).await?;
		let fee_rate = checked_fee_rate(fee_rate_sat_per_vb)?;

		info!("[EXIT] Presigning emergency exit for {} VTXOs...", ids.len());

		// Sign against current funds and exit transaction statuses, like
		// bark-rest.
		self.inner
			.sync_onchain()
			.await
			.context("Failed to sync onchain wallet")?;
		self.inner
			.sync_exits()
			.await
			.context("Failed to sync exits")?;

		let presigned = self
			.inner
			.presign_emergency_exit(&ids, fee_rate)
			.await
			.context("Failed to presign emergency exit")?;

		info!("[EXIT] Presigned {} waves", presigned.waves.len());
		Ok(presigned.into())
	}

	/// List every exit transaction of the given VTXOs still awaiting
	/// confirmation, so anyone can broadcast the exits on the user's behalf.
	///
	/// Mirrors bark-rest `GET /exits/remaining`. `vtxo_ids` defaults to every
	/// spendable VTXO. Read-only: nothing is signed and the onchain wallet is
	/// never touched. Works whether or not an exit was started. Statuses of
	/// started exits reflect the last [`Self::sync_exits`]; call it first for
	/// the current chain state.
	pub async fn remaining_exit_transactions(
		&self,
		vtxo_ids: Option<Vec<String>>,
	) -> Result<types::RemainingExitTransactions, Error> {
		let ids = self.exit_query_vtxo_ids(vtxo_ids).await?;

		let remaining = self
			.inner
			.remaining_exit_transactions(&ids)
			.await
			.context("Failed to list remaining exit transactions")?;

		Ok(types::RemainingExitTransactions::from_bark(remaining, &ids))
	}

	// ------------------------------------------------------------------------
	// Round Management
	// ------------------------------------------------------------------------

	pub async fn pending_round_states(&self) -> Result<Vec<types::RoundState>, Error> {
		Ok(self
			.inner
			.pending_round_states()
			.await?
			.into_iter()
			.map(Into::into)
			.collect())
	}

	pub async fn cancel_pending_round(&self, round_id: u32) -> Result<(), Error> {
		use bark::persist::models::RoundStateId;
		self.inner
			.cancel_pending_round(RoundStateId(round_id))
			.await?;
		Ok(())
	}

	pub async fn cancel_all_pending_rounds(&self) -> Result<(), Error> {
		self.inner.cancel_all_pending_rounds().await?;
		Ok(())
	}

	pub async fn progress_pending_rounds(&self) -> Result<(), Error> {
		self.inner.progress_pending_rounds(None).await?;
		Ok(())
	}

	// ------------------------------------------------------------------------
	// Server
	// ------------------------------------------------------------------------

	pub async fn reconnect_server(&self) -> Result<(), Error> {
		self.inner.reconnect_server().await?;
		Ok(())
	}

	// ------------------------------------------------------------------------
	// VTXO Expiry & Refresh Scheduling
	// ------------------------------------------------------------------------

	pub async fn get_first_expiring_vtxo_blockheight(&self) -> Result<Option<u32>, Error> {
		Ok(self.inner.get_first_expiring_vtxo_blockheight().await?.map(|h| h.to_u32()))
	}

	pub async fn get_next_required_refresh_blockheight(&self) -> Result<Option<u32>, Error> {
		Ok(self.inner.get_next_required_refresh_blockheight().await?.map(|h| h.to_u32()))
	}

	// ------------------------------------------------------------------------
	// Broadcasting
	// ------------------------------------------------------------------------

	pub async fn broadcast_tx(&self, tx_hex: String) -> Result<String, Error> {
		use bitcoin::consensus::encode::deserialize_hex;
		use bitcoin::Transaction;

		let tx: Transaction =
			deserialize_hex(&tx_hex).context("invalid transaction")?;

		let txid = tx.compute_txid();
		info!("[BROADCAST] Broadcasting transaction: {}", txid);

		self.inner
			.chain()
			.broadcast_tx(&tx)
			.await
			.context("Broadcast failed")?;

		info!("[BROADCAST] Transaction broadcasted successfully");
		Ok(txid.to_string())
	}

	// ------------------------------------------------------------------------
	// Mailbox identifiers (sync, no run_async)
	// ------------------------------------------------------------------------

	pub fn mailbox_identifier(&self) -> Result<String, Error> {
		let identifier = self.inner.mailbox_identifier();
		Ok(hex::encode(identifier.serialize()))
	}

	/// The network, mailbox id and VTXO xpub, as `bark debug-info` prints
	/// them, for support requests.
	pub async fn debug_info(&self) -> Result<types::DebugInfo, Error> {
		Ok(self.inner.debug_info().await?.into())
	}

	/// Hex-encoded authorization to read this wallet's mailbox.
	pub fn mailbox_authorization(&self, expiry_secs: u32) -> Result<String, Error> {
		let auth = self.inner.mailbox_authorization(mailbox_auth_expiry(expiry_secs)?);
		Ok(hex::encode(auth.serialize()))
	}

	// ------------------------------------------------------------------------
	// VTXO Import / Export
	// ------------------------------------------------------------------------

	/// Import a VTXO from its serialized form, as produced by
	/// [`Wallet::vtxo_encoded`] or bark-rest `GET /vtxos/{id}/encoded`.
	/// Accepts hex as well as base64.
	///
	/// The VTXO is stored in the state the server reports for it, so one that
	/// was already spent is recorded as spent rather than refused. See
	/// [`types::ImportVtxoArgs`] for the knobs; pass `None` for the defaults.
	pub async fn import_vtxo(
		&self,
		encoded_vtxo: String,
		args: Option<types::ImportVtxoArgs>,
	) -> Result<(), Error> {
		let vtxo = parse_vtxo(&encoded_vtxo)?;

		self.inner
			.import_vtxo(&vtxo, args.unwrap_or_default().into())
			.await
			.context("Failed to import VTXO")?;

		info!("[IMPORT] VTXO imported successfully");
		Ok(())
	}

	/// Import several VTXOs under a single key scan and a single write, which
	/// is why this is not just a loop over [`Self::import_vtxo`].
	///
	/// Returns the ids now held — whether this call stored them or found them
	/// already present — so a failed batch can be retried. One VTXO that cannot
	/// be imported discards the whole batch unless
	/// [`types::ImportVtxoArgs::allow_partial`] is set, in which case the ones
	/// that did import are kept and the failures are logged. That includes an
	/// encoding that does not decode as a VTXO.
	pub async fn import_vtxos(
		&self,
		encoded_vtxos: Vec<String>,
		args: Option<types::ImportVtxoArgs>,
	) -> Result<Vec<String>, Error> {
		let args = args.unwrap_or_default();
		let vtxos = decode_vtxos(&encoded_vtxos, args.allow_partial)?;

		let ids = self
			.inner
			.import_vtxos(&vtxos, args.into())
			.await
			.context("Failed to import VTXOs")?;

		info!("[IMPORT] {} VTXO(s) held after import", ids.len());
		Ok(ids.iter().map(|id| id.to_string()).collect())
	}

	/// Hex-encoded serialization of the full VTXO (genesis chain included),
	/// re-importable via [`Wallet::import_vtxo`]. Mirrors bark-rest
	/// `GET /vtxos/{id}/encoded`.
	pub async fn vtxo_encoded(&self, vtxo_id: String) -> Result<String, Error> {
		let id: VtxoId = vtxo_id.parse().context("invalid vtxo id")?;

		let vtxo = self
			.inner
			.get_full_vtxo(id)
			.await
			.context("Failed to export VTXO")?;

		Ok(vtxo.serialize_hex())
	}

	// ------------------------------------------------------------------------
	// Fee Estimation
	// ------------------------------------------------------------------------

	pub async fn estimate_board_fee(
		&self,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let estimate = self
			.inner
			.estimate_board_offchain_fee(amount)
			.await?;
		Ok(estimate.into())
	}

	pub async fn estimate_offboard_fee(
		&self,
		address: String,
		vtxo_ids: Vec<String>,
	) -> Result<types::FeeEstimate, Error> {
		let btc_addr = parse_address(&address, self.inner.network().await?)?;

		let ids: Result<Vec<_>, _> = vtxo_ids
			.iter()
			.map(|id| {
				id.parse::<VtxoId>().context("invalid vtxo id")
			})
			.collect();
		let ids = ids?;

		let mut vtxos = Vec::new();
		for id in ids {
			let vtxo = self
				.inner
				.get_vtxo_by_id(id)
				.await
				.context("VTXO not found")?;
			vtxos.push(vtxo);
		}

		let estimate = self
			.inner
			.estimate_offboard(&btc_addr, &vtxos)
			.await?;
		Ok(estimate.into())
	}

	pub async fn estimate_refresh_fee(
		&self,
		vtxo_ids: Vec<String>,
	) -> Result<types::FeeEstimate, Error> {
		let ids: Result<Vec<_>, _> = vtxo_ids
			.iter()
			.map(|id| {
				id.parse::<VtxoId>().context("invalid vtxo id")
			})
			.collect();
		let ids = ids?;

		let mut vtxos = Vec::new();
		for id in ids {
			let vtxo = self
				.inner
				.get_vtxo_by_id(id)
				.await
				.context("VTXO not found")?;
			vtxos.push(vtxo);
		}

		let estimate = self
			.inner
			.estimate_refresh_fee(&vtxos)
			.await?;
		Ok(estimate.into())
	}

	pub async fn estimate_lightning_send_fee(
		&self,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let estimate = self
			.inner
			.estimate_lightning_send_fee(amount)
			.await?;
		Ok(estimate.into())
	}

	pub async fn estimate_lightning_receive_fee(
		&self,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let estimate = self
			.inner
			.estimate_lightning_receive_fee(amount)
			.await?;
		Ok(estimate.into())
	}

	pub async fn estimate_arkoor_payment_fee(
		&self,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let amount = bitcoin::Amount::from_sat(amount_sats);
		let estimate = self
			.inner
			.estimate_arkoor_payment_fee(amount)
			.await?;
		Ok(estimate.into())
	}

	pub async fn estimate_offboard_all_fee(
		&self,
		address: String,
	) -> Result<types::FeeEstimate, Error> {
		let btc_addr = parse_address(&address, self.inner.network().await?)?;

		let estimate = self
			.inner
			.estimate_offboard_all(&btc_addr)
			.await?;
		Ok(estimate.into())
	}

	pub async fn estimate_send_onchain_fee(
		&self,
		address: String,
		amount_sats: u64,
	) -> Result<types::FeeEstimate, Error> {
		let btc_addr = parse_address(&address, self.inner.network().await?)?;

		let amount = bitcoin::Amount::from_sat(amount_sats);
		let estimate = self
			.inner
			.estimate_send_onchain(&btc_addr, amount)
			.await?;
		Ok(estimate.into())
	}

	/// Estimate the onchain cost of unilaterally (emergency) exiting VTXOs.
	///
	/// Mirrors bark-rest `GET /exits/fee`. An empty `vtxo_ids` prices exiting
	/// every spendable VTXO, i.e. the whole wallet. `fee_rate_sat_per_vb`
	/// applies to both legs; when `None`, the broadcast leg uses the chain's
	/// *fast* rate and the claim leg its *regular* rate. `destination` only
	/// affects the claim transaction's weight; when `None` a placeholder P2TR
	/// address on the wallet's network is used.
	///
	/// `fee_margin` scales the broadcast leg to cover feerate movement and
	/// UTXO consolidation; it must be finite and non-negative and defaults to
	/// bark's 1.2.
	///
	/// The estimate reflects current chain state: exit transactions already
	/// confirmed cost nothing. It is pure weight arithmetic and never reads
	/// the onchain wallet, so it works before the wallet holds funds and with
	/// any onchain wallet. Only the deprecated `fundable` reads its last
	/// synced balance.
	pub async fn estimate_emergency_exit_fee(
		&self,
		vtxo_ids: Vec<String>,
		fee_rate_sat_per_vb: Option<u64>,
		destination: Option<String>,
		fee_margin: Option<f64>,
	) -> Result<types::EmergencyExitFeeEstimate, Error> {
		let ids = if vtxo_ids.is_empty() {
			self.spendable_vtxo_ids().await?
		} else {
			parse_vtxo_ids(&vtxo_ids)?
		};

		let fee_rate = checked_fee_rate(fee_rate_sat_per_vb)?;

		let destination = match destination {
			Some(s) => Some(parse_address(&s, self.inner.network().await?)?),
			None => None,
		};

		let estimate = self
			.inner
			.estimate_emergency_exit_fee(&ids, fee_rate, destination, fee_margin)
			.await
			.context("Failed to estimate emergency exit fee")?;

		// Only feeds the deprecated `fundable`, so the last synced balance
		// will do, like bark-rest.
		let onchain_balance = match self.inner.onchain() {
			Some(w) => Some(w.read().await.balance().await),
			None => None,
		};

		Ok(types::EmergencyExitFeeEstimate::new(estimate, onchain_balance))
	}
}

/// bark's options for a lightning send.
fn lightning_send_options(wait: bool, retry_for_secs: Option<u64>) -> bark::LightningSendOptions {
	bark::LightningSendOptions::default()
		.wait(wait)
		.retry_for(retry_for_secs.map(std::time::Duration::from_secs))
}

/// An FFI sat/vB fee rate as bark's, refusing one too large to represent
/// rather than silently falling back to the default.
fn checked_fee_rate(fee_rate_sat_per_vb: Option<u64>) -> Result<Option<bitcoin::FeeRate>, Error> {
	fee_rate_sat_per_vb
		.map(|v| bitcoin::FeeRate::from_sat_per_vb(v).context("Fee rate too large"))
		.transpose()
		.map_err(Error::from)
}

/// bark's invoice expiry for an FFI `expiry_secs`. `None` keeps the server's
/// default. Zero is refused: an invoice nobody can pay is never what was meant.
fn invoice_expiry(expiry_secs: Option<u64>) -> Result<Option<std::time::Duration>, Error> {
	match expiry_secs {
		Some(0) => Err(Error::from("invoice expiry must be at least 1 second")),
		secs => Ok(secs.map(std::time::Duration::from_secs)),
	}
}

/// Absolute expiry `expiry_secs` from now.
fn mailbox_auth_expiry(expiry_secs: u32) -> Result<jiff::Timestamp, Error> {
	jiff::Timestamp::now()
		.checked_add(SignedDuration::from_secs(i64::from(expiry_secs)))
		.context("mailbox authorization expiry out of range")
		.map_err(Error::from)
}

/// Parse a VTXO from its serialized form.
///
/// Hex is the canonical encoding ([`Wallet::vtxo_encoded`] and bark-rest use
/// it); base64 is also accepted since `import_vtxo` historically took it.
fn parse_vtxo(encoded: &str) -> Result<ark::Vtxo, Error> {
	let encoded = encoded.trim();

	if let Ok(vtxo) = ark::Vtxo::deserialize_hex(encoded) {
		return Ok(vtxo);
	}

	let bytes = base64::engine::general_purpose::STANDARD
		.decode(encoded)
		.context("Invalid VTXO encoding: expected hex or base64")?;
	Ok(ark::Vtxo::deserialize(&bytes).context("Invalid VTXO data")?)
}

/// Decode a batch of encoded VTXOs. With `allow_partial`, one that cannot be
/// decoded is logged and left out, as bark does with one it cannot import;
/// otherwise it fails the batch.
fn decode_vtxos(encoded_vtxos: &[String], allow_partial: bool) -> Result<Vec<ark::Vtxo>, Error> {
	let mut vtxos = Vec::with_capacity(encoded_vtxos.len());
	for (idx, encoded) in encoded_vtxos.iter().enumerate() {
		match parse_vtxo(encoded) {
			Ok(vtxo) => vtxos.push(vtxo),
			Err(e) if allow_partial => warn!("Not importing VTXO at index {idx}: {}", e.message()),
			Err(e) => return Err(e),
		}
	}
	Ok(vtxos)
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A config with only the required field set.
	fn minimal_config() -> crate::config::Config {
		crate::config::Config {
			server_address: "http://127.0.0.1:3535".to_owned(),
			server_access_token: None,
			esplora_address: None,
			bitcoind_address: None,
			bitcoind_cookiefile: None,
			bitcoind_user: None,
			bitcoind_pass: None,
			vtxo_refresh_expiry_threshold: None,
			vtxo_exit_margin: None,
			board_lifetime: None,
			htlc_recv_claim_delta: None,
			fallback_fee_rate: None,
			round_tx_required_confirmations: None,
			daemon_sync_interval_secs: None,
			offboard_required_confirmations: None,
			daemon_manual_sync: None,
			lightning_receive_claim_retries: None,
			user_agent: None,
			vtxo_key_gap_limit: None,
		}
	}

	/// Current-version board VTXO test vector, copied from bark's
	/// `ark::test_util::VTXO_VECTORS` (`lib/src/test_util/vectors.rs`).
	/// Deserializing and re-serializing it is hex-identical.
	const BOARD_VTXO_HEX: &str = "02001027000000000000928a01000365a81233741893bbe2461b8d479dadc5880594fe6f7479180d5843820af72b62e0075111d0df3738fe77c8f05b0f71292ae6ae5eddf911f8d2bb4dbde598fcbe768f00000000010102030a752219f1b94bbdf8994a0a980cdda08c2ad094cb29dd834878db6dee1612ee0365a81233741893bbe2461b8d479dadc5880594fe6f7479180d5843820af72b629c9c63d9c0f739011368e00c2441d85816c01d637da8d57ac343c95982dd3604d8bf847bcf8a2aac44483d7ea01ec9a99f7720d0694cb3cdd3cbcca97504adaf01004a0100000000000000030a752219f1b94bbdf8994a0a980cdda08c2ad094cb29dd834878db6dee1612ee24e9a421d9018690eea79b11e4e4fe59d36aa8f46d110017e09abe350b5e315600000000";

	#[test]
	fn mailbox_auth_expiry_counts_from_now() {
		let assert_offset = |secs: u32, want: SignedDuration| {
			let offset = mailbox_auth_expiry(secs).unwrap().duration_since(jiff::Timestamp::now());
			assert!(offset > want - SignedDuration::from_secs(5), "{offset:?}");
			assert!(offset <= want, "{offset:?}");
		};

		assert_offset(60, SignedDuration::from_secs(60));
		assert_offset(24 * 60 * 60, SignedDuration::from_hours(24));
	}

	/// `u32::MAX` seconds is ~136 years, which has to resolve rather than
	/// overflow.
	#[test]
	fn mailbox_auth_expiry_accepts_the_longest_expiry() {
		assert!(mailbox_auth_expiry(u32::MAX).unwrap() > jiff::Timestamp::now());
	}

	#[test]
	fn parse_vtxo_accepts_hex_and_roundtrips() {
		let vtxo = parse_vtxo(BOARD_VTXO_HEX).unwrap();
		assert_eq!(vtxo.serialize_hex(), BOARD_VTXO_HEX);
	}

	#[test]
	fn parse_vtxo_accepts_uppercase_hex() {
		let vtxo = parse_vtxo(&BOARD_VTXO_HEX.to_uppercase()).unwrap();
		assert_eq!(vtxo.serialize_hex(), BOARD_VTXO_HEX);
	}

	#[test]
	fn parse_vtxo_accepts_base64() {
		let from_hex = parse_vtxo(BOARD_VTXO_HEX).unwrap();
		let base64_vtxo = base64::engine::general_purpose::STANDARD.encode(from_hex.serialize());

		let vtxo = parse_vtxo(&base64_vtxo).unwrap();
		assert_eq!(vtxo.id(), from_hex.id());
		assert_eq!(vtxo.serialize_hex(), BOARD_VTXO_HEX);
	}

	#[test]
	fn parse_vtxo_trims_whitespace() {
		let vtxo = parse_vtxo(&format!("  {}\n", BOARD_VTXO_HEX)).unwrap();
		assert_eq!(vtxo.serialize_hex(), BOARD_VTXO_HEX);
	}

	/// `vtxo_encoded` takes the id string shown in the VTXO DTO
	/// (`vtxo.id().to_string()`); it must parse back to the same `VtxoId`.
	#[test]
	fn vtxo_id_string_roundtrips() {
		let vtxo = parse_vtxo(BOARD_VTXO_HEX).unwrap();
		let id_str = vtxo.id().to_string();
		assert_eq!(id_str.parse::<VtxoId>().unwrap(), vtxo.id());
	}

	#[test]
	fn invoice_expiry_maps_seconds_and_refuses_zero() {
		assert_eq!(invoice_expiry(None).unwrap(), None);
		assert_eq!(invoice_expiry(Some(1)).unwrap(), Some(std::time::Duration::from_secs(1)));
		assert_eq!(invoice_expiry(Some(600)).unwrap(), Some(std::time::Duration::from_secs(600)));
		let err = invoice_expiry(Some(0)).unwrap_err();
		assert!(err.message().contains("at least 1 second"), "{}", err.message());
	}

	#[test]
	fn lightning_send_options_carry_wait_and_retry_for() {
		let opts = lightning_send_options(true, Some(30));
		assert!(opts.wait);
		assert_eq!(opts.retry_for, Some(std::time::Duration::from_secs(30)));

		let opts = lightning_send_options(false, None);
		assert!(!opts.wait);
		assert_eq!(opts.retry_for, None);
	}

	#[test]
	fn parse_vtxo_rejects_garbage() {
		assert!(parse_vtxo("").is_err());
		assert!(parse_vtxo("not a vtxo at all!!").is_err());
		// Valid hex, but not a VTXO.
		assert!(parse_vtxo("deadbeef").is_err());
		// Valid base64, but not a VTXO.
		assert!(parse_vtxo("aGVsbG8gd29ybGQ=").is_err());
	}

	/// Same 12 words, four ways a caller might paste them.
	#[test]
	fn a_mnemonic_parses_whatever_whitespace_separates_the_words() {
		const WORDS: [&str; 12] = [
			"abandon", "abandon", "abandon", "abandon", "abandon", "abandon",
			"abandon", "abandon", "abandon", "abandon", "abandon", "about",
		];
		let canonical = seed_from_str(bitcoin::Network::Regtest, &WORDS.join(" ")).unwrap();

		for sep in ["\n", "\t", "  ", " \n "] {
			let seed = seed_from_str(bitcoin::Network::Regtest, &WORDS.join(sep))
				.unwrap_or_else(|e| panic!("{:?}-separated phrase rejected: {}", sep, e.message()));
			assert_eq!(seed.fingerprint(), canonical.fingerprint(), "separator {:?}", sep);
		}
	}

	/// A hex seed has no whitespace, so it must still take the seed branch.
	#[test]
	fn a_hex_seed_is_still_read_as_a_seed() {
		let hex = "00".repeat(64);
		seed_from_str(bitcoin::Network::Regtest, &hex).unwrap();
		seed_from_str(bitcoin::Network::Regtest, &format!("  {}\n", hex)).unwrap();
	}

	/// The redaction in `config()` needs a live wallet to exercise, so this
	/// guards the other half: credentials must still reach bark on the way in.
	#[test]
	fn credentials_still_reach_bark_on_the_way_in() {
		let mut config = minimal_config();
		config.bitcoind_pass = Some("hunter2".to_owned());
		let cfg = config.into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.bitcoind_pass.map(|p| p.leak_ref().clone()).as_deref(), Some("hunter2"));
	}

	/// bark wraps the password in a Secret so it stays out of logs; the FFI
	/// Config prints its credential fields as None when they are unset.
	#[test]
	fn a_config_without_credentials_prints_none_of_them() {
		let mut config = minimal_config();
		config.bitcoind_pass = None;
		config.server_access_token = None;
		let rendered = format!("{:?}", config);
		assert!(rendered.contains("bitcoind_pass: None"), "{rendered}");
		assert!(rendered.contains("server_access_token: None"), "{rendered}");
	}

	#[test]
	fn an_unrepresentable_fee_rate_is_refused_not_defaulted() {
		assert!(checked_fee_rate(None).unwrap().is_none());
		assert_eq!(checked_fee_rate(Some(2)).unwrap(), bitcoin::FeeRate::from_sat_per_vb(2));
		assert!(checked_fee_rate(Some(u64::MAX)).is_err());
	}

	#[test]
	fn a_config_prints_its_credentials_redacted() {
		let mut config = minimal_config();
		config.bitcoind_pass = Some("hunter2".to_owned());
		config.server_access_token = Some("s3cret-token".to_owned());
		let rendered = format!("{:?}", config);
		assert!(!rendered.contains("hunter2"), "{rendered}");
		assert!(!rendered.contains("s3cret-token"), "{rendered}");
		assert!(rendered.contains("bitcoind_pass: Some(\"<redacted>\")"), "{rendered}");
		assert!(rendered.contains(&format!("server_address: {:?}", config.server_address)), "{rendered}");
	}

	#[test]
	fn a_partial_import_leaves_out_what_does_not_decode() {
		let batch = vec!["not a vtxo".to_owned(), BOARD_VTXO_HEX.to_owned()];

		let err = decode_vtxos(&batch, false).expect_err("strict decode accepted a malformed VTXO");
		assert!(err.message().contains("Invalid VTXO"), "{}", err.message());

		let vtxos = decode_vtxos(&batch, true).unwrap();
		assert_eq!(vtxos.len(), 1);
		assert_eq!(vtxos[0].serialize_hex(), BOARD_VTXO_HEX);
	}

	#[test]
	fn parse_vtxo_ids_is_all_or_nothing() {
		let good = parse_vtxo(BOARD_VTXO_HEX).unwrap().id().to_string();

		assert_eq!(parse_vtxo_ids(&[]).unwrap().len(), 0);
		assert_eq!(parse_vtxo_ids(std::slice::from_ref(&good)).unwrap().len(), 1);

		// One bad id fails the batch, so no partial lock/unlock can be issued.
		let err = parse_vtxo_ids(&[good, "nonsense".to_owned()]).unwrap_err();
		assert!(err.message().contains("nonsense"), "{}", err.message());
	}

	#[test]
	fn describe_state_names_the_holder() {
		use crate::types::{VtxoLockHolder, VtxoState};

		assert_eq!(describe_state(&VtxoState::Spendable), "spendable");
		assert_eq!(describe_state(&VtxoState::Spent), "spent");
		assert_eq!(describe_state(&VtxoState::Exited), "exited");
		assert_eq!(
			describe_state(&VtxoState::Locked { holder: None }),
			"locked by an unnamed holder",
		);
		assert_eq!(
			describe_state(&VtxoState::Locked {
				holder: Some(VtxoLockHolder::Action { id: "ln-pay:xyz".into() }),
			}),
			"locked by action ln-pay:xyz",
		);
		assert_eq!(
			describe_state(&VtxoState::Locked {
				holder: Some(VtxoLockHolder::Movement { id: 9 }),
			}),
			"locked by movement 9",
		);
	}

	/// Same board VTXO, but in the previous encoding version (v1, no fee
	/// amount), from bark's `VTXO_NO_FEE_AMOUNT_VERSION_HEXES`. Old exports
	/// must stay importable; re-serializing upgrades to the current version.
	const BOARD_VTXO_V1_HEX: &str = "01001027000000000000928a01000365a81233741893bbe2461b8d479dadc5880594fe6f7479180d5843820af72b62e007ed4d23932a2625a78fe5c75bded751da3a99e23a297a527c01bd7bc8372128f200000000010102030a752219f1b94bbdf8994a0a980cdda08c2ad094cb29dd834878db6dee1612ee0365a81233741893bbe2461b8d479dadc5880594fe6f7479180d5843820af72b62655d61f465693e1fbf39814e9cb1d57d5eabc49548ed042626cc39c4d5fe5c1836c8c2fb634bceab363212ed4c6a8e78c9ff33884587830ffa2a1cbd84c95e77010000030a752219f1b94bbdf8994a0a980cdda08c2ad094cb29dd834878db6dee1612ee4c99b744ad009b7070f330794bf003fa8e5cd46ea1a6eb854aaf469385e3080000000000";

	#[test]
	fn parse_vtxo_accepts_legacy_encoding_version() {
		let vtxo = parse_vtxo(BOARD_VTXO_V1_HEX).unwrap();

		// Re-serialization uses the current version, so the hex differs but
		// must still parse to the same VTXO.
		let reserialized = vtxo.serialize_hex();
		assert_ne!(reserialized, BOARD_VTXO_V1_HEX);
		assert_eq!(parse_vtxo(&reserialized).unwrap().id(), vtxo.id());
	}

	#[test]
	fn parse_vtxo_rejects_truncated() {
		let truncated = &BOARD_VTXO_HEX[..BOARD_VTXO_HEX.len() - 8];
		assert!(parse_vtxo(truncated).is_err());
	}

	// ------------------------------------------------------------------
	// Payment requests
	// ------------------------------------------------------------------

	const MAINNET_ADDRESS: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
	const REGTEST_ADDRESS: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

	#[test]
	fn an_onchain_address_goes_where_barks_builder_puts_it() {
		use bark::payment_request::BarkBip321Uri;

		let mut uri = BarkBip321Uri::new();
		let address = parse_address(MAINNET_ADDRESS, bitcoin::Network::Bitcoin).unwrap();
		add_onchain_address(&mut uri, address, bitcoin::Network::Bitcoin).unwrap();
		assert_eq!(uri.to_string(), format!("bitcoin:{}", MAINNET_ADDRESS));

		let mut uri = BarkBip321Uri::new();
		let address = parse_address(REGTEST_ADDRESS, bitcoin::Network::Regtest).unwrap();
		add_onchain_address(&mut uri, address, bitcoin::Network::Regtest).unwrap();
		assert_eq!(uri.to_string(), format!("bitcoin:?tb={}", REGTEST_ADDRESS));
	}

	/// A stand-in Esplora that only answers the genesis-block check bark makes
	/// when opening a wallet. Returns its base URL.
	#[cfg(feature = "uniffi")]
	fn stub_esplora() -> String {
		use std::io::{BufRead, Write};

		let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}", listener.local_addr().unwrap());
		let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest)
			.block_hash()
			.to_string();
		std::thread::spawn(move || {
			for mut stream in listener.incoming().flatten() {
				// A read can return part of the request, so read the whole request line.
				let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
				let mut request_line = String::new();
				let _ = std::io::BufReader::new(&stream).read_line(&mut request_line);
				let (status, body) = if request_line.starts_with("GET /block-height/0 ") {
					("200 OK", genesis.as_str())
				} else {
					("404 Not Found", "")
				};
				let _ = write!(
					stream,
					"HTTP/1.1 {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
					status, body.len(), body,
				);
			}
		});
		url
	}

	/// A directory removed on drop, also when the test panics.
	#[cfg(feature = "uniffi")]
	struct TempDatadir(std::path::PathBuf);

	#[cfg(feature = "uniffi")]
	impl Drop for TempDatadir {
		fn drop(&mut self) {
			let _ = std::fs::remove_dir_all(&self.0);
		}
	}

	/// A regtest wallet opened without a reachable Ark server, in a fresh
	/// datadir. Fields drop in order, so the wallet closes before its
	/// datadir goes.
	#[cfg(feature = "uniffi")]
	struct OfflineWallet {
		wallet: Wallet,
		_datadir: TempDatadir,
	}

	#[cfg(feature = "uniffi")]
	impl OfflineWallet {
		async fn open(name: &str) -> Self {
			let datadir = TempDatadir(
				std::env::temp_dir()
					.join(format!("bark-ffi-test-{}-{}", name, std::process::id())),
			);
			let _ = std::fs::remove_dir_all(&datadir.0);

			let mut config = minimal_config();
			// Nothing listens on port 1, so every Ark server call fails fast.
			config.server_address = "http://127.0.0.1:1".to_owned();
			config.esplora_address = Some(stub_esplora());

			let wallet = Wallet::open(
				Network::Regtest,
				"abandon abandon abandon abandon abandon abandon \
				 abandon abandon abandon abandon abandon about".to_owned(),
				config,
				OpenArgs {
					run_daemon: false,
					persister: Some(crate::muniffi::db::open_sqlite_db(&datadir.0).unwrap()),
					datadir: Some(datadir.0.clone()),
					lock_manager: None,
					onchain: None,
					create_if_not_exists: true,
					create_without_server: true,
					skip_recovery: true,
					#[cfg(feature = "nwc")]
					nwc_store: None,
				},
			)
			.await
			.unwrap_or_else(|e| panic!("offline wallet did not open: {}", e.message()));
			Self { wallet, _datadir: datadir }
		}
	}

	/// Wait until `holder` has a wait registered, which cancel then ends.
	#[cfg(feature = "uniffi")]
	async fn spawn_registered_wait(
		holder: &std::sync::Arc<crate::core::notification::NotificationHolder>,
	) -> tokio::task::JoinHandle<Result<Option<types::WalletNotification>, Error>> {
		let wait = tokio::spawn(holder.clone().next_notification());
		while !holder.has_pending_wait() {
			tokio::task::yield_now().await;
		}
		wait
	}

	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn a_dropped_notification_wait_leaves_the_holder_usable() {
		use crate::core::notification::NotificationHolder;
		use std::time::Duration;

		let w = OfflineWallet::open("dropped-wait").await;
		let holder = NotificationHolder::new(w.wallet.inner());

		// Times out with nothing to receive, which drops the pending wait.
		let dropped = tokio::time::timeout(
			Duration::from_millis(20),
			holder.clone().next_notification(),
		).await;
		assert!(dropped.is_err(), "a notification arrived on an idle wallet");
		assert!(!holder.has_pending_wait());

		let wait = spawn_registered_wait(&holder).await;
		holder.cancel_next_notification_wait();
		assert!(wait.await.expect("the wait panicked").unwrap().is_none());
	}

	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn a_cancel_reaches_only_an_admitted_wait() {
		use crate::core::notification::NotificationHolder;
		use std::time::Duration;

		let w = OfflineWallet::open("cancel-admitted").await;
		let holder = NotificationHolder::new(w.wallet.inner());

		// With no wait admitted, a cancel has nothing to end.
		holder.cancel_next_notification_wait();
		let early = tokio::time::timeout(
			Duration::from_millis(20),
			holder.clone().next_notification(),
		).await;
		assert!(early.is_err(), "an earlier cancel ended a later wait");

		let wait = spawn_registered_wait(&holder).await;
		let overlapping = holder.clone().next_notification().await;
		assert!(overlapping.is_err(), "an overlapping wait was admitted");
		assert!(holder.has_pending_wait(), "the overlapping call cleared the active wait");

		holder.cancel_next_notification_wait();
		assert!(wait.await.expect("the wait panicked").unwrap().is_none());
	}

	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn an_overlapping_stop_waits_for_the_first() {
		use std::future::Future;
		use std::task::Poll;

		let w = OfflineWallet::open("overlapping-stop").await;

		// On this current-thread runtime the daemon only runs while the test
		// awaits, so the first stop is still waiting for it when polled once.
		w.wallet.start_daemon().unwrap();
		let mut first = Box::pin(w.wallet.stop_daemon_wait());
		let mut second = Box::pin(w.wallet.stop_daemon_wait());
		let pending = std::future::poll_fn(|cx| Poll::Ready((
			first.as_mut().poll(cx).is_pending(),
			second.as_mut().poll(cx).is_pending(),
		)));
		assert_eq!(pending.await, (true, true), "a stop returned before the daemon stopped");

		first.await.unwrap();
		second.await.unwrap();
	}

	/// The FFI `Wallet::open` takes a `file://` URI, as Expo's
	/// `Directory.uri` hands out, and lands on the same wallet as the plain
	/// path: same database, same lock.
	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn ffi_open_by_path_and_by_file_uri_reach_the_same_wallet() {
		use crate::muniffi::wallet::{Wallet as FfiWallet, WalletOpenArgs};

		// The space comes out as %20 in the URI, so a missing decode would
		// open a different directory.
		let datadir = TempDatadir(
			std::env::temp_dir()
				.join(format!("bark-ffi-test-uri datadir-{}", std::process::id())),
		);
		let _ = std::fs::remove_dir_all(&datadir.0);
		let path = datadir.0.to_str().unwrap().to_owned();
		let uri = ::url::Url::from_directory_path(&datadir.0).unwrap().to_string();
		assert!(uri.starts_with("file:///") && uri.contains("%20"), "{}", uri);

		let mut config = minimal_config();
		config.server_address = "http://127.0.0.1:1".to_owned();
		config.esplora_address = Some(stub_esplora());
		// Not the OfflineWallet seed: bark serializes creates per seed
		// process-wide, so sharing it would slow the other tests' opens.
		let open = |datadir: &str, create_if_not_exists: bool| FfiWallet::open(
			Network::Regtest,
			"legal winner thank year wave sausage worth \
			 useful legal winner thank yellow".to_owned(),
			config.clone(),
			WalletOpenArgs {
				run_daemon: false,
				datadir: datadir.to_owned(),
				onchain: None,
				create_if_not_exists,
				create_without_server: true,
				skip_recovery: true,
			},
		);

		let created = open(&uri, true).await
			.unwrap_or_else(|e| panic!("open by URI did not create: {}", e.message()));
		let fingerprint = created.fingerprint();
		drop(created);
		assert!(datadir.0.join(bark::persist::sqlite::DEFAULT_DB_FILE).is_file());

		// Without create_if_not_exists, only the wallet the URI made can open.
		let by_path = open(&path, false).await
			.unwrap_or_else(|e| panic!("open by path missed the wallet: {}", e.message()));
		assert_eq!(by_path.fingerprint(), fingerprint);

		// Same datadir, same lock: a second open by URI must be refused.
		let err = open(&uri, false).await.err().expect("datadir opened twice");
		assert!(err.message().contains("already"), "{}", err.message());
		drop(by_path);

		let by_uri = open(&uri, false).await
			.unwrap_or_else(|e| panic!("reopen by URI failed: {}", e.message()));
		assert_eq!(by_uri.fingerprint(), fingerprint);
	}

	/// NWC through the FFI wallet: relays and connections change, are kept
	/// in the datadir and come back on reopen, also with the daemon running.
	#[cfg(all(feature = "uniffi", feature = "nwc"))]
	#[tokio::test]
	async fn nwc_connections_and_relays_survive_a_reopen() {
		use crate::muniffi::nwc::NWC_FILE;
		use crate::muniffi::wallet::{Wallet as FfiWallet, WalletOpenArgs};
		use crate::types::NwcMethod;

		let datadir = TempDatadir(
			std::env::temp_dir().join(format!("bark-ffi-test-nwc-{}", std::process::id())),
		);
		let _ = std::fs::remove_dir_all(&datadir.0);
		let path = datadir.0.to_str().unwrap().to_owned();
		let file = datadir.0.join(NWC_FILE);

		let mut config = minimal_config();
		config.server_address = "http://127.0.0.1:1".to_owned();
		config.esplora_address = Some(stub_esplora());
		// A seed of its own: bark serializes creates per seed process-wide.
		let open = |run_daemon: bool| FfiWallet::open(
			Network::Regtest,
			"letter advice cage absurd amount doctor acoustic avoid \
			 letter advice cage above".to_owned(),
			config.clone(),
			WalletOpenArgs {
				run_daemon,
				datadir: path.clone(),
				onchain: None,
				create_if_not_exists: true,
				create_without_server: true,
				skip_recovery: true,
			},
		);

		let w = open(false).await
			.unwrap_or_else(|e| panic!("wallet did not open: {}", e.message()));
		assert!(w.nwc_relays().unwrap().is_empty());
		assert!(w.nwc_connections().unwrap().is_empty());

		// An app could never reach a connection made without a relay.
		let err = w.nwc_create_connection("app".to_owned(), vec![NwcMethod::GetBalance])
			.await.expect_err("created a connection without a relay");
		assert!(err.message().contains("no NWC relays"), "{}", err.message());
		assert!(!file.exists(), "a refused change was written");

		let err = w.nwc_add_relay("https://relay.example.com".to_owned()).await
			.expect_err("took a relay that is not a websocket");
		assert!(err.message().contains("ws://"), "{}", err.message());

		// Nothing listens on port 1, so the services NWC starts fail fast.
		let relays = w.nwc_add_relay("ws://127.0.0.1:1".to_owned()).await.unwrap();
		assert_eq!(relays.len(), 1);
		assert_eq!(w.nwc_add_relay(relays[0].clone()).await.unwrap(), relays, "added twice");
		assert_eq!(w.nwc_relays().unwrap(), relays);

		assert!(w.nwc_create_connection("app".to_owned(), vec![]).await.is_err());
		let created = w.nwc_create_connection(
			"app".to_owned(),
			vec![NwcMethod::PayInvoice, NwcMethod::GetBalance, NwcMethod::GetBalance],
		).await.unwrap();
		assert!(created.uri.starts_with("nostr+walletconnect://"), "{}", created.uri);
		assert!(!format!("{:?}", created).contains(&created.uri), "Debug shows the URI");

		let listed = w.nwc_connections().unwrap();
		assert_eq!(listed.len(), 1);
		assert_eq!(listed[0].name, "app");
		assert_eq!(listed[0].client_pubkey, created.client_pubkey);
		assert_eq!(listed[0].methods, vec![NwcMethod::GetBalance, NwcMethod::PayInvoice]);

		// The app's secret lives in its URI only, and the store is owner-only.
		let secret = created.uri.split("secret=").nth(1).unwrap().split('&').next().unwrap();
		assert_eq!(secret.len(), 64, "{}", created.uri);
		assert!(!std::fs::read_to_string(&file).unwrap().contains(secret));
		#[cfg(unix)]
		{
			use std::os::unix::fs::PermissionsExt;
			let mode = std::fs::metadata(&file).unwrap().permissions().mode();
			assert_eq!(mode & 0o777, 0o600);
		}
		drop(w);

		let w = open(true).await
			.unwrap_or_else(|e| panic!("reopen with the daemon failed: {}", e.message()));
		assert_eq!(w.nwc_relays().unwrap(), relays);
		let reopened = w.nwc_connections().unwrap();
		assert_eq!(reopened.len(), 1);
		assert_eq!(reopened[0].client_pubkey, listed[0].client_pubkey);
		assert_eq!(reopened[0].methods, listed[0].methods);
		assert_eq!(reopened[0].created_at, listed[0].created_at);

		let pubkey = created.client_pubkey.to_uppercase();
		assert!(w.nwc_revoke_connection(pubkey.clone()).await.unwrap());
		assert!(!w.nwc_revoke_connection(pubkey).await.unwrap(), "revoked twice");
		let err = w.nwc_remove_relay("ws://127.0.0.1:2".to_owned()).await
			.expect_err("removed a relay that was not there");
		assert!(err.message().contains("no such NWC relay"), "{}", err.message());
		assert!(w.nwc_remove_relay(relays[0].clone()).await.unwrap().is_empty());
		w.stop_daemon_wait().await.unwrap();
		drop(w);

		let w = open(false).await.unwrap();
		assert!(w.nwc_connections().unwrap().is_empty());
		assert!(w.nwc_relays().unwrap().is_empty());
		drop(w);

		// A store that cannot be read leaves NWC unavailable, not the wallet,
		// and is not overwritten.
		std::fs::write(&file, b"not json").unwrap();
		let w = open(false).await
			.unwrap_or_else(|e| panic!("a bad NWC store kept the wallet shut: {}", e.message()));
		let err = w.nwc_relays().expect_err("NWC up on a store it could not read");
		assert!(err.message().contains("NWC is unavailable"), "{}", err.message());
		assert!(w.nwc_add_relay("ws://127.0.0.1:1".to_owned()).await.is_err());
		assert_eq!(std::fs::read(&file).unwrap(), b"not json");
	}

	/// A start and a relay change made while a stop waits start no NWC
	/// service before the stop is done, and the start is made after it.
	#[cfg(all(feature = "uniffi", feature = "nwc"))]
	#[tokio::test]
	async fn nwc_serves_nothing_until_a_waiting_stop_is_done() {
		use std::future::Future;
		use std::task::Poll;
		use std::time::Duration;
		use crate::muniffi::wallet::{Wallet as FfiWallet, WalletOpenArgs};
		use crate::types::NwcMethod;

		let datadir = TempDatadir(
			std::env::temp_dir().join(format!("bark-ffi-test-nwc-wait-{}", std::process::id())),
		);
		let _ = std::fs::remove_dir_all(&datadir.0);
		let mut config = minimal_config();
		config.server_address = "http://127.0.0.1:1".to_owned();
		config.esplora_address = Some(stub_esplora());
		// A seed of its own: bark serializes creates per seed process-wide.
		let w = FfiWallet::open(
			Network::Regtest,
			"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong".to_owned(),
			config,
			WalletOpenArgs {
				run_daemon: false,
				datadir: datadir.0.to_str().unwrap().to_owned(),
				onchain: None,
				create_if_not_exists: true,
				create_without_server: true,
				skip_recovery: true,
			},
		).await.unwrap_or_else(|e| panic!("wallet did not open: {}", e.message()));
		let core = w.core();
		let nwc = core.nwc().unwrap();

		// Nothing listens on port 1, so the services find no relay there.
		nwc.add_relay("ws://127.0.0.1:1").await.unwrap();
		nwc.create_connection("app".to_owned(), vec![NwcMethod::GetBalance]).await.unwrap();
		// A relay no service is on yet: one that starts on it connects here.
		let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
		let relay_url = format!("ws://{}", relay.local_addr().unwrap());

		// Started from this current-thread runtime, the daemon and services
		// only run while the test awaits. None has run yet, so the daemon's
		// task cannot have finished and the stop is held waiting for it.
		core.start_daemon().unwrap();
		let mut stop = Box::pin(core.stop_daemon_wait());
		let pending = std::future::poll_fn(|cx| Poll::Ready(stop.as_mut().poll(cx).is_pending()));
		assert!(pending.await, "the stop did not wait for the daemon");

		core.start_daemon().unwrap();
		nwc.add_relay(&relay_url).await.unwrap();
		// The daemon's task gets to finish meanwhile, but the stop is only
		// done once it is polled again.
		let early = tokio::time::timeout(Duration::from_millis(500), relay.accept()).await;
		assert!(early.is_err(), "a service started while the stop waited");
		assert!(!nwc.serving());

		stop.await.unwrap();
		assert!(nwc.serving(), "the start asked for was lost");
		tokio::time::timeout(Duration::from_secs(10), relay.accept()).await
			.expect("no service started on the new relay after the stop")
			.unwrap();

		core.stop_daemon_wait().await.unwrap();
		assert!(!nwc.serving());
	}

	/// A URI this wallet builds parses back to what went in. Only the onchain
	/// destination works without a server; Ark and lightning are covered by
	/// [`parse_payment_request_reads_a_bip321_uri_with_every_rail`].
	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn bip321_uri_roundtrips_through_parse_payment_request() {
		let w = OfflineWallet::open("bip321-roundtrip").await;

		let built = w.wallet.bip321_uri(types::Bip321UriOptions {
			amount_sats: Some(50_000),
			label: Some("Coffee & cake".to_owned()),
			message: Some("thanks!".to_owned()),
			ark: false,
			lightning: false,
			onchain_address: Some(REGTEST_ADDRESS.to_owned()),
		}).await.unwrap();
		assert_eq!(built.onchain_address.as_deref(), Some(REGTEST_ADDRESS));
		assert_eq!(built.ark_address, None);
		assert!(built.lightning_invoice.is_none());
		assert!(built.uri.contains(&format!("tb={}", REGTEST_ADDRESS)), "{}", built.uri);

		let parsed = w.wallet.parse_payment_request(built.uri).await.unwrap();
		assert_eq!(parsed.amount_sats, Some(50_000));
		assert_eq!(parsed.label.as_deref(), Some("Coffee & cake"));
		assert_eq!(parsed.message.as_deref(), Some("thanks!"));
		assert_eq!(parsed.options.len(), 1);
		let option = &parsed.options[0];
		assert_eq!(option.method, types::PaymentMethod::Bitcoin { value: REGTEST_ADDRESS.to_owned() });
		assert!(option.errors.is_empty(), "{:?}", option.errors);
		assert_eq!(parsed.default_option.as_ref(), Some(option));
	}

	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn bip321_uri_refuses_bad_options_before_deriving_anything() {
		let w = OfflineWallet::open("bip321-refuse").await;
		let options = |ark, lightning, amount_sats, onchain: Option<&str>| types::Bip321UriOptions {
			amount_sats,
			label: None,
			message: None,
			ark,
			lightning,
			onchain_address: onchain.map(str::to_owned),
		};

		// Nothing to pay to: lightning without an amount adds nothing.
		let err = w.wallet.bip321_uri(options(false, true, None, None)).await.unwrap_err();
		assert!(err.message().contains("no destination"), "{}", err.message());

		// A mainnet address in a regtest wallet's URI.
		let err = w.wallet
			.bip321_uri(options(true, true, None, Some(MAINNET_ADDRESS)))
			.await
			.unwrap_err();
		assert!(err.message().contains("not valid on"), "{}", err.message());

		let err = w.wallet
			.bip321_uri(options(false, false, Some(0), Some(REGTEST_ADDRESS)))
			.await
			.unwrap_err();
		assert!(err.message().contains("invalid amount"), "{}", err.message());
	}

	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn parse_payment_request_recognizes_each_kind() {
		use types::{PaymentMethod as M, PaymentMethodParsingError as E};

		let w = OfflineWallet::open("parse-kinds").await;
		let parse = |s: &str| {
			let wallet = w.wallet.clone();
			let s = s.to_owned();
			async move { wallet.parse_payment_request(s).await }
		};

		let req = parse(REGTEST_ADDRESS).await.unwrap();
		assert_eq!(req.options[0].method, M::Bitcoin { value: REGTEST_ADDRESS.to_owned() });
		assert!(req.options[0].errors.is_empty());

		let req = parse(MAINNET_ADDRESS).await.unwrap();
		assert_eq!(req.options[0].errors, vec![E::NetworkMismatch]);
		assert_eq!(req.default_option, None);

		let invoice = test_invoice(Some(21_000_000), "coffee");
		for input in [invoice.clone(), format!("lightning:{}", invoice), format!("LIGHTNING:{}", invoice)] {
			let req = parse(&input).await.unwrap();
			assert_eq!(req.amount_sats, Some(21_000), "{}", input);
			assert_eq!(req.message.as_deref(), Some("coffee"));
			let option = &req.options[0];
			assert_eq!(option.method, M::Invoice { value: invoice.clone() });
			assert!(option.errors.is_empty(), "{:?}", option.errors);
			assert!(!option.requires_amount);
		}

		let req = parse("byte@second.tech").await.unwrap();
		assert_eq!(req.options[0].method, M::LightningAddress { value: "byte@second.tech".to_owned() });
		assert!(req.options[0].requires_amount);

		for input in [LNURL, "lnurlp://example.com/pay"] {
			let req = parse(input).await.unwrap();
			assert!(matches!(req.options[0].method, M::Lnurl { .. }), "{:?}", req.options[0].method);
		}

		let req = parse(OFFER).await.unwrap();
		assert!(matches!(req.options[0].method, M::Offer { .. }), "{:?}", req.options[0].method);

		// A Money Badger merchant QR becomes an LNURL-pay link. On regtest
		// the link points at Money Badger's staging endpoint.
		let picknpay_emv = "00020129530023za.co.electrum.picknpay0122RD2HAK3KTI53EC/confirm520458125303710540115802ZA5916cryptoqrtestscan6002CT63049BE2";
		let req = parse(picknpay_emv).await.unwrap();
		assert!(matches!(req.options[0].method, M::Lnurl { .. }), "{:?}", req.options[0].method);
		assert_eq!(req.message.as_deref(), Some("Pick n Pay"));

		// Checking an Ark address needs the server, so offline it is listed
		// with an error rather than dropped.
		let req = parse(ARK).await.unwrap();
		assert_eq!(req.options[0].method, M::Ark { value: ARK.to_owned() });
		assert!(
			matches!(req.options[0].errors[..], [E::InvalidArkAddress { .. }]),
			"{:?}", req.options[0].errors,
		);

		let req = parse("6a0474657374").await.unwrap();
		assert_eq!(req.options[0].method, M::OutputScript { value: "6a0474657374".to_owned() });
		assert_eq!(req.options[0].errors, vec![E::Unsupported]);

		assert!(parse("not a payment request").await.is_err());
	}

	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn parse_payment_request_reads_a_bip321_uri_with_every_rail() {
		use types::{PaymentMethod as M, PaymentMethodParsingError as E};

		let w = OfflineWallet::open("parse-bip321").await;
		// The invoice asks for 50k sats but the URI for 100k.
		let invoice = test_invoice(Some(50_000_000), "");
		let uri = format!(
			"bitcoin:?amount=0.001&label=shop&lightning={}&tb={}&ark={}",
			invoice, REGTEST_ADDRESS, ARK,
		);

		let req = w.wallet.parse_payment_request(uri).await.unwrap();
		assert_eq!(req.amount_sats, Some(100_000));
		assert_eq!(req.label.as_deref(), Some("shop"));

		let option = |m: &M| req.options.iter().find(|o| &o.method == m).unwrap();
		assert!(option(&M::Bitcoin { value: REGTEST_ADDRESS.to_owned() }).errors.is_empty());
		assert_eq!(
			option(&M::Invoice { value: invoice.clone() }).errors,
			vec![E::AmountMismatch { expected_sats: 50_000, got_sats: 100_000 }],
		);
		assert!(!option(&M::Ark { value: ARK.to_owned() }).errors.is_empty());
		assert_eq!(req.options.len(), 3);
		// Ark and lightning both have errors, so onchain is the default.
		assert_eq!(
			req.default_option.map(|o| o.method),
			Some(M::Bitcoin { value: REGTEST_ADDRESS.to_owned() }),
		);
	}

	/// `None` means every spendable VTXO, but an explicit empty list stays
	/// empty, so a selection filtered down to nothing never covers the whole
	/// wallet. Ids are parsed all-or-nothing and bark's errors come through.
	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn remaining_exit_transactions_selects_and_rejects_vtxos() {
		let w = OfflineWallet::open("remaining-exits").await;

		for selection in [Some(vec![]), None] {
			let r = w.wallet.remaining_exit_transactions(selection.clone()).await
				.unwrap_or_else(|e| panic!("{:?}: {}", selection, e.message()));
			assert!(r.exits.is_empty() && r.transactions.is_empty(), "{:?}", selection);
		}

		let unknown = parse_vtxo(BOARD_VTXO_HEX).unwrap().id().to_string();
		let err = w.wallet.remaining_exit_transactions(Some(vec![unknown])).await.unwrap_err();
		assert!(err.message().contains("Unknown VTXO"), "{}", err.message());

		let err = w.wallet
			.remaining_exit_transactions(Some(vec!["not-a-vtxo".into()])).await
			.unwrap_err();
		assert!(err.message().contains("invalid vtxo id"), "{}", err.message());
	}

	/// Bad input is refused before syncing anything, and valid input syncs
	/// exits before presigning so the plan reflects the chain. The offline
	/// stub cannot report a tip, so that sync is where it stops.
	#[cfg(feature = "uniffi")]
	#[tokio::test]
	async fn presign_emergency_exit_validates_then_syncs() {
		let w = OfflineWallet::open("presign-exits").await;

		let err = w.wallet
			.presign_emergency_exit(Some(vec!["not-a-vtxo".into()]), None).await
			.unwrap_err();
		assert!(err.message().contains("invalid vtxo id"), "{}", err.message());

		let err = w.wallet
			.presign_emergency_exit(Some(vec![]), Some(u64::MAX)).await
			.unwrap_err();
		assert!(err.message().contains("Fee rate too large"), "{}", err.message());

		let unknown = parse_vtxo(BOARD_VTXO_HEX).unwrap().id().to_string();
		let err = w.wallet
			.presign_emergency_exit(Some(vec![unknown]), Some(2)).await
			.unwrap_err();
		assert!(err.message().starts_with("Failed to sync exits"), "{}", err.message());
	}

	#[cfg(feature = "uniffi")]
	const ARK: &str = "tark1pwh9vsmezqqpjy9akejayl2vvcse6he97rn40g84xrlvrlnhayuuyefrp9nse2y3zqqpjy9akejayl2vvcse6he97rn40g84xrlvrlnhayuuyefrp9nse2yscufs5u";
	#[cfg(feature = "uniffi")]
	const OFFER: &str = "lno1qgsyxjtl6luzd9t3pr62xr7eemp6awnejusgf6gw45q75vcfqqqqqqq2p32x2um5ypmx2cm5dae8x93pqthvwfzadd7jejes8q9lhc4rvjxd022zv5l44g6qah82ru5rdpnpj";
	#[cfg(feature = "uniffi")]
	const LNURL: &str = "LNURL1DP68GURN8GHJ7UM9WFMXJCM99E3K7MF0V9CXJ0M385EKVCENXC6R2C35XVUKXEFCV5MKVV34X5EKZD3EV56NYD3HXQURZEPEXEJXXEPNXSCRVWFNV9NXZCN9XQ6XYEFHVGCXXCMYXYMNSERXFQ5FNS";

	/// A signed regtest BOLT11 invoice, as a string.
	#[cfg(feature = "uniffi")]
	fn test_invoice(amount_msat: Option<u64>, description: &str) -> String {
		use bitcoin::hashes::{sha256, Hash};
		use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
		use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};

		let secp = Secp256k1::new();
		let secret = SecretKey::from_slice(&[2; 32]).unwrap();
		let builder = InvoiceBuilder::new(Currency::Regtest)
			.description(description.into())
			.payment_hash(sha256::Hash::hash(b"preimage"))
			.payment_secret(PaymentSecret([42; 32]))
			.current_timestamp()
			.min_final_cltv_expiry_delta(144);
		let builder = match amount_msat {
			Some(msat) => builder.amount_milli_satoshis(msat),
			None => builder,
		};
		builder
			.build_signed(|hash: &Message| secp.sign_ecdsa_recoverable(hash, &secret))
			.unwrap()
			.to_string()
	}
}
