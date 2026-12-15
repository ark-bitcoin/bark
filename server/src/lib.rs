#[macro_use] extern crate anyhow;
#[macro_use] extern crate async_trait;
#[macro_use] extern crate serde;
#[macro_use] extern crate server_log;

// We assume a 64-bit target throughout the codebase, primarily so
// that u32 and u64 values can be converted into usize using `as`
// without truncation.
#[cfg(not(target_pointer_width = "64"))]
compile_error!("the server crate only supports 64-bit targets");

#[macro_use]
mod error;

pub mod arkoor;
mod board;
mod board_legacy;
pub mod sync;
pub mod config;
pub mod cosigners;
pub mod database;
pub mod filters;
pub mod mailbox_manager;
pub mod fee_estimator;
pub mod rpcserver;
pub mod vtxopool;
pub mod wallet;
pub mod watchman;

pub(crate) mod flux;
pub mod system;

pub(crate) mod bitcoin_blocklist;
pub mod bitcoind;
mod htlc;
mod intman;
pub mod ln;
pub mod nursery;
mod offboards;
pub mod recovery;
mod round;
pub mod telemetry;
pub mod utils;


use crate::bitcoin_blocklist::BitcoinAddressBlocklist;
use crate::cosigners::Cosigners;
use crate::database::BlockTable;
use crate::database::htlc_vtxo::{self, HtlcDirection};
use crate::database::tree::VtxoTreeUpdate;
pub use crate::intman::{CAPTAIND_API_KEY, CAPTAIND_CLI_API_KEY};
pub use crate::config::Config;
pub use bark_common::{fs_perms, secret};

use std::collections::{HashMap, HashSet};
use std::fs;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use bitcoin::{bip32, Address, Amount, OutPoint, Transaction, Txid};
use bitcoin::secp256k1::{self, rand, Keypair, PublicKey};
use futures::Stream;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tracing::{debug, info, trace, warn};

use ark::{ProtocolEncoding, ServerVtxoPolicy, Vtxo, VtxoId, VtxoPolicy, VtxoRequest};
use ark::vtxo::Full;
use ark::attestations::Challenge;
use ark::board::ServerCosignSession;
use ark::mailbox::{BlindedMailboxIdentifier, MailboxBlindingError, MailboxIdentifier};
use ark::musig;
use ark::rounds::{RoundEvent, RoundId};
use ark::tree::signed::{LeafVtxoCosignRequest, LeafVtxoCosignResponse, UnlockPreimage};
use ark::tree::signed::builder::{SignedTreeBuilder, SignedTreeCosignResponse};
use bitcoin_ext::{BlockHeight, BlockRef};
use bitcoin_ext::rpc::BitcoinAsyncRpcExt;
use bitcoind_async_client::Client as BitcoindClient;
use bitcoind_async_client::traits::Reader;

use crate::bitcoind as bcd;
use crate::sync::{ChainEventListener, SyncManager};
use crate::error::ContextExt;
use crate::flux::VtxosInFlux;
use crate::ln::guard::PaymentGuards;
use crate::ln::node_manager::LightningManager;
use crate::ln::settler::HtlcSettler;
use crate::mailbox_manager::MailboxManager;
use crate::fee_estimator::FeeEstimator;
use crate::round::RoundInput;
use crate::round::forfeit::HarkForfeitNonces;
use crate::nursery::TxNursery;
use crate::secret::Secret;
use crate::system::RuntimeManager;
use crate::utils::{InstrumentedLock, TimedEntryMap};
use crate::vtxopool::VtxoPool;
use crate::wallet::{PersistedWallet, WalletKind, MNEMONIC_FILE};

lazy_static::lazy_static! {
	/// Global secp context.
	static ref SECP: secp256k1::Secp256k1<secp256k1::All> = secp256k1::Secp256k1::new();
}

/// The HD keypath to use for the server key.
const SERVER_KEY_PATH: &str = "m/2'/0'";

/// The HD keypath to use for the mailbox key.
const MAILBOX_KEY_PATH: &str = "m/2'/1'";

/// The HD keypath used to generate ephemeral keys
const EPHEMERAL_KEY_PATH: &str = "m/30'";

/// Check an amount against a per-feature maximum amount config.
///
/// Unset means no limit. Zero disables the feature.
pub(crate) fn check_max_amount(
	feature: &str,
	amount: Amount,
	max: Option<Amount>,
) -> anyhow::Result<()> {
	match max {
		Some(max) if max == Amount::ZERO => badarg!("{feature} is temporarily disabled"),
		Some(max) if amount > max => badarg!("{feature} amount exceeds limit of {max}"),
		_ => Ok(()),
	}
}


/// Return type for the round event RPC stream.
///
/// New subscribers receive the last round event first (if any), allowing
/// clients that connect mid-round to catch up on the current state. Empty
/// rounds clear last_round_event to avoid replaying stale Attempt events.
pub struct RoundEventStream {
	first: Option<Arc<RoundEvent>>,
	events: BroadcastStream<Arc<RoundEvent>>,
}

impl Stream for RoundEventStream {
	type Item = Arc<RoundEvent>;

	fn poll_next(
		mut self: Pin<&mut Self>,
		cx: &mut std::task::Context,
	) -> Poll<Option<Self::Item>> {
		if let Some(e) = self.first.take() {
			return Poll::Ready(Some(e));
		}
		loop {
			match Pin::new(&mut self.events).poll_next(cx) {
				// We lagged behind, we continue which will give us new messages
				Poll::Ready(Some(Err(BroadcastStreamRecvError::Lagged(_)))) => continue,
				Poll::Ready(Some(Ok(e))) => break Poll::Ready(Some(e)),
				Poll::Ready(None) => break Poll::Ready(None),
				Poll::Pending => break Poll::Pending,
			}
		}
	}
}

pub struct RoundHandle {
	round_event_tx: broadcast::Sender<Arc<RoundEvent>>,
	last_round_event: parking_lot::Mutex<Option<Arc<RoundEvent>>>,
	round_input_tx: mpsc::UnboundedSender<(RoundInput, oneshot::Sender<anyhow::Error>)>,
	round_trigger_tx: mpsc::Sender<()>,
	next_round_time: Arc<parking_lot::RwLock<SystemTime>>,
}

impl RoundHandle {
	/// Subscribe to round events.
	///
	/// The returned stream yields the last round event first (if any),
	/// then all subsequent events. This allows clients joining mid-round
	/// to participate in already-started rounds.
	pub fn events(&self) -> RoundEventStream {
		let first = self.last_round_event.lock().clone();
		let events = BroadcastStream::new(self.round_event_tx.subscribe());
		RoundEventStream { first, events }
	}

	pub fn last_event(&self) -> Option<Arc<RoundEvent>> {
		self.last_round_event.lock().clone()
	}

	/// The challenge of the round attempt that is collecting payments,
	/// or None while no attempt is.
	pub fn current_attempt_challenge(&self) -> Option<Challenge> {
		match self.last_round_event.lock().as_deref() {
			Some(RoundEvent::Attempt(attempt)) => Some(attempt.challenge),
			_ => None,
		}
	}
}

impl RoundHandle {
	/// Broadcast a new event and store it as the last sent event.
	fn broadcast_event(&self, event: RoundEvent) {
		let event = Arc::new(event);
		let mut last_lock = self.last_round_event.lock();
		let _ = self.round_event_tx.send(event.clone());
		*last_lock = Some(event);
	}
}

pub struct Server {
	config: Config,
	db: database::Db,
	server_key: Secret<Keypair>,
	server_pubkey: PublicKey, // public key part of former
	/// The key used for unblinding unified mailbox ids
	mailbox_key: Secret<Keypair>,
	mailbox_pubkey: PublicKey, // public key part of former
	mailbox_manager: Arc<MailboxManager>,
	/// The keypair used to generate ephemeral keys using tweaks
	ephemeral_master_key: Secret<Keypair>,
	rounds_wallet: InstrumentedLock<PersistedWallet>,
	bitcoind: BitcoindClient,
	// NB needs to be Arc so tasks started before Server is constructed can share it
	sync_manager: Arc<SyncManager>,
	rtmgr: RuntimeManager,
	tx_nursery: TxNursery,
	rounds: RoundHandle,
	// nb we store Option because remove is costly, we take the option and clean up later
	forfeit_nonces: parking_lot::Mutex<TimedEntryMap<VtxoId, Option<HarkForfeitNonces>>>,
	/// All vtxos that are currently being processed in any way.
	/// (Plus a small buffer to optimize allocations.)
	vtxos_in_flux: VtxosInFlux,
	/// The payment hash locks. Each lightning call that decides on a payment
	/// holds the lock of its payment hash for the whole call.
	payment_guards: PaymentGuards,
	/// One permit for each xpub recovery call that may run or wait at once.
	xpub_recovery_queue: tokio::sync::Semaphore,
	/// One permit for each xpub recovery scan that may run at once.
	xpub_recovery_permits: tokio::sync::Semaphore,
	lightning_manager: LightningManager,
	htlc_settler: Arc<HtlcSettler>,
	vtxopool: VtxoPool,
	pending_offboards: parking_lot::Mutex<TimedEntryMap<Txid, offboards::OffboardSession>>,
	/// Board cosign sessions by ephemeral server pubkey, until a cosign request uses them.
	board_cosign_sessions: parking_lot::Mutex<TimedEntryMap<PublicKey, ServerCosignSession>>,
	fee_estimator: Arc<FeeEstimator>,
	/// scriptPubkeys in the bitcoin address blocklist
	bitcoin_address_blocklist: Option<BitcoinAddressBlocklist>,
	cosigners: Option<Arc<Cosigners>>,
}

impl Server {
	pub async fn create(cfg: Config) -> anyhow::Result<()> {
		// Check for a mnemonic file to see if the server was already initialized.
		if cfg.data_dir.join(MNEMONIC_FILE).exists() {
			bail!("Found an existing mnemonic file in datadir, the server is probably already initialized!");
		}

		let bitcoind = bcd::build_client(&cfg.bitcoind.url, cfg.bitcoind.auth())?;
		// Check if our bitcoind is on the expected network.
		let network = bitcoind.network().await?;
		if network != cfg.network {
			bail!("Our bitcoind is running on network {} while we are configured for network {}",
				network, cfg.network,
			);
		}
		let deep_tip = bcd::deep_tip(&bitcoind).await
			.context("failed to fetch deep tip from bitcoind")?;

		info!("Creating server at {}", cfg.data_dir.display());

		// create dir if not exit, but check that it's empty
		fs::create_dir_all(&cfg.data_dir).context("can't create dir")?;
		fs_perms::harden(&cfg.data_dir, 0o700)?;

		let db = database::Db::create(&cfg.postgres).await?;

		// Initiate key material.
		let seed = {
			let mnemonic = bip39::Mnemonic::generate(12).expect("12 is valid");

			fs_perms::create_new_owner_only(
				&cfg.data_dir.join(MNEMONIC_FILE), mnemonic.to_string().as_bytes(),
			).context("failed to store mnemonic")?;

			mnemonic.to_seed("")
		};
		let master_xpriv = bip32::Xpriv::new_master(cfg.network, &seed).unwrap();

		// Store initial wallet states to avoid full chain sync.
		for wallet in [WalletKind::Rounds, WalletKind::Watchman] {
			let _wallet = PersistedWallet::load_derive_from_master_xpriv(
				db.clone(), bitcoind.clone(), cfg.network, &master_xpriv, wallet, deep_tip,
				cfg.min_trusted_confs,
			);
		}

		Ok(())
	}

	pub fn server_pubkey(&self) -> PublicKey {
		self.server_pubkey
	}

	pub fn mailbox_pubkey(&self) -> PublicKey {
		self.mailbox_pubkey
	}

	#[allow(deprecated)] // vtxo_expiry_delta and offboard_feerate kept for old clients
	pub fn ark_info(&self) -> ark::ArkInfo {
		ark::ArkInfo {
			network: self.config.network,
			server_pubkey: self.server_pubkey,
			mailbox_pubkey: self.mailbox_pubkey,
			round_interval: self.config.round_interval,
			nb_round_nonces: self.config.nb_round_nonces,
			vtxo_exit_delta: self.config.vtxo_exit_delta,
			vtxo_lifetime: self.config.vtxo_lifetime,
			vtxo_expiry_delta: self.config.vtxo_lifetime,
			htlc_send_expiry_delta: self.config.htlc_send_expiry_delta,
			htlc_expiry_delta: self.config.htlc_expiry_delta,
			max_vtxo_amount: self.config.max_vtxo_amount,
			required_board_confirmations: self.config.board_trust_confirmations,
			max_user_invoice_cltv_delta: self.config.max_user_invoice_cltv_delta,
			min_board_amount: self.config.min_board_amount,
			max_board_amount: self.board_policy().max_amount,
			offboard_feerate: self.offboard_feerate(),
			max_offboard_inputs: 100,
			max_round_participation_outputs: self.config.max_round_participation_outputs,
			max_round_participation_inputs: Some(server_rpc::MAX_NB_ROUND_PARTICIPATION_INPUTS),
			max_round_amount: self.config.max_round_amount,
			ln_receive_anti_dos_required: self.config.ln_receive_anti_dos_required,
			fees: self.config.fees.clone(),
			max_vtxo_exit_depth: self.config.max_vtxo_exit_depth,
			tos_link: self.config.tos_link.clone(),
		}
	}

	pub fn database(&self) -> &database::Db {
		&self.db
	}

	/// Whether a hold-capable lightning node is currently registered as online.
	/// LightningManager connects asynchronously, so this may return false right
	/// after [`Self::start`] returns even if a node is configured.
	pub fn has_hold_node(&self) -> bool {
		self.lightning_manager.has_online_hold_node()
	}

	/// Start the server.
	pub async fn start(cfg: Config) -> anyhow::Result<Arc<Self>> {
		let seed = wallet::read_mnemonic_from_datadir(&cfg.data_dir)?.to_seed("");
		let master_xpriv = bip32::Xpriv::new_master(cfg.network, &seed).unwrap();

		let server_key = {
			let path = bip32::DerivationPath::from_str(SERVER_KEY_PATH).unwrap();
			let xpriv = master_xpriv.derive_priv(&SECP, &path).unwrap();
			Keypair::from_secret_key(&SECP, &xpriv.private_key)
		};

		let mailbox_key = {
			let path = bip32::DerivationPath::from_str(MAILBOX_KEY_PATH).unwrap();
			let xpriv = master_xpriv.derive_priv(&SECP, &path).unwrap();
			Keypair::from_secret_key(&SECP, &xpriv.private_key)
		};

		telemetry::init_telemetry::<telemetry::Captaind>(
			cfg.otel_collector_endpoint.clone(),
			cfg.otel_tracing_sampler,
			cfg.otel_deployment_name.as_str(),
			cfg.network,
			cfg.round_interval,
			cfg.max_vtxo_amount,
			server_key.public_key(),
		);
		info!("Running with config: {:#?}", cfg);
		if cfg.ln_max_fee_ppm > 1_000_000 {
			warn!("ln_max_fee_ppm is {}, above 100%: lightning sends may pay more routing \
				fee than the user's fee covers", cfg.ln_max_fee_ppm,
			);
		}
		if cfg.network == bitcoin::Network::Bitcoin && cfg.rpc_rich_errors {
			warn!("Running on mainnet with rpc_rich_errors: any client can read the full error \
				chain of internal errors, which names internal components and how they failed",
			);
		}

		info!("Starting server at {}", cfg.data_dir.display());

		info!("Connecting to db at {}:{}", cfg.postgres.host, cfg.postgres.port);
		let db = database::Db::connect(&cfg.postgres)
			.await
			.context("failed to connect to db")?;

		let bitcoind = bcd::build_client(&cfg.bitcoind.url, cfg.bitcoind.auth())?;
		bcd::require_network(&bitcoind, cfg.network).await?;
		bcd::require_version(&bitcoind).await?;
		bitcoind.require_txindex().await?;

		let bitcoin_address_blocklist = if let Some(ref path) = cfg.bitcoin_address_blocklist {
			Some(BitcoinAddressBlocklist::new(cfg.network, bitcoind.clone(), path).await
				.context("error parsing bitcoin address blocklist")?)
		} else {
			None
		};

		let deep_tip = bcd::deep_tip(&bitcoind).await
			.context("failed to query node for deep tip")?;
		let wallet_xpriv = master_xpriv.derive_priv(
			&crate::SECP, &[WalletKind::Rounds.child_number()],
		).expect("can't error");
		let mut rounds_wallet = PersistedWallet::load_from_xpriv(
			db.clone(), bitcoind.clone(), cfg.network, &wallet_xpriv, WalletKind::Rounds, deep_tip,
			cfg.min_trusted_confs,
		).await.context("error loading rounds wallet")?;
		if let Some(list) = bitcoin_address_blocklist.clone() {
			rounds_wallet.set_address_blocklist(list);
		}
		telemetry::set_wallet_balance(WalletKind::Rounds, rounds_wallet.balance());
		let rounds_wallet = InstrumentedLock::new("rounds_wallet", rounds_wallet);

		let ephemeral_master_key = {
			let path = bip32::DerivationPath::from_str(EPHEMERAL_KEY_PATH).unwrap();
			let xpriv = master_xpriv.derive_priv(&SECP, &path).unwrap();
			Keypair::from_secret_key(&SECP, &xpriv.private_key)
		};

		// *******************
		// * START PROCESSES *
		// *******************

		let rtmgr = RuntimeManager::new();
		let _startup_worker = rtmgr.spawn("Bootstrapping");
		rtmgr.run_shutdown_signal_listener(Duration::from_secs(60));

		let tx_nursery = TxNursery::new(db.clone(), bitcoind.clone());

		let fee_estimator = fee_estimator::start(
			rtmgr.clone(),
			cfg.fee_estimator.clone(),
			bitcoind.clone(),
		);

		let htlc_settler = Arc::new(HtlcSettler::start(
			db.clone(), rtmgr.clone(), cfg.htlc_settlement_poll_interval,
		));

		let mut listeners: Vec<Box<dyn ChainEventListener>> = vec![];
		listeners.push(Box::new(rounds_wallet.clone()));
		// Captaind is the only process broadcasting via the nursery, so it
		// also runs the follow-up.
		listeners.push(Box::new(tx_nursery.clone()));

		let sync_manager = Arc::new(SyncManager::start(
			rtmgr.clone(),
			bitcoind.clone(),
			db.clone(),
			listeners,
			deep_tip,
			cfg.sync_manager_block_poll_interval,
			BlockTable::Captaind,
		).await.context("Failed to start SyncManager")?);

		let mailbox_manager = Arc::new(MailboxManager::new());
		let payment_guards = PaymentGuards::new();

		let cln = LightningManager::start(
			rtmgr.clone(),
			&cfg,
			db.clone(),
			sync_manager.clone(),
			mailbox_manager.clone(),
			htlc_settler.clone(),
			payment_guards.clone(),
		).await.context("failed to start LightningManager")?;

		let vtxopool = VtxoPool::new(cfg.vtxopool.clone(), &db).await
			.context("failed to initiate vtxopool")?;

		if let Some(ref list) = bitcoin_address_blocklist {
			list.start_auto_update_thread(
			rtmgr.clone(),
			cfg.bitcoin_address_blocklist_refresh_interval
				.unwrap_or(crate::bitcoin_blocklist::DEFAULT_REFRESH_INTERVAL),
		);
		}

		let cosigners = cfg.cosigners.as_ref()
			.map(|c| Cosigners::new(c, &server_key, cfg.nb_round_nonces)).transpose()?
			.map(Arc::new);

		let (round_event_tx, _rx) = broadcast::channel(8);
		let (round_input_tx, round_input_rx) = tokio::sync::mpsc::unbounded_channel();
		let (round_trigger_tx, round_trigger_rx) = tokio::sync::mpsc::channel(1);

		let srv = Server {
			rounds_wallet,
			rounds: RoundHandle {
				round_event_tx,
				last_round_event: parking_lot::Mutex::new(None),
				round_input_tx,
				round_trigger_tx,
				next_round_time: Arc::new(parking_lot::RwLock::new(
					SystemTime::now() + cfg.round_interval
				)),
			},
			forfeit_nonces: parking_lot::Mutex::new(TimedEntryMap::new()),
			vtxos_in_flux: VtxosInFlux::new(),
			payment_guards,
			xpub_recovery_queue: tokio::sync::Semaphore::new(recovery::XPUB_RECOVERY_QUEUE_SIZE),
			xpub_recovery_permits: tokio::sync::Semaphore::new(cfg.max_concurrent_xpub_recoveries),
			config: cfg.clone(),
			db,
			server_pubkey: server_key.public_key(),
			server_key: Secret::new(server_key),
			mailbox_pubkey: mailbox_key.public_key(),
			mailbox_key: Secret::new(mailbox_key),
			mailbox_manager,
			ephemeral_master_key: Secret::new(ephemeral_master_key),
			bitcoind,
			sync_manager,
			rtmgr,
			tx_nursery: tx_nursery.clone(),
			lightning_manager: cln,
			htlc_settler,
			vtxopool,
			pending_offboards: parking_lot::Mutex::new(TimedEntryMap::new()),
			board_cosign_sessions: parking_lot::Mutex::new(TimedEntryMap::new()),
			fee_estimator,
			bitcoin_address_blocklist,
			cosigners,
		};

		let srv = Arc::new(srv);

		// Hold invoice settlement subscriber
		//
		// Tails the htlc_settlement WAL via the settler's stream and
		// settles CLN hold invoices when preimages appear.
		//
		let resume_cp = srv.db.read(async |t| t.get_htlc_settlement_resume_checkpoint().await).await
			.unwrap_or_else(|e| {
				warn!("Failed to query HTLC settlement resume checkpoint, starting from 0: {:#}", e);
				0
			});
		let settlement_stream = srv.htlc_settler.subscribe(resume_cp);
		srv.lightning_manager.spawn_hold_settler(srv.clone(), settlement_stream);

		srv.clone().start_offboard_retry_task().await;

		if let Some(cosigners) = srv.cosigners.clone() {
			tokio::spawn(async move { cosigners.verify_all().await });
		}

		let srv2 = srv.clone();
		tokio::spawn(async move {
			let res = round::run_round_coordinator(
				&srv2,
				round_input_rx,
				round_trigger_rx,
			)
				.await.context("error from round scheduler");
			info!("Round coordinator exited with {:?}", res);
		});

		// VtxoPool
		srv.vtxopool.start(srv.clone(), srv.sync_manager.sync_height_watcher());

		// RPC

		let srv2 = srv.clone();
		tokio::spawn(async move {
			let res = rpcserver::ark::run_rpc_server(srv2)
				.await.context("error running public gRPC server");
			info!("RPC server exited with {:?}", res);
		});

		if cfg.rpc.admin_address.is_some() {
			let srv2 = srv.clone();
			tokio::spawn(async move {
				let res = rpcserver::admin::run_rpc_server(srv2)
					.await.context("error running admin gRPC server");
				info!("Admin RPC server exited with {:?}", res);
			});
		}

		if cfg.rpc.integration_address.is_some() {
			let srv2 = srv.clone();
			tokio::spawn(async move {
				let res = rpcserver::intman::run_rpc_server(srv2)
					.await.context("error running integration gRPC server");
				info!("Integration RPC server exited with {:?}", res);
			});
		}

		if cfg.rpc.internal_address.is_some() {
			let srv2 = srv.clone();
			tokio::spawn(async move {
				let res = rpcserver::internal::run_rpc_server(srv2)
					.await.context("error running internal gRPC server");
				info!("Internal RPC server exited with {:?}", res);
			});
		}

		// Detect tokio runtime starvation: if a 100ms sleep overshoots
		// significantly, something is blocking the async runtime.
		let rtmgr = srv.rtmgr.clone();
		let worker = srv.rtmgr.spawn_critical("tokio-starvation-detection");
		tokio::spawn(async move {
			let _worker = worker;
			loop {
				let before = std::time::Instant::now();
				tokio::select! {
					_ = tokio::time::sleep(Duration::from_millis(100)) => {},
					_ = rtmgr.shutdown_signal() => break,
				}
				let actual = before.elapsed();
				let actual_ms = actual.as_millis() as u64;
				telemetry::record_tokio_runtime_delay(actual_ms);
				if actual > Duration::from_millis(500) {
					slog!(TokioRuntimeDelay,
						expected_ms: 100,
						actual_ms,
					);
				}
			}
		});

		Ok(srv)
	}

	/// Waits for server to terminate.
	pub async fn wait(&self) {
		self.rtmgr.wait().await;
		slog!(ServerTerminated);
	}

	/// Starts the server and waits until it terminates.
	///
	/// This is equivalent to calling [Server::start] and [Server::wait] in one go.
	///
	/// Returns an error if a critical worker stopped the server. `captaind start`
	/// then exits with status 1, so a supervisor that restarts on failure, like
	/// systemd's `Restart=on-failure`, restarts it.
	pub async fn run(cfg: Config) -> anyhow::Result<()> {
		let srv = Server::start(cfg).await?;
		srv.wait().await;
		if let Some(worker) = srv.rtmgr.failed_worker() {
			bail!("critical worker {} stopped unexpectedly", worker);
		}
		Ok(())
	}

	pub fn chain_tip(&self) -> BlockRef {
		self.sync_manager.chain_tip()
	}

	pub fn chain_tip_watcher(&self) -> tokio::sync::watch::Receiver<BlockRef> {
		self.sync_manager.chain_tip_watcher()
	}

	/// The height by which a tx broadcast via the nursery right now is
	/// expected to confirm.
	fn nursery_confirm_target(&self) -> BlockHeight {
		self.chain_tip().height + self.config.nursery_confirm_target_blocks
	}


	pub async fn new_onchain_address(&self) -> anyhow::Result<Address> {
		let mut wallet = self.rounds_wallet.lock().await;
		let ret = wallet.reveal_next_address(bdk_wallet::KeychainKind::External).address;
		wallet.persist().await?;
		Ok(ret)
	}

	/// Fetch all the utxos in our wallet that are being spent or created by txs
	/// from the VtxoSweeper. Returns empty set when sweeper is disabled.
	pub async fn pending_sweep_utxos(&self) -> anyhow::Result<HashSet<OutPoint>> {
		Ok(HashSet::new())
	}

	/// Refuses a vtxo whose chain spends an exited user vtxo through a
	/// transaction the server does not hold signed yet.
	///
	/// Until the chain is registered the server holds the arkoor
	/// transactions unsigned, so when their input exits onchain the watchman
	/// can only wait and the owner takes the input through its exit clause
	/// once the exit delta passed.
	async fn check_registration_inputs_not_exited(
		&self,
		vtxos: &[Vtxo<Full>],
	) -> anyhow::Result<()> {
		let mut spends = Vec::new();
		let mut seen_ids = HashSet::new();
		let mut ids = Vec::new();
		for vtxo in vtxos {
			for item in vtxo.transactions() {
				let txid = item.tx.compute_txid();
				for input in &item.tx.input {
					let input_id = VtxoId::from(input.previous_output);
					if seen_ids.insert(input_id) {
						ids.push(input_id);
					}
					spends.push((vtxo.id(), input_id, txid));
				}
			}
		}
		if ids.is_empty() {
			return Ok(());
		}

		let states = self.db.read(async |t| t.get_existing_server_vtxos_by_id(&ids).await).await?;

		for (vtxo_id, id, txid) in spends {
			let exited = states.get(&id).is_some_and(|s| {
				matches!(s.vtxo.policy(), ServerVtxoPolicy::User(_)) && s.is_exited()
			});
			if !exited {
				continue;
			}
			let signed = self.db.read(async |t| t.get_virtual_transaction_by_txid(txid).await).await?
				.is_some_and(|vtx| vtx.signed_tx.is_some());
			if !signed {
				return badarg!("vtxo {} spends vtxo {} that has exited onchain", vtxo_id, id);
			}
		}
		Ok(())
	}

	/// Refuses a vtxo that differs from the stored vtxo with the same id in
	/// anything but its witnesses.
	///
	/// The id only commits to the vtxo's point. Validation against the chain
	/// anchor doesn't pin the rest either: a pubkey vtxo can be re-anchored
	/// at its own point with an empty chain, and its output doesn't commit to
	/// the expiry. Registration overwrites the stored blob, which offboards,
	/// arkoor and the watchman build on, so it may only add signatures.
	fn check_registration_matches_stored(
		stored: &Vtxo<Full>,
		vtxo: &Vtxo<Full>,
	) -> anyhow::Result<()> {
		// The bare encoding holds every field outside the chain, and the txids
		// pin everything in the chain but its witnesses.
		let stored_txids = stored.transactions().map(|i| i.tx.compute_txid()).collect::<Vec<_>>();
		let txids = vtxo.transactions().map(|i| i.tx.compute_txid()).collect::<Vec<_>>();
		if vtxo.to_bare().serialize() != stored.to_bare().serialize() || txids != stored_txids {
			return badarg!("vtxo {} does not match the stored vtxo", vtxo.id());
		}
		Ok(())
	}

	/// Registers the given VTXOs: validates and stores their signed
	/// transaction chains and flips them from `unregistered` to `spendable`.
	///
	/// For each VTXO:
	/// - Checks it exists in the database
	/// - Checks it is fully signed
	/// - Validates signatures against the chain anchor transaction
	/// - Checks it matches the stored vtxo apart from its witnesses
	/// - Extracts transactions for the virtual_transaction table
	///
	/// Registration is the moment an htlc-send vtxo starts to exist (the
	/// server now holds a claim on the funds), so this also writes the
	/// htlc_vtxo row for htlc-send vtxos, in the same transaction.
	pub async fn register_vtxo_transactions(
		&self,
		vtxos: impl IntoIterator<Item = impl AsRef<Vtxo<Full>>>,
	) -> anyhow::Result<()> {
		let mut seen_ids: HashSet<VtxoId> = HashSet::new();
		let vtxos = vtxos.into_iter()
			.map(|v| v.as_ref().clone())
			.filter(|v| seen_ids.insert(v.id()))
			.collect::<Vec<_>>();

		// An htlc-send vtxo only exists once its signed chain is
		// registered: that is when the server holds a claim on the funds.
		let htlc_sends = vtxos.iter()
			.filter_map(|v| match v.policy() {
				VtxoPolicy::ServerHtlcSend(p) =>
					Some((v.id(), p.payment_hash, p.htlc_expiry)),
				VtxoPolicy::ServerHtlcSend_v0(p) =>
					Some((v.id(), p.payment_hash, p.htlc_expiry)),
				_ => None,
			})
			.collect::<Vec<_>>();

		// Batch stored VTXO and deduplicated chain-anchor lookups in a single
		// DB read transaction. Check existence and witnesses before querying
		// each VTXO's anchor so rejected requests avoid unnecessary anchor
		// queries and preserve NotFound vs BadArgument error codes.
		let vtxo_ids = vtxos.iter().map(|v| v.id()).collect::<Vec<_>>();
		let (stored_by_id, anchors_by_txid) = self.db.read(async |t| {
			let stored_by_id = t.get_existing_user_vtxos_by_id(&vtxo_ids).await?;
			let mut anchors = HashMap::new();
			for vtxo in &vtxos {
				let vtxo_id = vtxo.id();
				stored_by_id.get(&vtxo_id)
					.not_found([vtxo_id], "VTXO not found")
					.context(vtxo_id)
					.badarg("vtxo not found in database")?;
				if !vtxo.has_all_witnesses() {
					return badarg!("vtxo {} is not fully signed", vtxo_id);
				}

				let anchor_txid = vtxo.chain_anchor().txid;
				if !anchors.contains_key(&anchor_txid) {
					let anchor_vtx = t.get_virtual_transaction_by_txid(anchor_txid).await
						.context(anchor_txid)
						.context("failed to query virtual transaction")?
						.context(anchor_txid)
						.badarg("chain anchor tx not found")?;
					anchors.insert(anchor_txid, anchor_vtx);
				}
			}
			Ok((stored_by_id, anchors))
		}).await?;

		// Validating a chain checks a signature per tx, and a request can
		// carry hundreds of txs. Run it off the async workers so it doesn't
		// stall the runtime.
		let span = tracing::Span::current();
		let (vtxos, signed_txs, registered_ids) = tokio::task::spawn_blocking(move || {
			let _span = span.enter();
			let mut signed_txs: Vec<Transaction> = Vec::new();
			let mut seen_txids: HashSet<Txid> = HashSet::new();
			let mut registered_ids: Vec<VtxoId> = Vec::with_capacity(vtxos.len());

			for vtxo in &vtxos {
				let vtxo_id = vtxo.id();
				let stored = &stored_by_id[&vtxo_id];
				let anchor_txid = vtxo.chain_anchor().txid;
				let anchor_vtx = &anchors_by_txid[&anchor_txid];

				let anchor_tx = anchor_vtx.signed_tx()
					.context(anchor_txid)
					.badarg("chain anchor tx has no signed_tx")?;

				// Validate the VTXO against its chain anchor
				vtxo.validate(&anchor_tx)
					.context(vtxo_id)
					.badarg("vtxo validation failed")?;

				// Only after validation: building the chain of an invalid vtxo panics.
				Self::check_registration_matches_stored(&stored.vtxo, vtxo)?;

				// Collect all signed transactions from the VTXO, deduplicating
				// by txid since different vtxos can share parent transactions.
				for item in vtxo.transactions() {
					let txid = item.tx.compute_txid();
					if seen_txids.insert(txid) {
						trace!("Registering virtual tx {} for vtxo {}", txid, vtxo_id);
						signed_txs.push(item.tx);
					}
				}

				registered_ids.push(vtxo_id);
			}
			debug!("Registering {} virtual txs for {} vtxos", signed_txs.len(), registered_ids.len());
			anyhow::Ok((vtxos, signed_txs, registered_ids))
		}).await.context("vtxo registration validation task failed")??;

		self.check_registration_inputs_not_exited(&vtxos).await?;

		// Persist the fully-signed vtxos (so the server can later serve them to
		// a wallet recovering from seed), upsert the signed chain, and flip the
		// vtxos from `unregistered` to `spendable` in a single tx. The state
		// flip only affects `unregistered` vtxos; the stored vtxo bytes are
		// overwritten regardless of state, which is safe because each vtxo was
		// checked above to differ from the stored one only in its witnesses.
		let update = VtxoTreeUpdate::new()
			.upsert_signed_tx(signed_txs)
			.provide_signatures(vtxos)
			.mark_vtxos_registered(registered_ids);
		self.db.write(async |t| {
			t.execute_vtxo_tree_update(update).await?;
			htlc_vtxo::create_htlc_vtxos(&t, &htlc_sends, HtlcDirection::Incoming).await?;
			Ok(())
		}).await?;
		Ok(())
	}

	/// Unblind a [BlindedMailboxIdentifier].
	///
	/// Returns an error when the peer-supplied blinded point cancels the
	/// ECDH tweak; the caller is responsible for surfacing an invalid-argument
	/// status to the peer.
	pub fn unblind_mailbox_id(
		&self,
		blinded: BlindedMailboxIdentifier,
		vtxo_pubkey: PublicKey,
	) -> Result<MailboxIdentifier, MailboxBlindingError> {
		MailboxIdentifier::from_blinded(blinded, vtxo_pubkey, self.mailbox_key.leak_ref())
	}

	#[tracing::instrument(skip(self))]
	pub async fn generate_ephemeral_cosign_key(
		&self,
		lifetime: Duration,
	) -> anyhow::Result<Keypair> {
		let secret = rand::random::<[u8; 32]>();
		let tweak = secp256k1::Scalar::from_be_bytes(secret).expect("very improbable");
		let seckey = self.ephemeral_master_key.leak_ref().secret_key()
			.add_tweak(&tweak).expect("tweak error");
		let key = Keypair::from_secret_key(&*SECP, &seckey);
		self.db.write(async |t| t.store_ephemeral_tweak(key.public_key(), tweak, lifetime).await).await?;
		Ok(key)
	}

	#[tracing::instrument(skip(self))]
	pub async fn get_ephemeral_cosign_key(&self, pubkey: PublicKey) -> anyhow::Result<Keypair> {
		let tweak = self.db.read(async |t| t.fetch_ephemeral_tweak(pubkey).await).await?
			.context("ephemeral pubkey unknown")?;
		let seckey = self.ephemeral_master_key.leak_ref().secret_key()
			.add_tweak(&tweak).expect("tweak error");
		Ok(Keypair::from_secret_key(&*SECP, &seckey))
	}

	#[tracing::instrument(skip(self))]
	pub async fn drop_ephemeral_cosign_key(&self, pubkey: PublicKey) -> anyhow::Result<Keypair> {
		let tweak = self.db.write(async |t| t.drop_ephemeral_tweak(pubkey).await).await?
			.context("ephemeral pubkey unknown")?;
		let seckey = self.ephemeral_master_key.leak_ref().secret_key()
			.add_tweak(&tweak).expect("tweak error");
		Ok(Keypair::from_secret_key(&*SECP, &seckey))
	}

	#[tracing::instrument(skip(self, vtxos, unlock_preimage))]
	pub async fn cosign_vtxo_tree(
		&self,
		vtxos: impl IntoIterator<Item = VtxoRequest>,
		cosign_pubkey: PublicKey,
		unlock_preimage: UnlockPreimage,
		server_cosign_pubkey: PublicKey,
		expiry_height: BlockHeight,
		utxo: OutPoint,
		pub_nonces: Vec<musig::PublicNonce>,
	) -> anyhow::Result<SignedTreeCosignResponse> {
		// NB we don't drop yet cuz we need to verify it was our key
		// in the [Server::register_cosigned_vtxo_tree] step.
		let cosign_key = self.get_ephemeral_cosign_key(server_cosign_pubkey).await?;

		let builder = SignedTreeBuilder::new_for_cosign(
			vtxos,
			cosign_pubkey,
			unlock_preimage,
			expiry_height,
			self.server_key.leak_ref().public_key(),
			server_cosign_pubkey,
			self.config.vtxo_exit_delta,
			utxo,
			pub_nonces,
		)?;
		Ok(builder.server_cosign(&cosign_key))
	}

	/// Cosign the hArk leaf VTXO
	///
	/// Returns an error if the VTXO is not a hArk leaf VTXO.
	pub fn cosign_hashlocked_leaf(
		&self,
		request: &LeafVtxoCosignRequest,
		vtxo: &Vtxo<Full>,
		funding_tx: &Transaction,
	) -> anyhow::Result<LeafVtxoCosignResponse> {
		// NB there is no danger in doing this multiple times
		// because user needs the preimage alongside the signature

		trace!("Signing hArk leaf for VTXO {}", request.vtxo_id);
		let ret = LeafVtxoCosignResponse::new_cosign(
			request, vtxo, funding_tx, self.server_key.leak_ref(),
		).badarg("VTXO is not a hArk leaf VTXO")?;
		slog!(HarkLeafSigned, vtxo_id: request.vtxo_id, funding_txid: funding_tx.compute_txid());
		Ok(ret)
	}

	/// Cosign the hArk leaf VTXO from a known round
	#[tracing::instrument(skip(self, request))]
	pub async fn cosign_hashlocked_leaf_round(
		&self,
		request: &LeafVtxoCosignRequest,
	) -> anyhow::Result<LeafVtxoCosignResponse> {
		let (vtxo, round) = self.db.read(async |t| {
			let [vtxo] = t.get_user_vtxos_by_id(&[request.vtxo_id]).await?
				.try_into().expect("one argument one response");
			let round_id = RoundId::new(vtxo.vtxo.chain_anchor().txid);
			let round = t.get_round(round_id).await?
				.badarg("VTXO's chain anchor is not a known round")?;
			Ok((vtxo, round))
		}).await?;
		self.cosign_hashlocked_leaf(request, &vtxo.vtxo, &round.funding_tx)
	}

}
