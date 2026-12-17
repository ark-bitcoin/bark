//!
//! This module defines an alternate server struct that can be used to complement
//! captaind or the main [crate::Server] struct.
//!
//! It runs a subset of the server services, namely those that are not required
//! for user functionality.
//!


use std::fs;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bitcoin::bip32;
use bitcoin::secp256k1::Keypair;
use tracing::{error, info};
use bitcoind_async_client::traits::Reader;
use bitcoin_ext::rpc::BitcoinAsyncRpcExt;

use crate::bitcoin_blocklist::BitcoinAddressBlocklist;
use crate::EPHEMERAL_KEY_PATH;
use crate::bitcoind as bcd;
use crate::{fee_estimator, fs_perms, rpcserver, secret::Secret, telemetry, wallet, SECP};
use crate::config::watchmand::Config;
use crate::database::{self, BlockTable};
use crate::sync::{ChainEventListener, SyncManager};
use crate::system::RuntimeManager;
use crate::utils::InstrumentedLock;
use crate::wallet::{PersistedWallet, WalletKind, MNEMONIC_FILE};
use crate::ln::settler::HtlcSettler;
use crate::watchman::{
	BoardChainListener, FrontierChainListener, Watchman, WatchmanHandle, WatchmanSigner,
};


/// The HD keypath to use for the server key.
const SERVER_KEY_PATH: &str = "m/2'/0'";


/// Server struct that runs all non-user-facing background services
pub struct Daemon {
	rtmgr: RuntimeManager,
	#[allow(unused)]
	sync_manager: SyncManager,
	watchman_wallet: InstrumentedLock<PersistedWallet>,
	watchman_handle: WatchmanHandle,
	bitcoin_address_blocklist: Option<BitcoinAddressBlocklist>,
}

impl Daemon {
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
		let seed_xpriv = bip32::Xpriv::new_master(cfg.network, &seed).unwrap();

		// Store initial wallet states to avoid full chain sync.
		let wallet_xpriv = seed_xpriv.derive_priv(&*SECP, &[WalletKind::Watchman.child_number()])
			.expect("can't error");
		let _wallet = PersistedWallet::load_from_xpriv(
			db.clone(), bitcoind.clone(), cfg.network, &wallet_xpriv, WalletKind::Watchman, deep_tip,
			cfg.min_trusted_confs,
		);

		Ok(())
	}

	/// Start the server.
	pub async fn start(cfg: Config) -> anyhow::Result<Self> {
		let seed = wallet::read_mnemonic_from_datadir(&cfg.data_dir)?.to_seed("");
		let master_xpriv = bip32::Xpriv::new_master(cfg.network, &seed).unwrap();
		let server_key_path = bip32::DerivationPath::from_str(SERVER_KEY_PATH).unwrap();
		let server_key_xpriv = master_xpriv.derive_priv(&SECP, &server_key_path).unwrap();
		let server_key = Keypair::from_secret_key(&SECP, &server_key_xpriv.private_key);

		telemetry::init_telemetry::<telemetry::Watchmand>(
			cfg.otel_collector_endpoint.clone(),
			cfg.otel_tracing_sampler,
			cfg.otel_deployment_name.as_str(),
			cfg.network,
			Duration::ZERO,
			None,
			server_key.public_key(),
		);
		info!("Running with config: {:#?}", cfg);

		info!("Starting server at {}", cfg.data_dir.display());

		info!("Connecting to db at {}:{}", cfg.postgres.host, cfg.postgres.port);
		let db = database::Db::connect(&cfg.postgres)
			.await
			.context("failed to connect to db")?;

		let bitcoind = bcd::build_client(&cfg.bitcoind.url, cfg.bitcoind.auth())?;
		// Check if our bitcoind is on the expected network.
		let network = bitcoind.network().await?;
		if network != cfg.network {
			bail!("Our bitcoind is running on network {} while we are configured for network {}",
				network, cfg.network,
			);
		}
		// Looking up txs that aren't ours, like the blocklist's input checks
		// and tx_status, needs txindex.
		bitcoind.require_txindex().await?;

		let deep_tip = bcd::deep_tip(&bitcoind).await
			.context("failed to query node for deep tip")?;

		let bitcoin_address_blocklist = if let Some(ref path) = cfg.bitcoin_address_blocklist {
			Some(BitcoinAddressBlocklist::new(cfg.network, bitcoind.clone(), path).await
				.context("error parsing bitcoin address blocklist")?)
		} else {
			None
		};


		// *******************
		// * START PROCESSES *
		// *******************

		let rtmgr = RuntimeManager::new();
		let _startup_worker = rtmgr.spawn("Bootstrapping");
		rtmgr.run_shutdown_signal_listener(Duration::from_secs(60));

		let fee_estimator = fee_estimator::start(
			rtmgr.clone(),
			cfg.fee_estimator.clone(),
			bitcoind.clone(),
		);

		let mut watchman_wallet = PersistedWallet::load_derive_from_master_xpriv(
			db.clone(), bitcoind.clone(), cfg.network, &master_xpriv, WalletKind::Watchman, deep_tip,
			cfg.min_trusted_confs,
		).await.context("error loading watchman wallet")?;
		if let Some(list) = bitcoin_address_blocklist.clone() {
			watchman_wallet.set_address_blocklist(list);
		}
		telemetry::set_wallet_balance(WalletKind::Watchman, watchman_wallet.balance());
		let watchman_wallet = InstrumentedLock::new("watchman_wallet", watchman_wallet);

		// The settler writes preimages to the htlc_settlement WAL table but
		// does NOT spawn a CLN settlement subscriber — watchmand has no CLN
		// access. Captaind's settler polls the shared table periodically and
		// settles the corresponding hold invoices.
		let htlc_settler = Arc::new(HtlcSettler::start(
			db.clone(), rtmgr.clone(), cfg.htlc_settlement_poll_interval,
		));

		let frontier = FrontierChainListener::new(db.clone(), htlc_settler.clone());
		let boards = BoardChainListener::new(
			db.clone(),
			bitcoind.clone(),
			server_key.public_key(),
			cfg.captaind_internal_url.clone(),
			frontier.clone(),
		)?;
		boards.clone().start_ticking(rtmgr.clone(), cfg.board_tick_interval);

		let listeners: Vec<Box<dyn ChainEventListener>> = vec![
			Box::new(watchman_wallet.clone()),
			Box::new(frontier.clone()),
			Box::new(boards),
		];

		let sync_manager = SyncManager::start(
			rtmgr.clone(),
			bitcoind.clone(),
			db.clone(),
			listeners,
			deep_tip,
			cfg.sync_manager_block_poll_interval,
			BlockTable::Watchmand,
		).await.context("Failed to start SyncManager")?;

		// Start the Watchman VTXO processor
		let drain_address = cfg.sweep_address
			.context("sweep_address is required for watchman")?
			.require_network(cfg.network)
			.context("sweep_address network mismatch")?;
		let ephemeral_master_key = {
			let path = bip32::DerivationPath::from_str(EPHEMERAL_KEY_PATH).unwrap();
			let xpriv = master_xpriv.derive_priv(&SECP, &path).unwrap();
			Keypair::from_secret_key(&SECP, &xpriv.private_key)
		};
		let signer = WatchmanSigner::new(
			Secret::new(server_key),
			Secret::new(ephemeral_master_key),
			db.clone(),
		);
		let sync_height_watcher = sync_manager.sync_height_watcher();

		if let Some(ref list) = bitcoin_address_blocklist {
			list.start_auto_update_thread(
			rtmgr.clone(),
			cfg.bitcoin_address_blocklist_refresh_interval
				.unwrap_or(crate::bitcoin_blocklist::DEFAULT_REFRESH_INTERVAL),
		);
		}

		let watchman = Watchman::new(
			cfg.watchman,
			signer,
			bitcoind.clone(),
			db,
			BlockTable::Watchmand,
			fee_estimator,
			drain_address,
			watchman_wallet.clone(),
			frontier,
			sync_height_watcher,
		);

		let watchman_handle = watchman.start(rtmgr.clone());

		Ok(Self {
			rtmgr, sync_manager, watchman_wallet, watchman_handle,
			bitcoin_address_blocklist,
		})
	}

	pub fn watchman_wallet(&self) -> &InstrumentedLock<PersistedWallet> {
		&self.watchman_wallet
	}

	pub fn watchman_handle(&self) -> &WatchmanHandle {
		&self.watchman_handle
	}

	pub fn bitcoin_address_blocklist(&self) -> Option<&BitcoinAddressBlocklist> {
		self.bitcoin_address_blocklist.as_ref()
	}

	/// Waits for server to terminate.
	pub async fn wait(&self) {
		self.rtmgr.wait().await;
		slog!(ServerTerminated);
	}

	/// Starts the server and waits until it terminates.
	///
	/// Starts the daemon, then the admin gRPC server if `admin_address` is set,
	/// and waits until the daemon shuts down.
	///
	/// Returns an error if a critical worker stopped the daemon, including an
	/// admin server that can't bind its address. `watchmand start` then exits
	/// with status 1, so a supervisor that restarts on failure, like systemd's
	/// `Restart=on-failure`, restarts it.
	pub async fn run(cfg: Config) -> anyhow::Result<()> {
		let admin_address = cfg.admin_address;
		let srv = Arc::new(Self::start(cfg).await?);

		if let Some(addr) = admin_address {
			let srv2 = srv.clone();
			let rtmgr2 = srv.rtmgr.clone();
			tokio::spawn(async move {
				let res = rpcserver::admin::run_watchmand_admin_rpc_server(addr, srv2, rtmgr2)
					.await.context("error running watchmand admin gRPC server");
				match res {
					Ok(()) => info!("Watchmand admin RPC server exited"),
					Err(e) => error!("Watchmand admin RPC server exited with error: {:#}", e),
				}
			});
		}

		srv.wait().await;
		if let Some(worker) = srv.rtmgr.failed_worker() {
			bail!("critical worker {} stopped unexpectedly", worker);
		}
		Ok(())
	}

	pub async fn stop(self) {
		self.rtmgr.shutdown();
		self.wait().await;
	}
}
