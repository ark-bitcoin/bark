
pub use bark_json as json;

use std::{env, fmt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bitcoin::{Address, Amount, FeeRate, Network, Txid};
use log::{error, info, trace, warn};
use serde_json;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command as TokioCommand;
use tokio::sync::Mutex;

use ark::{ProtocolEncoding, Vtxo, VtxoId};
use ark::vtxo::Full;
use bark::{AutoRefreshStrategy, BarkNetwork, Config, OpenWalletArgs, WalletSeed};
use bark::actions::{WalletActionCheckpoint as Cp, arkoor_receive, arkoor_send, board, board_legacy, offboard, recovery};
use bark::actions::htlc::{receive as htlc_receive, send as htlc_send};
use bark::actions::lightning::{pay, receive};
use bark::lock_manager::memory::MemoryLockManager;
use bark::onchain::OnchainWallet;
use bark::persist::BarkPersister;
use bark::persist::adaptor::StorageAdaptorWrapper;
use bark::persist::adaptor::filestore::FileStorageAdaptor;
use bark::persist::sqlite::SqliteClient;
use bark_json::cli::{InvoiceInfo, LightningReceiveInfo, RoundStatus};
use bark_json::primitives::{UtxoInfo, VtxoStateInfo, WalletVtxoInfo};
use bitcoin_ext::{BlockHeight, FeeRateExt};

use crate::{Bitcoind, TestContext};
use crate::constants::BOARD_CONFIRMATIONS;
use crate::context::ToArkUrl;
use crate::daemon::electrs::await_esplora_transaction;
use crate::constants::env::{BARK_COMMAND_TIMEOUT_MILLIS, BARK_EXEC, BARK_TOKIO_WORKER_THREADS, USE_FILESTORE};
use crate::util::{BarkVersion, resolve_path};

/// Where a board's funding tx must show up before the next step: the server's
/// node checks the board, and a wallet on esplora only boards again once
/// esplora shows the change it spends. A wallet on bitcoind broadcast to its
/// own node, so that node already has the tx.
#[derive(Clone, Debug, Default)]
pub struct BoardWait {
	pub server_bitcoind: Option<Arc<Bitcoind>>,
	pub esplora_url: Option<String>,
}

impl BoardWait {
	pub async fn await_tx(&self, txid: Txid) {
		let server = async {
			if let Some(bitcoind) = &self.server_bitcoind {
				bitcoind.await_transaction(txid).await;
			}
		};
		let esplora = async {
			if let Some(url) = &self.esplora_url {
				await_esplora_transaction(url, txid).await;
			}
		};
		tokio::join!(server, esplora);
	}
}

const COMMAND_LOG_FILE: &str = "commands.log";
const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(60);

/// Render a bark config file that bark versions from before and after the
/// move of the daemon settings into the `[daemon]` table read alike: the
/// daemon settings go both in the table and under their former top-level keys.
pub fn config_toml(config: &Config) -> String {
	let mut value = toml::Value::try_from(config).expect("bark config serializes");
	let table = value.as_table_mut().expect("bark config is a table");
	let interval = i64::try_from(config.daemon.sync_interval_secs).expect("sync interval fits i64");
	table.insert("daemon_sync_interval_secs".into(), interval.into());
	table.insert("daemon_manual_sync".into(), config.daemon.manual_sync.into());
	toml::to_string_pretty(&value).expect("bark config renders")
}

#[derive(Debug)]
pub struct Bark {
	name: String,
	datadir: PathBuf,
	config: Config,
	counter: AtomicUsize,
	timeout: Option<Duration>,
	bitcoind: Option<Arc<Bitcoind>>,
	/// Where a board's funding tx must show up before the board call returns.
	board_wait: BoardWait,
	command_log: Mutex<fs::File>,
	/// Binary this instance drives. Defaults to `BARK_EXEC`; an upgrade test
	/// points it at an older release so one wallet can be driven by two builds.
	exec: PathBuf,
}

impl Bark {
	/// The build under test, as named by `BARK_EXEC`.
	fn bark_exec() -> PathBuf {
		let e = env::var(BARK_EXEC).expect("BARK_EXEC env not set");
		resolve_path(e).expect("failed to resolve BARK_EXEC")
	}

	/// Version of the BARK_EXEC binary, e.g. `0.1.0-beta.8` or `0.6.0-dev`.
	pub async fn version() -> String {
		Self::version_of(&Self::build_of(&Self::bark_exec()).await)
	}

	/// Version of this instance's binary, which differs from [Bark::version]
	/// when an upgrade test points the instance at an older release.
	pub async fn instance_version(&self) -> String {
		Self::version_of(&self.instance_build().await)
	}

	fn version_of(build: &str) -> String {
		build.strip_prefix("bark ")
			.and_then(|rest| rest.split_whitespace().next())
			.unwrap_or_else(|| panic!("unexpected bark --version output: {}", build))
			.to_string()
	}

	/// Full `--version` line of this instance's binary, e.g.
	/// `bark 0.7.1-dev (a1b2c3d)`. The hash is what separates two builds: every
	/// build after a release tag reports the same `X.Y.Z-dev`.
	pub async fn instance_build(&self) -> String {
		Self::build_of(&self.exec).await
	}

	async fn build_of(exec: &Path) -> String {
		let output = TokioCommand::new(exec)
			.arg("--version")
			.output()
			.await
			.expect("failed to run bark --version");
		assert!(output.status.success(), "bark --version failed");

		let stdout = String::from_utf8(output.stdout).expect("invalid utf8 in bark --version");
		stdout.trim().to_string()
	}

	/// Command for this instance's binary.
	fn command(&self) -> TokioCommand {
		TokioCommand::new(&self.exec)
	}

	/// The same wallet driven by `BARK_EXEC`, which is the upgrade an
	/// [`crate::util::old_bark_exec`] wallet is subjected to: opening the
	/// datadir runs any new migration.
	///
	/// The datadir is shared, not copied, so only one of the two handles may be
	/// used at a time; the counter and command log carry over.
	pub async fn upgraded(&self) -> Bark {
		let command_log = fs::OpenOptions::new()
			.append(true)
			.create(true)
			.open(self.datadir.join(COMMAND_LOG_FILE))
			.await
			.expect("failed to open command log");

		Bark {
			name: self.name.clone(),
			datadir: self.datadir.clone(),
			config: self.config.clone(),
			counter: AtomicUsize::new(self.counter.load(Ordering::Relaxed)),
			timeout: self.timeout,
			bitcoind: self.bitcoind.clone(),
			board_wait: self.board_wait.clone(),
			command_log: Mutex::new(command_log),
			exec: Self::bark_exec(),
		}
	}

	/// Creates Bark client with an optional bitcoind daemon.
	pub async fn new(
		name: impl AsRef<str>,
		datadir: impl AsRef<Path>,
		network: BarkNetwork,
		config: Config,
		bitcoind: Option<Arc<Bitcoind>>,
	) -> Bark {
		Self::try_new(name, datadir, network, config, bitcoind).await.unwrap()
	}

	pub async fn try_new(
		name: impl AsRef<str>,
		datadir: impl AsRef<Path>,
		network: BarkNetwork,
		config: Config,
		bitcoind: Option<Arc<Bitcoind>>,
	) -> anyhow::Result<Bark> {
		Self::try_new_with_create_opts(
			name, datadir, network, config, bitcoind, None, None, false, None,
		).await
	}

	/// `exec` picks the binary that creates the wallet, defaulting to `BARK_EXEC`.
	/// Creating with the older release is what puts the database at the schema
	/// the newer one migrates.
	pub async fn try_new_with_create_opts(
		name: impl AsRef<str>,
		datadir: impl AsRef<Path>,
		network: BarkNetwork,
		config: Config,
		bitcoind: Option<Arc<Bitcoind>>,
		mnemonic: Option<String>,
		birthday: Option<BlockHeight>,
		force: bool,
		exec: Option<PathBuf>,
	) -> anyhow::Result<Bark> {
		let datadir = datadir.as_ref().to_path_buf();

		if datadir.exists() {
			bail!("Datadir already exists: {}", datadir.display());
		}

		fs::create_dir_all(&datadir).await
			.with_context(|| format!("error creating bark datadir at {}", datadir.display()))?;

		let config_path = datadir.join("config.toml");
		fs::write(&config_path, config_toml(&config)).await
			.with_context(|| format!("error writing bark config file to {}", config_path.display()))?;

		let exec = exec.unwrap_or_else(Self::bark_exec);
		let mut cmd = TokioCommand::new(&exec);
		cmd
			.arg("create")
			.arg(format!("--{}", network))
			.arg("--datadir")
			.arg(&datadir)
			.arg("--verbose");
		if let Some(m) = mnemonic {
			cmd.arg("--mnemonic").arg(m);
		}
		if let Some(h) = birthday {
			cmd.arg("--birthday-height").arg(h.to_string());
		}
		if force {
			cmd.arg("--force");
		}
		if env::var(USE_FILESTORE).map(|v| v == "1").unwrap_or(false) {
			cmd.arg("--use-filestore");
		}

		let output = cmd.output().await?;
		if !output.status.success() {
			error!("Failure creating new bark wallet");

			let stderr = str::from_utf8(&output.stderr)?;
			error!("STDERR:\n{}", stderr);
			let stdout = str::from_utf8(&output.stdout)?;
			error!("STDOUT:\n{}", stdout);

			// we wrote the config file, so let's clean it up
			if let Err(e) = fs::remove_dir_all(&datadir).await {
				warn!("Error cleaning up bark datadir at {}: {:#}", datadir.display(), e);
			}

			bail!("Failed to create {}: stderr: {}; stdout: {}", name.as_ref(), stderr, stdout);
		}

		Ok(Bark {
			board_wait: BoardWait::default(),
			bitcoind,
			config: config,
			name: name.as_ref().to_string(),
			counter: AtomicUsize::new(0),
			timeout: None,
			command_log: Mutex::new(fs::File::create(datadir.join(COMMAND_LOG_FILE)).await?),
			datadir: datadir,
			exec,
		})
	}

	pub fn name(&self) -> &str {
		&self.name
	}

	pub fn datadir(&self) -> &Path {
		&self.datadir
	}

	pub fn config(&self) -> &Config {
		&self.config
	}

	/// Point the wallet at a new Ark server address. The other settings of
	/// the config file stay as they are.
	///
	/// Useful after a server restart, which makes the server listen on a
	/// new port.
	pub async fn set_server_address(&mut self, address: impl Into<String>) {
		let address = address.into();
		self.config.server_address = address.clone();
		self.update_config(|c| c.server_address = address).await;
	}

	pub fn timeout(&self) -> Option<Duration> {
		self.timeout
	}

	pub fn set_timeout(&mut self, timeout: Duration) {
		self.timeout = Some(timeout);
	}

	pub fn unset_timeout(&mut self) {
		self.timeout = None;
	}

	pub async fn mnemonic(&self) -> anyhow::Result<bip39::Mnemonic> {
		const MNEMONIC_FILE: &str = "mnemonic";
		let mnemonic_path = self.datadir.join(MNEMONIC_FILE);

		let mnemonic_str = fs::read_to_string(&mnemonic_path).await
			.with_context(|| format!("failed to read mnemonic file at {}", mnemonic_path.display()))?;
		let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).context("broken mnemonic")?;
		Ok(mnemonic)
	}

	async fn db_client(&self) -> anyhow::Result<Arc<dyn BarkPersister + Send + Sync>> {
		const DB_FILE: &str = "db.sqlite";
		const FILESTORE_FILE: &str = "wallet.json";

		let use_filestore = self.datadir.join(FILESTORE_FILE).exists();
		let db: Arc<dyn BarkPersister + Send + Sync> = if use_filestore {
			let filestore = self.datadir.join(FILESTORE_FILE);
			let adaptor = FileStorageAdaptor::open(filestore).await?;
			Arc::new(StorageAdaptorWrapper::new(adaptor))
		} else {
			Arc::new(SqliteClient::open(self.datadir.join(DB_FILE))?)
		};

		Ok(db)
	}

	/// Steps this wallet has checkpointed, sorted. Lets a test assert where it
	/// parked instead of inferring it from the end state. The matches take no
	/// wildcard, so a new step fails to compile here until it is named.
	pub async fn checkpoint_steps(&self) -> Vec<String> {
		let checkpoints = self.db_client().await
			.expect("failed to open the wallet database")
			.get_all_wallet_action_checkpoints().await
			.expect("failed to read wallet action checkpoints");

		let mut steps = checkpoints.into_iter().map(|cp| match cp {
			Cp::Board(b) => format!("board.{}", match b.progress {
				board::Progress::Broadcasting { .. } => "Broadcasting",
				board::Progress::Registering { .. } => "Registering",
			}),
			Cp::BoardLegacy(b) => format!("board.{}", match b.progress {
				board_legacy::Progress::Broadcasting { .. } => "Broadcasting",
				board_legacy::Progress::Confirming { .. } => "Confirming",
			}),
			Cp::ArkoorSend(s) => format!("arkoor.{}", match s.progress {
				arkoor_send::Progress::Cosigning => "Cosigning",
				arkoor_send::Progress::Registration { .. } => "Registration",
				arkoor_send::Progress::Delivery { .. } => "Delivery",
				arkoor_send::Progress::Finalizing { .. } => "Finalizing",
			}),
			Cp::ArkoorReceive(r) => format!("arkoor_recv.{}", match r.progress {
				arkoor_receive::Progress::Received => "Received",
				arkoor_receive::Progress::Registering(_) => "Registering",
				arkoor_receive::Progress::Settling(_) => "Settling",
			}),
			Cp::Offboard(o) => format!("offboard.{}", match o.progress {
				offboard::Progress::Start => "Start",
				offboard::Progress::SplitWithArkoor => "SplitWithArkoor",
				offboard::Progress::ArkoorRegistrationRequired { .. } =>
					"ArkoorRegistrationRequired",
				offboard::Progress::ReadyForOffboard { .. } => "ReadyForOffboard",
				offboard::Progress::OffboardTxPrepared { .. } => "OffboardTxPrepared",
				offboard::Progress::ReadyForBroadcast { .. } => "ReadyForBroadcast",
				offboard::Progress::AwaitingConfirmations { .. } => "AwaitingConfirmations",
			}),
			Cp::LightningSend(s) => format!("ln_send.{}", match s.progress {
				pay::Progress::Start => "Start",
				pay::Progress::InputsLocked { .. } => "InputsLocked",
				pay::Progress::HtlcReceived(_) => "HtlcReceived",
				pay::Progress::PaymentInitiated(_) => "PaymentInitiated",
				pay::Progress::RevocableHtlcs { .. } => "RevocableHtlcs",
				pay::Progress::RevocationStuck { .. } => "RevocationStuck",
			}),
			Cp::LightningReceive(r) => format!("ln_recv.{}", match r.progress {
				receive::Progress::AwaitingPayment => "AwaitingPayment",
				receive::Progress::HtlcsReady(_) => "HtlcsReady",
				receive::Progress::PreimageRevealed(_) => "PreimageRevealed",
				receive::Progress::Delivering(_) => "Delivering",
			}),
			Cp::Recovery(r) => format!("recovery.{}", match r.progress {
				recovery::Progress::Xpub { .. } => "Xpub",
				recovery::Progress::Scanning { .. } => "Scanning",
				recovery::Progress::Resolving { .. } => "Resolving",
			}),
			Cp::HtlcSend(s) => format!("htlc_send.{}", match s.progress {
				htlc_send::Progress::Cosigning => "Cosigning",
				htlc_send::Progress::Registration { .. } => "Registration",
				htlc_send::Progress::Storing { .. } => "Storing",
				htlc_send::Progress::AwaitingSettlement(_) => "AwaitingSettlement",
				htlc_send::Progress::Refunding { .. } => "Refunding",
				htlc_send::Progress::Exiting { .. } => "Exiting",
			}),
			Cp::HtlcReceive(r) => format!("htlc_recv.{}", match r.progress {
				htlc_receive::Progress::Claiming => "Claiming",
				htlc_receive::Progress::Exiting => "Exiting",
			}),
		}).collect::<Vec<_>>();
		steps.sort();
		steps
	}

	pub async fn try_client(&self) -> anyhow::Result<bark::Wallet> {
		const CONFIG_FILE: &str = "config.toml";

		// read mnemonic file
		let mnemonic = self.mnemonic().await?;

		// read the config file
		let config_path = self.datadir.join(CONFIG_FILE);
		let config_str = fs::read_to_string(&config_path).await
			.with_context(|| format!("Failed to read config file at {}", config_path.display()))?;
		let config: bark::Config = toml::from_str(&config_str)
			.with_context(|| format!("Failed to parse config file at {}", config_path.display()))?;

		let db = self.db_client().await?;

		let lock_manager = Box::new(MemoryLockManager::new());
		Ok(bark::Wallet::open(
			Network::Regtest,
			WalletSeed::new_from_mnemonic(Network::Regtest, &mnemonic),
			config,
			OpenWalletArgs {
				persister: Some(db),
				lock_manager: Some(lock_manager),
				run_daemon: false,
				..Default::default()
			},
		).await?)
	}

	pub async fn client(&self) -> bark::Wallet {
		self.try_client().await.expect("failed to create bark::Wallet client")
	}

	pub async fn try_onchain_client(&self) -> anyhow::Result<bark::onchain::OnchainWallet> {
		let mnemonic = self.mnemonic().await?;
		let db = self.db_client().await?;

		Ok(bark::onchain::OnchainWallet::load_or_create(
			Network::Regtest,
			mnemonic.to_seed(""),
			db,
		).await?)
	}

	pub async fn onchain_client(&self) -> bark::onchain::OnchainWallet {
		self.try_onchain_client().await.expect("failed to create bark::onchain::OnchainWallet client")
	}

	pub async fn estimate_board_offchain_fee(&self, amount: Amount) -> bark::FeeEstimate {
		let wallet = self.client().await;
		wallet.estimate_board_offchain_fee(amount).await.unwrap()
	}

	pub async fn estimate_lightning_receive_fee(&self, amount: Amount) -> bark::FeeEstimate {
		let wallet = self.client().await;
		wallet.estimate_lightning_receive_fee(amount).await.unwrap()
	}

	pub async fn estimate_lightning_send_fee(&self, amount: Amount) -> bark::FeeEstimate {
		let wallet = self.client().await;
		wallet.estimate_lightning_send_fee(amount).await.unwrap()
	}

	pub async fn estimate_refresh_all(&self) -> bark::FeeEstimate {
		let wallet = self.client().await;
		let vtxos = wallet.vtxos().await.unwrap();
		wallet.estimate_refresh_fee(&vtxos).await.unwrap()
	}

	pub async fn estimate_offboard_all(&self, address: &Address) -> bark::FeeEstimate {
		let wallet = self.client().await;
		let vtxos = wallet.vtxos().await.unwrap();
		wallet.estimate_offboard(address, &vtxos).await.unwrap()
	}

	pub async fn estimate_send_onchain_fee(
		&self,
		address: &Address,
		amount: Amount,
	) -> bark::FeeEstimate {
		let wallet = self.client().await;
		wallet.estimate_send_onchain(address, amount).await.unwrap()
	}

	pub async fn onchain_wallet(&self) -> OnchainWallet {
		const MNEMONIC_FILE: &str = "mnemonic";
		const DB_FILE: &str = "db.sqlite";
		const FILESTORE_FILE: &str = "wallet.json";

		let mnemonic_path = self.datadir.join(MNEMONIC_FILE);
		let mnemonic_str = fs::read_to_string(&mnemonic_path).await
			.expect("failed to read mnemonic file");
		let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).expect("broken mnemonic");
		let seed = mnemonic.to_seed("");

		let use_filestore = self.datadir.join(FILESTORE_FILE).exists();
		let db: Arc<dyn BarkPersister + Send + Sync> = if use_filestore {
			let filestore = self.datadir.join(FILESTORE_FILE);
			let adaptor = FileStorageAdaptor::open(filestore).await.expect("failed to open filestore");
			Arc::new(StorageAdaptorWrapper::new(adaptor))
		} else {
			Arc::new(SqliteClient::open(self.datadir.join(DB_FILE)).expect("failed to open sqlite"))
		};

		let properties = db.read_properties().await
			.expect("failed to read properties")
			.expect("wallet not initialised");
		OnchainWallet::load_or_create(properties.network, seed, db).await
			.expect("failed to create OnchainWallet")
	}

	pub async fn try_parse_payment_request(
		&self,
		payment_str: &str,
	) -> anyhow::Result<bark::payment_request::PaymentRequest> {
		let wallet = self.client().await;
		wallet.parse_payment_request(payment_str).await
	}

	pub async fn parse_payment_request(
		&self,
		payment_str: &str,
	) -> bark::payment_request::PaymentRequest {
		self.try_parse_payment_request(payment_str).await.unwrap()
	}

	/// Estimate fees for all payment options in a [`PaymentRequest`](bark::payment_request::PaymentRequest).
	///
	/// You can get a payment request from [`Self::parse_payment_request`].
	pub async fn estimate_payment_fees(
		&self,
		request: bark::payment_request::PaymentRequest,
		amount: Option<Amount>,
	) -> Vec<(bark::payment_request::AvailablePaymentMethod, bark::FeeEstimate)> {
		let wallet = self.client().await;
		wallet.estimate_payment_fees(request, amount).await.unwrap()
	}

	pub fn bitcoind(&self) -> Option<&Bitcoind> {
		self.bitcoind.as_deref()
	}

	pub fn with_board_wait(mut self, wait: BoardWait) -> Self {
		self.board_wait = wait;
		self
	}

	pub fn command_log_file(&self) -> PathBuf {
		self.datadir.join(COMMAND_LOG_FILE)
	}

	/// Set the bark's server address.
	pub async fn set_ark_url(&self, srv: &dyn ToArkUrl) {
		let ark_url = srv.ark_url();
		self.update_config(|c| c.server_address = ark_url).await;
	}

	/// Change the bark's config file. The next command picks the change up.
	pub async fn update_config(&self, f: impl FnOnce(&mut Config)) {
		let config_path = self.datadir.join("config.toml");

		// Read the config
		let config_str = fs::read_to_string(&config_path).await.expect("Failed to read config.toml");
		let mut config = toml::from_str::<Config>(&config_str).expect("Failed to parse config.toml");

		// modify the config
		f(&mut config);

		// Write the config
		let config_str = config_toml(&config);
		fs::remove_file(&config_path).await.expect("Failed to delete config.toml");

		let mut file = fs::File::create(&config_path).await.expect("Failed to create config.toml");
		file.write(config_str.as_bytes()).await.expect("Failed to write config to config.toml");
	}

	pub async fn ark_info(&self) -> json::cli::ArkInfo {
		self.try_run_json(["ark-info"]).await.expect("ark-info command failed")
	}

	pub async fn onchain_balance(&self) -> Amount {
		let balance_output = self.run(["onchain", "balance"]).await;
		let balance = serde_json::from_str::<json::cli::onchain::OnchainBalance>(&balance_output).unwrap();
		balance.total
	}

	pub async fn onchain_utxos(&self) -> Vec<bark_json::primitives::UtxoInfo> {
		let output = self.run(["onchain", "utxos"]).await;
		serde_json::from_str::<Vec<bark_json::primitives::UtxoInfo>>(&output).unwrap()
	}

	/// Sync, then return the balance. Also checks the balance against the
	/// wallet's VTXOs, see [Bark::assert_balance_matches_vtxos].
	pub async fn offchain_balance(&self) -> json::cli::Balance {
		self.assert_balance_matches_vtxos(true).await
	}

	/// Return the balance without syncing. Also checks the balance against
	/// the wallet's VTXOs, see [Bark::assert_balance_matches_vtxos].
	pub async fn offchain_balance_no_sync(&self) -> json::cli::Balance {
		self.assert_balance_matches_vtxos(false).await
	}

	pub async fn spendable_balance(&self) -> Amount {
		self.offchain_balance().await.spendable
	}

	pub async fn spendable_balance_no_sync(&self) -> Amount {
		self.offchain_balance_no_sync().await.spendable
	}

	pub async fn pending_board_balance(&self) -> Amount {
		self.offchain_balance().await.pending_board
	}

	pub async fn inround_balance(&self) -> Amount {
		self.offchain_balance().await.pending_in_round
	}

	/// Return the balance, syncing first when `sync` is set, and assert that
	/// it agrees with the wallet's VTXOs. bark 0.7.1 and older could count a
	/// VTXO twice, so the checks are skipped for them.
	pub async fn assert_balance_matches_vtxos(&self, sync: bool) -> json::cli::Balance {
		let json = if sync {
			self.run(["balance"]).await
		} else {
			self.run(["balance", "--no-sync"]).await
		};
		let balance = serde_json::from_str::<json::cli::Balance>(&json).unwrap();
		if !crate::is_bark_version!(> "0.7.1") {
			return balance;
		}

		let vtxos = self.vtxos_no_sync().await;
		let spendable_vtxos = vtxos.iter()
			.filter(|v| v.state == VtxoStateInfo::Spendable)
			.map(|v| v.amount)
			.sum::<Amount>();
		let locked_vtxos = vtxos.iter()
			.filter(|v| matches!(v.state, VtxoStateInfo::Locked { .. }))
			.map(|v| v.amount)
			.sum::<Amount>();

		assert_eq!(balance.spendable + balance.needs_refresh, spendable_vtxos,
			"{}: spendable and needs_refresh must equal the spendable VTXOs: {balance:?}",
			self.name,
		);
		let pending_locked = balance.pending_in_round
			+ balance.pending_board
			+ balance.pending_arkoor_send
			+ balance.pending_lightning_send
			+ balance.claimable_lightning_receive
			+ balance.pending_offboard;
		assert!(pending_locked <= locked_vtxos,
			"{}: pending categories count more than the locked VTXOs ({locked_vtxos}): {balance:?}",
			self.name,
		);
		let summary = json::cli::BalanceSummary::from(&balance);
		assert_eq!(summary.pending, pending_locked + balance.pending_exit,
			"{}: the summary's pending must be the sum of the pending fields: {balance:?}", self.name,
		);
		assert_eq!(summary.total, balance.spendable + balance.needs_refresh + summary.pending,
			"{}: the summary's total must be the sum of every field: {balance:?}", self.name,
		);
		balance
	}

	pub async fn get_onchain_address(&self) -> Address {
		let output = self.run(["onchain", "address"]).await.trim().to_string();
		let parsed = serde_json::from_str::<json::cli::onchain::Address>(&output).unwrap();
		parsed.address.require_network(Network::Regtest).unwrap()
	}

	/// Use onchain wallet to send bitcoin onchain
	pub async fn onchain_send(&self, destination: impl fmt::Display, amount: Amount) {
		let destination = destination.to_string();
		let amount = amount.to_string();
		self.run(["onchain", "send", &destination, &amount, "--verbose"]).await;
	}

	pub async fn onchain_drain(&self, destination: impl fmt::Display) {
		let destination = destination.to_string();
		self.run(["onchain", "drain", &destination, "--verbose"]).await;
	}

	/// Use onchain wallet to send to many recipients
	pub async fn onchain_send_many<T1, T2>(&self, addresses: T1, amounts: T2)
	where
		T1: IntoIterator<Item = Address>,
		T2: IntoIterator<Item = Amount>,
	{
		let mut command : Vec<String> = ["onchain", "send-many", "--immediate", "--verbose"]
			.iter()
			.map(|s| s.to_string())
			.collect();

		let destinations = addresses.into_iter().zip(amounts.into_iter())
			.map(|(a, amt)| format!("{}:{}", a, amt));
		command.extend(destinations.flat_map(|d| vec!["--destination".into(), d]));

		self.run(command).await;
	}

	pub async fn utxos(&self) -> Vec<UtxoInfo> {
		let res = self.run(["onchain", "utxos"]).await;
		serde_json::from_str(&res).expect("json error")
	}

	pub async fn vtxo_ids(&self) -> Vec<VtxoId> {
		self.vtxos().await.into_iter().map(|vtxo| vtxo.id).collect()
	}

	pub async fn vtxo_ids_no_sync(&self) -> Vec<VtxoId> {
		self.vtxos_no_sync().await.into_iter().map(|vtxo| vtxo.id).collect()
	}

	pub async fn vtxos(&self) -> Vec<WalletVtxoInfo> {
		let res = self.run(["vtxos"]).await;
		serde_json::from_str(&res).expect("json error")
	}

	pub async fn vtxos_no_sync(&self) -> Vec<WalletVtxoInfo> {
		let res = self.run(["vtxos", "--no-sync"]).await;
		serde_json::from_str(&res).expect("json error")
	}

	/// Assert a refused action left every vtxo spendable and the balance
	/// unchanged. Checked without syncing, so a sync can't mask a stuck vtxo.
	pub async fn assert_unchanged_after_refusal(&self, spendable_before: Amount) {
		let vtxos = self.vtxos_no_sync().await;
		let stuck = vtxos.iter()
			.filter(|v| v.state != VtxoStateInfo::Spendable)
			.collect::<Vec<_>>();
		assert!(stuck.is_empty(),
			"{}: a refused action left vtxos unspendable: {stuck:?}", self.name,
		);
		assert_eq!(self.spendable_balance_no_sync().await, spendable_before,
			"{}: a refused action changed the spendable balance", self.name,
		);
	}

	pub async fn raw_vtxo(&self, vtxo_id: VtxoId) -> Vtxo<Full> {
		let hex = self.run(["raw-vtxo", &vtxo_id.to_string()]).await;
		Vtxo::deserialize_hex(&hex).expect("invalid raw vtxo")
	}

	pub async fn history(&self) -> Vec<json::movements::Movement> {
		let res = self.run(["history"]).await;
		serde_json::from_str(&res).expect("json error")
	}

	pub async fn address(&self) -> String {
		self.run(["address"]).await
	}

	pub async fn address_at_idx(&self, idx: u32) -> String {
		self.run(["address", "--index", &idx.to_string()]).await
	}

	pub async fn history_by_arkoor_addr(
		&self,
		address: impl fmt::Display,
	) -> Vec<bark_json::movements::Movement> {
		self.run_json(["address", "lookup", "--address", &address.to_string()]).await
	}

	/// Use bark wallet to send bitcoin onchain
	pub async fn try_send_onchain(
		&self,
		destination: impl fmt::Display,
		amount: Amount,
	) -> anyhow::Result<Txid> {
		let destination = destination.to_string();
		let amount = amount.to_string();
		self.try_run_offboard_json(["send-onchain", &destination, &amount, "--verbose"]).await
	}

	pub async fn send_onchain(&self, destination: impl fmt::Display, amount: Amount) -> Txid {
		self.try_send_onchain(destination, amount).await.unwrap()
	}

	pub async fn try_send_oor(&self, dest: impl fmt::Display, amount: Amount, sync: bool) -> anyhow::Result<()> {
		let dest = dest.to_string();
		let amount = amount.to_string();
		let mut args = vec!["send", &dest, &amount, "--verbose"];
		if !sync {
			args.push("--no-sync");
		}
		self.try_run(args).await?;
		Ok(())
	}

	pub async fn send_oor(&self, dest: impl fmt::Display, amount: Amount) {
		self.try_send_oor(dest, amount, true).await.expect("send-oor command failed");
	}

	pub async fn send_oor_nosync(&self, dest: impl fmt::Display, amount: Amount) {
		self.try_send_oor(dest, amount, false).await.expect("send-oor command failed");
	}

	pub async fn try_pay_lightning(&self, destination :impl fmt::Display, amount: Option<Amount>, wait: bool)-> anyhow::Result<()> {
		let destination = destination.to_string();
		let amount_str = amount.map(|a| a.to_string());

		let mut args = vec!["lightning", "pay", "invoice", &destination, "--verbose"];
		if let Some(amount) = amount_str.as_ref() {
			args.push(amount);
		}
		if wait {
			args.push("--wait");
		}

		self.try_run(args).await?;
		Ok(())
	}

	pub async fn pay_lightning(
		&self,
		destination: impl fmt::Display,
		amount: Option<Amount>,
	) -> () {
		self.try_pay_lightning(destination, amount, false).await.unwrap();
	}

	pub async fn pay_lightning_wait(
		&self,
		destination: impl fmt::Display,
		amount: Option<Amount>,
	) -> () {
		self.try_pay_lightning(destination, amount, true).await.unwrap();
	}

	pub async fn try_bolt11_invoice(&self, amount: Amount) -> anyhow::Result<InvoiceInfo> {
		self.try_bolt11_invoice_with_description(amount, None).await
	}

	pub async fn bolt11_invoice(&self, amount: Amount) -> InvoiceInfo {
		self.try_bolt11_invoice(amount).await.expect("bolt11 invoice command failed")
	}

	pub async fn try_bolt11_invoice_with_description(
		&self,
		amount: Amount,
		description: Option<&str>,
	) -> anyhow::Result<InvoiceInfo> {
		let amount = amount.to_string();
		let mut args: Vec<&str> = vec!["lightning", "invoice", &amount, "--verbose"];
		if let Some(desc) = description {
			args.extend(["--description", desc]);
		}
		let res = self.try_run(args).await?;
		Ok(serde_json::from_str(&res).expect("json error"))
	}

	pub async fn bolt11_invoice_with_description(
		&self,
		amount: Amount,
		description: &str,
	) -> InvoiceInfo {
		self.try_bolt11_invoice_with_description(amount, Some(description)).await
			.expect("bolt11 invoice command failed")
	}

	pub async fn try_bolt11_invoice_with_expiry(
		&self,
		amount: Amount,
		expiry: Duration,
	) -> anyhow::Result<InvoiceInfo> {
		let amount = amount.to_string();
		let expiry = expiry.as_secs().to_string();
		let args = ["lightning", "invoice", &amount, "--verbose", "--expiry", &expiry];
		let res = self.try_run(args).await?;
		Ok(serde_json::from_str(&res).expect("json error"))
	}

	pub async fn try_bolt11_invoice_with_token(&self, amount: Amount, token: &str) -> anyhow::Result<InvoiceInfo> {
		let amount = amount.to_string();
		let args: Vec<&str> = vec!["lightning", "invoice", &amount, "--verbose", "--token", token];
		let res = self.try_run(args).await?;
		Ok(serde_json::from_str(&res).expect("json error"))
	}

	pub async fn bolt11_invoice_with_token(&self, amount: Amount, token: &str) -> InvoiceInfo {
		self.try_bolt11_invoice_with_token(amount, token).await
			.expect("bolt11 invoice command failed")
	}

	pub async fn try_bolt11_invoice_for_address(
		&self,
		address: impl fmt::Display,
		amount: Amount,
	) -> anyhow::Result<InvoiceInfo> {
		let address = address.to_string();
		let amount = amount.to_string();
		let res = self.try_run([
			"lightning",
			"invoice-for-address",
			&address,
			&amount,
			"--verbose",
		]).await?;
		Ok(serde_json::from_str(&res).expect("json error"))
	}

	pub async fn bolt11_invoice_for_address(
		&self,
		address: impl fmt::Display,
		amount: Amount,
	) -> InvoiceInfo {
		self.try_bolt11_invoice_for_address(address, amount).await
			.expect("bolt11 invoice-for-address command failed")
	}

	pub async fn try_lightning_receive(&self, invoice: &str) -> anyhow::Result<()> {
		self.try_run(["lightning", "claim", invoice, "--wait", "--verbose", "--no-sync"]).await?;
		Ok(())
	}

	pub async fn lightning_receive(&self, invoice: &str) {
		self.try_lightning_receive(invoice).await.unwrap();
	}

	pub async fn try_lightning_receive_no_wait(&self, invoice: &str) -> anyhow::Result<()> {
		self.try_run(["lightning", "claim", invoice, "--verbose", "--no-sync"]).await?;
		Ok(())
	}

	pub async fn lightning_receive_no_wait(&self, invoice: &str) {
		self.try_lightning_receive_no_wait(invoice).await.unwrap();
	}

	pub async fn try_lightning_receive_all(&self) -> anyhow::Result<()> {
		self.try_run(["lightning", "claim", "--no-sync", "--wait", "--verbose"]).await?;
		Ok(())
	}

	pub async fn lightning_receive_all(&self) {
		self.try_lightning_receive_all().await.unwrap();
	}

	pub async fn try_cancel_lightning_receive(&self, payment: &str) -> anyhow::Result<()> {
		self.try_run(["lightning", "receive", "cancel", payment]).await?;
		Ok(())
	}

	pub async fn cancel_lightning_receive(&self, payment: &str) {
		self.try_cancel_lightning_receive(payment).await.unwrap();
	}

	pub async fn list_lightning_receives(&self) -> Vec<LightningReceiveInfo> {
		let res = self.run(["lightning", "invoices"]).await;
		serde_json::from_str(&res).expect("json error")
	}

	pub async fn lightning_receive_status(&self, filter: impl fmt::Display)
		-> Option<LightningReceiveInfo>
	{
		let filter = filter.to_string();
		let args = vec!["lightning", "receive", "status", &filter];
		let res = self.run(args).await;
		if res.is_empty() { return None; }
		Some(serde_json::from_str::<LightningReceiveInfo>(&res).expect("json error"))
	}

	pub async fn try_board(&self, amount: Amount) -> anyhow::Result<json::cli::PendingBoardInfo> {
		info!("{}: Board {}", self.name, amount);
		let board = self.try_run_json::<json::cli::PendingBoardInfo, _, _>(["board", &amount.to_string()]).await?;
		self.await_board_tx(board.funding_tx.txid).await;
		Ok(board)
	}

	pub async fn board(&self, amount: Amount) -> json::cli::PendingBoardInfo {
		self.try_board(amount).await.expect("board command failed")
	}

	pub async fn board_all(&self) -> json::cli::PendingBoardInfo {
		self.try_board_all().await.expect("board command failed")
	}

	pub async fn try_board_all(&self) -> anyhow::Result<json::cli::PendingBoardInfo> {
		info!("{}: Boarding all on-chain funds", self.name);
		let board = self.try_run_json::<json::cli::PendingBoardInfo, _, _>(["board", "--all"]).await?;
		self.await_board_tx(board.funding_tx.txid).await;
		Ok(board)
	}

	async fn await_board_tx(&self, txid: Txid) {
		self.board_wait.await_tx(txid).await;
	}

	pub async fn sync(&self) {
		// We can just use the balance command to perform a sync and drop the successful result
		let _ = self.offchain_balance().await;
	}

	pub async fn maintain(&self) {
		self.run(["maintain"]).await;
	}

	/// Run maintenance with a delegated refresh. Bark 0.9.0 and older take a
	/// flag; newer ones take the refresh strategy from the config, so this
	/// switches the wallet to the delegated strategy for good.
	pub async fn maintain_delegated(&self) {
		let version = BarkVersion::parse(&self.instance_version().await);
		if version > BarkVersion::parse("0.9.0") {
			self.update_config(|c| c.auto_refresh_strategy = AutoRefreshStrategy::Delegated).await;
			self.run(["maintain"]).await;
		} else {
			self.run(["maintain", "--delegated"]).await;
		}
	}

	pub async fn board_and_confirm_and_register(&self, ctx: &TestContext, amount: Amount) -> Vec<VtxoId> {
		let pending_board = self.board(amount).await;
		ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
		self.sync().await;
		pending_board.vtxos
	}

	pub async fn board_all_and_confirm_and_register(&self, ctx: &TestContext) {
		self.board_all().await;
		ctx.generate_blocks(BOARD_CONFIRMATIONS).await;
		self.sync().await;
	}

	/// returns Err if the round failed or if no round happened
	pub async fn try_refresh_all_no_retry(&self) -> anyhow::Result<RoundStatus> {
		let res = self.try_run_json::<Option<RoundStatus>, _, _>(["refresh", "--all"]).await
			.context("running refresh --all command failed")?
			.context("no round was joined")?;
		if let RoundStatus::Failed { error } = res {
			bail!("round failed: {}", error);
		}
		Ok(res)
	}

	/// Returns Err if the round failed after all retries
	pub async fn try_refresh_all_with_retries(&self, retries: usize) -> anyhow::Result<RoundStatus> {
		let mut last_error = None;
		for attempt in 0..=retries {
			match self.try_refresh_all_no_retry().await {
				Ok(status) => return Ok(status),
				Err(e) => {
					if attempt < retries {
						warn!("refresh_all attempt {} failed, retrying: {:#}", attempt + 1, e);
					}
					last_error = Some(e);
				}
			}
		}
		Err(last_error.unwrap())
	}

	/// panics if the round failed or if no round happened after retries
	pub async fn refresh_all_with_retries(&self, retries: usize) {
		let res = self.try_refresh_all_with_retries(retries).await.expect("refresh failed after retries");
		assert!(res.is_success(), "round failed: {:?}", res);
	}

	/// panics if the round failed or if no round happened (with 2 retries)
	pub async fn refresh_all(&self) {
		self.refresh_all_with_retries(2).await;
	}

	/// panics if the round failed or if no round happened (no retries)
	pub async fn refresh_all_no_retry(&self) {
		self.refresh_all_with_retries(0).await;
	}

	pub async fn refresh_counterparty(&self) {
		self.run(["refresh", "--counterparty"]).await;
	}

	/// Request a delegated (non-interactive) refresh of all VTXOs without syncing
	/// first. Returns once the participation has been submitted to the server;
	/// the server completes the actual refresh in a later round.
	pub async fn refresh_all_delegated_no_sync(&self) {
		self.run(["refresh", "--all", "--delegated", "--no-sync"]).await;
	}

	/// Like [Bark::refresh_all_delegated_no_sync], but returns the command output
	/// instead of panicking, so tests can assert that the server refused to
	/// register the participation.
	pub async fn try_refresh_all_delegated_no_sync(&self) -> anyhow::Result<String> {
		self.try_run(["refresh", "--all", "--delegated", "--no-sync"]).await
			.context("running refresh --all --delegated --no-sync command failed")
	}

	pub async fn try_offboard_all(&self, address: impl fmt::Display) -> anyhow::Result<Txid> {
		Ok(self.try_run_offboard_json(
			["offboard", "--all", "--address", &address.to_string()],
		).await.context("running offboard --all command failed")?)
	}

	pub async fn offboard_all(&self, address: impl fmt::Display) -> Txid {
		self.try_offboard_all(address).await.expect("offboard --all command failed")
	}

	pub async fn offboard_vtxo(
		&self,
		vtxo: impl fmt::Display,
		address: impl fmt::Display,
	) -> Txid {
		self.try_run_offboard_json([
			"offboard", "--vtxo", &vtxo.to_string(), "--address", &address.to_string(),
		]).await.expect("offboard --vtxo command failed")
	}

	/// Run a command that prints a [json::cli::OffboardResult] and return the
	/// offboard txid
	///
	/// Bark 0.7.1 and older don't print the movement id, so only parse their
	/// output for the txid.
	async fn try_run_offboard_json<I, S>(&self, args: I) -> anyhow::Result<Txid>
	where
		I: IntoIterator<Item = S>,
		S: AsRef<str>,
	{
		let version = BarkVersion::parse(&self.instance_version().await);
		if version > BarkVersion::parse("0.7.1") {
			let ret = self.try_run_json::<json::cli::OffboardResult, _, _>(args).await?;
			return Ok(ret.offboard_txid);
		}

		let ret = self.try_run_json::<serde_json::Value, _, _>(args).await?;
		let txid = serde_json::from_value(ret["offboard_txid"].clone())
			.with_context(|| format!("unexpected offboard output: {}", ret))?;
		Ok(txid)
	}

	pub async fn drop_vtxos(&self) {
		self.run(["dev", "vtxo", "drop", "--all", "--dangerous"]).await;
	}

	pub async fn try_import_vtxos(&self, vtxo_hexes: &[&str]) -> anyhow::Result<Vec<bark_json::primitives::WalletVtxoInfo>> {
		self.try_import_vtxos_with_gap_limit(vtxo_hexes, None).await
	}

	pub async fn try_import_vtxos_with_gap_limit(
		&self,
		vtxo_hexes: &[&str],
		gap_limit: Option<u32>,
	) -> anyhow::Result<Vec<bark_json::primitives::WalletVtxoInfo>> {
		let mut args: Vec<&str> = vec!["dev", "vtxo", "import"];
		for hex in vtxo_hexes {
			args.push("--vtxo");
			args.push(hex);
		}
		let gap_limit = gap_limit.map(|g| g.to_string());
		if let Some(ref g) = gap_limit {
			args.push("--gap-limit");
			args.push(g);
		}
		self.try_run_json(args).await
	}

	pub async fn import_vtxos(&self, vtxo_hexes: &[&str]) -> Vec<bark_json::primitives::WalletVtxoInfo> {
		self.try_import_vtxos(vtxo_hexes).await.expect("import_vtxos failed")
	}

	pub async fn progress_exit(&self) -> json::cli::ExitProgressResponse {
		self.run_json(["exit", "progress"]).await
	}

	pub async fn progress_exit_with_fee_rate(&self, fee_rate: FeeRate) -> json::cli::ExitProgressResponse {
		self.run_json(
			["exit", "progress", "--fee-rate", &fee_rate.to_btc_per_kvb()],
		).await
	}

	pub async fn start_exit_all(&self) {
		self.run(["exit", "start", "--all"]).await;
	}

	pub async fn estimate_exit_fee_all(&self) -> json::web::EmergencyExitFeeEstimateResponse {
		self.run_json(["exit", "estimate-fee", "--all"]).await
	}

	pub async fn estimate_exit_fee_all_with_margin(
		&self,
		margin: f64,
	) -> json::web::EmergencyExitFeeEstimateResponse {
		self.run_json(["exit", "estimate-fee", "--all", "--fee-margin", &margin.to_string()]).await
	}

	pub async fn estimate_exit_fee_vtxo(&self, vtxo: impl fmt::Display) -> json::web::EmergencyExitFeeEstimateResponse {
		self.run_json(["exit", "estimate-fee", "--vtxo", &vtxo.to_string()]).await
	}

	pub async fn start_exit_vtxos<I, T>(&self, vtxos: I)
	where
		I: IntoIterator<Item = T>,
		T: fmt::Display,
	{
		let mut command : Vec<String> = ["exit", "start", "--verbose"]
			.iter()
			.map(|s| s.to_string())
			.collect();
		command.extend(vtxos.into_iter().flat_map(|v| vec!["--vtxo".into(), v.to_string()]));
		self.run(command).await;
	}

	pub async fn list_exits(&self) -> Vec<json::cli::ExitTransactionStatus> {
		self.run_json(["exit", "list"]).await
	}

	pub async fn list_exits_no_sync(&self) -> Vec<json::cli::ExitTransactionStatus> {
		self.run_json(["exit", "list", "--no-sync"]).await
	}

	pub async fn list_exits_including_finished(&self) -> Vec<json::cli::ExitTransactionStatus> {
		self.run_json(["exit", "list", "--include-finished"]).await
	}

	pub async fn list_exits_with_txs(&self) -> Vec<json::cli::ExitTransactionStatus> {
		self.run_json(["exit", "list", "--transactions"]).await
	}

	pub async fn list_exits_with_txs_no_sync(&self) -> Vec<json::cli::ExitTransactionStatus> {
		self.run_json(["exit", "list", "--transactions", "--no-sync"]).await
	}

	pub async fn claim_all_exits(&self, destination: impl fmt::Display) {
		let destination = destination.to_string();
		self.run(["exit", "claim", &destination, "--verbose", "--all"]).await;
	}

	pub async fn claim_exits<I, T>(&self, vtxos: I, destination: impl fmt::Display)
	where
		I: IntoIterator<Item = T>,
		T: fmt::Display,
	{
		let mut command : Vec<String> = ["exit", "claim", "--verbose"]
			.iter()
			.map(|s| s.to_string())
			.collect();
		command.push(destination.to_string());
		command.extend(vtxos.into_iter().flat_map(|v| vec!["--vtxo".into(), v.to_string()]));
		self.run(command).await;
	}

	pub async fn try_run<I,S>(&self, args: I) -> anyhow::Result<String>
		where I: IntoIterator<Item = S>, S : AsRef<str>
	{
		let args: Vec<String> = args.into_iter().map(|x| x.as_ref().to_string()).collect();

		let mut command = self.command();

		if let Ok(nb) = env::var(BARK_TOKIO_WORKER_THREADS) {
			command.env("TOKIO_WORKER_THREADS", nb);
		}

		command.args(&[
			"--verbose",
			"--datadir",
			self.datadir.as_os_str().to_str().unwrap(),
		]);
		command.args(args);
		command.kill_on_drop(true);
		let command_str = format!("{:?}", command.as_std());

		// Create a folder for each command
		let count = self.counter.fetch_add(1, Ordering::Relaxed);
		let folder = self.datadir.join("cmd").join(format!("{:03}", count));
		fs::create_dir_all(&folder).await?;
		fs::write(folder.join("cmd.log"), &command_str).await?;
		let mut command_log = self.command_log.lock().await;
		command_log.write_all(
			format!("\n\n\nCOMMAND: {}\n", command_str).as_bytes()
		).await?;

		// We capture stdout here in output, but we write stderr to a file,
		// so that we can read it even is something fails in the execution.
		let stderr_path = folder.join("stderr.log");
		command.stderr(fs::File::create(&stderr_path).await?.into_std().await);
		command.stdout(Stdio::piped());

		let mut child = command.spawn()?;

		// The priority is the bark instances' timeout, the env timeout then the default timeout
		let timeout = self.timeout.unwrap_or_else(|| {
			if let Ok(millis) = env::var(BARK_COMMAND_TIMEOUT_MILLIS) {
				let millis = millis.parse()
					.expect(&format!("{} is not in milliseconds", BARK_COMMAND_TIMEOUT_MILLIS));
				Duration::from_millis(millis)
			} else {
				DEFAULT_CMD_TIMEOUT
			}
		});

		// The child's stdout must be read while it runs: once the pipe buffer
		// fills, the child blocks on its next write and never exits. The read
		// goes on its own task because `read_to_string` ends only at EOF, which
		// a hung child never reaches — awaiting it here would outlast the
		// timeout below and never reach the kill.
		let mut stdout = child.stdout.take().expect("stdout was piped");
		let stdout_task = tokio::spawn(async move {
			let mut buf = String::new();
			stdout.read_to_string(&mut buf).await.unwrap();
			buf
		});

		let exit_result = tokio::time::timeout(timeout, child.wait()).await;

		// on timeout, kill the child
		if exit_result.is_err() {
			error!("bark command timed out");
			command_log.write_all("TIMED OUT\n".as_bytes()).await?;
			child.kill().await.map_err(|e| anyhow!("can't kill timedout child: {}", e))?;
		}
		let out = stdout_task.await.expect("stdout reader panicked");
		trace!("output of command '{}': {}", command_str, out);
		let outfile = folder.join("stdout.log");
		if let Err(e) = fs::write(&outfile, &out).await {
			error!("Failed to write stdout of cmd '{}' to file '{}': {}",
				command_str, outfile.display(), e,
			);
		}

		// also append to the command log
		command_log.write_all("OUTPUT:".as_bytes()).await?;
		command_log.write_all(out.as_bytes()).await?;
		command_log.write_all("\nLOGS:\n".as_bytes()).await?;
		let logs = fs::read_to_string(stderr_path).await?;
		command_log.write_all(logs.as_bytes()).await?;

		match exit_result {
			Ok(Ok(ret)) if ret.success() => Ok(out.trim().to_string()),
			_ => {
				//TODO(stevenroose) do something fancy that puts the logs into
				// a context object so that we can .contains it without dumping them
				// to stdout on test failure
				bail!("Failed to execute command on {} '{}': error={:?}\nOUTPUT:\n{}\n\nLOGS:\n{}",
					self.name(), command_str, exit_result, out, logs,
				)
			},
		}
	}

	pub async fn run<I, S>(&self, args: I) -> String
		where I: IntoIterator<Item = S>, S : AsRef<str>
	{
		self.try_run(args).await.expect("command failed")
	}

	pub async fn try_run_json<T, I, S>(&self, args: I) -> anyhow::Result<T>
	where
		T: for <'de> serde::Deserialize<'de>,
		I: IntoIterator<Item = S>,
		S: AsRef<str>,
	{
		let json = self.try_run(args).await?;
		let ret = serde_json::from_str(&json)
			.with_context(|| format!("unexpected json output: {}", json))?;
		Ok(ret)
	}

	pub async fn run_json<T, I, S>(&self, args: I) -> T
	where
		T: for <'de> serde::Deserialize<'de>,
		I: IntoIterator<Item = S>,
		S: AsRef<str>,
	{
		self.try_run_json(args).await.expect("json command failed")
	}

	/// Make a full clone of this bark wallet with a new datadir.
	///
	/// Copies the entire data directory so the clone has an identical wallet
	/// state (same keys, vtxos, exit entries, etc.).
	pub async fn full_clone(&self, new_name: &str) -> Bark {
		let datadir = {
			let mut buf = self.datadir.clone();
			assert!(buf.pop());
			buf.join(new_name)
		};

		// Copy the entire datadir to the new path.
		let output = TokioCommand::new("cp")
			.arg("-r").arg(&self.datadir).arg(&datadir)
			.output().await.expect("failed to run cp");
		assert!(output.status.success(),
			"cp -r failed: {}", String::from_utf8_lossy(&output.stderr));

		let bitcoind = self.bitcoind.clone();
		let cfg = self.config.clone();

		Bark {
			board_wait: self.board_wait.clone(),
			bitcoind,
			config: cfg,
			name: new_name.to_string(),
			counter: AtomicUsize::new(0),
			timeout: None,
			command_log: Mutex::new(
				fs::File::create(datadir.join(COMMAND_LOG_FILE)).await
					.expect("failed to create command log"),
			),
			datadir,
			exec: self.exec.clone(),
		}
	}
}
