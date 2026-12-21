
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::{env, fs};
use std::path::PathBuf;

use anyhow::Context;
use log::{error, info, trace, warn};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::sync::{self, mpsc, Notify};
use tokio::process::Command;

use bitcoin_ext::BlockHeight;
use server::config::watchmand::Config;
use server_log::{parse_record, LogMsg, ParsedRecord, SyncedToHeight, WalletSyncComplete};
use server_rpc::protos;

use crate::{Bitcoind, Daemon, DaemonHelper};
use crate::daemon::{DaemonState, LogHandler, STDOUT_LOGFILE};
use crate::daemon::captaind::{BlocklistAdminClient, SlogHandler, WatchmanAdminClient};
use crate::constants::env::WATCHMAND_EXEC;
use crate::ports::pick_port;
use crate::util::{poll_interval, resolve_path, wait_for_change};

pub type Watchmand = Daemon<WatchmandHelper>;


pub const WATCHMAND_CONFIG_FILE: &str = "config.toml";
pub const HUMAN_READABLE_LOGFILE: &str = "stdout.hr.log";

#[derive(Debug, Default)]
pub struct State {
	/// Notified after every log line that can change the state.
	changed: Arc<Notify>,
	sync_height: BlockHeight,
	wallet_address: Option<bitcoin::Address>,
}

impl SlogHandler for Arc<parking_lot::Mutex<State>> {
	fn process_slog(&mut self, log: &ParsedRecord) -> bool {
		if log.is::<SyncedToHeight>() {
			let sth = log.try_as::<SyncedToHeight>().unwrap();
			self.lock().sync_height = sth.height;
		}

		if let Ok(m) = log.try_as::<WalletSyncComplete>() {
			let mut state = self.lock();
			if state.wallet_address.is_none() {
				state.wallet_address = Some(m.next_address.assume_checked());
			}
		}

		self.lock().changed.notify_waiters();
		false
	}
}

pub struct WatchmandHelper {
	name: String,
	cfg: parking_lot::Mutex<Config>,
	bitcoind: Arc<Bitcoind>,
	slog_handler_tx: parking_lot::Mutex<Option<mpsc::Sender<Box<dyn SlogHandler>>>>,
	state: Arc<parking_lot::Mutex<State>>,
}

impl Watchmand {
	pub fn bitcoind(&self) -> &Arc<Bitcoind> {
		&self.inner.bitcoind
	}

	pub fn config(&self) -> parking_lot::MutexGuard<'_, Config> {
		self.inner.cfg.lock()
	}

	pub fn config_mut(&self) -> parking_lot::MutexGuard<'_, Config> {
		self.inner.cfg.lock()
	}

	/// Gracefully shutdown bitcoind associated with this server.
	///
	/// By default this is the test's bitcoind, so this stops the node of every
	/// daemon in the test. Build the watchmand with `own_bitcoind()` to stop
	/// only its own node.
	pub async fn shutdown_bitcoind(&self) {
		self.inner.bitcoind.stop().await.expect("error stopping bitcoind");
	}

	pub fn base_cmd() -> Command {
		let e = env::var(WATCHMAND_EXEC).expect("WATCHMAND_EXEC env not set");
		let exec = resolve_path(e).expect("failed to resolve WATCHMAND_EXEC");
		Command::new(exec)
	}

	/// Creates server with a dedicated bitcoind daemon.
	pub fn new(name: impl AsRef<str>, bitcoind: Arc<Bitcoind>, cfg: Config) -> Self {
		let helper = WatchmandHelper {
			name: name.as_ref().to_string(),
			cfg: parking_lot::Mutex::new(cfg),
			bitcoind,
			slog_handler_tx: parking_lot::Mutex::new(None),
			state: Arc::new(parking_lot::Mutex::new(State::default())),
		};

		Daemon::wrap(helper)
	}

	pub async fn get_custom_command(&self, args: &[&str]) -> anyhow::Result<Command> {
		self.inner.get_custom_command(args).await
	}

	pub async fn get_watchman_admin_rpc(&self) -> WatchmanAdminClient {
		WatchmanAdminClient::connect(self.inner.admin_url()).await.expect("can't connect sweep rpc")
	}

	pub async fn get_blocklist_rpc(&self) -> BlocklistAdminClient {
		BlocklistAdminClient::connect(self.inner.admin_url()).await.expect("can't connect watchmand blocklist rpc")
	}

	pub async fn trigger_sweep(&self) {
		self.get_watchman_admin_rpc().await.trigger_sweep(protos::Empty {}).await.unwrap();
	}

	pub async fn reindex_frontier(&self) -> protos::ReindexFrontierResponse {
		self.get_watchman_admin_rpc().await.reindex_frontier(protos::Empty {}).await
			.unwrap().into_inner()
	}

	pub fn add_slog_handler<L: SlogHandler>(&self, handler: L) {
		self.inner.slog_handler_tx.lock().as_ref().expect("not started yet")
			.try_send(Box::new(handler)).expect("too many slog handlers pending");
	}

	/// Subscribe to all tracing logs of the given type.
	pub fn subscribe_log<L: LogMsg>(&self) -> mpsc::UnboundedReceiver<L> {
		trace!("Subscribing to {} tracing logs", L::LOGID);
		let (tx, rx) = sync::mpsc::unbounded_channel();
		self.add_slog_handler(move |log: &ParsedRecord| {
			if let Ok(m) = log.try_as::<L>() {
				trace!("Captured {} log: {:?}", L::LOGID, m);
				return tx.send(m).is_err();
			}
			false
		});
		rx
	}

	/// Wait for the first occurrence of the given log message type and return it.
	pub async fn wait_for_log<L: LogMsg>(&self) -> L {
		info!("Waiting for log {}", L::LOGID);
		let (tx, mut rx) = sync::mpsc::channel(1);
		self.add_slog_handler(move |log: &ParsedRecord| {
			if let Ok(m) = log.try_as::<L>() {
				// if channel already closed, user is no longer interested
				let _ = tx.try_send(m);
				return true;
			}
			false
		});
		let ret = rx.recv().await.expect("log wait channel closed");
		info!("Got {} log: {:?}", L::LOGID, ret);
		ret
	}

	/// Wait for an occurrence of the given log type that fulfills the predicate
	pub async fn wait_for_log_and<L, F>(&self, mut predicate: F) -> L
	where
		L: LogMsg,
		F: FnMut(&L) -> bool + Send + Sync + 'static,
	{
		info!("Waiting for log {} with predicate", L::LOGID);
		let (tx, mut rx) = sync::mpsc::channel(1);
		self.add_slog_handler(move |log: &ParsedRecord| {
			if let Ok(m) = log.try_as::<L>() {
				if predicate(&m) {
					// if channel already closed, user is no longer interested
					let _ = tx.try_send(log.try_as::<L>().unwrap());
					return true;
				}
			}
			false
		});
		let ret = rx.recv().await.expect("log wait channel closed");
		info!("Got {} log matching predicate!", L::LOGID);
		ret
	}

	/// Wait until synced to the given height
	pub async fn wait_for_sync_height(&self, height: BlockHeight) {
		info!("Waiting for sync height {}...", height);
		self.wait_for_state(|s| {
			if s.sync_height >= height {
				return Some(());
			}
			if let Ok(state) = self.daemon_state.try_lock() {
				if matches!(*state, DaemonState::Stopping | DaemonState::Stopped | DaemonState::Error) {
					error!("Watchmand {} is not running, skipping sync wait for height {}",
						self.name, height,
					);
					return Some(());
				}
			}
			None
		}).await
	}

	/// Runs `check` on the state each time a log line changes it.
	async fn wait_for_state<T>(&self, mut check: impl FnMut(&State) -> Option<T>) -> T {
		let changed = self.inner.state.lock().changed.clone();
		wait_for_change(&changed, || check(&self.inner.state.lock())).await
	}

	/// Wait to get the watchman wallet address
	pub async fn wait_wallet_address(&self) -> bitcoin::Address {
		self.wait_for_state(|s| s.wallet_address.clone()).await
	}
}

#[async_trait]
impl DaemonHelper for WatchmandHelper {
	fn name(&self) -> &str {
		&self.name
	}

	fn datadir(&self) -> PathBuf {
		self.cfg.lock().data_dir.clone()
	}

	async fn get_command(&self) -> anyhow::Result<Command> {
		let config_file = self.get_config_file().await;

		let mut cmd = Watchmand::base_cmd();
		let args = vec![
			"start",
			"--config",
			config_file.to_str().unwrap(),
		];
		trace!("base_cmd={:?}; args={:?}", cmd, args);
		cmd.args(args);

		Ok(cmd)
	}

	async fn make_reservations(&self) -> anyhow::Result<()> {
		let admin_port = pick_port();
		let admin_address = format!("127.0.0.1:{}", admin_port);
		trace!("admin rpc address: {}", admin_address.to_string());
		self.cfg.lock().admin_address = Some(SocketAddr::from_str(admin_address.as_str())?);
		Ok(())
	}

	async fn prepare(&self) -> anyhow::Result<()> {
		let data_dir = self.datadir();
		if !data_dir.exists() {
			info!("Data directory {:?} does not exist. Creating...", data_dir);
			std::fs::create_dir_all(data_dir.clone())?;
		}

		let config_path = data_dir.join(WATCHMAND_CONFIG_FILE);
		info!("Preparing to create configuration file at: {}", config_path.display());
		let mut config_file = fs::File::create(&config_path).unwrap();
		self.cfg.lock().write_into(&mut config_file)
			.with_context(|| format!("error writing server config to '{}'", config_path.display()))?;
		info!("Configuration file successfully created at: {}", config_path.display());

		Ok(())
	}

	async fn wait_for_init(&self) -> anyhow::Result<()> {
		while !self.is_ready().await {
			tokio::time::sleep(poll_interval()).await;
		}
		Ok(())
	}

	fn init_log_handler(&self) -> Option<Box<dyn LogHandler>> {
		Some(self.init_slog_handler())
	}

	async fn post_start(
		&self,
		_log_handler_tx: &mpsc::Sender<Box<dyn LogHandler>>,
	) -> anyhow::Result<()> {
		// create human-readable log file if we have our `slf` tool
		spawn_slf_pipe(self.datadir()).await;

		Ok(())
	}
}

impl WatchmandHelper {
	async fn get_custom_command(&self, args: &[&str]) -> anyhow::Result<Command> {
		let config_file = self.get_config_file().await;

		let mut cmd = Watchmand::base_cmd();
		let mut new_args = args.to_vec();
		new_args.push("--config");
		new_args.push(config_file.to_str().unwrap());

		trace!("base_cmd={:?}; args={:?}", cmd, new_args);
		cmd.args(new_args);

		Ok(cmd)
	}

	async fn try_is_ready(&self) -> anyhow::Result<()> {
		WatchmanAdminClient::connect(self.admin_url()).await.context("connecting admin rpc")?;
		Ok(())
	}

	async fn is_ready(&self) -> bool {
		if let Err(e) = self.try_is_ready().await {
			trace!("Error from is_ready: {:#}", e);
			false
		} else {
			true
		}
	}

	async fn get_config_file(&self) -> PathBuf {
		self.datadir().join(WATCHMAND_CONFIG_FILE)
	}

	pub fn admin_url(&self) -> String {
		format!("http://{}", self.cfg.lock().admin_address.expect("missing admin addr"))
	}

	/// Initialize the [LogHandler] that will drive slog handlers
	fn init_slog_handler(&self) -> Box<dyn LogHandler> {
		/// This handler will forward the raw stdout log lines into
		/// the slog handlers after parsing
		struct Handler {
			handlers: Vec<Box<dyn SlogHandler>>,
			handler_rx: mpsc::Receiver<Box<dyn SlogHandler>>,
		}

		impl LogHandler for Handler {
			fn process_log(&mut self, line: &str) -> bool {
				loop {
					match self.handler_rx.try_recv() {
						Ok(h) => self.handlers.push(h),
						Err(mpsc::error::TryRecvError::Empty) => break,
						Err(mpsc::error::TryRecvError::Disconnected) => return true,
					}
				}

				if !self.handlers.is_empty() {
					let log = parse_record(&line)
						.expect("error parsing slog line");
					if log.is_slog() {
						self.handlers.retain_mut(|h| !h.process_slog(&log));
					}
				}

				false
			}
		}

		let (tx, rx) = mpsc::channel(8);
		*self.slog_handler_tx.lock() = Some(tx);
		Box::new(Handler {
			handlers: vec![Box::new(self.state.clone())],
			handler_rx: rx,
		})
	}
}

/// Check if the `slf` command is available on the system.
async fn is_slf_available() -> bool {
	tokio::process::Command::new("which")
		.arg("slf")
		.output()
		.await
		.map(|output| output.status.success())
		.unwrap_or(false)
}

/// Spawns a task that reads stdout.log and pipes it through slf to stdout.hr.log
async fn spawn_slf_pipe(datadir: PathBuf) {
	// Check if slf is available
	if !is_slf_available().await {
		trace!("slf not available, skipping formatted log output");
		return;
	}

	tokio::spawn(async move {
		let stdout_path = datadir.join(STDOUT_LOGFILE);
		let out_path = datadir.join(HUMAN_READABLE_LOGFILE);

		// Spawn slf process
		let out_file = match std::fs::File::options()
			.create(true)
			.append(true)
			.open(&out_path)
		{
			Ok(f) => f,
			Err(e) => {
				warn!("Failed to create slf log file: {}", e);
				return;
			}
		};

		let mut cmd = tokio::process::Command::new("slf");
		cmd.stdin(std::process::Stdio::piped());
		cmd.stdout(out_file);
		cmd.stderr(std::process::Stdio::null());
		cmd.kill_on_drop(true);

		let mut child = match cmd.spawn() {
			Ok(c) => {
				info!("slf process spawned, human-readable output will be written to {}",
					out_path.display(),
				);
				c
			},
			Err(e) => {
				warn!("Failed to spawn slf: {}", e);
				return;
			}
		};

		let mut stdin = child.stdin.take().expect("slf stdin was piped");

		// Open and read from stdout.log
		let in_file = match tokio::fs::File::open(&stdout_path).await {
			Ok(f) => f,
			Err(e) => {
				error!("Failed to open stdout.log for slf reader: {}", e);
				return;
			}
		};

		let mut reader = tokio::io::BufReader::new(in_file);
		let mut line = String::new();
		loop {
			line.clear();
			match reader.read_line(&mut line).await {
				Ok(0) => {
					// EOF or no data yet, wait a bit
					tokio::time::sleep(poll_interval()).await;
				}
				Ok(_) => {
					if let Err(e) = stdin.write_all(line.as_bytes()).await {
						warn!("slf pipe closed or error occurred: {}", e);
						break;
					}
				}
				Err(e) => {
					warn!("Error reading stdout.log for slf: {}", e);
					break;
				}
			}
		}

		let _ = stdin.flush().await;
		drop(stdin);
		let _ = child.wait().await;
	});
}
