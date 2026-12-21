pub mod proxy;

use std::sync::Arc;
use std::{env, fs};
use std::net::SocketAddr;
use std::time::Duration;
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::Context;
use ark::lightning::PaymentHash;
use bitcoin_ext::BlockHeight;
use bitcoin::{Amount, Network, Txid};
use bitcoin::address::{Address, NetworkUnchecked};
use log::{error, info, trace, warn};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::sync::{self, mpsc, Notify};
use tokio::process::Command;

use server_log::{
	parse_record, FinishedPoolIssuance, ParsedRecord, LogMsg, CosignerReady,
	CosignerUnavailable, SyncedToHeight, RoundFinished,
};
use server_rpc::{self as rpc, protos};
pub use server::config::{self, Config};
use server::database::Db;
use server::database::htlc_vtxo::{self, HtlcVtxo};

use crate::daemon::captaind::proxy::{
	ArkRpcProxy, ArkRpcProxyServer, ArkRpcProxyServerBuilder, MailboxRpcProxy,
};
use crate::daemon::watchmand::Watchmand;
use crate::{Bitcoind, Daemon, DaemonHelper, TestContext};
use crate::daemon::{DaemonState, LogHandler, STDOUT_LOGFILE};
use crate::constants::env::{CAPTAIND_EXEC, OLD_CAPTAIND_EXEC};
use crate::ports::pick_port;
use crate::util::{poll_interval, resolve_path, wait_for_change, wait_timeout, FutureExt};

pub type Captaind = Daemon<CaptaindHelper>;

/// Interceptor that stamps the protocol-version header on every RPC the test
/// harness makes through an [ArkClient].
///
/// Real bark clients attach this header via their own interceptor once the
/// handshake has negotiated a version. We need this for certain RPCs like
/// when we claim a lightning receive.
type PverInterceptor = fn(tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status>;

fn inject_pver(mut req: tonic::Request<()>) -> Result<tonic::Request<()>, tonic::Status> {
	rpc::RequestExt::set_pver(&mut req, rpc::MAX_PROTOCOL_VERSION);
	Ok(req)
}

/// Connect an [ArkClient] to `url` with the [inject_pver] interceptor attached.
async fn connect_ark_client(url: &str) -> anyhow::Result<ArkClient> {
	let channel = tonic::transport::Endpoint::from_shared(url.to_owned())
		.context("invalid ark url")?
		.connect().await
		.context("connecting ark rpc")?;
	Ok(rpc::ArkServiceClient::with_interceptor(channel, inject_pver as PverInterceptor))
}

pub type ArkClient = rpc::ArkServiceClient<
	tonic::service::interceptor::InterceptedService<tonic::transport::Channel, PverInterceptor>,
>;
pub type MailboxClient = rpc::mailbox::MailboxServiceClient<tonic::transport::Channel>;
pub type BoardClient = rpc::board::BoardServiceClient<tonic::transport::Channel>;
pub type WalletAdminClient = rpc::admin::WalletAdminServiceClient<tonic::transport::Channel>;
pub type RoundAdminClient = rpc::admin::RoundAdminServiceClient<tonic::transport::Channel>;
pub type WatchmanAdminClient = rpc::admin::WatchmanAdminServiceClient<tonic::transport::Channel>;
pub type BanAdminClient = rpc::admin::BanAdminServiceClient<tonic::transport::Channel>;
pub type BlocklistAdminClient = rpc::admin::BlocklistAdminServiceClient<tonic::transport::Channel>;
pub type NurseryAdminClient = rpc::admin::NurseryAdminServiceClient<tonic::transport::Channel>;
pub type HealthClient = tonic_health::pb::health_client::HealthClient<tonic::transport::Channel>;


pub const CAPTAIND_CONFIG_FILE: &str = "config.toml";
pub const HUMAN_READABLE_LOGFILE: &str = "stdout.hr.log";


pub trait SlogHandler: Send + Sync + 'static {
	/// Process a log line. Return true when you're done.
	fn process_slog(&mut self, log: &ParsedRecord) -> bool;
}

impl<F> SlogHandler for F
where
	F: FnMut(&ParsedRecord) -> bool + Send + Sync + 'static,
{
	fn process_slog(&mut self, log: &ParsedRecord) -> bool {
		self(log)
	}
}

#[derive(Debug, Clone)]
pub struct WalletStatuses {
	pub rounds: rpc::WalletStatus,
}

impl WalletStatuses {
	pub fn total(&self) -> Amount {
		self.rounds.total_balance
	}
}

#[derive(Debug, Clone, Copy)]
pub enum VtxoPoolState {
	Ready(Txid),
	NotReady,
}

impl Default for VtxoPoolState {
	fn default() -> Self { VtxoPoolState::NotReady }
}

/// What captaind logged when it verified its cosigners at its latest start.
#[derive(Debug, Default, Clone)]
pub struct CosignerChecks {
	pub ready: Vec<CosignerReady>,
	pub unavailable: Vec<CosignerUnavailable>,
}

#[derive(Debug, Default)]
pub struct State {
	/// Notified after every log line that can change the state.
	changed: Arc<Notify>,
	vtxopool_state: VtxoPoolState,
	sync_height: BlockHeight,
	cosigner_checks: CosignerChecks,
}

impl SlogHandler for Arc<parking_lot::Mutex<State>> {
	fn process_slog(&mut self, log: &ParsedRecord) -> bool {
		if log.is::<FinishedPoolIssuance>() {
			let fpi = log.try_as::<FinishedPoolIssuance>().unwrap();
			self.lock().vtxopool_state = VtxoPoolState::Ready(fpi.txid);
		}

		if log.is::<SyncedToHeight>() {
			let sth = log.try_as::<SyncedToHeight>().unwrap();
			self.lock().sync_height = sth.height;
		}

		// logged right at startup, before a test could add a handler
		if let Ok(l) = log.try_as::<CosignerReady>() {
			self.lock().cosigner_checks.ready.push(l);
		}
		if let Ok(l) = log.try_as::<CosignerUnavailable>() {
			self.lock().cosigner_checks.unavailable.push(l);
		}

		self.lock().changed.notify_waiters();
		false
	}
}

pub struct CaptaindHelper {
	name: String,
	cfg: parking_lot::Mutex<Config>,
	bitcoind: Arc<Bitcoind>,
	slog_handler_tx: parking_lot::Mutex<Option<mpsc::Sender<Box<dyn SlogHandler>>>>,
	state: Arc<parking_lot::Mutex<State>>,
	/// The watchmand process accompanying this captaind,
	/// attached by the builder right after startup.
	watchmand: std::sync::OnceLock<Watchmand>,
	/// Path to the captaind binary to run. When None, the
	/// CAPTAIND_EXEC env var is used.
	exec: parking_lot::Mutex<Option<PathBuf>>,
}

impl Captaind {
	pub fn bitcoind(&self) -> &Bitcoind {
		&self.inner.bitcoind
	}

	pub fn bitcoind_arc(&self) -> Arc<Bitcoind> {
		Arc::clone(&self.inner.bitcoind)
	}

	pub fn config(&self) -> parking_lot::MutexGuard<'_, Config> {
		self.inner.cfg.lock()
	}

	pub fn config_mut(&self) -> parking_lot::MutexGuard<'_, Config> {
		self.inner.cfg.lock()
	}

	pub fn rpc_port(&self) -> u16 {
		self.inner.cfg.lock().rpc.public_address.port()
	}

	/// The maximum time it can take for a user to wait for the next round to finish,
	/// counting for max one failed attempt
	pub fn max_round_delay(&self) -> Duration {
		let cfg = self.inner.cfg.lock();
		let buffer = Duration::from_millis(500);
		cfg.round_interval + 2 * (cfg.round_submit_time + 2 * cfg.round_sign_time) + buffer
	}

	/// Gracefully shutdown bitcoind associated with this server.
	///
	/// By default this is the test's bitcoind, so this stops the node of every
	/// daemon in the test. Build the server with `own_bitcoind()` to stop only
	/// its own node.
	pub async fn shutdown_bitcoind(&self) {
		self.inner.bitcoind.stop().await.expect("error stopping bitcoind");
	}

	pub fn base_cmd() -> Command {
		let e = env::var(CAPTAIND_EXEC).expect("CAPTAIND_EXEC env not set");
		let exec = resolve_path(e).expect("failed to resolve CAPTAIND_EXEC");
		Command::new(exec)
	}

	/// The path to a previous captaind release binary, from the
	/// OLD_CAPTAIND_EXEC env var. Used by the server-migrations tests
	/// to start a server on the old version and upgrade it mid-test.
	pub fn old_exec() -> PathBuf {
		let e = env::var(OLD_CAPTAIND_EXEC).expect("OLD_CAPTAIND_EXEC env not set");
		resolve_path(e).expect("failed to resolve OLD_CAPTAIND_EXEC")
	}

	/// Creates server with a bitcoind daemon.
	pub fn new(name: impl AsRef<str>, bitcoind: Arc<Bitcoind>, cfg: Config) -> Self {
		let helper = CaptaindHelper {
			name: name.as_ref().to_string(),
			cfg: parking_lot::Mutex::new(cfg),
			bitcoind,
			slog_handler_tx: parking_lot::Mutex::new(None),
			state: Arc::new(parking_lot::Mutex::new(State::default())),
			watchmand: std::sync::OnceLock::new(),
			exec: parking_lot::Mutex::new(None),
		};

		Daemon::wrap(helper)
	}

	/// Override the captaind binary this instance runs, e.g. an old
	/// release from [Captaind::old_exec]. Takes effect on the next
	/// (re)start; pass None to return to the CAPTAIND_EXEC binary.
	pub fn set_exec(&self, exec: Option<PathBuf>) {
		*self.inner.exec.lock() = exec;
	}

	pub async fn get_custom_command(&self, args: &[&str]) -> anyhow::Result<Command> {
		self.inner.get_custom_command(args).await
	}

	pub async fn integration_cmd(&self, args: &[&str]) -> String {
		let mut full_args = Vec::with_capacity(args.len() + 1);
		full_args.push("integration");
		full_args.extend_from_slice(args);
		let output = self.get_custom_command(full_args.as_slice()).await.unwrap().output().await
			.expect("Failed to spawn process and capture output");

		let stdout = String::from_utf8(output.stdout).expect("stdout is valid utf-8");
		trace!("captaind command '{:?}' stdout: {}", args, stdout);

		let stderr = String::from_utf8(output.stderr).expect("stderr is valid utf-8");
		trace!("captaind command '{:?}' stderr: {}", args, stderr);
		// Filter out lines that start with '['
		let filtered_stdout = stdout
			.lines()
			.filter(|line| !line.trim_start().starts_with('['))
			.collect::<Vec<_>>();
		let last_line_stdout = filtered_stdout[filtered_stdout.len() - 1];
		trace!("captaind command '{:?}' stdout-filtered: {}", args, last_line_stdout);

		last_line_stdout.to_string()
	}

	pub fn ark_url(&self) -> String {
		self.inner.ark_url()
	}

	pub fn integration_url(&self) -> String {
		self.inner.integration_url()
	}

	pub async fn get_public_rpc(&self) -> ArkClient {
		connect_ark_client(&self.ark_url()).await.expect("can't connect server public rpc")
	}

	pub async fn get_mailbox_public_rpc(&self) -> MailboxClient {
		MailboxClient::connect(self.ark_url()).await.expect("can't connect server public rpc")
	}

	pub async fn get_board_public_rpc(&self) -> BoardClient {
		BoardClient::connect(self.ark_url()).await.expect("can't connect server public rpc")
	}

	/// Wait until the server has seen the HTLCs of a lightning receive.
	///
	/// The hold plugin accepts the invoice before the server picks that up,
	/// and a claim in between finds nothing to claim.
	pub async fn wait_for_lightning_receive_accepted(&self, payment_hash: PaymentHash) {
		let mut rpc = self.get_public_rpc().await;
		let status = rpc.check_lightning_receive(protos::CheckLightningReceiveRequest {
			hash: payment_hash.to_vec(),
			wait: true,
		}).wait(wait_timeout()).await.expect("check_lightning_receive failed").into_inner().status();
		assert!(matches!(status,
			protos::LightningReceiveStatus::Accepted | protos::LightningReceiveStatus::HtlcsReady,
		), "unexpected lightning receive status: {status:?}");
	}

	/// A proxy in front of this server that passes every call through.
	pub async fn proxy(&self) -> ArkRpcProxyServerBuilder {
		ArkRpcProxyServerBuilder::new(
			self.get_public_rpc().await,
			self.get_mailbox_public_rpc().await,
			self.get_board_public_rpc().await,
		)
	}

	pub async fn start_proxy_no_mailbox(&self, proxy: impl ArkRpcProxy) -> ArkRpcProxyServer {
		self.proxy().await.ark(proxy).start().await
	}

	pub async fn start_proxy_with_mailbox(&self, ark: impl ArkRpcProxy, mailbox: impl MailboxRpcProxy) -> ArkRpcProxyServer {
		self.proxy().await.ark(ark).mailbox(mailbox).start().await
	}

	pub async fn get_wallet_rpc(&self) -> WalletAdminClient {
		WalletAdminClient::connect(self.inner.admin_url()).await.expect("can't connect server wallet rpc")
	}

	pub async fn get_round_rpc(&self) -> RoundAdminClient {
		RoundAdminClient::connect(self.inner.admin_url()).await.expect("can't connect server wallet rpc")
	}

	pub async fn get_ban_rpc(&self) -> BanAdminClient {
		BanAdminClient::connect(self.inner.admin_url()).await.expect("can't connect server ban rpc")
	}

	pub async fn get_blocklist_rpc(&self) -> BlocklistAdminClient {
		BlocklistAdminClient::connect(self.inner.admin_url()).await.expect("can't connect server blocklist rpc")
	}

	pub async fn get_nursery_rpc(&self) -> NurseryAdminClient {
		NurseryAdminClient::connect(self.inner.admin_url()).await
			.expect("can't connect server nursery rpc")
	}

	pub async fn abandon(&self, txid: bitcoin::Txid) -> Result<(), tonic::Status> {
		self.get_nursery_rpc().await
			.abandon(protos::AbandonRequest {
				txid: txid.to_string(),
			}).await.map(|_| ())
	}

	pub async fn list_nursery_txs(
		&self,
		include_confirmed: bool,
		include_abandoned: bool,
	) -> Vec<protos::NurseryTxInfo> {
		self.get_nursery_rpc().await
			.list_nursery_txs(protos::ListNurseryTxsRequest {
				include_confirmed, include_abandoned,
			}).await.expect("list_nursery_txs rpc failed")
			.into_inner().txs
	}

	pub async fn ban_vtxo(&self, vtxo_id: ark::VtxoId, ban_blocks: u32) {
		self.get_ban_rpc().await
			.ban_vtxo(protos::BanVtxoRequest {
				vtxo_id: vtxo_id.to_bytes().to_vec(),
				ban_blocks,
			}).await.expect("ban_vtxo rpc failed");
	}

	pub async fn unban_vtxo(&self, vtxo_id: ark::VtxoId) {
		self.get_ban_rpc().await
			.unban_vtxo(protos::UnbanVtxoRequest {
				vtxo_id: vtxo_id.to_bytes().to_vec(),
			}).await.expect("unban_vtxo rpc failed");
	}

	pub async fn list_banned_vtxos(&self) -> Vec<protos::BannedVtxo> {
		self.get_ban_rpc().await
			.list_banned_vtxos(protos::Empty {}).await
			.expect("list_banned_vtxos rpc failed")
			.into_inner().banned_vtxos
	}

	pub async fn get_health_rpc(&self) -> HealthClient {
		let channel = tonic::transport::Channel::from_shared(self.ark_url())
			.expect("invalid server url")
			.connect()
			.await
			.expect("can't connect server health rpc");
		HealthClient::new(channel)
	}

	pub async fn ark_info(&self) -> ark::ArkInfo {
		self.get_public_rpc().await.get_ark_info(protos::Empty {}).await.unwrap()
			.into_inner().try_into().expect("invalid ark info")
	}

	pub async fn wallet_status(&self) -> WalletStatuses {
		let mut rpc = self.get_wallet_rpc().await;
		let res = rpc.wallet_status(protos::Empty{}).await.expect("wallet status error").into_inner();
		WalletStatuses {
			rounds: res.rounds.unwrap().try_into().unwrap(),
		}
	}

	pub async fn get_rounds_funding_address(&self) -> Address {
		let mut rpc = self.get_wallet_rpc().await;
		let response = rpc.wallet_status(protos::Empty {}).await.unwrap().into_inner();
		response.rounds.unwrap().address.parse::<Address<NetworkUnchecked>>().unwrap()
			.require_network(Network::Regtest).unwrap()
	}

	pub async fn trigger_round(&self) {
		self.bitcoind().generate(1).await;
		let height = BlockHeight::new(self.bitcoind().get_block_count().await as u32);
		self.wait_for_sync_height(height).await;
		self.get_round_rpc().await.trigger_round(protos::Empty {}).await.unwrap();
	}

	/// The watchmand process accompanying this captaind.
	pub fn watchmand(&self) -> &Watchmand {
		self.inner.watchmand.get()
			.expect("no watchmand attached to this captaind; enable it with CaptaindBuilder::watchmand")
	}

	/// The watchmand accompanying this captaind, if it has one.
	pub fn try_watchmand(&self) -> Option<&Watchmand> {
		self.inner.watchmand.get()
	}

	/// Attach the watchmand process accompanying this captaind.
	pub fn attach_watchmand(&self, watchmand: Watchmand) {
		if self.inner.watchmand.set(watchmand).is_err() {
			panic!("this captaind already has a watchmand attached");
		}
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

	/// Like `subscribe_log::<RoundFinished>`, but yields only once the round funding tx is in the mempool.
	pub fn subscribe_round_broadcast(&self) -> mpsc::UnboundedReceiver<RoundFinished> {
		let mut finished = self.subscribe_log::<RoundFinished>();
		let bitcoind = self.inner.bitcoind.clone();
		let (tx, rx) = sync::mpsc::unbounded_channel();
		tokio::spawn(async move {
			while let Some(m) = finished.recv().await {
				bitcoind.await_transaction(m.txid).await;
				if tx.send(m).is_err() {
					break;
				}
			}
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

	/// All HTLC vtxos the server knows for `payment_hash`, read from its
	/// database.
	pub async fn htlc_vtxos(&self, payment_hash: PaymentHash) -> Vec<HtlcVtxo> {
		let postgres = self.config().postgres.clone();
		let db = Db::connect(&postgres).await.expect("connect to captaind's postgres");
		db.read(async |t| htlc_vtxo::get_htlc_vtxo_states_by_payment_hash(&t, payment_hash).await)
			.await.expect("read htlc vtxos")
	}

	/// Wait until the vtxopool is ready
	pub async fn wait_for_vtxopool(&self, ctx: &TestContext) {
		info!("Waiting for VtxoPool...");
		let txid = self.wait_for_state(|s| match s.vtxopool_state {
			VtxoPoolState::Ready(txid) => Some(txid),
			VtxoPoolState::NotReady => None,
		}).await;
		info!("VtxoPool ready: waiting for tx {} propagation", txid);
		ctx.await_transaction(txid).await;
	}

	/// Snapshot the current vtxopool issuance txid (if any).
	///
	/// Callers wanting to wait for a fresh issuance should capture the baseline
	/// with this helper before triggering the issuance, then pass it to
	/// [`Self::wait_for_vtxopool_issuance_after`]. Sampling only after the trigger
	/// races the issuance path, which since the chain-tip rewire can complete
	/// before the waiter reads the state.
	pub fn vtxopool_last_issuance(&self) -> Option<Txid> {
		match self.inner.state.lock().vtxopool_state {
			VtxoPoolState::Ready(txid) => Some(txid),
			VtxoPoolState::NotReady => None,
		}
	}

	/// Wait for a vtxopool issuance more recent than `last`.
	///
	/// Pool issuance is checked on chain-tip changes and after every send from
	/// the pool, so tests that drain the pool must wait for the resulting
	/// refill before continuing.
	pub async fn wait_for_vtxopool_issuance_after(
		&self,
		ctx: &TestContext,
		last: Option<Txid>,
	) {
		info!("Waiting for next VtxoPool issuance (last: {:?})...", last);
		let txid = self.wait_for_state(|s| match s.vtxopool_state {
			VtxoPoolState::Ready(txid) if Some(txid) != last => Some(txid),
			_ => None,
		}).await;
		info!("VtxoPool issued: waiting for tx {} propagation", txid);
		ctx.await_transaction(txid).await;
	}

	/// Wait until captaind verified this many cosigners at its latest start.
	pub async fn wait_for_cosigner_checks(&self, nb_cosigners: usize) -> CosignerChecks {
		info!("Waiting for {} cosigner checks...", nb_cosigners);
		self.wait_for_state(|s| {
			let checks = &s.cosigner_checks;
			(checks.ready.len() + checks.unavailable.len() >= nb_cosigners).then(|| checks.clone())
		}).wait(wait_timeout()).await
	}

	/// Wait until synced to the given height.
	///
	/// Returns immediately if the daemon has been stopped, so callers that
	/// generate blocks after an explicit `stop()` do not block forever.
	pub async fn wait_for_sync_height(&self, height: BlockHeight) {
		info!("Waiting for sync height {}...", height);
		self.wait_for_state(|s| {
			if s.sync_height >= height {
				return Some(());
			}
			if let Ok(state) = self.daemon_state.try_lock() {
				if matches!(*state, DaemonState::Stopping | DaemonState::Stopped | DaemonState::Error) {
					error!("Captaind {} is not running, skipping sync wait for height {}",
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
}

#[async_trait]
impl DaemonHelper for CaptaindHelper {
	fn name(&self) -> &str {
		&self.name
	}

	fn datadir(&self) -> PathBuf {
		self.cfg.lock().data_dir.clone()
	}

	async fn get_command(&self) -> anyhow::Result<Command> {
		let config_file = self.get_config_file().await;

		let mut cmd = self.cmd();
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
		let public_port = pick_port();
		let admin_port = pick_port();
		let integration_port = pick_port();
		let internal_port = pick_port();

		let public_address = format!("0.0.0.0:{}", public_port);
		let admin_address = format!("127.0.0.1:{}", admin_port);
		let integration_address = format!("127.0.0.1:{}", integration_port);
		trace!("public rpc address: {}", public_address.to_string());
		trace!("admin rpc address: {}", admin_address.to_string());
		trace!("integration rpc address: {}", integration_port.to_string());

		self.cfg.lock().rpc = config::Rpc {
			public_address: SocketAddr::from_str(public_address.as_str())?,
			max_pending_accept_reset_streams: None,
			admin_address: Some(SocketAddr::from_str(admin_address.as_str())?),
			integration_address: Some(SocketAddr::from_str(integration_address.as_str())?),
			internal_address: Some(SocketAddr::from(([127, 0, 0, 1], internal_port))),
		};

		// A restart moves the internal rpc, so point the watchmand at the new port.
		if let Some(watchmand) = self.watchmand.get() {
			watchmand.config_mut().captaind_internal_url =
				Some(format!("http://127.0.0.1:{internal_port}"));
		}

		Ok(())
	}

	async fn prepare(&self) -> anyhow::Result<()> {
		self.state.lock().cosigner_checks = CosignerChecks::default();
		let mut first_run = false;

		let data_dir = self.datadir();
		if !data_dir.exists() {
			info!("Data directory {:?} does not exist. Creating...", data_dir);
			std::fs::create_dir_all(data_dir.clone())?;
			first_run = true;
		}

		let config_path = data_dir.join(CAPTAIND_CONFIG_FILE);
		info!("Preparing to create configuration file at: {}", config_path.display());
		let mut config_file = fs::File::create(&config_path).unwrap();
		self.cfg.lock().write_into(&mut config_file)
			.with_context(|| format!("error writing server config to '{}'", config_path.display()))?;
		info!("Configuration file successfully created at: {}", config_path.display());

		if first_run {
			info!("Initializing new {} instance", self.name.to_string());
			self.create().await?;
		}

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

impl CaptaindHelper {
	/// The command for this instance's binary: the per-instance exec
	/// override when set, the CAPTAIND_EXEC binary otherwise.
	fn cmd(&self) -> Command {
		match self.exec.lock().as_ref() {
			Some(exec) => Command::new(exec),
			None => Captaind::base_cmd(),
		}
	}

	async fn get_custom_command(&self, args: &[&str]) -> anyhow::Result<Command> {
		let config_file = self.get_config_file().await;

		let mut cmd = self.cmd();
		let mut new_args = args.to_vec();
		new_args.push("--config");
		new_args.push(config_file.to_str().unwrap());

		trace!("base_cmd={:?}; args={:?}", cmd, new_args);
		cmd.args(new_args);

		Ok(cmd)
	}

	async fn try_is_ready(&self) -> anyhow::Result<()> {
		let mut public = connect_ark_client(&self.ark_url()).await.context("public rpc")?;
		// Mirror a real bark client so the server classifies as Known.
		let req = protos::HandshakeRequest {
			bark_version: Some(rpc::BARK_CRATE_VERSION.to_string()),
		};
		let _ = public.handshake(req).await.context("handshake")?;

		let mut wallet = WalletAdminClient::connect(self.admin_url()).await.context("wallet")?;
		let _ = wallet.wallet_status(protos::Empty {}).await.context("wallet status")?;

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
		self.datadir().join(CAPTAIND_CONFIG_FILE)
	}

	pub fn ark_url(&self) -> String {
		format!("http://{}", self.cfg.lock().rpc.public_address)
	}

	pub fn admin_url(&self) -> String {
		format!("http://{}", self.cfg.lock().rpc.admin_address.expect("missing admin addr"))
	}

	pub fn integration_url(&self) -> String {
		format!("http://{}", self.cfg.lock().rpc.integration_address.expect("missing integration addr"))
	}

	async fn create(&self) -> anyhow::Result<()> {
		let config_file = self.get_config_file().await;

		let mut cmd = self.cmd();
		let args = vec![
			"create",
			"--config",
			config_file.to_str().unwrap(),
		];
		trace!("base_cmd={:?}; args={:?}", cmd, args);

		let stdout_path = self.datadir().join("create_stdout.log");
		let stderr_path = self.datadir().join("create_stderr.log");
		cmd.stdout(std::fs::File::create(&stdout_path)?);
		cmd.stderr(std::fs::File::create(&stderr_path)?);

		let status = cmd.args(args).status().await?;
		if status.success() {
			Ok(())
		} else {
			bail!("Failed to create captaind '{}'", self.name);
		}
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
