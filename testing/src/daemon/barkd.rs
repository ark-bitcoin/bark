
use std::collections::HashMap;
use std::env;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::{Amount, Network};
use bitcoin::secp256k1::PublicKey;
use bitcoin::secp256k1::rand::{self, RngCore};
use log::info;
use tokio::process::Command;

use ark::lightning::{PaymentHash, Preimage};
use bark_json::cli::{
	ArkInfo, Balance, ExitProgressResponse, ExitTransactionStatus,
	InvoiceInfo, LightningReceiveInfo, NextRoundStart, PendingBoardInfo,
};
use bark_json::cli::onchain::{Address, OnchainBalance};
use bark_json::notifications::WalletNotification;
use bark_json::primitives::{UtxoInfo, VtxoInfo, WalletTxInfo, WalletVtxoInfo};
use bark_json::exit::presign::PresignedExits;
use bark_json::web::{
	BarkNetwork, Bip321UriRequest, Bip321UriResponse, BitcoindAuth, ChainSourceConfig,
	ConnectedResponse, CreateWalletRequest, EncodedVtxoResponse, ExitStartResponse,
	FeeEstimateResponse, HtlcClaimRequest, HtlcCreateRequest, HtlcVtxoInfo, ImportVtxoRequest,
	MailboxSyncResponse, OnchainFeeRatesResponse, PendingRoundInfo, TipResponse,
};
use bark_rest::auth::AuthToken;
use bark_rest_client::apis::configuration::Configuration;
use bark_rest_client::apis::{
	bitcoin_api, boards_api, default_api, exits_api, fees_api, history_api, htlcs_api,
	lightning_api, notifications_api, onchain_api, wallet_api,
};
use bark_rest_client::models::{
	BoardRequest, DelegatedRefreshRequest, ExitClaimAllRequest, ExitClaimVtxosRequest,
	ExitPresignRequest, ExitProgressRequest, ExitStartRequest, LightningInvoiceRequest,
	OffboardAllRequest, RemainingExitTransactions,
	RefreshRequest, SendOnchainRequest, SendRequest, SendResponse, WaitNotificationResponse,
};
use futures::{Stream, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use crate::{Bitcoind, Daemon, DaemonHelper};
use crate::bark::BoardWait;
use crate::constants::env::{BARKD_EXEC, BARK_TOKIO_WORKER_THREADS};
use crate::ports::pick_port;
use crate::util::{poll_interval, resolve_path};

pub type Barkd = Daemon<BarkdHelper>;

const AUTH_TOKEN_FILE: &str = "auth_token";

/// Render a generated-client error including the response body.
///
/// The generated `Error`'s own `Display` reports only the status code, which
/// hides the message barkd actually returned.
fn rest_error<T>(e: bark_rest_client::apis::Error<T>) -> String {
	match e {
		bark_rest_client::apis::Error::ResponseError(r) => {
			format!("status {}: {}", r.status, r.content)
		},
		other => other.to_string(),
	}
}

/// Chain source configuration for barkd.
pub enum BarkdChainSource {
	Esplora(String),
	Bitcoind { url: String, cookie: PathBuf },
}

pub struct BarkdHelper {
	name: String,
	datadir: PathBuf,
	ark_server_url: String,
	chain_source: BarkdChainSource,
	/// Optional dedicated bitcoind kept alive for the duration of the test.
	_bitcoind: Option<Arc<Bitcoind>>,
	/// Where a board's funding tx must show up before the board call returns.
	board_wait: parking_lot::Mutex<BoardWait>,
	port: parking_lot::Mutex<u16>,
	auth_token: AuthToken,
	/// Extra environment variables passed to the spawned barkd process.
	env: parking_lot::Mutex<HashMap<String, String>>,
	/// Extra command-line arguments passed to the spawned barkd process.
	args: parking_lot::Mutex<Vec<String>>,
}

impl BarkdHelper {
	fn port(&self) -> u16 {
		*self.port.lock()
	}
}

impl Barkd {
	pub fn base_cmd() -> Command {
		let e = env::var(BARKD_EXEC).expect("BARKD_EXEC env not set");
		let exec = resolve_path(e).expect("failed to resolve BARKD_EXEC");
		Command::new(exec)
	}

	pub fn new(
		name: impl AsRef<str>,
		datadir: PathBuf,
		ark_server_url: String,
		chain_source: BarkdChainSource,
		bitcoind: Option<Arc<Bitcoind>>,
	) -> Self {
		let mut secret = [0u8; 32];
		rand::thread_rng().fill_bytes(&mut secret);

		let helper = BarkdHelper {
			name: name.as_ref().to_string(),
			datadir,
			ark_server_url,
			chain_source,
			_bitcoind: bitcoind,
			board_wait: parking_lot::Mutex::new(BoardWait::default()),
			port: parking_lot::Mutex::new(0),
			auth_token: AuthToken::new(secret),
			env: parking_lot::Mutex::new(HashMap::new()),
			args: parking_lot::Mutex::new(Vec::new()),
		};
		Daemon::wrap(helper)
	}

	/// Set an extra environment variable on the spawned barkd process.
	/// Must be called before [`Daemon::start`].
	pub fn set_env(&self, key: impl Into<String>, value: impl Into<String>) {
		self.inner.env.lock().insert(key.into(), value.into());
	}

	pub fn set_board_wait(&self, wait: BoardWait) {
		*self.inner.board_wait.lock() = wait;
	}

	async fn await_board_tx(&self, txid: bitcoin::Txid) {
		let wait = self.inner.board_wait.lock().clone();
		wait.await_tx(txid).await;
	}

	pub fn datadir(&self) -> PathBuf {
		self.inner.datadir.clone()
	}

	/// Add an extra command-line argument to the spawned barkd process.
	/// Must be called before [`Daemon::start`].
	pub fn add_arg(&self, arg: impl Into<String>) {
		self.inner.args.lock().push(arg.into());
	}

	pub fn base_url(&self) -> String {
		format!("http://127.0.0.1:{}", self.inner.port())
	}

	pub fn client_config(&self) -> Configuration {
		let mut headers = reqwest::header::HeaderMap::new();
		headers.insert(
			reqwest::header::AUTHORIZATION,
			reqwest::header::HeaderValue::from_str(&format!("Bearer {}", self.inner.auth_token.encode()))
				.expect("invalid auth token header value"),
		);

		let client = reqwest::Client::builder()
			.default_headers(headers)
			.build()
			.expect("failed to build reqwest client");

		Configuration {
			base_path: self.base_url(),
			client,
			..Configuration::default()
		}
	}

	/// Create the barkd wallet via REST. Call this once after the daemon has started.
	///
	/// Expects a config.toml to already exist in the datadir (written by
	/// [`BarkdBuilder::create`](crate::context::builders::BarkdBuilder::create)).
	/// The request omits `ark_server` and `chain_source` so that
	/// `create_wallet` loads them from the file, mirroring the
	/// `bark create` CLI pattern.
	pub async fn create_wallet(&self) -> anyhow::Result<()> {
		self.create_wallet_with(None, None).await
	}

	/// Create the barkd wallet from an explicit BIP-39 `mnemonic` (seed
	/// recovery). `birthday_height` optionally bounds how far back the wallet
	/// scans the chain.
	pub async fn create_wallet_with(
		&self,
		mnemonic: Option<String>,
		birthday_height: Option<u32>,
	) -> anyhow::Result<()> {
		let req = CreateWalletRequest {
			ark_server: None,
			chain_source: None,
			mnemonic,
			network: BarkNetwork::Regtest,
			birthday_height,
			gap_limit: None,
			force: false,
		};

		let config = self.client_config();
		wallet_api::create_wallet(&config, req).await?;
		Ok(())
	}

	/// Build the request [`Barkd::create_wallet_from_args`] takes.
	///
	/// Fills in the Ark server and chain source the harness holds privately.
	/// Modify a field to exercise a create-time config option.
	pub fn create_wallet_request(&self) -> CreateWalletRequest {
		let chain_source = match &self.inner.chain_source {
			BarkdChainSource::Esplora(url) => ChainSourceConfig::Esplora { url: url.clone() },
			BarkdChainSource::Bitcoind { url, cookie } => ChainSourceConfig::Bitcoind {
				bitcoind: url.clone(),
				bitcoind_auth: BitcoindAuth::Cookie {
					cookie: cookie.to_str().expect("non-UTF-8 cookie path").to_string(),
				},
			},
		};

		CreateWalletRequest {
			ark_server: Some(self.inner.ark_server_url.clone()),
			chain_source: Some(chain_source),
			mnemonic: None,
			network: BarkNetwork::Regtest,
			birthday_height: None,
			gap_limit: None,
			force: false,
		}
	}

	/// Create the barkd wallet from an explicit request instead of the datadir
	/// config.toml.
	///
	/// Needed after a wallet delete, which wipes the config file. Build `req`
	/// with [`Barkd::create_wallet_request`].
	pub async fn create_wallet_from_args(&self, req: CreateWalletRequest) -> anyhow::Result<()> {
		let config = self.client_config();
		wallet_api::create_wallet(&config, req).await?;
		Ok(())
	}

	/// Return the BIP-39 mnemonic phrase backing the wallet.
	pub async fn mnemonic(&self) -> String {
		let config = self.client_config();
		wallet_api::mnemonic(&config).await
			.expect("failed to get barkd mnemonic")
			.mnemonic
	}

	/// Get a new on-chain receiving address from barkd.
	pub async fn onchain_address(&self) -> bitcoin::Address {
		let config = self.client_config();
		let addr: Address = onchain_api::onchain_address(&config).await
			.expect("failed to get barkd onchain address");
		addr.address.require_network(Network::Regtest).unwrap()
	}

	/// Generate a new Ark receiving address.
	pub async fn ark_address(&self) -> String {
		let config = self.client_config();
		let resp = wallet_api::address(&config).await
			.expect("failed to get barkd ark address");
		resp.address
	}

	/// Build a BIP 321 unified payment URI bundling an Ark address, an
	/// optional BOLT11 invoice (when `amount` is set), and an optional
	/// on-chain address (when `onchain` is true). Set `uppercase` to request
	/// an upper-cased URI for compact QR encoding.
	pub async fn bip321_uri(
		&self,
		amount: Option<Amount>,
		onchain: bool,
		label: Option<String>,
		message: Option<String>,
		uppercase: bool,
	) -> Bip321UriResponse {
		let config = self.client_config();
		let req = Bip321UriRequest {
			amount_sat: amount.map(|a| a.to_sat()),
			onchain: Some(onchain),
			label,
			message,
		};
		wallet_api::bip321_uri(&config, req, Some(uppercase)).await
			.expect("failed to build barkd bip321 uri")
	}

	/// Pay a BOLT-11 `invoice` (lightning send), using the amount from the
	/// invoice. `retry_for_secs` is how long the server keeps trying to pay,
	/// `None` for its default. The REST send does not wait for the payment to
	/// resolve, so callers should drive resolution with [`Barkd::sync`].
	pub async fn pay_lightning(&self, invoice: &str, retry_for_secs: Option<u64>) -> SendResponse {
		let config = self.client_config();
		wallet_api::send(&config, SendRequest {
			destination: invoice.to_string(),
			amount_sat: None,
			comment: None,
			retry_for_secs,
			method: None,
		}).await.expect("barkd lightning send failed")
	}

	/// Offboard `amount` to a Bitcoin `destination` address (send-onchain),
	/// leaving the remainder as an off-chain change VTXO. Blocks until the
	/// offboard completes.
	pub async fn send_onchain(&self, destination: &str, amount: Amount) {
		let config = self.client_config();
		wallet_api::send_onchain(&config, SendOnchainRequest {
			destination: destination.to_string(),
			amount_sat: amount.to_sat(),
		}).await.expect("barkd send_onchain failed");
	}

	/// Offboard all VTXOs to a Bitcoin `destination` address, leaving the
	/// wallet empty. Blocks until the offboard completes.
	pub async fn offboard_all(&self, destination: &str) {
		let config = self.client_config();
		wallet_api::offboard_all(&config, OffboardAllRequest {
			address: Some(destination.to_string()),
		}).await.expect("barkd offboard_all failed");
	}

	/// Request a short-lived websocket authentication ticket.
	pub async fn create_ws_ticket(&self) -> String {
		// The ticket endpoint is exercised directly via reqwest rather than the
		// generated bark-rest-client because its ticket + websocket flow can't
		// be represented in OpenAPI and we need a raw websocket handshake
		// afterwards anyway.
		let url = format!("{}/api/v1/notifications/ws/ticket", self.base_url());
		let resp = reqwest::Client::new()
			.get(&url)
			.bearer_auth(self.inner.auth_token.encode())
			.send()
			.await
			.expect("barkd ws ticket request failed")
			.error_for_status()
			.expect("barkd ws ticket non-success status");
		resp.json::<String>().await.expect("barkd ws ticket decode failed")
	}

	fn notification_websocket_url(&self, ticket: &str) -> String {
		format!("ws://127.0.0.1:{}/api/v1/notifications/ws?ticket={}", self.inner.port(), ticket)
	}

	/// Attempt the `/notifications/ws` handshake with `ticket` and return the
	/// HTTP status that rejected it, or `None` if the upgrade succeeded.
	pub async fn notification_websocket_rejection(&self, ticket: &str) -> Option<u16> {
		match tokio_tungstenite::connect_async(self.notification_websocket_url(ticket)).await {
			Ok(_) => None,
			Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Some(resp.status().as_u16()),
			Err(e) => panic!("barkd websocket handshake failed: {}", e),
		}
	}

	/// Open a websocket connection to `/notifications/ws` and return a stream
	/// of [`WalletNotification`]s pushed by the daemon.
	///
	/// Subscribe *before* triggering the event you want to observe — the
	/// underlying broadcast channel does not buffer messages for late
	/// subscribers.
	pub async fn notification_websocket(&self)
		-> impl Stream<Item = WalletNotification> + Unpin + Send
	{
		let ticket = self.create_ws_ticket().await;
		let (ws, _resp) = tokio_tungstenite::connect_async(self.notification_websocket_url(&ticket))
			.await.expect("failed to open barkd websocket");
		let (_sink, stream) = ws.split();
		Box::pin(stream.filter_map(|msg| async move {
			match msg.ok()? {
				Message::Text(txt) => Some(
					serde_json::from_str::<WalletNotification>(&txt)
						.expect("invalid WalletNotification json"),
				),
				_ => None,
			}
		}))
	}

	/// Long-poll the `/notifications/wait` endpoint once and return whatever
	/// the server produces — either notifications newer than `since`, or an
	/// empty batch if the server-side timeout elapses first.
	///
	/// Unlike [`notification_websocket`](Self::notification_websocket), the
	/// long-poll endpoint reads from a server-side buffer, so notifications
	/// emitted before the request arrived can still be retrieved by passing a
	/// `since` from before the event. Without `since`, the server waits for
	/// notifications after the request arrives.
	pub async fn wait_notification(&self, since: Option<jiff::Timestamp>) -> WaitNotificationResponse {
		let config = self.client_config();
		notifications_api::wait_notification(&config, since.map(|t| t.to_string())).await
			.expect("barkd wait_notification failed")
	}

	/// Ping the barkd REST server.
	pub async fn ping(&self) {
		let config = self.client_config();
		default_api::ping(&config).await
			.expect("barkd ping failed");
	}

	/// Query the chain source for the current best block height.
	pub async fn tip(&self) -> TipResponse {
		let config = self.client_config();
		bitcoin_api::tip(&config).await
			.expect("failed to get barkd tip")
	}

	/// Return whether the wallet is connected to the Ark server.
	pub async fn connected(&self) -> ConnectedResponse {
		let config = self.client_config();
		wallet_api::connected(&config).await
			.expect("failed to check barkd connection")
	}

	/// Return Ark server configuration parameters.
	pub async fn ark_info(&self) -> ArkInfo {
		let config = self.client_config();
		wallet_api::ark_info(&config).await
			.expect("failed to get barkd ark info")
	}

	/// Return the next scheduled Ark round start time.
	pub async fn next_round(&self) -> NextRoundStart {
		let config = self.client_config();
		wallet_api::next_round(&config).await
			.expect("failed to get barkd next round")
	}

	/// List UTXOs in the on-chain wallet without syncing first.
	pub async fn onchain_utxos(&self) -> Vec<UtxoInfo> {
		let config = self.client_config();
		onchain_api::onchain_utxos(&config).await
			.expect("failed to list barkd onchain utxos")
	}

	/// List transactions in the on-chain wallet without syncing first.
	pub async fn onchain_transactions(&self) -> Vec<WalletTxInfo> {
		let config = self.client_config();
		onchain_api::onchain_transactions(&config).await
			.expect("failed to list barkd onchain transactions")
	}

	/// Return the on-chain balance without syncing first.
	pub async fn onchain_balance(&self) -> Amount {
		let config = self.client_config();
		let balance: OnchainBalance = onchain_api::onchain_balance(&config).await
			.expect("failed to get barkd onchain balance");
		balance.total
	}

	/// Return the bark (off-chain) balance without syncing first.
	pub async fn bark_balance(&self) -> Balance {
		let config = self.client_config();
		wallet_api::balance(&config).await
			.expect("failed to get barkd bark balance")
	}

	/// List VTXOs in the wallet.
	pub async fn vtxos(&self, all: Option<bool>) -> Vec<WalletVtxoInfo> {
		let config = self.client_config();
		wallet_api::vtxos(&config, all).await
			.expect("failed to list barkd vtxos")
	}

	/// Get a single VTXO by id.
	pub async fn get_vtxo(&self, id: &str) -> WalletVtxoInfo {
		let config = self.client_config();
		wallet_api::get_vtxo(&config, id).await
			.expect("failed to get barkd vtxo")
	}

	/// Get the hex-encoded serialization of a VTXO.
	pub async fn get_vtxo_encoded(&self, id: &str) -> EncodedVtxoResponse {
		let config = self.client_config();
		wallet_api::get_vtxo_encoded(&config, id).await
			.expect("failed to get encoded barkd vtxo")
	}

	/// Build the request [`Barkd::import_vtxo`] takes.
	///
	/// Modify a field to exercise one of the import options.
	pub fn import_vtxo_request(&self, vtxo_hexes: Vec<String>) -> ImportVtxoRequest {
		ImportVtxoRequest {
			vtxos: vtxo_hexes,
			gap_limit: None,
			skip_status_check: false,
			allow_partial: false,
		}
	}

	/// Import VTXOs, panicking if barkd refuses.
	pub async fn import_vtxo(&self, req: ImportVtxoRequest) -> Vec<WalletVtxoInfo> {
		self.try_import_vtxo(req).await.expect("failed to import barkd vtxos")
	}

	/// Import VTXOs, surfacing the REST error if it fails.
	pub async fn try_import_vtxo(
		&self,
		req: ImportVtxoRequest,
	) -> anyhow::Result<Vec<WalletVtxoInfo>> {
		let config = self.client_config();
		wallet_api::import_vtxo(&config, req).await
			.map_err(|e| anyhow::anyhow!("barkd import_vtxo failed: {}", rest_error(e)))
	}

	/// Board all on-chain funds into Ark.
	pub async fn board_all(&self) -> PendingBoardInfo {
		info!("{}: Boarding all on-chain funds via REST", self.name);
		let config = self.client_config();
		let board = boards_api::board_all(&config).await
			.expect("barkd board_all failed");
		self.await_board_tx(board.funding_tx.txid).await;
		board
	}

	/// Board the specified amount into Ark.
	pub async fn board_amount(&self, amount: Amount) -> PendingBoardInfo {
		self.try_board_amount(amount).await.expect("barkd board_amount failed")
	}

	/// Board the specified amount, surfacing the REST error if it fails.
	pub async fn try_board_amount(&self, amount: Amount) -> anyhow::Result<PendingBoardInfo> {
		info!("{}: Boarding {} via REST", self.name, amount);
		let config = self.client_config();
		let board = boards_api::board_amount(&config, BoardRequest { amount_sat: amount.to_sat() }).await
			.map_err(|e| anyhow::anyhow!("barkd board_amount failed: {}", rest_error(e)))?;
		self.await_board_tx(board.funding_tx.txid).await;
		Ok(board)
	}

	/// Return all pending boards (funding transactions not yet confirmed).
	pub async fn get_pending_boards(&self) -> Vec<PendingBoardInfo> {
		let config = self.client_config();
		boards_api::get_pending_boards(&config).await
			.expect("failed to get barkd pending boards")
	}

	/// Wait until every pending board has been registered with the Ark server
	/// and turned into a spendable VTXO.
	///
	/// A confirmed board only becomes spendable once the wallet re-syncs *after*
	/// the server itself has observed the funding tx as sufficiently confirmed.
	/// A single sync right after generating the confirmations races that
	/// server-side chain catch-up, so we drive a sync and poll the pending set
	/// until it clears.
	pub async fn wait_for_boards_synced(&self) {
		let timeout = Duration::from_secs(15);
		let start = std::time::Instant::now();
		loop {
			self.sync().await;
			if self.get_pending_boards().await.is_empty() {
				return;
			}
			if start.elapsed() > timeout {
				panic!("board auto-sync did not clear pending boards within {:?}", timeout);
			}
			tokio::time::sleep(poll_interval()).await;
		}
	}

	/// Estimate the board fee for the given amount.
	pub async fn board_fee(&self, amount: Amount) -> FeeEstimateResponse {
		let config = self.client_config();
		fees_api::board_fee(&config, amount.to_sat() as i64).await
			.expect("failed to get barkd board fee estimate")
	}

	/// Get on-chain fee rates.
	pub async fn onchain_fee_rates(&self) -> OnchainFeeRatesResponse {
		let config = self.client_config();
		fees_api::onchain_fee_rates(&config).await
			.expect("failed to get barkd onchain fee rates")
	}

	/// Refresh all VTXOs in the next round.
	pub async fn refresh_all(&self) -> PendingRoundInfo {
		let config = self.client_config();
		wallet_api::refresh_all(&config).await
			.expect("barkd refresh_all failed")
	}

	/// Refresh specific VTXOs by ID.
	pub async fn refresh_vtxos(&self, vtxo_ids: Vec<String>) -> PendingRoundInfo {
		let config = self.client_config();
		wallet_api::refresh_vtxos(&config, RefreshRequest {
			vtxos: vtxo_ids,
		}).await.expect("barkd refresh_vtxos failed")
	}

	/// Refresh specific VTXOs by ID in delegated mode, optionally scheduled
	/// at a block height.
	pub async fn refresh_delegated(
		&self,
		vtxo_ids: Vec<String>,
		height: Option<u32>,
	) -> PendingRoundInfo {
		let config = self.client_config();
		wallet_api::refresh_delegated(&config, DelegatedRefreshRequest {
			vtxos: vtxo_ids,
			height,
		}).await.expect("barkd refresh_delegated failed")
	}

	/// List pending rounds.
	pub async fn pending_rounds(&self) -> Vec<PendingRoundInfo> {
		let config = self.client_config();
		wallet_api::pending_rounds(&config).await
			.expect("failed to get barkd pending rounds")
	}

	/// Fetch the wallet movement history.
	///
	/// When both `payment_method_type` and `value` are provided, the result is
	/// restricted to movements involving that payment method.
	pub async fn history(
		&self,
		payment_method_type: Option<&str>,
		value: Option<&str>,
	) -> Vec<bark_json::movements::Movement> {
		let config = self.client_config();
		history_api::list(&config, payment_method_type, value).await
			.expect("failed to get barkd history")
	}

	/// Start emergency exit for all VTXOs.
	pub async fn exit_start_all(&self) -> ExitStartResponse {
		let config = self.client_config();
		exits_api::exit_start_all(&config).await
			.expect("barkd exit_start_all failed")
	}

	/// Start emergency exit for specific VTXOs.
	pub async fn exit_start_vtxos(&self, vtxo_ids: Vec<String>) -> ExitStartResponse {
		let config = self.client_config();
		exits_api::exit_start_vtxos(&config, ExitStartRequest {
			vtxos: vtxo_ids,
		}).await.expect("barkd exit_start_vtxos failed")
	}

	/// Progress all in-flight exits by one step.
	pub async fn exit_progress(&self) -> ExitProgressResponse {
		let config = self.client_config();
		exits_api::exit_progress(&config, ExitProgressRequest {
			wait: None,
			fee_rate: None,
		}).await.expect("barkd exit_progress failed")
	}

	/// Return the status of every exit, live and finished.
	pub async fn get_all_exit_status(&self, history: Option<bool>, transactions: Option<bool>) -> Vec<ExitTransactionStatus> {
		let config = self.client_config();
		exits_api::get_all_exit_status(&config, history, transactions).await
			.expect("barkd get_all_exit_status failed")
	}

	/// Return the status of all live emergency exits.
	pub async fn get_live_exit_status(&self, history: Option<bool>, transactions: Option<bool>) -> Vec<ExitTransactionStatus> {
		let config = self.client_config();
		exits_api::get_live_exit_status(&config, history, transactions).await
			.expect("failed to get barkd exit status")
	}

	/// List exits that reached a terminal state (claimed, vtxo-already-spent, or canceled).
	pub async fn get_finished_exits(&self, history: Option<bool>, transactions: Option<bool>) -> Vec<ExitTransactionStatus> {
		let config = self.client_config();
		exits_api::get_finished_exits(&config, history, transactions).await
			.expect("barkd get_finished_exits failed")
	}

	/// Return the exit status of a single VTXO, live or finished.
	pub async fn get_vtxo_exit_status(&self, vtxo: &str, history: Option<bool>, transactions: Option<bool>) -> ExitTransactionStatus {
		let config = self.client_config();
		exits_api::get_exit_status_by_vtxo_id(&config, vtxo, history, transactions).await
			.expect("barkd get_vtxo_exit_status failed")
	}

	/// Perform an authenticated GET without following redirects.
	pub async fn get_no_redirect(&self, path: &str) -> reqwest::Response {
		reqwest::Client::builder()
			.redirect(reqwest::redirect::Policy::none())
			.build().unwrap()
			.get(format!("{}{}", self.base_url(), path))
			.bearer_auth(self.inner.auth_token.encode())
			.send().await
			.expect("barkd request failed")
	}

	/// Claim all claimable exit outputs to an on-chain address.
	pub async fn exit_claim_all(&self, destination: &str) -> bark_json::web::ExitClaimResponse {
		let config = self.client_config();
		exits_api::exit_claim_all(&config, ExitClaimAllRequest {
			destination: destination.to_string(),
			fee_rate: None,
		}).await.expect("barkd exit_claim_all failed")
	}

	/// Claim specific exit outputs to an on-chain address.
	pub async fn exit_claim_vtxos(&self, destination: &str, vtxo_ids: Vec<String>) -> bark_json::web::ExitClaimResponse {
		let config = self.client_config();
		exits_api::exit_claim_vtxos(&config, ExitClaimVtxosRequest {
			destination: destination.to_string(),
			vtxos: vtxo_ids,
			fee_rate: None,
		}).await.expect("barkd exit_claim_vtxos failed")
	}

	/// Presign the emergency exit packages for the given VTXOs, or every
	/// spendable VTXO when `None`.
	pub async fn presign_exits(
		&self,
		vtxo_ids: Option<Vec<String>>,
		fee_rate_sat_per_vb: Option<f64>,
	) -> PresignedExits {
		let config = self.client_config();
		exits_api::exit_presign(&config, ExitPresignRequest {
			vtxos: vtxo_ids,
			fee_rate_sat_per_vb,
		}).await.expect("barkd exit_presign failed")
	}

	/// List the remaining exit transactions for the given VTXOs, or every spendable VTXO when
	/// `None`.
	pub async fn remaining_exit_transactions(
		&self,
		vtxo_ids: Option<Vec<String>>,
	) -> RemainingExitTransactions {
		let config = self.client_config();
		let ids = vtxo_ids.map(|v| v.join(","));
		exits_api::remaining_exit_transactions(&config, ids.as_deref()).await
			.expect("barkd remaining_exit_transactions failed")
	}

	/// Force a full off-chain sync via `POST /sync`. Updates fee rates,
	/// pulls the mailbox, and progresses rounds / lightning / boards /
	/// offboards. Does not sync the on-chain BDK wallet — use
	/// [`Barkd::onchain_sync`] for that.
	pub async fn sync(&self) {
		let config = self.client_config();
		wallet_api::sync(&config).await.expect("barkd /sync failed");
	}

	/// Sync the on-chain BDK wallet via `POST /onchain/sync` so barkd
	/// picks up new UTXOs and confirmations.
	pub async fn onchain_sync(&self) {
		let config = self.client_config();
		onchain_api::onchain_sync(&config).await.expect("barkd /onchain/sync failed");
	}

	/// Trigger a mailbox-only sync via `POST /sync/mailbox` and return the
	/// new mailbox tip.
	pub async fn sync_mailbox(&self) -> MailboxSyncResponse {
		let config = self.client_config();
		wallet_api::sync_mailbox(&config).await
			.expect("barkd /sync/mailbox failed")
	}

	/// Create a BOLT11 invoice for the given amount.
	pub async fn lightning_invoice(&self, amount: Amount) -> InvoiceInfo {
		info!("{}: Create lightning invoice for {}", self.name, amount);
		let config = self.client_config();
		let req = LightningInvoiceRequest { amount_sat: amount.to_sat(), description: None, expiry_secs: None, token: None };
		lightning_api::generate_invoice(&config, req).await
			.expect("failed to generate lightning invoice via barkd")
	}

	/// Return all pending (not-yet-finished) lightning receives.
	pub async fn pending_lightning_receives(&self) -> Vec<LightningReceiveInfo> {
		let config = self.client_config();
		lightning_api::list_receive_statuses(&config).await
			.expect("failed to list pending lightning receives via barkd")
	}

	/// Generate a claim public key for the claimer side of an HTLC.
	pub async fn htlc_claim_pubkey(&self) -> PublicKey {
		let config = self.client_config();
		htlcs_api::claim_pubkey(&config).await
			.expect("failed to get htlc claim pubkey via barkd")
			.claim_pubkey
	}

	/// Create an HTLC as its payer.
	pub async fn create_htlc(
		&self,
		amount: Amount,
		claim_pubkey: PublicKey,
		payment_hash: PaymentHash,
		htlc_expiry: u32,
	) -> Vec<HtlcVtxoInfo> {
		info!("{}: Create HTLC of {} with payment hash {}", self.name, amount, payment_hash);
		let config = self.client_config();
		let req = HtlcCreateRequest {
			amount_sat: amount.to_sat(),
			claim_pubkey: claim_pubkey.to_string(),
			payment_hash: payment_hash.to_string(),
			htlc_expiry,
		};
		htlcs_api::create(&config, req).await.expect("failed to create htlc via barkd")
	}

	/// Claim an HTLC as its claimer, surfacing the REST error if it fails.
	pub async fn try_claim_htlc(
		&self,
		encoded_htlc_vtxos: Vec<String>,
		preimage: &str,
	) -> anyhow::Result<Vec<VtxoInfo>> {
		let config = self.client_config();
		let req = HtlcClaimRequest { vtxos: encoded_htlc_vtxos, preimage: preimage.to_string() };
		htlcs_api::claim(&config, req).await
			.map_err(|e| anyhow::anyhow!("barkd htlc claim failed: {}", rest_error(e)))
	}

	/// The preimage of the payment hash, if the wallet knows it.
	pub async fn htlc_preimage(&self, payment_hash: PaymentHash) -> Option<Preimage> {
		let config = self.client_config();
		htlcs_api::get_preimage(&config, &payment_hash.to_string()).await
			.expect("failed to get htlc preimage via barkd")
			.preimage
	}

	/// The HTLC VTXOs in the wallet that are not spent yet.
	pub async fn htlc_vtxos(&self) -> Vec<HtlcVtxoInfo> {
		let config = self.client_config();
		htlcs_api::list_vtxos(&config).await.expect("failed to list htlc vtxos via barkd")
	}

	/// Send off-chain (arkoor) to an Ark address.
	pub async fn send(&self, destination: impl Into<String>, amount: Amount) {
		let config = self.client_config();
		let req = SendRequest {
			destination: destination.into(),
			amount_sat: Some(amount.to_sat()),
			comment: None,
			retry_for_secs: None,
			method: None,
		};
		wallet_api::send(&config, req).await.expect("barkd send failed");
	}

	/// Cancel the unilateral exit for the given VTXO.
	pub async fn cancel_exit(&self, vtxo_id: &str) -> bark_json::web::ExitCancelResponse {
		self.try_cancel_exit(vtxo_id).await.expect("barkd exit_cancel failed")
	}

	/// Cancel the unilateral exit for the given VTXO, surfacing the REST error if it fails.
	pub async fn try_cancel_exit(
		&self,
		vtxo_id: &str,
	) -> anyhow::Result<bark_json::web::ExitCancelResponse> {
		let config = self.client_config();
		exits_api::exit_cancel(&config, vtxo_id).await
			.map_err(|e| anyhow::anyhow!("barkd exit_cancel failed: {}", e))
	}
}

#[async_trait]
impl DaemonHelper for BarkdHelper {
	fn name(&self) -> &str {
		&self.name
	}

	fn datadir(&self) -> PathBuf {
		self.datadir.clone()
	}

	async fn get_command(&self) -> anyhow::Result<Command> {
		let mut cmd = Barkd::base_cmd();

		if let Ok(nb) = env::var(BARK_TOKIO_WORKER_THREADS) {
			cmd.env("TOKIO_WORKER_THREADS", nb);
		}

		for (k, v) in self.env.lock().iter() {
			cmd.env(k, v);
		}

		cmd.args([
			"--datadir", self.datadir.to_str().expect("non-UTF-8 datadir"),
			"--port", &self.port().to_string(),
			"--verbose",
		]);
		cmd.args(self.args.lock().iter());
		Ok(cmd)
	}

	async fn make_reservations(&self) -> anyhow::Result<()> {
		*self.port.lock() = pick_port();
		Ok(())
	}

	async fn prepare(&self) -> anyhow::Result<()> {
		std::fs::create_dir_all(&self.datadir)?;
		std::fs::write(
			self.datadir.join(AUTH_TOKEN_FILE),
			self.auth_token.encode(),
		)?;
		Ok(())
	}

	async fn wait_for_init(&self) -> anyhow::Result<()> {
		// `wait_for_init` is on `BarkdHelper`, not the `Barkd` type alias, so
		// `client_config()` is not available here. Construct the config inline.
		let config = Configuration {
			base_path: format!("http://127.0.0.1:{}", self.port()),
			..Configuration::default()
		};
		loop {
			if default_api::ping(&config).await.is_ok() {
				return Ok(());
			}
			tokio::time::sleep(poll_interval()).await;
		}
	}
}
