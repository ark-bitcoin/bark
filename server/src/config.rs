use std::{cmp, fs, io};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use bitcoin::Amount;
use bitcoin::secp256k1::PublicKey;
use config::{Environment, File, Value};
use serde::{Deserialize, Serialize};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};

use ark::fees::FeeSchedule;
use ark::tree::Tree;
use bitcoin_ext::BlockDelta;
use cln_rpc::node_client::NodeClient;
use cln_rpc::plugins::hold::hold_client::HoldClient;

use crate::{fee_estimator, utils, vtxopool};
use crate::secret::Secret;


/// Maximum accepted value for [Config::nb_round_nonces]
///
/// This results in rounds with 16,777,216 leaves.
pub const MAX_NB_ROUND_NONCES: usize = 12;


#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Bitcoind {
	/// the URL of the bitcoind RPC (mandatory)
	pub url: String,
	/// the path of the cookie file for the bitcoind RPC
	/// It is mandatory to configure exactly one authentication method
	/// This could either be [bitcoind.cookie] or [bitcoind.rpc_user] and [bitcoind.rpc_pass]
	pub cookie: Option<PathBuf>,
	/// the user for the bitcoind RPC
	/// It is mandatory to configure exactly one authentication method
	/// If a [bitcoind.rpc_pass] is provided [bitcoind.rpc_user] must be provided
	pub rpc_user: Option<String>,
	/// the password for the bitcoind RPC
	/// It is mandatory to configure exactly one authentication method
	/// If a [bitcoind.rpc_user] is provided [bitcoind.rpc_pass] must be provided
	pub rpc_pass: Option<Secret<String>>,
}

impl Bitcoind {
	/// Validate the bitcoind config, mostly checking auth
	pub fn validate(&self) -> anyhow::Result<()> {
		let with_user_pass = match (&self.rpc_user, &self.rpc_pass) {
			(Some(_), None) => bail!("Missing configuration bitcoind.rpc_pass. \
				This is required if bitcoind.rpc_user is provided"),
			(None, Some(_)) => bail!("Missing configuration bitcoind.rpc_user. \
				This is required if bitcoind.rpc_pass is provided"),
			(None, None) => false,
			(Some(_),Some(_)) => true,
		};

		if !with_user_pass && self.cookie.is_none() {
			bail!("Configuring authentication to bitcoind is mandatory. \
				Specify either bitcoind.cookie or (bitcoind.rpc_user and bitcoind.rpc_pass).")
		} else if with_user_pass && self.cookie.is_some() {
			bail!("Invalid configuration for authentication to bitcoind. Use either \
				bitcoind.cookie or (bitcoind.rpc_user and bitcoind.rpc_pass) but not both.")
		}

		Ok(())
	}

	pub fn auth(&self) -> bitcoin_ext::rpc::Auth {
		match (&self.rpc_user, &self.rpc_pass) {
			(Some(user), Some(pass)) => bitcoin_ext::rpc::Auth::UserPass(
				user.into(), pass.leak_ref().into(),
			),
			(Some(_), None) => panic!("Missing configuration for bitcoind.rpc_pass."),
			(None, Some(_)) => panic!("Missing configuration for bitcoind.rpc_user."),
			(None, None) => {
				let bitcoind_cookie_file = self.cookie.as_ref()
					.expect("The bitcoind.cookie must be set if username and password aren't provided");

				bitcoin_ext::rpc::Auth::CookieFile(bitcoind_cookie_file.into())
			}
		}
	}
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Rpc {
	/// The socket to bind to for the public Ark gRPC.
	///
	/// captaind does not rate-limit this API; the reverse proxy in front of
	/// it must. See `contrib/docs/captaind-deployment.md`.
	pub public_address: SocketAddr,

	/// The value set for the `http2_max_pending_accept_reset_streams` variable
	/// for public RPC endpoints (ark and intman).
	///
	/// Defaults to 1000.
	pub max_pending_accept_reset_streams: Option<usize>,

	/// The socket to bind to for the private admin gRPC.
	///
	/// Unauthenticated by design, see [crate::rpcserver::admin]. Keep it on loopback.
	pub admin_address: Option<SocketAddr>,
	/// The socket to bind to for the integrations gRPC.
	pub integration_address: Option<SocketAddr>,
	/// The socket to bind to for the gRPC that watchmand calls.
	///
	/// Unauthenticated. Bind it to a local address and never expose it to the
	/// public internet.
	#[serde(default)]
	pub internal_address: Option<SocketAddr>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct HodlInvoiceClnPlugin {
	#[serde(with = "utils::serde::string")]
	pub uri: tonic::transport::Uri,
	pub server_cert_path: PathBuf,
	pub client_cert_path: PathBuf,
	pub client_key_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Lightningd {
	#[serde(with = "utils::serde::string")]
	pub uri: tonic::transport::Uri,
	pub server_cert_path: PathBuf,
	pub client_cert_path: PathBuf,
	pub client_key_path: PathBuf,
	pub hold_invoice: Option<HodlInvoiceClnPlugin>,
}

impl Lightningd {
	/// Create a gRPC client to the cln node's main gRPC endpoint.
	pub async fn build_grpc_client(&self) -> anyhow::Result<NodeClient<Channel>> {
		// Client doesn't support grpc over http
		// We need to use https using m-TLS authentication
		let ca_pem = fs::read_to_string(&self.server_cert_path)
			.context("failed to read server cert file")?;
		let id_pem = fs::read_to_string(&self.client_cert_path)
			.context("failed to read client cert file")?;
		let id_key = fs::read_to_string(&self.client_key_path)
			.context("failed to read client key file")?;

		let channel = Channel::builder(self.uri.clone())
			.tls_config(ClientTlsConfig::new()
				.ca_certificate(Certificate::from_pem(ca_pem))
				.identity(Identity::from_pem(&id_pem, &id_key))
			)?
			.connect()
			.await?;

		Ok(NodeClient::new(channel))
	}

	pub async fn build_hold_client(&self) ->  anyhow::Result<Option<HoldClient<tonic::transport::Channel>>> {
		// Client doesn't support grpc over http
		// We need to use https using m-TLS authentication
		if let Some(hold_config) = &self.hold_invoice {
			// Client doesn't support grpc over http
			// We need to use https using m-TLS authentication
			let ca_pem = fs::read_to_string(&hold_config.server_cert_path)?;
			let id_pem = fs::read_to_string(&hold_config.client_cert_path)?;
			let id_key = fs::read_to_string(&hold_config.client_key_path)?;

			let channel = Channel::builder(hold_config.uri.clone().into())
				.tls_config(ClientTlsConfig::new()
					.ca_certificate(Certificate::from_pem(ca_pem))
					.identity(Identity::from_pem(&id_pem, &id_key))
					)?
				.connect()
				.await?;

			Ok(Some(HoldClient::new(channel)))
		} else {
			Ok(None)
		}
	}
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Postgres {
	pub host: String,
	pub port: u16,
	pub name: String,
	pub user: Option<String>,
	pub password: Option<Secret<String>>,
	pub max_connections: u32,
	/// Timeout in seconds for acquiring a connection from the pool.
	/// If a connection cannot be obtained within this time, the request fails.
	#[serde(default = "defaults::connection_timeout_secs")]
	pub connection_timeout_secs: u64,
	/// Idle connections are removed from the pool after this many seconds.
	/// This prevents zombie connections from accumulating.
	#[serde(default = "defaults::idle_timeout_secs")]
	pub idle_timeout_secs: u64,
}

/// Cosigners that sign rounds next to the server, each running cosignerd.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Cosigners {
	/// The registry that maps a cosigner's public key to its domain.
	///
	/// Once the server has found a cosigner there, the cosigner stays in use
	/// without the registry until the server restarts.
	pub registry_url: String,
	/// The cosigners this server works with, by identity public key.
	///
	/// A cosigner is used only if one session with it can sign a full
	/// round, a tree of `4 ^ nb_round_nonces` outputs: its `max_nonces`
	/// must allow a nonce for every transaction above the tree's leaves,
	/// and its `max_cosign_body_bytes` the request to sign them.
	#[serde(default)]
	pub pubkeys: Vec<PublicKey>,
	/// The longest one request to the registry or a cosigner may take.
	#[serde(default = "defaults::cosigner_request_timeout", with = "utils::serde::duration")]
	pub request_timeout: Duration,
	/// The longest a round attempt waits for a cosigner to open a session,
	/// which includes finding and verifying a cosigner not used recently.
	///
	/// The participants of the attempt wait this long as well.
	#[serde(default = "defaults::cosigner_session_open_timeout", with = "utils::serde::duration")]
	pub session_open_timeout: Duration,
	/// How long rounds leave a cosigner out after it failed to open a
	/// session or to sign. Doubles with every failure in a row, up to
	/// [Cosigners::max_retry_delay].
	///
	/// A failing cosigner costs every round it is part of an attempt.
	#[serde(default = "defaults::cosigner_min_retry_delay", with = "utils::serde::duration")]
	pub min_retry_delay: Duration,
	/// The longest a failing cosigner is left out.
	#[serde(default = "defaults::cosigner_max_retry_delay", with = "utils::serde::duration")]
	pub max_retry_delay: Duration,
	/// Reach cosigners over plain HTTP.
	///
	/// Only intended for testing.
	#[serde(default)]
	pub allow_insecure: bool,
}

mod defaults {
	pub fn board_tick_interval() -> std::time::Duration { std::time::Duration::from_secs(10) }

	/// 10 minutes.
	pub fn board_cosign_session_timeout() -> std::time::Duration {
		std::time::Duration::from_secs(10 * 60)
	}

	pub fn max_board_cosign_sessions() -> usize { 10_000 }

	/// 10 seconds — short enough to fail fast on zombie connections,
	/// long enough for normal pool contention.
	pub fn connection_timeout_secs() -> u64 { 10 }

	/// 90 seconds — recycle idle connections before they go stale.
	/// Must be longer than keepalives_idle (60s) so keepalive probes
	/// can detect dead connections before the pool discards them.
	pub fn idle_timeout_secs() -> u64 { 90 }

	/// 5 minutes. A config that leaves the setting out gets at least its
	/// `cln_xpay_timeout`, see `Config::load`.
	pub fn cln_xpay_max_retry_for() -> std::time::Duration {
		std::time::Duration::from_secs(5 * 60)
	}

	/// Seed recovery scans this many child keys of the client's xpub.
	pub fn recovery_xpub_nb_keys() -> u32 { 100_000 }

	/// Seed recovery runs at most this many xpub scans at once.
	pub fn max_concurrent_xpub_recoveries() -> usize { 1 }

	/// Pending offboard sessions may lock a quarter of the rounds wallet.
	pub fn offboard_max_locked_percent() -> u8 { 25 }

	/// A round participation may have at most this many outputs.
	pub fn max_round_participation_outputs() -> usize { 4 }

	/// About an hour and a half, so a slow hour of blocks still keeps them
	/// out of the round that replaces the abandoned one.
	pub fn round_withheld_signatures_ban() -> bitcoin_ext::BlockDelta {
		bitcoin_ext::BlockDelta::new(9)
	}

	/// Long enough for a cosigner to sign a full round.
	pub fn cosigner_request_timeout() -> std::time::Duration {
		std::time::Duration::from_secs(30)
	}

	pub fn cosigner_session_open_timeout() -> std::time::Duration {
		std::time::Duration::from_secs(5)
	}

	pub fn cosigner_min_retry_delay() -> std::time::Duration {
		std::time::Duration::from_secs(60)
	}

	pub fn cosigner_max_retry_delay() -> std::time::Duration {
		std::time::Duration::from_secs(60 * 60)
	}
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
	pub data_dir: PathBuf,
	pub network: bitcoin::Network,
	/// The number of blocks after which a VTXO expires, by default 6*24*30 so that
	/// a VTXO can live for up to 30 days.
	pub vtxo_lifetime: BlockDelta,
	pub vtxo_exit_delta: BlockDelta,

	/// Maximum value any vtxo can have.
	#[serde(default, with = "utils::serde::string::opt")]
	pub max_vtxo_amount: Option<Amount>,
	/// Minimum amount required for board transactions.
	#[serde(with = "utils::serde::string")]
	pub min_board_amount: Amount,
	/// Maximum amount for a board.
	///
	/// Unset means no limit. Zero disables boards.
	#[serde(default, with = "utils::serde::string::opt")]
	pub max_board_amount: Option<Amount>,
	/// Maximum amount for a legacy board.
	///
	/// Unset means `max_board_amount` applies. Zero disables legacy boards.
	#[serde(default, with = "utils::serde::string::opt")]
	pub max_legacy_board_amount: Option<Amount>,
	/// Maximum total input amount for an offboard or send-onchain.
	///
	/// Unset means no limit. Zero disables offboards.
	#[serde(default, with = "utils::serde::string::opt")]
	pub max_offboard_amount: Option<Amount>,
	/// Maximum total input amount for an arkoor send.
	///
	/// Unset means no limit. Zero disables arkoor sends.
	#[serde(default, with = "utils::serde::string::opt")]
	pub max_arkoor_amount: Option<Amount>,
	/// Maximum amount for a lightning send.
	///
	/// Unset means no limit. Zero disables lightning sends.
	#[serde(default, with = "utils::serde::string::opt")]
	pub max_ln_send_amount: Option<Amount>,
	/// Maximum amount for which the server will issue lightning receive
	/// invoices.
	///
	/// Unset means no limit. Zero disables lightning receives.
	#[serde(default, with = "utils::serde::string::opt")]
	pub max_ln_receive_amount: Option<Amount>,
	/// Maximum total output amount for a single round participation.
	///
	/// Unset means no limit. Zero disables round participation.
	///
	/// Advertised in `ArkInfo`, so clients split their refreshes to fit under
	/// it. A VTXO above it can never be refreshed, leaving an emergency exit
	/// as the only way out.
	#[serde(default, with = "utils::serde::string::opt")]
	pub max_round_amount: Option<Amount>,
	/// Maximum exit depth (genesis chain length) allowed for a VTXO.
	/// Once a VTXO's exit depth reaches this value the server will refuse to
	/// cosign further OOR transactions spending it. Clients should refresh
	/// their VTXOs into a round before this limit is reached.
	pub max_vtxo_exit_depth: u16,
	/// The maximum number of outputs per input of an arkoor tx
	pub max_arkoor_fanout: usize,
	/// Confirmations the board funding tx needs before the server accepts a
	/// registration. 0 accepts it while the tx is in the mempool. Raise it when
	/// people flood registrations.
	#[serde(default)]
	pub board_register_confirmations: usize,
	/// Confirmations the board funding tx needs before the server creates the
	/// board vtxo. This is the depth at which the server trusts the funding.
	#[serde(alias = "required_board_confirmations")]
	pub board_trust_confirmations: usize,
	/// How long a board cosign session waits for its cosign request. The
	/// funding address of a board stops working when its session is gone.
	#[serde(default = "defaults::board_cosign_session_timeout", with = "utils::serde::duration")]
	pub board_cosign_session_timeout: Duration,
	/// The most board cosign sessions the server holds at once. A full server
	/// refuses new sessions instead of dropping old ones, so a flood can't
	/// break boards that are halfway through.
	#[serde(default = "defaults::max_board_cosign_sessions")]
	pub max_board_cosign_sessions: usize,
	/// Minimum number of confirmations for a UTXO to be considered trusted.
	pub min_trusted_confs: u32,
	/// Whether server allows spending expired VTXOs in arkoor
	#[serde(default)]
	pub allow_expired_arkoor: bool,

	#[serde(with = "utils::serde::duration")]
	pub round_interval: Duration,
	#[serde(with = "utils::serde::duration")]
	pub round_submit_time: Duration,
	#[serde(with = "utils::serde::duration")]
	pub round_sign_time: Duration,
	pub nb_round_nonces: usize,
	/// The maximum number of outputs of a single round participation.
	///
	/// Must fit in a round, so at most `4 ^ nb_round_nonces`.
	#[serde(default = "defaults::max_round_participation_outputs")]
	pub max_round_participation_outputs: usize,
	/// The duration after which to drop forfeit nonces
	#[serde(with = "utils::serde::duration")]
	pub round_forfeit_nonces_timeout: Duration,
	/// The number of blocks the inputs of a cosigner that withheld its vtxo
	/// signatures can't be spent, so they can't stall the next round too.
	///
	/// Default value: 9
	#[serde(default = "defaults::round_withheld_signatures_ban")]
	pub round_withheld_signatures_ban: BlockDelta,

	/// Put the full error chain of RPC internal errors in the response.
	///
	/// The chain names internal components and how they failed, and any
	/// unauthenticated client can read it. Meant for development; on mainnet
	/// captaind logs a warning at startup.
	#[serde(default)]
	pub rpc_rich_errors: bool,

	/// The interval at which the SyncManager polls for new blocks.
	#[serde(with = "utils::serde::duration")]
	pub sync_manager_block_poll_interval: Duration,

	/// A message that can be used by the operator to make
	/// announcements to all cliens.
	pub handshake_psa: Option<String>,

	/// Link to the terms of service of this server,
	/// announced to clients via `ArkInfo.tos_link`.
	pub tos_link: Option<String>,

	pub otel_collector_endpoint: Option<String>,
	/// <= 0 -> Tracing always disabled,
	/// 0.5 -> Tracing enabled 50% of the time, and
	/// \>= 1 -> Tracing always active.
	pub otel_tracing_sampler: Option<f64>,
	pub otel_deployment_name: String,

	/// Config for the VtxoPool process
	pub vtxopool: vtxopool::Config,

	/// Config for the FeeEstimator process.
	pub fee_estimator: fee_estimator::Config,

	/// The number of blocks within which a tx broadcast via the TxNursery
	/// is expected to confirm. When the target passes without a
	/// confirmation, the operator is warned on every new block until
	/// they intervene.
	pub nursery_confirm_target_blocks: BlockDelta,

	pub rpc: Rpc,
	pub postgres: Postgres,

	pub bitcoind: Bitcoind,

	#[serde(default)]
	pub cln: Option<Lightningd>,

	/// Leave out to run without cosigners.
	#[serde(default)]
	pub cosigners: Option<Cosigners>,

	#[serde(with = "utils::serde::duration")]
	pub cln_reconnect_interval: Duration,
	#[serde(with = "utils::serde::duration")]
	pub invoice_check_interval: Duration,
	/// The time we give xpay to try finish a payment, unless the client
	/// asks for a different time.
	#[serde(with = "utils::serde::duration")]
	pub cln_xpay_timeout: Duration,
	/// The longest time a client may ask us to give xpay to finish a payment
	#[serde(default = "defaults::cln_xpay_max_retry_for", with = "utils::serde::duration")]
	pub cln_xpay_max_retry_for: Duration,
	#[serde(with = "utils::serde::duration")]
	pub invoice_check_base_delay: Duration,
	#[serde(alias = "invoice_check_max_delay", with = "utils::serde::duration")]
	pub max_invoice_check_delay: Duration,
	#[serde(with = "utils::serde::duration")]
	pub invoice_poll_interval: Duration,
	/// The interval at which the HtlcSettler polls for cross-process settlements.
	#[serde(with = "utils::serde::duration")]
	pub htlc_settlement_poll_interval: Duration,
	/// Base delay for TrackAll stream reconnection backoff (e.g., 1 second)
	#[serde(with = "utils::serde::duration")]
	pub track_all_base_delay: Duration,
	/// Maximum delay for TrackAll stream reconnection backoff (e.g., 60 seconds)
	#[serde(alias = "track_all_max_delay", with = "utils::serde::duration")]
	pub max_track_all_delay: Duration,
	/// The number of blocks to keep between Lightning and Ark HTLCs expiries.
	///
	/// It also sets the extra delay on the user's preimage clause of an
	/// HTLC-recv VTXO, so clients size the invoice CLTV delta from the value
	/// advertised in [ark::ArkInfo]. Raising it invalidates the margin of
	/// invoices that were already created.
	///
	/// Default is 40
	pub htlc_expiry_delta: BlockDelta,
	/// The number of blocks after which an HTLC-send VTXO expires once granted.
	/// When granting an HTLC-send VTXO, the Server doesn't know the lightning
	/// route yet, so it needs this config to be sufficiently high to account
	/// for the worst routing scenario.
	///
	/// Default is 1008 blocks (one week). Paying another Ark server's invoices,
	/// which ask for up to `max_user_invoice_cltv_delta + htlc_expiry_delta`,
	/// needs at least `htlc_expiry_delta + max invoice cltv + n_hops * cltv_expiry_delta`:
	/// _40 + 290 + 6*40 = 570_. The rest is headroom for longer routes.
	///
	/// Note: it is added to [Config::htlc_expiry_delta] to provide `maxdelay` in
	/// xpay call.
	pub htlc_send_expiry_delta: BlockDelta,
	/// Maximum CLTV delta server will allow clients to request an
	/// invoice generation with.
	///
	/// It should be much higher than the sum of:
	/// - `vtxo_exit_delta` (144) + `htlc_expiry_delta` (40) +
	/// `vtxo_exit_margin` (12) + `htlc_recv_claim_delta` (18) +
	/// the prepare and post-prepare claim reserves (2 + 2)
	///
	/// Note: it is added to [Config::htlc_expiry_delta]
	/// to set the actual invoice's min final cltv expiry delta.
	///
	/// Default is 250
	pub max_user_invoice_cltv_delta: BlockDelta,
	/// The duration after which a generated invoice will expire, unless the
	/// client asks for a shorter one. It is also the longest a client can ask for.
	#[serde(with = "utils::serde::duration")]
	pub invoice_expiry: Duration,
	/// The duration for which the server will hold inbound HTLC(s) while
	/// waiting for a user to claim a lightning receive.
	/// After this timeout the server will fail the HTLC(s) back to the sender.
	#[serde(with = "utils::serde::duration")]
	pub receive_htlc_forward_timeout: Duration,

	/// Indicates whether the Ark server requires clients to either
	/// provide a VTXO ownership proof, or a lightning receive token
	/// when preparing a lightning claim.
	pub ln_receive_anti_dos_required: bool,

	/// Indicates whether the Ark server requires clients to sign with the
	/// participation's mailbox key when querying a round participation status.
	#[serde(default)]
	pub round_status_attestation_required: bool,

	/// Indicates whether the Ark server requires clients to prove ownership
	/// of their round inputs when requesting forfeit nonces.
	#[serde(default)]
	pub forfeit_attestation_required: bool,

	/// The fraction of the fee we charge that we allow CLN to claim at most
	///
	/// E.g. if a user wants to pay 1000 sat, we charge him 0.4%, so 4 sats,
	/// and the ln_max_fee_ppm is set to 750 000, we set CLN's maxfee to 3 sats.
	pub ln_max_fee_ppm: usize,

	/// The time after which an offboard session times out and will be removed
	///
	/// This is the time a user has to to sign their forfeit txs.
	/// This is also the duration during which UTXOs stay locked in offboard sessions.
	#[serde(with = "utils::serde::duration")]
	pub offboard_session_timeout: Duration,

	/// The most of the rounds wallet's trusted balance that pending offboard
	/// sessions may lock together, in percent.
	#[serde(default = "defaults::offboard_max_locked_percent")]
	pub offboard_max_locked_percent: u8,

	/// How often we check pending offboards: expiring sessions that reached
	/// [Config::offboard_session_timeout] and retrying the commit and
	/// broadcast of signed offboard txs.
	#[serde(with = "utils::serde::duration")]
	pub offboard_check_interval: Duration,

	/// The time in which a fee rate is considered valid for performing an offboard.
	///
	/// This allows us to handle the case where clients don't receive up-to-date fee rates due to
	/// caching, so we allow a grace period in which we honor historical fee rates when they
	/// request an offboard.
	///
	/// Note: Setting this lower than [fee_estimator::Config::history_duration] will result in the
	/// duration being limited by that.
	#[serde(with = "utils::serde::duration")]
	pub offboard_acceptable_fee_rate_duration: Duration,

	/// The maximum number of messages we return to mailbox queries.
	///
	/// A message holds a whole batch post, so a page can carry more rows
	/// than this.
	#[serde(alias = "read_mailbox_max_items")]
	pub max_read_mailbox_items: usize,

	/// Number of child keys derived from a client xpub by the
	/// `RecoverVtxosByXpub` rpc, scanned from index 0.
	///
	/// Default value: 100000
	#[serde(default = "defaults::recovery_xpub_nb_keys")]
	pub recovery_xpub_nb_keys: u32,

	/// The maximum number of `RecoverVtxosByXpub` calls that scan at once.
	///
	/// A scan holds a database connection for each chunk of keys it reads,
	/// so this keeps concurrent scans from taking the whole connection pool.
	/// Calls over the limit wait in a queue of [crate::recovery::XPUB_RECOVERY_QUEUE_SIZE] calls,
	/// which holds no database connection.
	///
	/// Default value: 1
	#[serde(default = "defaults::max_concurrent_xpub_recoveries")]
	pub max_concurrent_xpub_recoveries: usize,

	/// The fee schedule outlining any fees that must be paid to interact with the Ark server.
	pub fees: FeeSchedule,

	/// Path to a bitcoin address blocklist file
	///
	/// The file should contain one bitcoin address per line.
	///
	/// The bitcoin addresses will be blocked from
	/// - being used for boards
	/// - being used in offboards or send-onchain actions
	/// - sending money to our internal wallets
	pub bitcoin_address_blocklist: Option<PathBuf>,

	/// How often the bitcoin address blocklist file is re-read from disk.
	///
	/// Defaults to 1 hour. Only relevant if [Self::bitcoin_address_blocklist] is set.
	#[serde(default, with = "utils::serde::duration::opt")]
	pub bitcoin_address_blocklist_refresh_interval: Option<Duration>,

	/// Build round vtxo trees with the legacy v0 hashlock clauses.
	///
	/// Only intended for testing.
	#[serde(default)]
	pub round_legacy_hashlock_clauses: bool,
}

impl Config {
	/// The maximum amount for a legacy board.
	pub fn legacy_max_board_amount(&self) -> Option<Amount> {
		self.max_legacy_board_amount.or(self.max_board_amount)
	}

	fn load_with_custom_env(
		config_file: impl AsRef<Path>,
		#[cfg(test)]
		custom_env: Option<std::collections::HashMap<String, String>>,
	) -> anyhow::Result<Self> {
		// We'll add two layers of config:
		// - the config file passed in this function, if any
		// - environment variables (prefixed with `BARK_SERVER_`)

		let mut builder = config::Config::builder()
			.add_source(File::from(config_file.as_ref()));

		let env = Environment::with_prefix("BARK_SERVER")
			.separator("__");
		#[cfg(test)]
		let env = env.source(custom_env);
		builder = builder.add_source(env);

		// // because the config crate doesn't deal well with empty lists,
		// // we have to manually add all lists that are empty
		builder = builder.set_default("vtxopool.vtxo_targets", Vec::<Value>::new()).unwrap();

		let raw_cfg = builder.build().context("error building config")?;

		if raw_cfg.get::<Value>("cln_array").is_ok() {
			bail!("captaind supports a single lightning node. \
				Replace [[cln_array]] in the captaind config with a [cln] section \
				and drop the priority field.");
		}

		// captaind used to be able to run the watchman inside its own process.
		// Silently ignoring these leftover keys would leave an upgrading
		// operator without any watchman at all, so fail loudly instead.
		if raw_cfg.get::<Value>("watchman").is_ok() {
			bail!("captaind no longer runs an embedded watchman. \
				Remove the [watchman] section from the captaind config and \
				run the watchmand binary as a separate process instead.");
		}
		if raw_cfg.get::<Value>("watchman_min_balance").is_ok() {
			bail!("captaind no longer manages the watchman wallet, so \
				watchman_min_balance has no effect. Remove it from the captaind \
				config and make sure the watchmand wallet stays funded.");
		}

		let max_retry_for_set = raw_cfg.get::<Value>("cln_xpay_max_retry_for").is_ok();

		let mut cfg = raw_cfg.try_deserialize::<Config>().context("error parsing config")?;

		// A config from before cln_xpay_max_retry_for existed may give xpay
		// more than the default maximum. Keep such a config starting up.
		if !max_retry_for_set {
			cfg.cln_xpay_max_retry_for = cmp::max(cfg.cln_xpay_max_retry_for, cfg.cln_xpay_timeout);
		}

		Ok(cfg)
	}

	pub fn load(config_file: impl AsRef<Path>) -> anyhow::Result<Self> {
		Self::load_with_custom_env(config_file, #[cfg(test)] None)
	}

	/// Verifies if the specified configuration is valid
	///
	/// It also checks if all required configurations are available
	pub fn validate(&self) -> anyhow::Result<()> {
		self.bitcoind.validate()?;
		self.fees.validate()?;

		if self.board_trust_confirmations == 0 {
			bail!("Invalid configuration: board_trust_confirmations must be at least 1");
		}

		if self.board_register_confirmations > self.board_trust_confirmations {
			bail!("Invalid configuration: board_register_confirmations ({}) may not \
				exceed board_trust_confirmations ({}).",
				self.board_register_confirmations, self.board_trust_confirmations,
			);
		}

		if self.offboard_check_interval > self.offboard_session_timeout {
			bail!("Invalid configuration: offboard_check_interval ({:?}) may not \
				exceed offboard_session_timeout ({:?}), otherwise sessions linger \
				past their timeout between checks.",
				self.offboard_check_interval, self.offboard_session_timeout,
			);
		}

		if self.offboard_max_locked_percent > 100 {
			bail!("Invalid configuration: offboard_max_locked_percent ({}) may not exceed 100",
				self.offboard_max_locked_percent,
			);
		}

		// A send-onchain splits its inputs with an arkoor over the same total,
		// so an offboard limit above the arkoor one dies at that split.
		if self.max_offboard_amount.unwrap_or(Amount::MAX)
			> self.max_arkoor_amount.unwrap_or(Amount::MAX)
		{
			bail!("Invalid configuration: max_offboard_amount ({:?}) may not exceed \
				max_arkoor_amount ({:?}), otherwise a send-onchain fails halfway \
				through, when it splits its inputs with an arkoor.",
				self.max_offboard_amount, self.max_arkoor_amount,
			);
		}

		if self.nb_round_nonces > MAX_NB_ROUND_NONCES {
			bail!("nb_round_nonces exceeds maximum of {MAX_NB_ROUND_NONCES}");
		}

		let round_capacity = Tree::max_leaves_for_depth(self.nb_round_nonces);
		if self.max_round_participation_outputs == 0
			|| self.max_round_participation_outputs > round_capacity
		{
			bail!("Invalid configuration: max_round_participation_outputs ({}) must be \
				between 1 and the round capacity 4 ^ nb_round_nonces ({})",
				self.max_round_participation_outputs, round_capacity,
			);
		}

		// A lightning send is an arkoor that pays the HTLC, so a lightning
		// limit above the arkoor one would never be reached.
		if self.max_ln_send_amount.unwrap_or(Amount::MAX)
			> self.max_arkoor_amount.unwrap_or(Amount::MAX)
		{
			bail!("Invalid configuration: max_ln_send_amount ({:?}) may not exceed \
				max_arkoor_amount ({:?}), since a lightning send is limited by both.",
				self.max_ln_send_amount, self.max_arkoor_amount,
			);
		}

		// At 0 the wallet trusts every unconfirmed tx, including deposits
		// from third parties, so coin selection would spend outputs that
		// a double-spend can still invalidate.
		if self.min_trusted_confs == 0 {
			bail!("Invalid configuration: min_trusted_confs must be at least 1, \
				otherwise unconfirmed deposits from third parties count as trusted.",
			);
		}

		// Clients that don't pick a retry time get cln_xpay_timeout, so it has
		// to be a value they would be allowed to pick themselves.
		if self.cln_xpay_timeout > self.cln_xpay_max_retry_for {
			bail!("Invalid configuration: cln_xpay_timeout ({:?}) may not exceed \
				cln_xpay_max_retry_for ({:?})",
				self.cln_xpay_timeout, self.cln_xpay_max_retry_for,
			);
		}
		if i32::try_from(self.cln_xpay_max_retry_for.as_secs()).is_err() {
			bail!("Invalid configuration: cln_xpay_max_retry_for is too large");
		}

		// At 0 mailbox pages are empty while have_more stays true, so readers page forever.
		if self.max_read_mailbox_items == 0 {
			bail!("Invalid configuration: max_read_mailbox_items must be at least 1");
		}

		// At 0 every xpub scan is rejected; recovery_xpub_nb_keys = 0 disables the rpc instead.
		if self.max_concurrent_xpub_recoveries == 0 {
			bail!("Invalid configuration: max_concurrent_xpub_recoveries must be at least 1");
		}

		if self.network == bitcoin::Network::Bitcoin && self.round_legacy_hashlock_clauses {
			bail!("Cannot turn on round_legacy_hashlock_clauses on mainnet");
		}

		if let Some(ref cosigners) = self.cosigners {
			if self.network == bitcoin::Network::Bitcoin && cosigners.allow_insecure {
				bail!("Cannot turn on cosigners.allow_insecure on mainnet");
			}
			let registry_url = reqwest::Url::parse(&cosigners.registry_url)
				.context("Invalid configuration: cosigners.registry_url is not a URL")?;
			match registry_url.scheme() {
				"https" => {},
				"http" if cosigners.allow_insecure => {},
				_ => bail!("Invalid configuration: cosigners.registry_url must be an https URL"),
			}
			// a cosigner listed twice would sign every round twice
			let mut seen = HashSet::new();
			if let Some(dup) = cosigners.pubkeys.iter().find(|pk| !seen.insert(**pk)) {
				bail!("Invalid configuration: cosigners.pubkeys lists {} twice", dup);
			}
			if cosigners.min_retry_delay > cosigners.max_retry_delay {
				bail!("Invalid configuration: cosigners.min_retry_delay ({:?}) may not exceed \
					cosigners.max_retry_delay ({:?})",
					cosigners.min_retry_delay, cosigners.max_retry_delay,
				);
			}
		}

		// at zero the user's preimage path opens with the server's reclaim
		if self.network == bitcoin::Network::Bitcoin && self.htlc_expiry_delta == BlockDelta::ZERO {
			bail!("Cannot set htlc_expiry_delta to zero on mainnet");
		}

		// at zero the watchman has no block to answer a stale exit in
		if self.network == bitcoin::Network::Bitcoin && self.vtxo_exit_delta == BlockDelta::ZERO {
			bail!("Cannot set vtxo_exit_delta to zero on mainnet");
		}

		Ok(())
	}

	/// Write the config into the writer.
	pub fn write_into(&self, writer: &mut dyn io::Write) -> anyhow::Result<()> {
		let s = toml::to_string_pretty(self).expect("config serialization error");
		writer.write_all(&s.as_bytes()).context("error writing config to writer")?;
		Ok(())
	}
}

pub mod watchmand {
	use bitcoin::{address::NetworkUnchecked, Address};

	use super::*;

	#[derive(Debug, Clone, Deserialize, Serialize)]
	pub struct Config {
		pub data_dir: PathBuf,
		pub network: bitcoin::Network,

		/// The interval at which the SyncManager polls for new blocks.
		#[serde(with = "utils::serde::duration")]
		pub sync_manager_block_poll_interval: Duration,

		/// The interval at which watchmand creates the vtxos of boards registered
		/// after their trust depth.
		#[serde(default = "defaults::board_tick_interval", with = "utils::serde::duration")]
		pub board_tick_interval: Duration,

		pub otel_collector_endpoint: Option<String>,
		/// <=0 -> Tracing always disabled,
		/// 0.5 -> Tracing enabled 50% of the time, and
		/// >=1 -> Tracing always active.
		pub otel_tracing_sampler: Option<f64>,
		pub otel_deployment_name: String,

		/// Config for the Watchman process.
		pub watchman: crate::watchman::Config,
		/// Config for the FeeEstimator process.
		pub fee_estimator: fee_estimator::Config,

		/// The interval at which the HtlcSettler polls for cross-process settlements.
		#[serde(with = "utils::serde::duration")]
		pub htlc_settlement_poll_interval: Duration,

		/// Minimum number of confirmations for a UTXO to be considered trusted.
		pub min_trusted_confs: u32,

		/// Address to expose the admin gRPC server on (e.g. "127.0.0.1:3538").
		/// If absent, no admin RPC server is started.
		///
		/// Unauthenticated by design, see [crate::rpcserver::admin]. Keep it on loopback.
		pub admin_address: Option<std::net::SocketAddr>,

		/// The URL of captaind's internal gRPC, see
		/// [super::Rpc::internal_address]. watchmand tells captaind there about
		/// new mailbox messages, so captaind can push them to its clients.
		/// If absent, clients only see the messages on their next read.
		#[serde(default)]
		pub captaind_internal_url: Option<String>,

		pub postgres: Postgres,

		pub bitcoind: Bitcoind,

		pub sweep_address: Option<Address<NetworkUnchecked>>, // no default

		/// Path to a bitcoin address blocklist file
		///
		/// See [super::Config::bitcoin_address_blocklist] for more info
		pub bitcoin_address_blocklist: Option<PathBuf>,

		/// How often the bitcoin address blocklist file is re-read from disk.
		///
		/// See [super::Config::bitcoin_address_blocklist_refresh_interval] for more info
		#[serde(default, with = "utils::serde::duration::opt")]
		pub bitcoin_address_blocklist_refresh_interval: Option<Duration>,
	}

	impl Config {
		fn load_with_custom_env(
			config_file: impl AsRef<Path>,
			#[cfg(test)]
			custom_env: Option<std::collections::HashMap<String, String>>,
		) -> anyhow::Result<Self> {
			// We'll add two layers of config:
			// - the config file passed in this function, if any
			// - environment variables (prefixed with `WATCHMAND__`)

			let mut builder = config::Config::builder()
				.add_source(File::from(config_file.as_ref()));

			let env = Environment::with_prefix("WATCHMAND")
				.separator("__");
			#[cfg(test)]
			let env = env.source(custom_env);
			builder = builder.add_source(env);

			let raw_cfg = builder.build().context("error building config")?;
			let cfg = raw_cfg.try_deserialize::<Config>().context("error parsing config")?;

			Ok(cfg)
		}

		pub fn load(config_file: impl AsRef<Path>) -> anyhow::Result<Self> {
			Self::load_with_custom_env(config_file, #[cfg(test)] None)
		}

		/// Verifies if the specified configuration is valid
		///
		/// It also checks if all required configurations are available
		pub fn validate(&self) -> anyhow::Result<()> {
			self.bitcoind.validate()?;
			Ok(())
		}

		/// Write the config into the writer.
		pub fn write_into(&self, writer: &mut dyn io::Write) -> anyhow::Result<()> {
			let s = toml::to_string_pretty(self).expect("config serialization error");
			writer.write_all(&s.as_bytes()).context("error writing config to writer")?;
			Ok(())
		}
	}
}

#[cfg(test)]
mod test {
	use std::collections::HashMap;
	use std::str::FromStr;

	use bitcoin::{OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Witness};
	use bitcoin::opcodes::all::OP_PUSHNUM_1;
	use bitcoin::script::PushBytes;
	use tonic::transport::Uri;

	use super::*;

	const DEFAULT_CAPTAIND_CONFIG_PATH: &str =
		concat!(env!("CARGO_MANIFEST_DIR"), "/captaind.default.toml");
	const DEFAULT_WATCHMAND_CONFIG_PATH: &str =
		concat!(env!("CARGO_MANIFEST_DIR"), "/watchmand.default.toml");
	const IMAGE_CAPTAIND_CONFIG_PATH: &str =
		concat!(env!("CARGO_MANIFEST_DIR"), "/../.gitlab/images/releases/captaind/captaind.toml");

	#[test]
	fn legacy_max_board_amount_falls_back_to_max_board_amount() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		cfg.max_board_amount = Some(Amount::from_sat(500_000));
		assert_eq!(cfg.legacy_max_board_amount(), Some(Amount::from_sat(500_000)));

		cfg.max_legacy_board_amount = Some(Amount::ZERO);
		assert_eq!(cfg.legacy_max_board_amount(), Some(Amount::ZERO));
	}

	#[test]
	fn parse_validate_default_captaind_config_file() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH)
			.expect("error loading config");

		// some configs are mandatory but can't be set in defaults
		cfg.bitcoind.cookie = Some(".cookie".into());

		cfg.validate().expect("error validating default config");
	}

	#[test]
	fn parse_validate_image_captaind_config_file() {
		let cfg = Config::load_with_custom_env(IMAGE_CAPTAIND_CONFIG_PATH, Some(HashMap::new()))
			.expect("error loading config");

		cfg.validate().expect("error validating image config");
	}

	#[test]
	fn mainnet_refuses_zero_htlc_expiry_delta() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		cfg.bitcoind.cookie = Some(".cookie".into());
		cfg.network = bitcoin::Network::Bitcoin;
		cfg.validate().expect("default config on mainnet");

		cfg.htlc_expiry_delta = BlockDelta::ZERO;
		cfg.validate().expect_err("zero htlc_expiry_delta on mainnet");

		cfg.network = bitcoin::Network::Signet;
		cfg.validate().expect("zero htlc_expiry_delta off mainnet");
	}

	#[test]
	fn default_offboard_fixed_vb_covers_a_two_in_three_out_keyspend() {
		let cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();

		let keyspend_input = TxIn {
			previous_output: OutPoint::null(),
			script_sig: ScriptBuf::new(),
			sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
			witness: Witness::from_slice(&[[0u8; 64]]),
		};
		let p2tr_spk = ScriptBuf::builder()
			.push_opcode(OP_PUSHNUM_1)
			.push_slice(<&PushBytes>::try_from(&[0u8; 32][..]).unwrap())
			.into_script();
		let p2tr_output = TxOut { value: Amount::ZERO, script_pubkey: p2tr_spk.clone() };
		let offboard_tx = Transaction {
			version: bitcoin::transaction::Version::TWO,
			lock_time: bitcoin::absolute::LockTime::ZERO,
			input: vec![keyspend_input; 2],
			output: vec![p2tr_output; 3],
		};

		let priced_vb = cfg.fees.offboard.fixed_additional_vb + p2tr_spk.len() as u64;
		assert_eq!(priced_vb, offboard_tx.vsize() as u64);
	}

	#[test]
	fn captaind_config_rejects_embedded_watchman_leftovers() {
		// captaind used to support running the watchman in-process. A config
		// that still carries those keys must fail loudly instead of silently
		// running without any watchman.
		let dir = std::env::temp_dir().join("captaind-config-test");
		std::fs::create_dir_all(&dir).unwrap();

		let default = std::fs::read_to_string(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();

		let path = dir.join("watchman-section.toml");
		std::fs::write(&path, format!("{}\n[watchman]\nenabled = true\n", default)).unwrap();
		let err = Config::load(&path).expect_err("watchman section must be rejected");
		assert!(format!("{}", err).contains("watchmand"), "unexpected error: {}", err);

		let path = dir.join("watchman-min-balance.toml");
		std::fs::write(&path, format!("watchman_min_balance = \"1 btc\"\n{}", default)).unwrap();
		let err = Config::load(&path).expect_err("watchman_min_balance must be rejected");
		assert!(format!("{}", err).contains("watchman_min_balance"), "unexpected error: {}", err);
	}

	#[test]
	fn board_cosign_session_settings_have_defaults() {
		let dir = std::env::temp_dir().join("captaind-config-test");
		std::fs::create_dir_all(&dir).unwrap();

		let default = std::fs::read_to_string(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		let without = default.lines()
			.filter(|l| !l.starts_with("board_cosign_session_timeout"))
			.filter(|l| !l.starts_with("max_board_cosign_sessions"))
			.collect::<Vec<_>>().join("\n");
		let path = dir.join("no-board-cosign-session-settings.toml");
		std::fs::write(&path, without).unwrap();

		let cfg = Config::load(&path).unwrap();
		assert_eq!(cfg.board_cosign_session_timeout, Duration::from_secs(10 * 60));
		assert_eq!(cfg.max_board_cosign_sessions, 10_000);
	}

	#[test]
	fn required_board_confirmations_still_sets_the_board_trust_depth() {
		let dir = std::env::temp_dir().join("captaind-config-test");
		std::fs::create_dir_all(&dir).unwrap();

		let default = std::fs::read_to_string(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		let old_key = default.lines()
			.filter(|l| !l.starts_with("board_register_confirmations"))
			.map(|l| match l.starts_with("board_trust_confirmations") {
				true => "required_board_confirmations = 5",
				false => l,
			})
			.collect::<Vec<_>>().join("\n");
		let path = dir.join("required-board-confirmations.toml");
		std::fs::write(&path, old_key).unwrap();

		let cfg = Config::load(&path).unwrap();
		assert_eq!(cfg.board_trust_confirmations, 5);
		assert_eq!(cfg.board_register_confirmations, 0);
	}

	#[test]
	fn board_register_confirmations_may_not_exceed_the_trust_depth() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		cfg.bitcoind.cookie = Some(".cookie".into());
		cfg.board_register_confirmations = cfg.board_trust_confirmations.saturating_add(1);

		cfg.validate().expect_err("register depth above the trust depth");
	}

	#[test]
	fn cln_xpay_max_retry_for_defaults_to_at_least_cln_xpay_timeout() {
		let dir = std::env::temp_dir().join("captaind-config-test");
		std::fs::create_dir_all(&dir).unwrap();

		let default = std::fs::read_to_string(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		let without_max = default.lines()
			.filter(|l| !l.starts_with("cln_xpay_max_retry_for"))
			.collect::<Vec<_>>().join("\n");
		let path = dir.join("without-cln-xpay-max-retry-for.toml");
		std::fs::write(&path, without_max).unwrap();

		let load = |path: &Path, timeout: &str| {
			let env = [("BARK_SERVER__CLN_XPAY_TIMEOUT", timeout)].into_iter()
				.map(|(k, v)| (k.into(), v.into())).collect::<HashMap<String, String>>();
			let mut cfg = Config::load_with_custom_env(path, Some(env)).unwrap();
			cfg.bitcoind.cookie = Some(".cookie".into());
			cfg
		};

		// Left out, the maximum is the default...
		let cfg = load(&path, "60s");
		assert_eq!(cfg.cln_xpay_max_retry_for, defaults::cln_xpay_max_retry_for());
		cfg.validate().expect("valid config");

		// ...unless the configured timeout is longer.
		let cfg = load(&path, "10m");
		assert_eq!(cfg.cln_xpay_max_retry_for, Duration::from_secs(10 * 60));
		cfg.validate().expect("a config without the setting keeps starting up");

		// Set explicitly below the timeout, it is still refused.
		let cfg = load(Path::new(DEFAULT_CAPTAIND_CONFIG_PATH), "10m");
		assert_eq!(cfg.cln_xpay_max_retry_for, Duration::from_secs(5 * 60));
		cfg.validate().expect_err("explicit maximum below the timeout");
	}

	#[test]
	fn max_round_participation_outputs_must_fit_in_a_round() {
		let mut cfg = Config::load(Path::new(DEFAULT_CAPTAIND_CONFIG_PATH)).unwrap();
		cfg.bitcoind.cookie = Some(".cookie".into());
		cfg.nb_round_nonces = 2;
		cfg.max_round_participation_outputs = 16;
		cfg.validate().expect("a whole round fits");

		cfg.max_round_participation_outputs = 17;
		cfg.validate().expect_err("more than a round holds");

		cfg.max_round_participation_outputs = 0;
		cfg.validate().expect_err("no outputs at all");
	}

	#[test]
	fn round_status_attestation_required_defaults_to_off() {
		let dir = std::env::temp_dir().join("captaind-config-test");
		std::fs::create_dir_all(&dir).unwrap();

		let default = std::fs::read_to_string(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		let without = default.lines()
			.filter(|l| !l.starts_with("round_status_attestation_required"))
			.collect::<Vec<_>>().join("\n");
		let path = dir.join("without-round-status-attestation-required.toml");
		std::fs::write(&path, without).unwrap();

		let cfg = Config::load(&path).expect("a config without the setting still loads");
		assert!(!cfg.round_status_attestation_required);
	}

	#[test]
	fn forfeit_attestation_required_defaults_to_off() {
		let dir = std::env::temp_dir().join("captaind-config-test");
		std::fs::create_dir_all(&dir).unwrap();

		let default = std::fs::read_to_string(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		let without = default.lines()
			.filter(|l| !l.starts_with("forfeit_attestation_required"))
			.collect::<Vec<_>>().join("\n");
		let path = dir.join("without-forfeit-attestation-required.toml");
		std::fs::write(&path, without).unwrap();

		let cfg = Config::load(&path).expect("a config without the setting still loads");
		assert!(!cfg.forfeit_attestation_required);
	}

	#[test]
	fn cosigners_section_takes_defaults() {
		let dir = std::env::temp_dir().join("captaind-config-test");
		std::fs::create_dir_all(&dir).unwrap();

		let pubkey = "02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605";
		let default = std::fs::read_to_string(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		let with = format!("{}\n[cosigners]\nregistry_url = \"https://registry.example.com\"\n\
			pubkeys = [\"{}\"]\n", default, pubkey);
		let path = dir.join("with-cosigners.toml");
		std::fs::write(&path, with).unwrap();

		let mut cfg = Config::load(&path).unwrap();
		assert!(Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap().cosigners.is_none());
		let cosigners = cfg.cosigners.clone().expect("the section loads");
		assert_eq!(cosigners.pubkeys, vec![PublicKey::from_str(pubkey).unwrap()]);
		assert_eq!(cosigners.request_timeout, Duration::from_secs(30));
		assert_eq!(cosigners.session_open_timeout, Duration::from_secs(5));
		assert_eq!(cosigners.min_retry_delay, Duration::from_secs(60));
		assert_eq!(cosigners.max_retry_delay, Duration::from_secs(60 * 60));
		assert!(!cosigners.allow_insecure);

		cfg.bitcoind.cookie = Some(".cookie".into());
		cfg.network = bitcoin::Network::Bitcoin;
		cfg.validate().unwrap();
		cfg.cosigners.as_mut().unwrap().allow_insecure = true;
		cfg.validate().expect_err("plain http on mainnet");
		cfg.cosigners.as_mut().unwrap().allow_insecure = false;

		cfg.cosigners.as_mut().unwrap().min_retry_delay = Duration::from_secs(60 * 60 + 1);
		cfg.validate().expect_err("retry delays out of order");
		cfg.cosigners.as_mut().unwrap().min_retry_delay = Duration::ZERO;

		cfg.cosigners.as_mut().unwrap().registry_url = "http://registry.example.com".into();
		cfg.validate().expect_err("registry over plain http");
		cfg.network = bitcoin::Network::Regtest;
		cfg.cosigners.as_mut().unwrap().allow_insecure = true;
		cfg.validate().expect("plain http for testing");

		let cosigner = cfg.cosigners.as_ref().unwrap().pubkeys[0];
		cfg.cosigners.as_mut().unwrap().pubkeys.push(cosigner);
		cfg.validate().expect_err("a cosigner listed twice");
	}

	#[test]
	fn parse_validate_default_watchmand_config_file() {
		let mut cfg = watchmand::Config::load(DEFAULT_WATCHMAND_CONFIG_PATH)
			.expect("error loading config");

		// some configs are mandatory but can't be set in defaults
		cfg.bitcoind.cookie = Some(".cookie".into());

		cfg.validate().expect("error validating default config");
	}

	#[test]
	fn validate_bitcoind_config() {
		let default = DEFAULT_CAPTAIND_CONFIG_PATH;
		let bitcoind_url = String::from("http://belson.labs:13444");
		let bitcoind_cookie = Some(PathBuf::from("/not/hot/dog/but/cookie"));
		let bitcoind_rpc_user = Some(String::from("erlich"));
		let bitcoind_rpc_pass = Some(Secret::new(String::from("belson")));

		let mut cfg = Config::load(default).unwrap();
		cfg.bitcoind.url = bitcoind_url.clone();
		cfg.bitcoind.cookie = bitcoind_cookie.clone();
		cfg.validate().expect("This config should be valid");

		let mut cfg = Config::load(default).unwrap();
		cfg.bitcoind.url = bitcoind_url.clone();
		cfg.bitcoind.rpc_user = bitcoind_rpc_user.clone();
		cfg.bitcoind.rpc_pass = bitcoind_rpc_pass.clone();
		cfg.validate().expect("This config should be valid");

		let mut cfg = Config::load(default).unwrap();
		cfg.bitcoind.url = bitcoind_url.clone();
		cfg.validate().expect_err("Invalid because auth info is missing");

		let mut cfg = Config::load(default).unwrap();
		cfg.bitcoind.url = bitcoind_url.clone();
		cfg.bitcoind.rpc_user = bitcoind_rpc_user.clone();
		cfg.validate().expect_err("Invalid because pass is missing");

		let mut cfg = Config::load(default).unwrap();
		cfg.bitcoind.url = bitcoind_url.clone();
		cfg.bitcoind.cookie = bitcoind_cookie.clone();
		cfg.bitcoind.rpc_user = bitcoind_rpc_user.clone();
		cfg.bitcoind.rpc_pass = bitcoind_rpc_pass.clone();
		cfg.validate().expect_err("Invalid. Either cookie or pass but not both");
	}

	#[test]
	fn validate_offboard_check_interval() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		cfg.bitcoind.cookie = Some(".cookie".into());

		cfg.offboard_session_timeout = Duration::from_secs(30);
		cfg.offboard_check_interval = Duration::from_secs(30);
		cfg.validate().expect("checking exactly once per timeout is valid");

		cfg.offboard_check_interval = Duration::from_secs(31);
		cfg.validate().expect_err("Invalid because sessions would outlive their timeout");
	}

	#[test]
	fn validate_min_trusted_confs() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		cfg.bitcoind.cookie = Some(".cookie".into());

		cfg.min_trusted_confs = 0;
		let err = cfg.validate().expect_err("trusting unconfirmed deposits is invalid");
		assert!(err.to_string().contains("min_trusted_confs"), "{}", err);

		cfg.min_trusted_confs = 1;
		cfg.validate().expect("one confirmation is valid");
	}

	#[test]
	fn validate_board_trust_confirmations() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		cfg.bitcoind.cookie = Some(".cookie".into());

		cfg.board_trust_confirmations = 0;
		let err = cfg.validate().expect_err("trusting an unconfirmed board is invalid");
		assert!(err.to_string().contains("board_trust_confirmations"), "{}", err);

		cfg.board_trust_confirmations = 1;
		cfg.validate().expect("one confirmation is valid");
	}

	#[test]
	fn validate_max_offboard_amount_against_arkoor() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		cfg.bitcoind.cookie = Some(".cookie".into());
		// keep the lightning limit out of the way
		cfg.max_ln_send_amount = Some(Amount::ZERO);

		cfg.max_arkoor_amount = Some(Amount::from_sat(100_000));
		cfg.max_offboard_amount = Some(Amount::from_sat(100_000));
		cfg.validate().expect("an offboard limit at the arkoor limit is valid");

		cfg.max_offboard_amount = Some(Amount::from_sat(100_001));
		cfg.validate().expect_err("Invalid because the arkoor split refuses such an offboard");

		cfg.max_offboard_amount = None;
		cfg.validate().expect_err("Invalid because unlimited offboards exceed the arkoor limit");

		cfg.max_arkoor_amount = None;
		cfg.validate().expect("without an arkoor limit there is no ceiling on offboards");

		// Zero disables arkoors, so offboards have to be disabled with them.
		cfg.max_arkoor_amount = Some(Amount::ZERO);
		cfg.validate().expect_err("Invalid because offboards outlive disabled arkoors");

		cfg.max_offboard_amount = Some(Amount::ZERO);
		cfg.validate().expect("disabling both together is valid");
	}

	#[test]
	fn validate_cln_xpay_timeout_against_max_retry_for() {
		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();
		cfg.bitcoind.cookie = Some(".cookie".into());

		cfg.cln_xpay_max_retry_for = Duration::from_secs(60);
		cfg.cln_xpay_timeout = Duration::from_secs(60);
		cfg.validate().expect("a default at the maximum is valid");

		cfg.cln_xpay_timeout = Duration::from_secs(61);
		let err = cfg.validate().expect_err("clients could not pick the default themselves");
		assert!(err.to_string().contains("cln_xpay_max_retry_for"), "{}", err);

		cfg.cln_xpay_timeout = Duration::ZERO;
		cfg.validate().expect("a single attempt without retries is valid");

		cfg.cln_xpay_timeout = Duration::from_secs(60);
		cfg.cln_xpay_max_retry_for = Duration::from_secs(i32::MAX as u64);
		cfg.validate().expect("the largest value retry_for_secs can store is valid");

		cfg.cln_xpay_max_retry_for = Duration::from_secs(i32::MAX as u64 + 1);
		let err = cfg.validate().expect_err("retry_for_secs can't store it");
		assert!(err.to_string().contains("cln_xpay_max_retry_for is too large"), "{}", err);
	}

	#[test]
	fn init_accepts_full_cln_config() {
		let bitcoind_cookie = Some(PathBuf::from("/not/hot/dog/but/cookie"));
		let uri = "http://belson.labs:13444".to_string();
		let server_cert_path = "/hooli/http_public/certs/server.crt".to_string();
		let client_cert_path = "/hooli/http_public/certs/client.crt".to_string();
		let client_key_path = "/hooli/http_public/certs/client.key".to_string();

		let mut cfg = Config::load(DEFAULT_CAPTAIND_CONFIG_PATH).unwrap();

		let cln = Lightningd {
			uri: Uri::from_str(uri.clone().as_str()).unwrap(),
			server_cert_path: PathBuf::from(server_cert_path.clone()),
			client_cert_path: PathBuf::from(client_cert_path.clone()),
			client_key_path: PathBuf::from(client_key_path.clone()),
			hold_invoice: None,
		};

		cfg.bitcoind.cookie = bitcoind_cookie.clone();
		cfg.cln = Some(cln);

		cfg.validate().expect("invalid configuration");

		let lncfg = cfg.cln.as_ref().unwrap();
		assert_eq!(lncfg.uri, Uri::from_str(uri.clone().as_str()).unwrap());
		assert_eq!(lncfg.server_cert_path, PathBuf::from(server_cert_path));
		assert_eq!(lncfg.client_cert_path, PathBuf::from(client_cert_path));
		assert_eq!(lncfg.client_key_path, PathBuf::from(client_key_path));
	}

	// ignoring this test because concurrency with environment variables is causing problems.
	#[test]
	fn cln_config_from_env_vars() {
		let uri = "http://belson.labs:12345";
		let server_cert_path = "/hooli/http_public/certs/server.crt";
		let client_cert_path = "/hooli/http_public/certs/client.crt";
		let client_key_path = "/hooli/http_public/certs/client.key";

		let env = [
			("BARK_SERVER__VTXO_LIFETIME", "42"),
			("BARK_SERVER__BITCOIND__COOKIE", "/not/hot/dog/but/cookie"),
			("BARK_SERVER__CLN__URI", uri),
			("BARK_SERVER__CLN__SERVER_CERT_PATH", server_cert_path),
			("BARK_SERVER__CLN__CLIENT_CERT_PATH", client_cert_path),
			("BARK_SERVER__CLN__CLIENT_KEY_PATH", client_key_path),
			("BARK_SERVER__CLN__HOLD_INVOICE__URI", "http://belson.labs:12346"),
			("BARK_SERVER__CLN__HOLD_INVOICE__SERVER_CERT_PATH", server_cert_path),
			("BARK_SERVER__CLN__HOLD_INVOICE__CLIENT_CERT_PATH", client_cert_path),
			("BARK_SERVER__CLN__HOLD_INVOICE__CLIENT_KEY_PATH", client_key_path),
		].into_iter().map(|(k, v)| (k.into(), v.into())).collect::<HashMap<String, String>>();

		let cfg = Config::load_with_custom_env(DEFAULT_CAPTAIND_CONFIG_PATH, Some(env)).unwrap();
		cfg.validate().expect("invalid configuration");

		assert_eq!(cfg.vtxo_lifetime, BlockDelta::new(42));
		assert_eq!(cfg.bitcoind.cookie, Some("/not/hot/dog/but/cookie".into()));
		let lncfg = cfg.cln.as_ref().unwrap();
		assert_eq!(lncfg.uri, Uri::from_str(uri).unwrap());
		assert_eq!(lncfg.server_cert_path, PathBuf::from(server_cert_path));
		assert_eq!(lncfg.client_cert_path, PathBuf::from(client_cert_path));
		assert_eq!(lncfg.client_key_path, PathBuf::from(client_key_path));
		let hold = lncfg.hold_invoice.as_ref().unwrap();
		assert_eq!(hold.uri, Uri::from_str("http://belson.labs:12346").unwrap());
	}

	#[test]
	fn refuses_cln_array() {
		let env = [
			("BARK_SERVER__CLN_ARRAY", r#"[{"uri": "http://belson.labs:12345"}]"#),
		].into_iter().map(|(k, v)| (k.into(), v.into())).collect::<HashMap<String, String>>();

		let err = Config::load_with_custom_env(DEFAULT_CAPTAIND_CONFIG_PATH, Some(env)).unwrap_err();
		assert!(err.to_string().contains("[cln] section"), "{}", err);
	}
}
