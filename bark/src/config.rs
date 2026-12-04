
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::Context;
use bitcoin::{FeeRate, Network};

use bitcoin_ext::BlockDelta;

use crate::chain::ChainSourceSpec;
use crate::secret::Secret;


/// Networks bark can be used on
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BarkNetwork {
	/// Bitcoin's mainnet
	Mainnet,
	/// The official Bitcoin Core signet
	Signet,
	/// Mutinynet
	Mutinynet,
	/// Any regtest network
	Regtest,
}

impl BarkNetwork {
	/// Map to the [Network] types
	pub fn as_bitcoin(&self) -> Network {
		match self {
			Self::Mainnet => Network::Bitcoin,
			Self::Signet => Network::Signet,
			Self::Mutinynet => Network::Signet,
			Self::Regtest => Network::Regtest,
		}
	}
}

impl fmt::Display for BarkNetwork {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
	    match self {
			Self::Mainnet => f.write_str("mainnet"),
			Self::Signet => f.write_str("signet"),
			Self::Mutinynet => f.write_str("mutinynet"),
			Self::Regtest => f.write_str("regtest"),
		}
	}
}

impl fmt::Debug for BarkNetwork {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		fmt::Display::fmt(self, f)
	}
}

/// How the wallet refreshes the VTXOs that must be refreshed: the daemon on
/// each round, and [Wallet::maintenance](crate::Wallet::maintenance) and
/// [Wallet::maintenance_refresh](crate::Wallet::maintenance_refresh) when
/// called.
///
/// Every strategy keeps a delegated refresh scheduled before each VTXO's
/// expiry (see [crate::refresh]), so an offline wallet still gets its VTXOs
/// refreshed. The strategy only picks what happens once a VTXO enters the
/// must-refresh window, [Config::vtxo_refresh_expiry_threshold] blocks
/// before its expiry.
///
/// Explicit refreshes, such as [Wallet::refresh_vtxos](crate::Wallet::refresh_vtxos),
/// ignore it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AutoRefreshStrategy {
	/// Submit a delegated refresh for the next round. The server signs the
	/// refresh on the wallet's behalf, so the wallet need not stay online
	/// during the round.
	Delegated,
	/// Join the next round and sign the refresh. The wallet trusts no one,
	/// but must stay online until the round ends.
	SelfSigned,
	/// Refresh nothing early. The scheduled delegated refresh runs at its
	/// height.
	Disabled,
}

impl fmt::Display for AutoRefreshStrategy {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::Delegated => f.write_str("delegated"),
			Self::SelfSigned => f.write_str("self-signed"),
			Self::Disabled => f.write_str("disabled"),
		}
	}
}

/// Consecutive unused seed-derived VTXO key indices we tolerate before
/// concluding a VTXO isn't ours.
///
/// The default for [Config::vtxo_key_gap_limit].
pub const DEFAULT_VTXO_KEY_GAP_LIMIT: u32 = 250;

/// The largest gap limit a VTXO key scan will accept.
///
/// A scan for a key that isn't ours runs the limit to its end, deriving a
/// keypair per index and holding the unmatched ones, so an unbounded limit is
/// unbounded work. The worst real case seen so far needed 10,000.
pub const MAX_VTXO_KEY_GAP_LIMIT: u32 = 100_000;

/// The smallest [Config::vtxo_refresh_schedule_margin] accepted.
///
/// Below this, the freeze window, a sixth of the margin, is one block or none.
pub const MIN_VTXO_REFRESH_SCHEDULE_MARGIN: BlockDelta = BlockDelta::new(12);

/// Settings of the daemon, the `[daemon]` table of the config file:
///
/// ```toml
/// [daemon]
/// sync_interval_secs = 60
/// manual_sync = false
/// ```
///
/// [Config::load] and [Config::load_str] also read these settings from their
/// former top-level keys, `daemon_sync_interval_secs` and `daemon_manual_sync`,
/// and from the `BARK_DAEMON_SYNC_INTERVAL_SECS` and `BARK_DAEMON_MANUAL_SYNC`
/// environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
	/// How often, in seconds, the daemon syncs the wallet (on-chain funds,
	/// fee rates, boards, rounds, offboards, and pending arkoor and lightning
	/// payments), progresses exits, polls the chain tip and retries a lost
	/// server connection. A new block also triggers a wallet sync.
	///
	/// Default value: 60
	pub sync_interval_secs: u64,

	/// When set, the daemon skips all automatic wallet syncing — startup
	/// sync, the fast/slow sync intervals, round event subscription, and
	/// the mailbox subscription. Only the server connection heartbeat
	/// keeps running. The operator is responsible for triggering syncs
	/// via the REST API (e.g. `POST /sync`).
	///
	/// Default value: false
	pub manual_sync: bool,
}

impl Default for DaemonConfig {
	fn default() -> Self {
		DaemonConfig {
			sync_interval_secs: 60,
			manual_sync: false,
		}
	}
}

/// The [DaemonConfig] settings that were top-level keys before the `[daemon]`
/// table existed, with their key in that table.
const TOP_LEVEL_DAEMON_KEYS: [(&str, &str); 2] = [
	("daemon_sync_interval_secs", "sync_interval_secs"),
	("daemon_manual_sync", "manual_sync"),
];

/// A config source that moves the former top-level daemon keys of the source
/// it wraps into the `daemon` table.
///
/// Moving them per source keeps the precedence of the sources: a top-level
/// key in the environment still overrides the `[daemon]` table of the file.
#[derive(Debug, Clone)]
struct TopLevelDaemonKeys(Box<dyn config::Source + Send + Sync>);

impl config::Source for TopLevelDaemonKeys {
	fn clone_into_box(&self) -> Box<dyn config::Source + Send + Sync> {
		Box::new(self.clone())
	}

	fn collect(&self) -> Result<config::Map<String, config::Value>, config::ConfigError> {
		let mut map = self.0.collect()?;
		for (top_level, key) in TOP_LEVEL_DAEMON_KEYS {
			let Some(value) = map.remove(top_level) else { continue };

			let dotted = format!("daemon.{key}");
			let in_table = match map.get("daemon") {
				Some(table) => table.clone().into_table()?.get(key).cloned(),
				None => None,
			};
			for existing in [in_table, map.get(&dotted).cloned()].into_iter().flatten() {
				if existing.to_string() != value.to_string() {
					return Err(config::ConfigError::Message(format!(
						"{top_level} ({value}) and daemon.{key} ({existing}) are both set \
						and differ, remove {top_level}",
					)));
				}
			}
			map.insert(dotted, value);
		}
		Ok(map)
	}
}

/// Configuration of the Bark wallet.
///
/// - [Config::esplora_address] or [Config::bitcoind_address] must be provided.
/// - If you use [Config::bitcoind_address], you must also provide:
///   - [Config::bitcoind_cookiefile] or
///   - [Config::bitcoind_user] and [Config::bitcoind_pass]
/// - Other optional fields can be omitted.
///
/// # Example
/// Configure the wallet using defaults, then override endpoints for public signet:
///
/// ```rust
/// use bark::Config;
///
/// let cfg = Config {
///   server_address: "https://ark.signet.2nd.dev".into(),
///   esplora_address: Some("https://esplora.signet.2nd.dev".into()),
///   ..Config::network_default(bitcoin::Network::Signet)
/// };
/// // cfg now has all other fields from the default configuration
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
	/// The address of your ark server.
	pub server_address: String,

	/// Client identifier sent on every RPC to the Ark server (as the
	/// `x-user-agent` header) so server-side telemetry can attribute traffic
	/// per implementation.
	///
	/// Defaults to `bark/<version>` when unset. Integrators embedding bark
	/// (FFI bindings, WASM wallets, custom apps) should set their own value,
	/// e.g. `"aqua/1.4.2"`.
	///
	/// Format: `<name>/<version>`. The name must be 1-32 chars of lowercase
	/// ASCII alphanumeric, `-`, or `_`. Anything else (uppercase, missing
	/// slash, invalid chars, too long) gets the RPC rejected by the server
	/// with `invalid_argument`. Versions longer than 32 chars are truncated.
	pub user_agent: Option<String>,

	/// The address of the Esplora HTTP REST server to use.
	///
	/// Either this or the `bitcoind_address` field has to be provided.
	pub esplora_address: Option<String>,

	/// The address of the bitcoind RPC server to use.
	///
	/// Either this or the `esplora_address` field has to be provided.
	/// Either `bitcoind_cookiefile` or `bitcoind_user` and `bitcoind_pass` has to be provided.
	/// The node must run with `txindex=1`; the wallet refuses to start otherwise.
	pub bitcoind_address: Option<String>,

	/// The path to the bitcoind rpc cookie file.
	///
	/// Only used with `bitcoind_address`.
	pub bitcoind_cookiefile: Option<PathBuf>,

	/// The bitcoind RPC username.
	///
	/// Only used with `bitcoind_address`.
	pub bitcoind_user: Option<String>,

	/// The bitcoind RPC password.
	///
	/// Only used with `bitcoind_address`.
	///
	/// The [Secret] wrapper keeps the password out of debug logs.
	pub bitcoind_pass: Option<Secret<String>>,

	/// The ZMQ endpoint of the bitcoind node (e.g. `tcp://127.0.0.1:28332`),
	/// used to get notified of new blocks.
	///
	/// Only used with `bitcoind_address`. When unset, the chain tip is
	/// polled instead.
	pub bitcoind_zmq_address: Option<String>,

	/// The number of blocks before expiration to refresh vtxos.
	///
	/// A VTXO closer than this to its expiry must be refreshed, by the daemon
	/// or by maintenance.
	///
	/// Default value: 216 (36h) for mainnet, 36 for testnets
	pub vtxo_refresh_expiry_threshold: BlockDelta,

	/// The head start an online wallet gets to refresh a VTXO as
	/// [Config::auto_refresh_strategy] says, before the server runs its
	/// scheduled delegated refresh. With the self-signed strategy, the wallet
	/// refreshes it without trusting the server.
	///
	/// The must-refresh window opens `vtxo_refresh_expiry_threshold` blocks
	/// before expiry, and the scheduled refresh runs this many blocks into it.
	/// Must be at least 12 and below `vtxo_refresh_expiry_threshold`.
	///
	/// Default value: 72 (12h) for mainnet, 12 for testnets
	pub vtxo_refresh_schedule_margin: BlockDelta,

	/// The largest expiry gap between two VTXOs in one scheduled delegated
	/// refresh. A VTXO is refreshed at most this many blocks early.
	///
	/// Default value: 144 (24h) for mainnet, 6 for testnets
	pub vtxo_refresh_participation_delta: BlockDelta,

	/// The number of blocks past its scheduled height in which the server may
	/// run a scheduled delegated refresh. After that, the wallet reports it as
	/// stale, and you exit its VTXOs.
	///
	/// A stale refresh must leave time to exit:
	/// `vtxo_refresh_expiry_threshold - vtxo_refresh_schedule_margin` must be
	/// at least `vtxo_exit_margin + vtxo_refresh_schedule_grace`.
	///
	/// Default value: 24 (4h) for mainnet, 12 for testnets
	pub vtxo_refresh_schedule_grace: BlockDelta,

	/// How the daemon and maintenance refresh the VTXOs that must be
	/// refreshed: `delegated`, `self-signed` or `disabled`. See
	/// [AutoRefreshStrategy].
	///
	/// Default value: `self-signed`
	pub auto_refresh_strategy: AutoRefreshStrategy,

	/// An upper limit of the number of blocks we expect to need to
	/// safely exit the vtxos.
	///
	/// Default value: 12
	pub vtxo_exit_margin: BlockDelta,

	/// The default lifetime of a board VTXO, in blocks.
	///
	/// Capped at the server's [ark::ArkInfo::vtxo_lifetime]. Override it per board
	/// with [BoardBuilder::expiry](crate::BoardBuilder::expiry).
	///
	/// Default value: 432 (3 days) for mainnet, 4320 (30 days) for testnets
	pub board_lifetime: BlockDelta,

	/// The number of blocks to claim a HTLC-recv VTXO.
	///
	/// Default value: 18
	pub htlc_recv_claim_delta: BlockDelta,

	/// Maximum number of retry attempts when claiming a Lightning receive
	/// against the server fails. After this budget is exhausted, the HTLC-recv
	/// VTXOs will be exited on-chain.
	///
	/// Default value: 5
	pub lightning_receive_claim_retries: u8,

	/// Optional SOCKS5 proxy URL for network traffic.
	///
	/// The proxy is automatically bypassed for localhost addresses
	/// (127.0.0.1, localhost, ::1), so a local bitcoind works without
	/// extra configuration.
	///
	/// Use `socks5h://` to resolve DNS through the proxy which is required for .onion addresses
	/// and to prevent DNS leaks. We don't allow `socks5://` to be used to preserve privacy.
	///
	/// Example: `socks5h://127.0.0.1:9050` for a local Tor daemon.
	#[cfg(feature = "socks5-proxy")]
	pub socks5_proxy: Option<String>,

	/// A fallback fee rate to use in sat/kWu when we fail to retrieve a fee rate from the
	/// configured bitcoind/esplora connection.
	///
	/// Example for 1 sat/vB: --fallback-fee-rate 250
	pub fallback_fee_rate: Option<FeeRate>,

	/// The number of confirmations required before considering a round tx
	/// fully confirmed
	///
	/// Default value: 1
	pub round_tx_required_confirmations: BlockDelta,

	/// The number of confirmations required before considering an offboard tx
	/// confirmed. If set to 0, offboard movements are marked as successful
	/// immediately without waiting for confirmation.
	///
	/// Default value: 2 for mainnet, 0 for other networks
	pub offboard_required_confirmations: BlockDelta,

	/// How long, in seconds, a broadcast offboard tx may be missing from
	/// both chain and mempool before the wallet reports the offboard as
	/// lost. Within the grace period the wallet re-broadcasts the tx
	/// instead: the chain backend might just be slow or out of sync.
	///
	/// Default value: 3600 (one hour)
	pub offboard_lost_tx_grace_period_secs: u64,

	/// The number of pieces to split arkoor, lightning-send and on-chain send change into,
	/// between 1 (no splitting) and 3 (the server's default arkoor fanout
	/// limit of 4, minus the payment output).
	///
	/// Default value: 2
	pub change_vtxo_split_factor: u8,

	/// How many consecutive unused seed-derived VTXO key indices a scan crosses
	/// before concluding a VTXO isn't ours.
	///
	/// Used by [Wallet::recover_vtxos](crate::Wallet::recover_vtxos) and
	/// [Wallet::import_vtxos](crate::Wallet::import_vtxos). Every match extends
	/// the window, so this bounds the run of unused indices, not the total keys
	/// derived. Raise it for a wallet that handed out many addresses without
	/// receiving into them. Capped at [MAX_VTXO_KEY_GAP_LIMIT].
	///
	/// Default value: 250
	pub vtxo_key_gap_limit: u32,

	/// The daemon settings, the `[daemon]` table of the config file.
	#[serde(default)]
	pub daemon: DaemonConfig,
}

impl Config {
	/// A network-dependent default config that sets some useful defaults
	///
	/// The [Default::default] provides a sane default for mainnet
	pub fn network_default(network: Network) -> Self {
		let mut ret = Self {
			server_address: "http://127.0.0.1:3535".to_owned(),
			user_agent: None,
			esplora_address: None,
			bitcoind_address: None,
			bitcoind_cookiefile: None,
			bitcoind_user: None,
			bitcoind_pass: None,
			bitcoind_zmq_address: None,
			#[cfg(feature = "socks5-proxy")]
			socks5_proxy: None,
			vtxo_refresh_expiry_threshold: BlockDelta::new(216),
			vtxo_refresh_schedule_margin: BlockDelta::new(72),
			vtxo_refresh_participation_delta: BlockDelta::new(144),
			vtxo_refresh_schedule_grace: BlockDelta::new(24),
			auto_refresh_strategy: AutoRefreshStrategy::SelfSigned,
			vtxo_exit_margin: BlockDelta::new(12),
			board_lifetime: BlockDelta::new(72 * 6),
			htlc_recv_claim_delta: BlockDelta::new(18),
			lightning_receive_claim_retries: 5,
			fallback_fee_rate: Some(FeeRate::from_sat_per_vb_u32(2)),
			round_tx_required_confirmations: BlockDelta::new(1),
			offboard_required_confirmations: BlockDelta::new(2),
			offboard_lost_tx_grace_period_secs: 3600,
			change_vtxo_split_factor: 2,
			vtxo_key_gap_limit: DEFAULT_VTXO_KEY_GAP_LIMIT,
			daemon: DaemonConfig::default(),
		};

		if network != Network::Bitcoin {
			ret.vtxo_refresh_expiry_threshold = BlockDelta::new(36);
			ret.vtxo_refresh_schedule_margin = BlockDelta::new(12);
			ret.vtxo_refresh_participation_delta = BlockDelta::new(6);
			ret.vtxo_refresh_schedule_grace = BlockDelta::new(12);
			ret.board_lifetime = BlockDelta::new(4320);
			ret.fallback_fee_rate = Some(FeeRate::from_sat_per_vb_u32(1));
			ret.round_tx_required_confirmations = BlockDelta::new(1);
			ret.offboard_required_confirmations = BlockDelta::ZERO;
		}

		ret
	}

	/// Load config from the config file path, filling missing fields
	/// from the network default.
	///
	/// Config values are loaded in the following priority order (highest to lowest):
	/// 1. Environment variables with `BARK_` prefix (e.g., `BARK_ESPLORA_ADDRESS`)
	/// 2. Config file values
	/// 3. Network defaults
	pub fn load(network: Network, path: impl AsRef<Path>) -> anyhow::Result<Config> {
		Self::load_with_sources(
			network,
			config::File::from(path.as_ref()).required(false),
			config::Environment::with_prefix("BARK"),
		)
	}

	/// Load config from TOML contents instead of a file, with the same
	/// defaults and priority order as [Config::load].
	pub fn load_str(network: Network, contents: &str) -> anyhow::Result<Config> {
		Self::load_with_sources(
			network,
			config::File::from_str(contents, config::FileFormat::Toml),
			config::Environment::with_prefix("BARK"),
		)
	}

	fn load_with_sources<T>(
		network: Network,
		file: T,
		env: config::Environment,
	) -> anyhow::Result<Config>
	where
		T: config::Source + Send + Sync + 'static,
	{
		let default = config::Config::try_from(&Self::network_default(network))
			.expect("default config failed to deconstruct");

		let config = config::Config::builder()
			.add_source(default)
			.add_source(TopLevelDaemonKeys(Box::new(file)))
			.add_source(TopLevelDaemonKeys(Box::new(env)))
			.build().context("error building config")?
			.try_deserialize::<Config>().context("error parsing config")?;

		// Caught here so an out-of-range limit is refused up front, rather than
		// failing the first scan that reads it.
		if config.vtxo_key_gap_limit > MAX_VTXO_KEY_GAP_LIMIT {
			bail!("vtxo_key_gap_limit {} is above the maximum of {}",
				config.vtxo_key_gap_limit, MAX_VTXO_KEY_GAP_LIMIT);
		}
		config.check_refresh_schedule()?;

		Ok(config)
	}

	/// The blocks before its scheduled height during which a scheduled
	/// delegated refresh is left alone, because the server can run it at any
	/// block once the tip reaches that height.
	/// A sixth of the margin: 12 blocks on mainnet, 2 on testnets.
	pub fn vtxo_refresh_schedule_freeze(&self) -> BlockDelta {
		BlockDelta::new(self.vtxo_refresh_schedule_margin.to_u16() / 6)
	}

	/// Refuse scheduled refresh settings outside their valid range.
	/// Checked when a config loads and when a wallet opens with one.
	pub(crate) fn check_refresh_schedule(&self) -> anyhow::Result<()> {
		if self.vtxo_refresh_schedule_margin < MIN_VTXO_REFRESH_SCHEDULE_MARGIN {
			bail!("vtxo_refresh_schedule_margin {} is below the minimum of {}",
				self.vtxo_refresh_schedule_margin, MIN_VTXO_REFRESH_SCHEDULE_MARGIN);
		}
		if self.vtxo_refresh_schedule_margin >= self.vtxo_refresh_expiry_threshold {
			bail!("vtxo_refresh_schedule_margin {} must be below \
				vtxo_refresh_expiry_threshold {}",
				self.vtxo_refresh_schedule_margin, self.vtxo_refresh_expiry_threshold);
		}
		// A stale refresh must leave vtxo_exit_margin blocks to exit.
		let before_expiry = self.vtxo_refresh_expiry_threshold
			.saturating_sub(self.vtxo_refresh_schedule_margin);
		let needed = self.vtxo_exit_margin.checked_add(self.vtxo_refresh_schedule_grace);
		if needed.is_none_or(|needed| before_expiry < needed) {
			bail!("vtxo_refresh_expiry_threshold - vtxo_refresh_schedule_margin ({}) must be \
				at least vtxo_exit_margin + vtxo_refresh_schedule_grace ({} + {})",
				before_expiry, self.vtxo_exit_margin, self.vtxo_refresh_schedule_grace);
		}
		Ok(())
	}

	/// Creates a [crate::chain::ChainSource] instance to communicate with a chain
	/// backend from this [Config].
	pub fn chain_source(&self) -> anyhow::Result<ChainSourceSpec> {
		if let Some(ref url) = self.esplora_address {
			Ok(ChainSourceSpec::Esplora {
				url: url.clone(),
			})
		} else if let Some(ref url) = self.bitcoind_address {
			let auth = if let Some(ref c) = self.bitcoind_cookiefile {
				bitcoin_ext::rpc::Auth::CookieFile(c.clone())
			} else {
				bitcoin_ext::rpc::Auth::UserPass(
					self.bitcoind_user.clone().context("need bitcoind auth config")?,
					self.bitcoind_pass.as_ref().context("need bitcoind auth config")?
						.leak_ref().clone(),
				)
			};
			Ok(ChainSourceSpec::Bitcoind {
				url: url.clone(),
				auth,
				zmq: self.bitcoind_zmq_address.clone(),
			})
		} else {
			bail!("Need to either provide esplora or bitcoind info");
		}
	}
}

#[cfg(test)]
mod test {
	use super::*;

	/// A wallet created before a field existed has a config file without it, so
	/// loading must fall back to the network default instead of failing.
	#[test]
	fn config_file_without_gap_limit_gets_the_default() {
		let dir = std::env::temp_dir().join(format!("bark-cfg-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join("config.toml");
		std::fs::write(&path, "\
			server_address = \"http://127.0.0.1:3535\"\n\
			esplora_address = \"http://127.0.0.1:3002\"\n\
		").unwrap();

		let config = Config::load(Network::Regtest, &path).expect("an old config should load");
		assert_eq!(config.vtxo_key_gap_limit, DEFAULT_VTXO_KEY_GAP_LIMIT,
			"a missing gap limit should fall back to the default");

		std::fs::remove_dir_all(&dir).ok();
	}

	/// `bark create --access-token` wrote `server_access_token` into config files
	/// until the field was removed, so those files must still load.
	#[test]
	fn config_file_with_a_removed_access_token_loads() {
		let config = Config::load_str(Network::Regtest, "\
			server_address = \"http://127.0.0.1:3535\"\n\
			server_access_token = \"old-token\"\n\
			esplora_address = \"http://127.0.0.1:3002\"\n\
		").expect("a config with the removed access token should load");
		assert_eq!(config.server_address, "http://127.0.0.1:3535");
	}

	/// An out-of-range gap limit is refused when the config loads, rather than
	/// surfacing later from whichever scan first reads it.
	#[test]
	fn config_file_with_an_out_of_range_gap_limit_is_refused() {
		let dir = std::env::temp_dir().join(format!("bark-cfg-max-{}", std::process::id()));
		std::fs::create_dir_all(&dir).unwrap();
		let path = dir.join("config.toml");
		let write = |limit: u32| std::fs::write(&path, format!("\
			server_address = \"http://127.0.0.1:3535\"\n\
			esplora_address = \"http://127.0.0.1:3002\"\n\
			vtxo_key_gap_limit = {limit}\n\
		")).unwrap();

		write(MAX_VTXO_KEY_GAP_LIMIT + 1);
		let err = Config::load(Network::Regtest, &path)
			.expect_err("a gap limit above the maximum should be refused");
		assert!(err.to_string().contains("above the maximum"), "err: {err:#}");

		// The maximum itself loads, so the guard is a ceiling.
		write(MAX_VTXO_KEY_GAP_LIMIT);
		let config = Config::load(Network::Regtest, &path).expect("the maximum should load");
		assert_eq!(config.vtxo_key_gap_limit, MAX_VTXO_KEY_GAP_LIMIT);

		std::fs::remove_dir_all(&dir).ok();
	}

	#[test]
	fn the_default_refresh_schedules_pass_the_check() {
		for network in [Network::Bitcoin, Network::Testnet, Network::Signet, Network::Regtest] {
			Config::network_default(network).check_refresh_schedule()
				.unwrap_or_else(|e| panic!("{network} defaults: {e:#}"));
		}
	}

	#[test]
	fn a_refresh_schedule_without_room_to_exit_is_refused() {
		let mut cfg = Config::network_default(Network::Bitcoin);
		// 216 - 72 = 144 >= 12 + 132, the most grace that fits
		cfg.vtxo_refresh_schedule_grace = BlockDelta::new(132);
		cfg.check_refresh_schedule().expect("exactly enough room");
		cfg.vtxo_refresh_schedule_grace = BlockDelta::new(133);
		let err = cfg.check_refresh_schedule().expect_err("no room left to exit");
		assert!(err.to_string().contains("must be at least"), "err: {err:#}");

		let mut cfg = Config::network_default(Network::Bitcoin);
		cfg.vtxo_refresh_schedule_margin = BlockDelta::new(11);
		cfg.check_refresh_schedule().expect_err("a margin below the minimum");
		cfg.vtxo_refresh_schedule_margin = BlockDelta::new(216);
		cfg.check_refresh_schedule().expect_err("a margin as wide as the threshold");
	}

	#[test]
	fn auto_refresh_strategy_loads_from_the_config_file() {
		let config = Config::load_str(Network::Regtest, "\
			server_address = \"http://127.0.0.1:3535\"\n\
		").expect("a config without the strategy should load");
		assert_eq!(config.auto_refresh_strategy, AutoRefreshStrategy::SelfSigned,
			"a missing strategy should fall back to the default");

		for (value, strategy) in [
			("delegated", AutoRefreshStrategy::Delegated),
			("self-signed", AutoRefreshStrategy::SelfSigned),
			("disabled", AutoRefreshStrategy::Disabled),
		] {
			let config = Config::load_str(Network::Regtest, &format!("\
				server_address = \"http://127.0.0.1:3535\"\n\
				auto_refresh_strategy = \"{value}\"\n\
			")).unwrap_or_else(|e| panic!("{value}: {e:#}"));
			assert_eq!(config.auto_refresh_strategy, strategy);
			assert_eq!(strategy.to_string(), value);
		}

		Config::load_str(Network::Regtest, "\
			server_address = \"http://127.0.0.1:3535\"\n\
			auto_refresh_strategy = \"sometimes\"\n\
		").expect_err("an unknown strategy should be refused");
	}

	/// Loads `contents` with `env` as the only environment variables.
	fn load_with_env(contents: &str, env: &[(&str, &str)]) -> anyhow::Result<Config> {
		let env = env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
		Config::load_with_sources(
			Network::Regtest,
			config::File::from_str(contents, config::FileFormat::Toml),
			config::Environment::with_prefix("BARK").source(Some(env)),
		)
	}

	#[test]
	fn daemon_settings_load_from_the_daemon_table() {
		let config = load_with_env("\
			server_address = \"http://127.0.0.1:3535\"\n\
		", &[]).unwrap();
		assert_eq!(config.daemon, DaemonConfig::default());

		let config = load_with_env("\
			server_address = \"http://127.0.0.1:3535\"\n\
			[daemon]\n\
			sync_interval_secs = 3\n\
			manual_sync = true\n\
		", &[]).unwrap();
		assert_eq!(config.daemon, DaemonConfig { sync_interval_secs: 3, manual_sync: true });

		// A partial table keeps the default of the other setting.
		let config = load_with_env("\
			server_address = \"http://127.0.0.1:3535\"\n\
			[daemon]\n\
			manual_sync = true\n\
		", &[]).unwrap();
		assert_eq!(config.daemon, DaemonConfig { sync_interval_secs: 60, manual_sync: true });
	}

	/// Config files written before the `[daemon]` table existed keep loading.
	#[test]
	fn daemon_settings_load_from_their_top_level_keys() {
		let config = load_with_env("\
			server_address = \"http://127.0.0.1:3535\"\n\
			daemon_sync_interval_secs = 3\n\
			daemon_manual_sync = true\n\
		", &[]).unwrap();
		assert_eq!(config.daemon, DaemonConfig { sync_interval_secs: 3, manual_sync: true });

		// Both forms with the same value load, so one file serves bark versions
		// on either side of the move.
		let config = load_with_env("\
			server_address = \"http://127.0.0.1:3535\"\n\
			daemon_sync_interval_secs = 3\n\
			[daemon]\n\
			sync_interval_secs = 3\n\
		", &[]).unwrap();
		assert_eq!(config.daemon.sync_interval_secs, 3);

		let err = load_with_env("\
			server_address = \"http://127.0.0.1:3535\"\n\
			daemon_sync_interval_secs = 3\n\
			[daemon]\n\
			sync_interval_secs = 4\n\
		", &[]).expect_err("conflicting values should be refused");
		assert!(format!("{err:#}").contains("daemon_sync_interval_secs"), "err: {err:#}");
	}

	#[test]
	fn daemon_environment_variables_override_the_file() {
		let file = "\
			server_address = \"http://127.0.0.1:3535\"\n\
			[daemon]\n\
			sync_interval_secs = 3\n\
			manual_sync = false\n\
		";
		let config = load_with_env(file, &[
			("BARK_DAEMON_SYNC_INTERVAL_SECS", "7"),
			("BARK_DAEMON_MANUAL_SYNC", "true"),
		]).unwrap();
		assert_eq!(config.daemon, DaemonConfig { sync_interval_secs: 7, manual_sync: true });

		// The file's top-level keys yield to the environment too.
		let config = load_with_env("\
			server_address = \"http://127.0.0.1:3535\"\n\
			daemon_sync_interval_secs = 3\n\
		", &[("BARK_DAEMON_SYNC_INTERVAL_SECS", "7")]).unwrap();
		assert_eq!(config.daemon.sync_interval_secs, 7);
	}

	/// A file without the `[daemon]` table, read without [Config::load], gets
	/// the default daemon settings.
	#[test]
	fn a_config_without_the_daemon_table_deserializes() {
		let mut value = serde_json::to_value(Config::network_default(Network::Regtest)).unwrap();
		value.as_object_mut().unwrap().remove("daemon");
		let config = serde_json::from_value::<Config>(value).unwrap();
		assert_eq!(config.daemon, DaemonConfig::default());
	}
}
