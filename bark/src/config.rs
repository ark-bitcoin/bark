
use std::fmt;
use std::path::{Path, PathBuf};

use anyhow::Context;
use bitcoin::{FeeRate, Network};

use ark::cosigner::CosignerStrategy;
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
	/// How often, in seconds, the daemon syncs the wallet.
	///
	/// A sync checks on-chain funds, boards, offboards, payments and rounds,
	/// and updates the feerates. A new block also starts a sync at once, so
	/// this is the longest wait between two syncs. The daemon also moves
	/// exits forward and checks the server connection at this interval.
	///
	/// Default: 60
	pub sync_interval_secs: u64,

	/// Stop the daemon from syncing on its own.
	///
	/// When true, the daemon only checks the server connection. It does not
	/// sync, move exits forward, update scheduled refreshes or listen for
	/// rounds and mailbox messages. You start each sync through the REST
	/// API, for example `POST /sync`.
	///
	/// Default: false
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
/// Bark needs two connections: one to an Ark server, and one to the bitcoin
/// chain. For the chain, set one of these:
///
/// ```text
/// Esplora:   esplora_address
/// bitcoind:  bitcoind_address + (bitcoind_cookiefile
///                                or bitcoind_user + bitcoind_pass)
/// ```
///
/// All other fields have defaults. Many fields count in blocks. One block is
/// about 10 minutes, so 6 blocks is about one hour and 144 blocks is about
/// one day.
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
	/// The URL of your Ark server, for example `https://ark.second.tech`.
	///
	/// Bark adds `https://` if you leave out the scheme.
	pub server_address: String,

	/// The name and version Bark sends to the Ark server, for example
	/// `"aqua/1.4.2"`. The server uses it only for statistics.
	///
	/// Set it if you build an app on top of Bark. The format is
	/// `<name>/<version>`. The name has 1 to 32 characters: lowercase
	/// letters, digits, `-` or `_`. The server rejects calls with any other
	/// name.
	///
	/// Default: `bark/<version>`
	pub user_agent: Option<String>,

	/// The URL of an Esplora server, for example
	/// `https://mempool.second.tech/api`. Bark reads the chain from it.
	///
	/// Set this or `bitcoind_address`.
	pub esplora_address: Option<String>,

	/// The URL of the RPC interface of your own bitcoind node.
	///
	/// Set this or `esplora_address`. The node must run with `txindex=1`.
	/// To log in, set `bitcoind_cookiefile`, or set `bitcoind_user` and
	/// `bitcoind_pass`.
	pub bitcoind_address: Option<String>,

	/// The path to the `.cookie` file of your bitcoind node. Bark logs in
	/// to the node with it.
	pub bitcoind_cookiefile: Option<PathBuf>,

	/// The RPC username of your bitcoind node. Use it with `bitcoind_pass`.
	pub bitcoind_user: Option<String>,

	/// The RPC password of your bitcoind node. Use it with `bitcoind_user`.
	///
	/// Bark does not write the password to its logs.
	pub bitcoind_pass: Option<Secret<String>>,

	/// The ZMQ address of your bitcoind node, for example
	/// `tcp://127.0.0.1:28332`.
	///
	/// With it, the node tells Bark about each new block at once. Without
	/// it, Bark asks for new blocks every `daemon.sync_interval_secs`.
	pub bitcoind_zmq_address: Option<String>,

	/// How many blocks before its expiry a VTXO must be refreshed.
	///
	/// A VTXO expires at a fixed block height. Before that, you must
	/// refresh it: you forfeit the old VTXO and receive a new one with a
	/// later expiry. The refresh fields work together on this timeline
	/// (mainnet defaults):
	///
	/// ```text
	/// expiry-216        expiry-144        expiry-120             expiry
	/// ┬─────────────────┬─────────────────┬──────────────────────┬──▶
	/// │ Bark refreshes  │ the server runs │ refresh is stale:    │
	/// │ if it is online │ the refresh for │ exit the VTXO        │
	/// │                 │ you             │ on-chain             │
	/// ├──── margin ─────┼──── grace ──────┤
	/// ├──────────────────── expiry_threshold ────────────────────┤
	/// ```
	///
	/// `margin` is `vtxo_refresh_schedule_margin` and `grace` is
	/// `vtxo_refresh_schedule_grace`.
	///
	/// Default: 216 blocks (36 hours) on mainnet, 36 on other networks
	pub vtxo_refresh_expiry_threshold: BlockDelta,

	/// How many blocks Bark gets to refresh a VTXO itself, the way
	/// `auto_refresh_strategy` says, before the server runs the scheduled
	/// refresh for you.
	///
	/// See the timeline on `vtxo_refresh_expiry_threshold`. Must be at least
	/// 12 and less than `vtxo_refresh_expiry_threshold`.
	///
	/// Default: 72 blocks (12 hours) on mainnet, 12 on other networks
	pub vtxo_refresh_schedule_margin: BlockDelta,

	/// How far apart, in blocks, the expiries of VTXOs in one scheduled
	/// refresh can be.
	///
	/// Bark refreshes VTXOs with close expiries together. So a VTXO can be
	/// refreshed up to this many blocks early.
	///
	/// Default: 144 blocks (24 hours) on mainnet, 6 on other networks
	pub vtxo_refresh_participation_delta: BlockDelta,

	/// How many blocks late the server can run a scheduled refresh.
	///
	/// After this, Bark reports the refresh as stale, and you must exit the
	/// VTXOs. See the
	/// timeline on `vtxo_refresh_expiry_threshold`. The exit must still fit
	/// before expiry: `vtxo_refresh_expiry_threshold -
	/// vtxo_refresh_schedule_margin` must be at least `vtxo_exit_margin +
	/// vtxo_refresh_schedule_grace`.
	///
	/// Default: 24 blocks (4 hours) on mainnet, 12 on other networks
	pub vtxo_refresh_schedule_grace: BlockDelta,

	/// How the daemon and maintenance refresh the VTXOs that must be
	/// refreshed: `delegated`, `self-signed` or `disabled`. See
	/// [AutoRefreshStrategy].
	///
	/// Default: `self-signed`
	pub auto_refresh_strategy: AutoRefreshStrategy,

	/// How many blocks Bark needs to exit a VTXO on-chain safely.
	///
	/// An exit puts your VTXO on-chain without help from the server. Bark
	/// keeps this many blocks free for an exit when it checks time limits.
	///
	/// Default: 12 blocks (2 hours)
	pub vtxo_exit_margin: BlockDelta,

	/// How long a new board VTXO lasts, in blocks.
	///
	/// The server can set a lower maximum. To change it for one board, use
	/// [BoardBuilder::expiry](crate::BoardBuilder::expiry).
	///
	/// Default: 432 blocks (3 days) on mainnet, 4320 (30 days) on other
	/// networks
	pub board_lifetime: BlockDelta,

	/// How many blocks Bark keeps free to claim a Lightning payment on-chain.
	///
	/// When you receive a Lightning payment, Bark first holds it in an HTLC
	/// VTXO. If the server does not help, Bark exits that VTXO and claims it
	/// on-chain. A higher value is safer, but the invoice asks payers for a
	/// longer timeout.
	///
	/// Default: 18 blocks (3 hours)
	pub htlc_recv_claim_delta: BlockDelta,

	/// How many times Bark tries again to claim a Lightning payment from
	/// the server.
	///
	/// Bark counts the failed claims after it reveals the preimage, also
	/// across restarts. When the count reaches this value, a claim with
	/// `wait` set (see
	/// [Wallet::try_claim_lightning_receive](crate::Wallet::try_claim_lightning_receive))
	/// stops and returns the error. Each wallet sync, for example
	/// [Wallet::sync](crate::Wallet::sync), still tries the claim once.
	///
	/// Bark does not exit the HTLC VTXOs on-chain by itself. To do so, call
	/// [Wallet::attempt_lightning_receive_exit](crate::Wallet::attempt_lightning_receive_exit).
	/// See `htlc_recv_claim_delta`.
	///
	/// Default: 5
	pub lightning_receive_claim_retries: u8,

	/// A SOCKS5 proxy, for example Tor at `socks5h://127.0.0.1:9050`.
	///
	/// Bark sends all its network traffic through it, except traffic to
	/// localhost. The URL must start with `socks5h://`, so the proxy also
	/// resolves domain names. This keeps your DNS lookups private and lets
	/// you use `.onion` addresses.
	#[cfg(feature = "socks5-proxy")]
	pub socks5_proxy: Option<String>,

	/// The feerate Bark uses when the chain source cannot give one.
	///
	/// The unit is sat/kWu: 250 is 1 sat/vB.
	///
	/// Default: 500 (2 sat/vB) on mainnet, 250 (1 sat/vB) on other networks
	pub fallback_fee_rate: Option<FeeRate>,

	/// How many confirmations a round transaction needs before Bark
	/// completes the round.
	///
	/// Bark forfeits your old VTXOs only after this. With 0, a round
	/// transaction in the mempool is enough.
	///
	/// Default: 1
	pub round_tx_required_confirmations: BlockDelta,

	/// How many confirmations an offboard transaction needs before Bark
	/// shows the offboard as done.
	///
	/// With 0, the offboard is done when Bark broadcasts the transaction.
	///
	/// Default: 2 on mainnet, 0 on other networks
	pub offboard_required_confirmations: BlockDelta,

	/// How many seconds an offboard transaction can be missing from both
	/// the chain and the mempool before Bark reports the offboard as lost.
	///
	/// Until then, Bark broadcasts the transaction again. The chain source
	/// can be slow or out of date.
	///
	/// Default: 3600 (one hour)
	pub offboard_lost_tx_grace_period_secs: u64,

	/// Into how many VTXOs Bark splits your change after a payment.
	///
	/// This applies to arkoor, Lightning and on-chain payments, when the
	/// change is more than the payment. Without a split, later payments
	/// make one long chain of VTXOs, which costs more to exit.
	/// Must be 1 (no split), 2 or 3.
	///
	/// Default: 2
	pub change_vtxo_split_factor: u8,

	/// How many unused keys in a row Bark checks before it stops a search
	/// for your VTXOs.
	///
	/// Bark searches its keys one by one when it recovers or imports VTXOs
	/// ([Wallet::recover_vtxos](crate::Wallet::recover_vtxos),
	/// [Wallet::import_vtxos](crate::Wallet::import_vtxos)). Each key it
	/// finds resets the count. Raise this if you made many addresses that
	/// never received a payment. The maximum is [MAX_VTXO_KEY_GAP_LIMIT].
	///
	/// Default: 250
	pub vtxo_key_gap_limit: u32,

	/// The cosigners this wallet wants in the rounds of its delegated
	/// refreshes. The config file names the kind of strategy and the
	/// cosigners' public keys:
	///
	/// ```toml
	/// cosigner_strategy = "require-one"
	/// cosigner_pubkeys = ["02…"]
	/// ```
	///
	/// When it requires cosigners, the server only includes a delegated
	/// refresh in a round they sign, and has to support cosigner strategies.
	///
	/// Default: `unrestricted`, which requires no cosigner
	#[serde(flatten, with = "cosigner_strategy_options")]
	pub cosigner_strategy: CosignerStrategy,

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
			cosigner_strategy: CosignerStrategy::Unrestricted,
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

/// [Config::cosigner_strategy] as two plain options, `cosigner_strategy`
/// for its kind and `cosigner_pubkeys`. An unrestricted strategy writes
/// nothing: the defaults load under the config file, and a written one would
/// turn a missing `cosigner_strategy` next to `cosigner_pubkeys` into a
/// count error.
mod cosigner_strategy_options {
	use bitcoin::secp256k1::PublicKey;
	use serde::{Deserialize, Deserializer, Serialize, Serializer};
	use serde::de::Error;

	use ark::cosigner::{CosignerStrategy, CosignerStrategyKind};

	#[derive(Serialize, Deserialize)]
	struct Options {
		#[serde(default, skip_serializing_if = "Option::is_none")]
		cosigner_strategy: Option<CosignerStrategyKind>,
		#[serde(default, skip_serializing_if = "Vec::is_empty")]
		cosigner_pubkeys: Vec<PublicKey>,
	}

	pub fn serialize<S: Serializer>(strategy: &CosignerStrategy, s: S) -> Result<S::Ok, S::Error> {
		Options {
			cosigner_strategy: (!strategy.is_unrestricted()).then(|| strategy.kind()),
			cosigner_pubkeys: strategy.cosigners().to_vec(),
		}.serialize(s)
	}

	pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<CosignerStrategy, D::Error> {
		let opts = Options::deserialize(d)?;
		match opts.cosigner_strategy {
			Some(kind) => CosignerStrategy::new(kind, &opts.cosigner_pubkeys)
				.map_err(D::Error::custom),
			None if opts.cosigner_pubkeys.is_empty() => Ok(CosignerStrategy::Unrestricted),
			None => Err(D::Error::custom("cosigner_pubkeys needs a cosigner_strategy")),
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

	#[test]
	fn config_file_with_a_cosigner_strategy() {
		let cosigner = "02bbaeff9dc50394a21886a2cf2018fce2e3a215032ba4f0ff9bb7b37c52614605";
		let load = |options: &str| Config::load_str(Network::Regtest, &format!("\
			server_address = \"http://127.0.0.1:3535\"\n\
			esplora_address = \"http://127.0.0.1:3002\"\n\
			{options}\
		"));

		let strategy = CosignerStrategy::RequireOne { cosigner: cosigner.parse().unwrap() };
		let config = load(&format!("\
			cosigner_strategy = \"require-one\"\n\
			cosigner_pubkeys = [\"{cosigner}\"]\n\
		")).expect("the config should load");
		assert_eq!(config.cosigner_strategy, strategy);
		assert_eq!(load("").unwrap().cosigner_strategy, CosignerStrategy::Unrestricted);
		let unrestricted = load("cosigner_strategy = \"unrestricted\"\n").unwrap();
		assert_eq!(unrestricted.cosigner_strategy, CosignerStrategy::Unrestricted);

		// written the same way, as the defaults are
		for config in [config, unrestricted] {
			let written = config::Config::try_from(&config).unwrap()
				.try_deserialize::<Config>().unwrap();
			assert_eq!(written.cosigner_strategy, config.cosigner_strategy);
		}

		for (options, error) in [
			(format!("cosigner_pubkeys = [\"{cosigner}\"]\n"), "needs a cosigner_strategy"),
			("cosigner_strategy = \"require-one\"\n".into(), "takes exactly one cosigner, got 0"),
			(
				format!("cosigner_strategy = \"require-one\"\n\
					cosigner_pubkeys = [\"{cosigner}\", \"{cosigner}\"]\n"),
				"takes exactly one cosigner, got 2",
			),
			(
				format!("cosigner_strategy = \"unrestricted\"\n\
					cosigner_pubkeys = [\"{cosigner}\"]\n"),
				"takes no cosigners, got 1",
			),
			("cosigner_strategy = \"require-all\"\n".into(), "require-all"),
		] {
			let err = load(&options).expect_err(&options);
			assert!(format!("{err:#}").contains(error), "{options}: {err:#}");
		}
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
