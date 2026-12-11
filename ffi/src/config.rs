use serde::{Deserialize, Serialize};

// Serde/TS names are kebab-case (`"delegated"` | `"self-signed"` |
// `"disabled"`), as in bark's config file. Kept out of the doc comment, which
// uniffi copies into the native bindings, where the strategy is a native enum.
/// How the wallet refreshes the VTXOs that must be refreshed: the daemon on
/// each round, and `maintenance` and `maintenance_refresh` when called.
///
/// Every strategy keeps a delegated refresh scheduled before each VTXO's
/// expiry, so an offline wallet still gets its VTXOs refreshed. The strategy
/// only picks what happens once a VTXO enters the must-refresh window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(
	feature = "wasm-web",
	derive(tsify::Tsify),
)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum AutoRefreshStrategy {
	/// Submit a delegated refresh for the next round. The server signs the
	/// refresh on the wallet's behalf.
	Delegated,
	/// Join the next round and sign the refresh. The wallet must stay online
	/// until the round ends.
	SelfSigned,
	/// Refresh nothing early. The scheduled delegated refresh runs at its
	/// height.
	Disabled,
}

impl From<AutoRefreshStrategy> for bark::AutoRefreshStrategy {
	fn from(s: AutoRefreshStrategy) -> Self {
		match s {
			AutoRefreshStrategy::Delegated => bark::AutoRefreshStrategy::Delegated,
			AutoRefreshStrategy::SelfSigned => bark::AutoRefreshStrategy::SelfSigned,
			AutoRefreshStrategy::Disabled => bark::AutoRefreshStrategy::Disabled,
		}
	}
}

impl From<bark::AutoRefreshStrategy> for AutoRefreshStrategy {
	fn from(s: bark::AutoRefreshStrategy) -> Self {
		match s {
			bark::AutoRefreshStrategy::Delegated => AutoRefreshStrategy::Delegated,
			bark::AutoRefreshStrategy::SelfSigned => AutoRefreshStrategy::SelfSigned,
			bark::AutoRefreshStrategy::Disabled => AutoRefreshStrategy::Disabled,
		}
	}
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(
	feature = "wasm-web",
	derive(tsify::Tsify),
	serde(rename_all = "camelCase")
)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct Config {
	pub server_address: String,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub esplora_address: Option<String>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub bitcoind_address: Option<String>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub bitcoind_cookiefile: Option<String>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub bitcoind_user: Option<String>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub bitcoind_pass: Option<String>,
	/// How many blocks before its expiry a VTXO must be refreshed.
	///
	/// In the first `vtxo_refresh_schedule_margin` blocks of this window, the
	/// wallet refreshes the VTXO itself, as `auto_refresh_strategy` says.
	/// After that, the Ark server runs the scheduled refresh. If the Ark
	/// server has not run it `vtxo_refresh_schedule_grace` blocks later, the
	/// refresh is stale and you must exit the VTXO on-chain.
	///
	/// Must be more than `vtxo_refresh_schedule_margin`, and at least
	/// `vtxo_refresh_schedule_margin + vtxo_exit_margin +
	/// vtxo_refresh_schedule_grace`.
	///
	/// Default: 216 blocks (36 hours) on mainnet, 36 on other networks
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub vtxo_refresh_expiry_threshold: Option<u16>,
	/// How many blocks the wallet gets to refresh a VTXO itself before the
	/// Ark server runs the scheduled refresh. See
	/// `vtxo_refresh_expiry_threshold`.
	///
	/// Must be at least 12 and less than `vtxo_refresh_expiry_threshold`.
	///
	/// Default: 72 blocks (12 hours) on mainnet, 12 on other networks
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub vtxo_refresh_schedule_margin: Option<u16>,
	/// How far apart, in blocks, the expiries of the VTXOs in one scheduled
	/// refresh can be. The wallet refreshes VTXOs with close expiries
	/// together, so a VTXO can be refreshed up to this many blocks early.
	///
	/// Default: 144 blocks (24 hours) on mainnet, 6 on other networks
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub vtxo_refresh_participation_delta: Option<u16>,
	/// How many blocks late the Ark server can run a scheduled refresh. After
	/// that, the refresh is stale and you must exit the VTXOs on-chain. See
	/// `vtxo_refresh_expiry_threshold`.
	///
	/// Default: 24 blocks (4 hours) on mainnet, 12 on other networks
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub vtxo_refresh_schedule_grace: Option<u16>,
	/// How many blocks the wallet keeps free to exit a VTXO on-chain when it
	/// checks time limits.
	///
	/// Default: 12 blocks (2 hours)
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub vtxo_exit_margin: Option<u16>,
	/// How the daemon and maintenance refresh the VTXOs that must be
	/// refreshed.
	///
	/// Default: self-signed
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub auto_refresh_strategy: Option<AutoRefreshStrategy>,
	/// The default lifetime of a board VTXO, in blocks.
	///
	/// Capped at the server's `ArkInfo.vtxo_lifetime`. Override it per board
	/// with the `expiry_height` argument of the board methods.
	///
	/// Default: 432 (3 days) on mainnet, 4320 (30 days) otherwise
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub board_lifetime: Option<u16>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub htlc_recv_claim_delta: Option<u16>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub fallback_fee_rate: Option<u64>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub round_tx_required_confirmations: Option<u32>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub daemon_sync_interval_secs: Option<u64>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub offboard_required_confirmations: Option<u32>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub daemon_manual_sync: Option<bool>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub lightning_receive_claim_retries: Option<u8>,
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub user_agent: Option<String>,
	/// How many consecutive unused seed-derived VTXO key indices a scan
	/// crosses before concluding a VTXO isn't ours.
	///
	/// Used by `Wallet::recover_vtxos` and `Wallet::import_vtxo(s)`, and by
	/// the seed-recovery scan that runs at wallet creation. Every match
	/// extends the window, so this bounds the run of unused indices, not the
	/// total keys derived. Raise it for a wallet that handed out many
	/// addresses without receiving into them.
	///
	/// Default: 250. Capped at 100_000; a higher value is rejected when the
	/// wallet is opened or created.
	#[cfg_attr(feature = "wasm-web", tsify(optional))]
	pub vtxo_key_gap_limit: Option<u32>,
}

/// Prints `bitcoind_pass` as `<redacted>`.
impl std::fmt::Debug for Config {
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		// Destructured so that a new field cannot be left out of the output.
		let Config {
			server_address,
			esplora_address,
			bitcoind_address,
			bitcoind_cookiefile,
			bitcoind_user,
			bitcoind_pass,
			vtxo_refresh_expiry_threshold,
			vtxo_refresh_schedule_margin,
			vtxo_refresh_participation_delta,
			vtxo_refresh_schedule_grace,
			vtxo_exit_margin,
			auto_refresh_strategy,
			board_lifetime,
			htlc_recv_claim_delta,
			fallback_fee_rate,
			round_tx_required_confirmations,
			daemon_sync_interval_secs,
			offboard_required_confirmations,
			daemon_manual_sync,
			lightning_receive_claim_retries,
			user_agent,
			vtxo_key_gap_limit,
		} = self;
		let redact = |s: &Option<String>| s.as_ref().map(|_| "<redacted>");
		f.debug_struct("Config")
			.field("server_address", server_address)
			.field("esplora_address", esplora_address)
			.field("bitcoind_address", bitcoind_address)
			.field("bitcoind_cookiefile", bitcoind_cookiefile)
			.field("bitcoind_user", bitcoind_user)
			.field("bitcoind_pass", &redact(bitcoind_pass))
			.field("vtxo_refresh_expiry_threshold", vtxo_refresh_expiry_threshold)
			.field("vtxo_refresh_schedule_margin", vtxo_refresh_schedule_margin)
			.field("vtxo_refresh_participation_delta", vtxo_refresh_participation_delta)
			.field("vtxo_refresh_schedule_grace", vtxo_refresh_schedule_grace)
			.field("vtxo_exit_margin", vtxo_exit_margin)
			.field("auto_refresh_strategy", auto_refresh_strategy)
			.field("board_lifetime", board_lifetime)
			.field("htlc_recv_claim_delta", htlc_recv_claim_delta)
			.field("fallback_fee_rate", fallback_fee_rate)
			.field("round_tx_required_confirmations", round_tx_required_confirmations)
			.field("daemon_sync_interval_secs", daemon_sync_interval_secs)
			.field("offboard_required_confirmations", offboard_required_confirmations)
			.field("daemon_manual_sync", daemon_manual_sync)
			.field("lightning_receive_claim_retries", lightning_receive_claim_retries)
			.field("user_agent", user_agent)
			.field("vtxo_key_gap_limit", vtxo_key_gap_limit)
			.finish()
	}
}

/// Compile-time default user-agent. Each language wrapper sets
/// `BARK_FFI_DEFAULT_LANG` in its `.cargo/config.toml [env]` (e.g. `"swift"`,
/// `"wasm"`); cargo propagates it to dependency builds, and bark-ffi composes
/// `bark-{lang}/{bark-ffi-version}` from it. Returns `None` when bark-ffi is
/// built standalone.
fn default_user_agent() -> Option<String> {
	let lang = option_env!("BARK_FFI_DEFAULT_LANG")?;
	Some(format!("bark-{}/{}", lang, env!("CARGO_PKG_VERSION")))
}

impl Config {
	pub(crate) fn into_bark(
		self,
		network: bitcoin::Network,
	) -> Result<bark::Config, crate::error::Error> {
		let mut ret = bark::Config::network_default(network);

		ret.server_address = self.server_address;
		ret.user_agent = self.user_agent.or_else(default_user_agent);
		ret.esplora_address = self.esplora_address;
		ret.bitcoind_address = self.bitcoind_address;
		ret.bitcoind_cookiefile = self.bitcoind_cookiefile.map(std::path::PathBuf::from);
		ret.bitcoind_user = self.bitcoind_user;
		// Upstream wraps the password so it can't leak into `Debug` output.
		ret.bitcoind_pass = self.bitcoind_pass.map(bark::secret::Secret::new);

		if let Some(threshold) = self.vtxo_refresh_expiry_threshold {
			ret.vtxo_refresh_expiry_threshold = threshold.into();
		}
		if let Some(margin) = self.vtxo_refresh_schedule_margin {
			ret.vtxo_refresh_schedule_margin = margin.into();
		}
		if let Some(delta) = self.vtxo_refresh_participation_delta {
			ret.vtxo_refresh_participation_delta = delta.into();
		}
		if let Some(grace) = self.vtxo_refresh_schedule_grace {
			ret.vtxo_refresh_schedule_grace = grace.into();
		}
		if let Some(margin) = self.vtxo_exit_margin {
			ret.vtxo_exit_margin = margin.into();
		}
		if let Some(strategy) = self.auto_refresh_strategy {
			ret.auto_refresh_strategy = strategy.into();
		}
		if let Some(lifetime) = self.board_lifetime {
			ret.board_lifetime = lifetime.into();
		}
		if let Some(delta) = self.htlc_recv_claim_delta {
			ret.htlc_recv_claim_delta = delta.into();
		}
		if let Some(rate) = self.fallback_fee_rate {
			ret.fallback_fee_rate = Some(bitcoin::FeeRate::from_sat_per_kwu(rate));
		}
		if let Some(confs) = self.round_tx_required_confirmations {
			ret.round_tx_required_confirmations = block_delta(confs, "round_tx_required_confirmations")?;
		}
		if let Some(secs) = self.daemon_sync_interval_secs {
			ret.daemon.sync_interval_secs = secs;
		}
		if let Some(confs) = self.offboard_required_confirmations {
			ret.offboard_required_confirmations = block_delta(confs, "offboard_required_confirmations")?;
		}
		if let Some(manual) = self.daemon_manual_sync {
			ret.daemon.manual_sync = manual;
		}
		if let Some(retries) = self.lightning_receive_claim_retries {
			ret.lightning_receive_claim_retries = retries;
		}
		if let Some(limit) = self.vtxo_key_gap_limit {
			// Refused up front rather than by the first key scan that reads it,
			// which would only surface on a recovery or import much later.
			if limit > bark::MAX_VTXO_KEY_GAP_LIMIT {
				return Err(format!(
					"vtxo_key_gap_limit {} is above the maximum of {}",
					limit, bark::MAX_VTXO_KEY_GAP_LIMIT,
				).into());
			}
			ret.vtxo_key_gap_limit = limit;
		}

		Ok(ret)
	}
}

/// Bark counts confirmations in a `u16`; the FFI field stays a `u32`.
fn block_delta(value: u32, field: &str) -> Result<bitcoin_ext::BlockDelta, crate::error::Error> {
	bitcoin_ext::BlockDelta::try_from(value)
		.map_err(|_| format!("{} {} is above the maximum of {}", field, value, u16::MAX).into())
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A config with nothing set, so each test only varies the field it cares
	/// about and everything else falls back to bark's network default.
	fn minimal() -> Config {
		Config {
			server_address: "http://127.0.0.1:3535".to_owned(),
			esplora_address: None,
			bitcoind_address: None,
			bitcoind_cookiefile: None,
			bitcoind_user: None,
			bitcoind_pass: None,
			vtxo_refresh_expiry_threshold: None,
			vtxo_refresh_schedule_margin: None,
			vtxo_refresh_participation_delta: None,
			vtxo_refresh_schedule_grace: None,
			vtxo_exit_margin: None,
			auto_refresh_strategy: None,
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

	#[test]
	fn unset_gap_limit_keeps_the_upstream_default() {
		let cfg = minimal().into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.vtxo_key_gap_limit, bark::DEFAULT_VTXO_KEY_GAP_LIMIT);
	}

	#[test]
	fn gap_limit_is_forwarded() {
		let mut config = minimal();
		config.vtxo_key_gap_limit = Some(1_000);
		let cfg = config.into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.vtxo_key_gap_limit, 1_000);
	}

	/// Rejected here rather than by the first key scan that reads it, which
	/// would only surface on a recovery or import long after wallet open.
	#[test]
	fn gap_limit_above_the_maximum_is_refused() {
		let mut config = minimal();
		config.vtxo_key_gap_limit = Some(bark::MAX_VTXO_KEY_GAP_LIMIT + 1);
		let err = config.into_bark(bitcoin::Network::Regtest)
			.expect_err("a gap limit above the maximum should be refused");
		assert!(err.message().contains("above the maximum"), "{}", err.message());
	}

	#[test]
	fn board_lifetime_defaults_per_network_and_is_forwarded() {
		let cfg = minimal().into_bark(bitcoin::Network::Bitcoin).unwrap();
		assert_eq!(cfg.board_lifetime.to_u16(), 432);
		let cfg = minimal().into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.board_lifetime.to_u16(), 4320);

		let mut config = minimal();
		config.board_lifetime = Some(1_000);
		let cfg = config.into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.board_lifetime.to_u16(), 1_000);
	}

	/// bark counts confirmations in a `u16`; the FFI field is a `u32`.
	#[test]
	fn confirmations_beyond_u16_are_refused() {
		let mut config = minimal();
		config.round_tx_required_confirmations = Some(u16::MAX as u32);
		config.offboard_required_confirmations = Some(6);
		let cfg = config.into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.round_tx_required_confirmations.to_u16(), u16::MAX);
		assert_eq!(cfg.offboard_required_confirmations.to_u16(), 6);

		let mut config = minimal();
		config.offboard_required_confirmations = Some(u16::MAX as u32 + 1);
		let err = config.into_bark(bitcoin::Network::Regtest)
			.expect_err("a confirmation count above u16::MAX should be refused");
		assert!(err.message().contains("offboard_required_confirmations"), "{}", err.message());
	}

	#[test]
	fn refresh_schedule_is_forwarded() {
		let mut config = minimal();
		config.vtxo_refresh_expiry_threshold = Some(300);
		config.vtxo_refresh_schedule_margin = Some(100);
		config.vtxo_refresh_participation_delta = Some(50);
		config.vtxo_refresh_schedule_grace = Some(30);
		let cfg = config.into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.vtxo_refresh_expiry_threshold.to_u16(), 300);
		assert_eq!(cfg.vtxo_refresh_schedule_margin.to_u16(), 100);
		assert_eq!(cfg.vtxo_refresh_participation_delta.to_u16(), 50);
		assert_eq!(cfg.vtxo_refresh_schedule_grace.to_u16(), 30);
	}

	#[test]
	fn auto_refresh_strategy_is_forwarded() {
		let cfg = minimal().into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.auto_refresh_strategy, bark::AutoRefreshStrategy::SelfSigned);

		let mut config = minimal();
		config.auto_refresh_strategy = Some(AutoRefreshStrategy::Delegated);
		let cfg = config.into_bark(bitcoin::Network::Regtest).unwrap();
		assert_eq!(cfg.auto_refresh_strategy, bark::AutoRefreshStrategy::Delegated);
	}
}
