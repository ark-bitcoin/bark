//! Wallet utilities
//!
//! Opens a Bark wallet and its on-chain companion from a data directory.
//!
//! ## Behavior
//! - Reads a BIP-39 `mnemonic` file from the provided directory
//! - Parses `config.toml` into a [`bark::Config`]
//! - Opens `db.sqlite` as a [`bark::persist::sqlite::SqliteClient`] and loads persisted properties
//! - Loads or creates the [`bark::onchain::OnchainWallet`], wraps it in
//!   `Arc<RwLock<_>>`, and stores it inside the [`bark::Wallet`] via
//!   [`bark::OpenWalletArgs::onchain`] - BDK-specific methods are accessed
//!   via downcasting through [`bark::Wallet::onchain`]
//! ## Errors
//! Returns an [`anyhow::Error`] with context describing the failing step (I/O, parsing,
//! database access, or wallet initialization).
//!
//! ## Example
//! Open a wallet from a data directory:
//!
//! ```rust,no_run
//! # use std::path::Path;
//! # use bark_cli::wallet::open_wallet;
//! # async fn example() -> anyhow::Result<()> {
//!     let datadir = Path::new("./bark_data");
//!     let bark_wallet = open_wallet(datadir, "myapp/1.0").await?.unwrap();
//!     // Use the wallet...
//!     Ok(())
//! # }
//! ```

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::str::FromStr;

use anyhow::{Context, bail};
use bark::chain::{CachedChainSource, ChainSource, ChainSourceSpec};
use bark::fs_perms;
use bark::persist::adaptor::StorageAdaptorWrapper;
use bitcoin::Network;
use clap::Args;
use log::{debug, info, warn};
use tonic::transport::Uri;

use bark::{BarkNetwork, Config, OpenWalletArgs, Wallet as BarkWallet, WalletSeed};
use bark::lock_manager::{self, LockManager, PidLockError};
use bark::lock_manager::pid_flock::LOCK_FILE;
use bark::onchain::OnchainWallet;
use bark::persist::BarkPersister;
use bark::persist::sqlite::{SqliteClient, DEFAULT_DB_FILE};
use bark::persist::adaptor::filestore::FileStorageAdaptor;

use bitcoin_ext::BlockHeight;
use bitcoin_ext::rpc::Auth as BitcoindAuth;

use crate::connection::{self, BARKD_LOCK_FILE, BARKD_URL_FILE};
use crate::util;

/// File name of the mnemonic file.
const MNEMONIC_FILE: &str = "mnemonic";

/// File name of the database file.
const DB_FILE: &str = DEFAULT_DB_FILE;
/// File name of the filestore database file.
const FILESTORE_FILE: &str = "wallet.json";

/// File name of the config file.
const CONFIG_FILE: &str = "config.toml";

/// File name of the debug log file.
const DEBUG_LOG_FILE: &str = "debug.log";

/// File name used to persist the auth token in the datadir.
pub const AUTH_TOKEN_FILE: &str = "auth_token";

/// Process log files that may be written into the datadir by the daemon
/// framework during testing; they should be ignored like debug.log.
const STDOUT_LOG_FILE: &str = "stdout.log";
const STDERR_LOG_FILE: &str = "stderr.log";

/// Take the datadir lock via [`lock_manager::platform_default`], surfacing
/// the "already held" case as-is so the CLI prints a clean error.
fn open_lock_manager(datadir: &Path) -> anyhow::Result<Box<dyn LockManager>> {
	match lock_manager::platform_default(Some(datadir), None) {
		Ok(m) => Ok(m),
		Err(e) if e.is::<PidLockError>() => Err(e),
		Err(e) => Err(e.context("failed to acquire datadir lock")),
	}
}

/// Options to define the initial bark config
#[derive(Clone, PartialEq, Eq, Default, clap::Args)]
pub struct ConfigOpts {
	/// The address of your Ark server.
	#[arg(long)]
	pub ark: Option<String>,

	/// Deprecated: the access token for a private server.
	/// Access tokens are no longer enforced by the server; this flag will be removed.
	#[arg(long, hide = true)]
	pub access_token: Option<String>,

	/// The address of the Esplora HTTP server to use.
	///
	/// Either this or `--bitcoind` has to be provided, unless the network has a
	/// default chain source (mainnet, signet and mutinynet).
	#[arg(long)]
	pub esplora: Option<String>,

	/// The address of the bitcoind RPC server to use.
	///
	/// Either this or `--esplora` has to be provided, unless the network has a
	/// default chain source (mainnet, signet and mutinynet).
	#[arg(long)]
	pub bitcoind: Option<String>,

	/// The path to the bitcoind rpc cookie file.
	///
	/// Only used with `bitcoind_address`.
	#[arg(long)]
	pub bitcoind_cookie: Option<String>,

	/// The bitcoind RPC username.
	///
	/// Only used with `bitcoind_address`.
	#[arg(long)]
	pub bitcoind_user: Option<String>,

	/// The bitcoind RPC password.
	///
	/// Only used with `bitcoind_address`.
	#[arg(long)]
	pub bitcoind_pass: Option<String>,

	/// SOCKS5 proxy URL (e.g. socks5h://127.0.0.1:9050 for Tor).
	/// Automatically bypassed for localhost connections.
	#[arg(long)]
	pub socks5_proxy: Option<String>,

	/// How many consecutive unused key indices a VTXO key scan may cross before
	/// it concludes the wallet doesn't own a recovered/imported VTXO.
	#[arg(long)]
	pub gap_limit: Option<u32>,
}

impl ConfigOpts {
	/// Fill the default required config fields based on network
	pub fn fill_network_defaults(&mut self, net: BarkNetwork) {
		// Fallback to our default mainnet
		if net == BarkNetwork::Mainnet {
			// Only do it when the user did *not* specify either --esplora or --bitcoind.
			if self.esplora.is_none() && self.bitcoind.is_none() {
				self.esplora = Some("https://mempool.second.tech/api".to_owned());
			}

			if self.ark.is_none() {
				self.ark = Some("https://ark.second.tech/".to_owned());
			}
		}

		// Fallback to our default signet
		if net == BarkNetwork::Signet {
			// Only do it when the user did *not* specify either --esplora or --bitcoind.
			if self.esplora.is_none() && self.bitcoind.is_none() {
				self.esplora = Some("https://esplora.signet.2nd.dev/".to_owned());
			}

			if self.ark.is_none() {
				self.ark = Some("https://ark.signet.2nd.dev/".to_owned());
			}
		}

		// Fallback to Mutinynet community Esplora
		// Only do it when the user did *not* specify either --esplora or --bitcoind.
		if net == BarkNetwork::Mutinynet && self.esplora.is_none() && self.bitcoind.is_none() {
			self.esplora = Some("https://mutinynet.com/api".to_owned());
		}
	}

	/// Validate the config options are sane
	fn validate(&self) -> anyhow::Result<()> {
		if self.esplora.is_none() && self.bitcoind.is_none() {
			bail!("You need to provide a chain source using either --esplora or --bitcoind");
		}

		match (
			self.bitcoind.is_some(),
			self.bitcoind_cookie.is_some(),
			self.bitcoind_user.is_some(),
			self.bitcoind_pass.is_some(),
		) {
			(false, false, false, false) => {},
			(false, _, _, _) => bail!("Provided bitcoind auth args without bitcoind address"),
			(_, true, false, false) => {},
			(_, true, _, _) => bail!("Bitcoind user/pass shouldn't be provided together with cookie file"),
			(_, _, true, true) => {},
			_ => bail!("When providing --bitcoind, you need to provide auth args as well."),
		}

		if let Some(gap_limit) = self.gap_limit {
			if gap_limit > bark::MAX_VTXO_KEY_GAP_LIMIT {
				bail!("--gap-limit {} is above the maximum of {}",
					gap_limit, bark::MAX_VTXO_KEY_GAP_LIMIT);
			}
		}

		if let Some(ref proxy) = self.socks5_proxy {
			let uri = proxy.parse::<Uri>().context("invalid socks5 proxy URI")?;
			let scheme = uri.scheme_str().context("invalid socks5 proxy URI scheme")?;
			if scheme != "socks5h" {
				bail!("Only socks5h:// proxies are supported");
			}
		}

		Ok(())
	}

	/// Render the options as a config file and parse them back into a
	/// [Config], so invalid flags are caught before anything is written.
	///
	/// Returns the rendered file contents alongside the parsed config.
	fn to_config(&self, network: Network) -> anyhow::Result<(String, Config)> {
		use std::fmt::Write;

		let mut conf = String::new();
		let ark = util::default_scheme("https", self.ark.as_ref().context("missing --ark arg")?)
			.context("invalid ark server URL")?;
		writeln!(conf, "server_address = \"{}\"", ark).unwrap();

		if let Some(ref v) = self.access_token {
			writeln!(conf, "server_access_token = \"{}\"", v).unwrap();
		}
		if let Some(ref v) = self.esplora {
			let url = util::default_scheme("https", v).context("invalid esplora URL")?;
			writeln!(conf, "esplora_address = \"{}\"", url).unwrap();
		}
		if let Some(ref v) = self.bitcoind {
			let url = util::default_scheme("http", v).context("invalid bitcoind URL")?;
			writeln!(conf, "bitcoind_address = \"{}\"", url).unwrap();
		}
		if let Some(ref v) = self.bitcoind_cookie {
			writeln!(conf, "bitcoind_cookiefile = \"{}\"", v).unwrap();
		}
		if let Some(ref v) = self.bitcoind_user {
			writeln!(conf, "bitcoind_user = \"{}\"", v).unwrap();
		}
		if let Some(ref v) = self.bitcoind_pass {
			writeln!(conf, "bitcoind_pass = \"{}\"", v).unwrap();
		}
		if let Some(ref v) = self.socks5_proxy {
			writeln!(conf, "socks5_proxy = \"{}\"", v).unwrap();
		}
		if let Some(v) = self.gap_limit {
			writeln!(conf, "vtxo_key_gap_limit = {}", v).unwrap();
		}

		// Parse the rendered contents back to make sure they are sane.
		let config = Config::load_str(network, &conf)
			.context("problematic config flags provided")?;
		Ok((conf, config))
	}
}

#[derive(Args)]
pub struct CreateOpts {
	/// Force re-create the wallet even if it already exists.
	/// Any funds in the old wallet will be lost.
	///
	/// With this flag, the wallet is also created when the Ark server
	/// cannot be reached.
	#[arg(long)]
	pub force: bool,

	/// Use filestore (JSON file) persistence instead of SQLite.
	/// Subsequent commands use the same backend while the `wallet.json`
	/// file exists in the datadir.
	///
	/// Warning: do not use this for a production wallet.
	#[arg(long)]
	pub use_filestore: bool,

	/// Use bitcoin mainnet
	#[arg(long)]
	pub mainnet: bool,
	/// Use regtest network
	#[arg(long)]
	pub regtest: bool,
	/// Use the official signet network
	#[arg(long)]
	pub signet: bool,
	/// Use mutinynet
	#[arg(long)]
	pub mutinynet: bool,

	/// Recover a wallet with an existing mnemonic.
	/// This recovers the on-chain funds, and the VTXOs that the Ark server
	/// reports for the mnemonic.
	#[arg(long)]
	pub mnemonic: Option<bip39::Mnemonic>,

	/// The wallet/mnemonic's birthday blockheight to start syncing when recovering.
	#[arg(long)]
	pub birthday_height: Option<BlockHeight>,

	#[command(flatten)]
	pub config: ConfigOpts,
}

/// Non-wallet files barkd leaves in the datadir; they must survive a wallet create.
const EXPECTED_DATADIR_FILES: [&str; 7] = [
	DEBUG_LOG_FILE,
	STDOUT_LOG_FILE,
	STDERR_LOG_FILE,
	LOCK_FILE,
	AUTH_TOKEN_FILE,
	BARKD_LOCK_FILE,
	BARKD_URL_FILE,
];

/// Whether `name` is an expected datadir file or an atomic-write temp
/// sibling of one (`.<name>.temp.<nanos>.<n>.tmp`).
fn is_expected_datadir_file(name: &str) -> bool {
	EXPECTED_DATADIR_FILES.iter().chain(&[CONFIG_FILE]).any(|expected| {
		name == *expected || name.strip_prefix('.')
			.and_then(|s| s.strip_prefix(expected))
			.and_then(|s| s.strip_prefix(".temp."))
			.is_some_and(|s| s.ends_with(".tmp"))
	})
}

/// Checks the config file and maybe cleans it
/// - returns whether a config file was present
/// - if clean is false, errors if any file not config or logs is present
/// - if clean is true, removes all files not config or logs
async fn check_clean_datadir(datadir: &Path, clean: bool) -> anyhow::Result<bool> {
	let mut has_config = false;
	if datadir.exists() {
		for item in datadir.read_dir().context("error accessing datadir")? {
			let item = item.context("error reading existing content of datadir")?;

			if item.file_name() == CONFIG_FILE {
				has_config = true;
				continue;
			}
			if is_expected_datadir_file(&item.file_name().to_string_lossy()) {
				continue;
			}

			if !clean {
				bail!("Datadir has unexpected contents: {}", item.path().display());
			}

			// otherwise try wipe
			let file_type = item.file_type().context("error accessing datadir content")?;
			if file_type.is_dir() {
				tokio::fs::remove_dir_all(item.path()).await.context("error deleting datadir content")?;
			} else if file_type.is_file() || file_type.is_symlink() {
				tokio::fs::remove_file(item.path()).await.context("error deleting datadir content")?;
			} else {
				// can't happen
				bail!("non-existent file type in ");
			}
		}
	}
	Ok(has_config)
}

/// The validated plan for a wallet creation: the effective config and,
/// when the datadir had no config file, the rendered file contents to
/// persist.
struct CreatePlan {
	config: Config,
	config_to_write: Option<String>,
}

/// Validate the create options and resolve the wallet config without
/// writing to or deleting from the datadir.
///
/// `create_wallet` runs this before `check_clean_datadir` so that a create
/// that can never succeed leaves an existing wallet untouched, even with
/// `--force`.
fn plan_create(datadir: &Path, net: BarkNetwork, opts: &mut CreateOpts) -> anyhow::Result<CreatePlan> {
	let config_path = datadir.join(CONFIG_FILE);
	let has_config_args = opts.config != ConfigOpts::default();
	let (config, config_to_write) = match (config_path.exists(), has_config_args) {
		(true, false) => {
			let config = Config::load(net.as_bitcoin(), &config_path).with_context(|| format!(
				"error loading existing config file at {}", config_path.display(),
			))?;
			(config, None)
		},
		// Without config args the network defaults alone can suffice;
		// validate rejects networks that lack a default chain source
		// (e.g. regtest).
		(false, _) => {
			opts.config.fill_network_defaults(net);
			opts.config.validate().context("invalid config options")?;
			let (rendered, config) = opts.config.to_config(net.as_bitcoin())?;
			(config, Some(rendered))
		},
		(true, true) => bail!("Cannot provide an existing config file and config flags"),
	};

	// A chain source the config cannot build (a bitcoind address without
	// auth, or no chain source at all) or cannot use must fail here,
	// before the datadir is touched.
	let chain_spec = config.chain_source()
		.context("failed to create a chain source client with the config")?;
	let chain_url = match &chain_spec {
		ChainSourceSpec::Esplora { url } => url,
		ChainSourceSpec::Bitcoind { url, .. } => url,
	};
	bark::proxy::proxy_for_url(&config.socks5_proxy, chain_url)?;

	// A bitcoind cookie file must be readable here too: the client only
	// opens it after the datadir cleanup otherwise.
	if let ChainSourceSpec::Bitcoind { auth: BitcoindAuth::CookieFile(path), .. } = &chain_spec {
		fs::File::open(path).with_context(||
			format!("failed to read bitcoind cookie file at {}", path.display()))?;
	}

	// The Ark server address must be usable by connect_to_server, which
	// normalizes it the same way. It is usually remote, so a local chain
	// source bypasses the proxy check above.
	let server_address = bark::url_with_default_https_scheme(&config.server_address);
	let server_uri = server_address.parse::<Uri>().context("invalid Ark server address")?;
	if server_uri.host().is_none() {
		bail!("invalid Ark server address: missing host");
	}
	bark::proxy::proxy_for_url(&config.socks5_proxy, &server_address)?;

	// A mnemonic implies that the user wishes to recover an existing wallet.
	if opts.mnemonic.is_some() {
		if opts.birthday_height.is_none() {
			// Only Bitcoin Core requires a birthday height to avoid syncing the entire chain.
			if config.bitcoind_address.is_some() {
				bail!("You need to set the --birthday-height field when recovering from mnemonic.");
			}
		} else if config.esplora_address.is_some() {
			warn!("The given --birthday-height will be ignored because you're using Esplora.");
		}
	} else if opts.birthday_height.is_some() {
		bail!("Can't set --birthday-height if --mnemonic is not set.");
	}

	Ok(CreatePlan { config, config_to_write })
}

pub async fn create_wallet(
	datadir: &Path,
	user_agent: &str,
	mut opts: CreateOpts,
) -> anyhow::Result<()> {
	debug!("Creating wallet in {}", datadir.display());

	let net = match (opts.mainnet, opts.signet, opts.regtest, opts.mutinynet) {
		(true,  false, false, false) => BarkNetwork::Mainnet,
		(false, true,  false, false) => BarkNetwork::Signet,
		(false, false, true,  false) => BarkNetwork::Regtest,
		(false, false, false, true ) => BarkNetwork::Mutinynet,
		_ => bail!("Specify exactly one of --mainnet, --signet, --regtest or --mutinynet"),
	};

	// Validate the options before the datadir is touched, so that a create
	// that can never succeed leaves an existing wallet untouched, even with
	// --force.
	let plan = plan_create(datadir, net, &mut opts)?;

	// check for non-config file contents in the datadir and wipe if force
	let config_existed = check_clean_datadir(datadir, opts.force).await?;

	// Everything that errors after this will wipe the datadir again.
	let result = try_create_wallet(datadir, net, user_agent, opts, plan).await;
	if let Err(e) = result {
		if config_existed {
			if let Err(e) = check_clean_datadir(datadir, true).await {
				warn!("Error cleaning datadir after failure: {:#}", e);
			}
		} else {
			// A barkd serving this datadir must keep its lock and auth
			// token; drop the datadir itself only when nothing is left.
			if let Err(e) = connection::wipe_datadir_except_barkd_files(datadir) {
				warn!("Error cleaning datadir after failure: {:#}", e);
			}
			let _ = fs::remove_dir(datadir);
		}

		bail!("Error while creating wallet: {:#}", e);
	}
	Ok(())
}

/// In this method we create the wallet and if it fails, the datadir will be wiped again.
async fn try_create_wallet(
	datadir: &Path,
	net: BarkNetwork,
	user_agent: &str,
	opts: CreateOpts,
	plan: CreatePlan,
) -> anyhow::Result<()> {
	info!("Creating new bark Wallet at {}", datadir.display());

	tokio::fs::create_dir_all(datadir).await.context("can't create dir")?;

	fs_perms::harden(datadir, 0o700)?;

	let config_path = datadir.join(CONFIG_FILE);
	let mut config = match plan.config_to_write {
		Some(rendered) => {
			fs_perms::write_atomic_owner_only(&config_path, rendered.as_bytes())?;
			plan.config
		},
		// Config::load tolerates a missing file, so check first: a config
		// that no longer exists after the cleanup (a config.toml symlink
		// whose target was cleaned up) must fail the create here, not the
		// next open_wallet.
		None => {
			if !config_path.exists() {
				bail!("config file at {} no longer exists after cleaning the datadir",
					config_path.display());
			}
			Config::load(net.as_bitcoin(), &config_path).with_context(|| format!(
				"error loading existing config file at {}", config_path.display(),
			))?
		},
	};

	// Default the wire-level client identity to the calling binary unless the
	// operator pinned one in config.toml.
	if config.user_agent.is_none() {
		config.user_agent = Some(user_agent.to_owned());
	}

	// chain source client
	let chain_spec = config.chain_source()
		.context("failed to create a chain source client with the config")?;
	let chain_url = config.esplora_address.as_ref().or(config.bitcoind_address.as_ref())
		.context("no chain source configured")?;
	let chain_proxy = bark::proxy::proxy_for_url(&config.socks5_proxy, chain_url)?;
	let chain = ChainSource::new(chain_spec, net.as_bitcoin(), chain_proxy.as_deref()).await
		.context("failed to create a chain source client with the config")?;
	let chain = CachedChainSource::new(chain, None);
	chain.require_version().await.context("chain source version check failed")?;

	// generate seed
	let is_new_wallet = opts.mnemonic.is_none();
	let mnemonic = opts.mnemonic.unwrap_or_else(|| bip39::Mnemonic::generate(12).expect("12 is valid"));
	let seed = mnemonic.to_seed("");

	fs_perms::create_new_owner_only(
		&datadir.join(MNEMONIC_FILE), mnemonic.to_string().as_bytes(),
	)?;

	// open db
	let db: Arc<dyn BarkPersister + Send + Sync> = if opts.use_filestore {
		debug!("Using filestore backend");
		let adaptor = FileStorageAdaptor::open(datadir.join(FILESTORE_FILE)).await?;
		Arc::new(StorageAdaptorWrapper::new(adaptor))
	} else {
		debug!("Using sqlite backend");
		let db = SqliteClient::open(datadir.join(DB_FILE))?;
		fs_perms::harden(&datadir.join(DB_FILE), 0o600)?;
		Arc::new(db)
	};

	let mut onchain = OnchainWallet::load_or_create(net.as_bitcoin(), seed, db.clone()).await?;
	let lock_manager = open_lock_manager(&datadir)?;

	// Skip initial block sync if we generated a new wallet.
	let birthday_height = if is_new_wallet {
		Some(chain.tip().await?)
	} else {
		opts.birthday_height
	};
	onchain.initial_wallet_scan(&chain, birthday_height).await?;

	// Create the wallet by opening with `create_if_not_exists` rather than
	// calling `Wallet::create` directly: opening is what runs seed recovery, so
	// a wallet restored from a mnemonic rebuilds its spendable VTXO set from the
	// recovery mailbox. The on-chain scan above has already run, so recovery can
	// validate recovered VTXOs against their chain anchors. `run_daemon` stays
	// off - this only needs to create and recover.
	BarkWallet::open(
		net.as_bitcoin(),
		WalletSeed::new_from_mnemonic(net.as_bitcoin(), &mnemonic),
		config,
		OpenWalletArgs {
			persister: Some(db),
			lock_manager: Some(lock_manager),
			create_if_not_exists: true,
			create_without_server: opts.force,
			run_daemon: false,
			..Default::default()
		},
	).await.context("error creating wallet")?;
	Ok(())
}

/// Read the raw mnemonic phrase from the wallet datadir.
pub async fn read_mnemonic(datadir: &Path) -> anyhow::Result<String> {
	let path = datadir.join(MNEMONIC_FILE);
	let s = tokio::fs::read_to_string(&path).await
		.with_context(|| format!("failed to read mnemonic file at {}", path.display()))?;
	Ok(s.trim().to_string())
}

pub async fn open_wallet(datadir: &Path, user_agent: &str) -> anyhow::Result<Option<BarkWallet>> {
	debug!("Opening bark wallet in {}", datadir.display());

	// read mnemonic file
	let mnemonic_path = datadir.join(MNEMONIC_FILE);

	if !tokio::fs::try_exists(datadir).await? {
		return Ok(None);
	}

	if !tokio::fs::try_exists(&mnemonic_path).await? {
		return Ok(None);
	}

	// The backend db (sqlite or filestore) is checked by its adaptor on open.
	fs_perms::warn_if_loose(datadir, 0o700);
	fs_perms::warn_if_loose(&mnemonic_path, 0o600);
	fs_perms::warn_if_loose(&datadir.join(CONFIG_FILE), 0o600);

	let mnemonic_str = tokio::fs::read_to_string(&mnemonic_path).await
		.with_context(|| format!("failed to read mnemonic file at {}", mnemonic_path.display()))?;
	let mnemonic = bip39::Mnemonic::from_str(&mnemonic_str).context("broken mnemonic")?;
	let seed = mnemonic.to_seed("");

	let use_filestore = datadir.join(FILESTORE_FILE).exists();
	let db: Arc<dyn BarkPersister + Send + Sync> = if use_filestore {
		debug!("Using filestore backend");
		let adaptor = FileStorageAdaptor::open(datadir.join(FILESTORE_FILE)).await?;
		Arc::new(StorageAdaptorWrapper::new(adaptor))
	} else {
		debug!("Using sqlite backend");
		Arc::new(SqliteClient::open(datadir.join(DB_FILE))?)
	};
	let properties = db.read_properties().await?.context("failed to read properties")?;

	// Read the config
	let config_path = datadir.join("config.toml");
	let mut config = Config::load(properties.network, config_path)
		.context("error loading bark config file")?;

	// Default the wire-level client identity to the calling binary unless the
	// operator pinned one in config.toml.
	if config.user_agent.is_none() {
		config.user_agent = Some(user_agent.to_owned());
	}

	let bdk_wallet = OnchainWallet::load_or_create(properties.network, seed, db.clone()).await?;
	let onchain = Arc::new(tokio::sync::RwLock::new(bdk_wallet));
	let lock_manager = open_lock_manager(datadir)?;
	let bark_wallet = BarkWallet::open(
		properties.network,
		WalletSeed::new_from_mnemonic(properties.network, &mnemonic),
		config,
		OpenWalletArgs {
			persister: Some(db),
			lock_manager: Some(lock_manager),
			onchain: Some(onchain.clone()),
			run_daemon: false,
			..Default::default()
		},
	).await?;

	Ok(Some(bark_wallet))
}

#[cfg(test)]
mod test {
	use super::*;

	fn tmp_dir() -> std::path::PathBuf {
		let dir = std::env::temp_dir()
			.join(format!("bark-wallet-{}", std::process::id()))
			.join(format!("{}", std::time::SystemTime::now()
				.duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
		fs::create_dir_all(&dir).unwrap();
		dir
	}

	/// Minimal options (no config args, signet) used as a base for the
	/// create-failure tests.
	fn failing_create_opts() -> CreateOpts {
		CreateOpts {
			force: false,
			use_filestore: false,
			mainnet: false,
			regtest: false,
			signet: true,
			mutinynet: false,
			mnemonic: None,
			birthday_height: None,
			config: ConfigOpts::default(),
		}
	}

	/// Options that pass validation and fail wallet creation later, after
	/// the datadir checks, so the failure cleanup runs.
	///
	/// The endpoints are valid but unreachable localhost ports, so the
	/// failure is deterministic and offline.
	fn late_failing_create_opts() -> CreateOpts {
		CreateOpts {
			config: ConfigOpts {
				ark: Some("http://127.0.0.1:3535".into()),
				esplora: Some("http://127.0.0.1:3002".into()),
				..ConfigOpts::default()
			},
			..failing_create_opts()
		}
	}

	/// --gap-limit is config, not a one-shot: it must land in config.toml so
	/// later commands (imports, a re-created wallet) see the same limit.
	#[test]
	fn gap_limit_is_written_to_config() {
		let opts = ConfigOpts {
			ark: Some("http://127.0.0.1:3535".into()),
			esplora: Some("http://127.0.0.1:3002".into()),
			gap_limit: Some(10_000),
			..ConfigOpts::default()
		};

		let (rendered, config) = opts.to_config(Network::Signet)
			.expect("rendering the config should succeed");

		assert_eq!(config.vtxo_key_gap_limit, 10_000, "the rendered config should carry the limit");
		assert!(rendered.contains("vtxo_key_gap_limit = 10000"), "unexpected config: {rendered}");

		// Omitting the flag leaves the network default in place.
		let (_, bare) = ConfigOpts { gap_limit: None, ..opts }
			.to_config(Network::Signet)
			.expect("rendering the config should succeed");
		assert_eq!(bare.vtxo_key_gap_limit, bark::DEFAULT_VTXO_KEY_GAP_LIMIT,
			"without the flag the default should stand");
	}

	/// With --force, options that can never succeed must fail before the
	/// old wallet is deleted.
	#[tokio::test]
	async fn force_create_with_config_conflict_keeps_old_wallet() {
		let dir = tmp_dir();
		fs::write(dir.join(MNEMONIC_FILE), "old seed phrase").unwrap();
		fs::write(dir.join(CONFIG_FILE), "server_address = \"http://127.0.0.1:3535\"").unwrap();

		let opts = CreateOpts {
			force: true,
			config: ConfigOpts {
				ark: Some("http://127.0.0.1:3535".into()),
				..ConfigOpts::default()
			},
			..failing_create_opts()
		};

		let err = create_wallet(&dir, "test", opts).await.unwrap_err();
		assert!(format!("{:#}", err).contains("Cannot provide an existing config file and config flags"));

		assert!(dir.join(MNEMONIC_FILE).exists(), "the old wallet must survive");
		assert!(dir.join(CONFIG_FILE).exists());

		let _ = fs::remove_dir_all(&dir);
	}

	/// With --force, invalid config flags must fail before the old wallet
	/// is deleted.
	#[tokio::test]
	async fn force_create_with_invalid_config_opts_keeps_old_wallet() {
		let dir = tmp_dir();
		fs::write(dir.join(MNEMONIC_FILE), "old seed phrase").unwrap();

		// regtest has no default chain source, so validation must fail.
		let opts = CreateOpts {
			force: true,
			signet: false,
			regtest: true,
			..failing_create_opts()
		};

		create_wallet(&dir, "test", opts).await.unwrap_err();

		assert!(dir.join(MNEMONIC_FILE).exists(), "the old wallet must survive");

		let _ = fs::remove_dir_all(&dir);
	}

	/// An existing config file whose chain source cannot be built must
	/// fail --force before the old wallet is deleted.
	#[tokio::test]
	async fn force_create_with_unusable_chain_source_keeps_old_wallet() {
		let dir = tmp_dir();
		fs::write(dir.join(MNEMONIC_FILE), "old seed phrase").unwrap();
		// A bitcoind address without auth args cannot build a chain source.
		fs::write(dir.join(CONFIG_FILE), "\
			server_address = \"http://127.0.0.1:3535\"\n\
			bitcoind_address = \"http://127.0.0.1:18443\"\n\
		").unwrap();

		let opts = CreateOpts { force: true, ..failing_create_opts() };

		let err = create_wallet(&dir, "test", opts).await.unwrap_err();
		assert!(format!("{:#}", err).contains("need bitcoind auth config"), "err: {err:#}");

		assert!(dir.join(MNEMONIC_FILE).exists(), "the old wallet must survive");

		let _ = fs::remove_dir_all(&dir);
	}

	/// An existing config file with an unusable proxy must fail --force
	/// before the old wallet is deleted.
	#[tokio::test]
	async fn force_create_with_unusable_proxy_keeps_old_wallet() {
		let dir = tmp_dir();
		fs::write(dir.join(MNEMONIC_FILE), "old seed phrase").unwrap();
		// The proxy must use socks5h; http is refused for a remote chain source.
		fs::write(dir.join(CONFIG_FILE), "\
			server_address = \"http://127.0.0.1:3535\"\n\
			esplora_address = \"https://example.com/api\"\n\
			socks5_proxy = \"http://127.0.0.1:9050\"\n\
		").unwrap();

		let opts = CreateOpts { force: true, ..failing_create_opts() };

		let err = create_wallet(&dir, "test", opts).await.unwrap_err();
		assert!(format!("{:#}", err).contains("socks5-proxy must use socks5h"), "err: {err:#}");

		assert!(dir.join(MNEMONIC_FILE).exists(), "the old wallet must survive");

		let _ = fs::remove_dir_all(&dir);
	}

	/// A proxy the remote Ark server cannot use must fail --force before
	/// the old wallet is deleted, even when a local chain source bypasses
	/// the proxy check.
	#[tokio::test]
	async fn force_create_with_proxy_unusable_for_server_keeps_old_wallet() {
		let dir = tmp_dir();
		fs::write(dir.join(MNEMONIC_FILE), "old seed phrase").unwrap();
		fs::write(dir.join(CONFIG_FILE), "\
			server_address = \"https://ark.example.com\"\n\
			esplora_address = \"http://127.0.0.1:3002\"\n\
			socks5_proxy = \"http://127.0.0.1:9050\"\n\
		").unwrap();

		let opts = CreateOpts { force: true, ..failing_create_opts() };

		let err = create_wallet(&dir, "test", opts).await.unwrap_err();
		assert!(format!("{:#}", err).contains("socks5-proxy must use socks5h"), "err: {err:#}");

		assert!(dir.join(MNEMONIC_FILE).exists(), "the old wallet must survive");

		let _ = fs::remove_dir_all(&dir);
	}

	/// An unreadable bitcoind cookie file must fail --force before the old
	/// wallet is deleted.
	#[tokio::test]
	async fn force_create_with_unreadable_cookie_file_keeps_old_wallet() {
		let dir = tmp_dir();
		fs::write(dir.join(MNEMONIC_FILE), "old seed phrase").unwrap();
		fs::write(dir.join(CONFIG_FILE), "\
			server_address = \"http://127.0.0.1:3535\"\n\
			bitcoind_address = \"http://127.0.0.1:18443\"\n\
			bitcoind_cookiefile = \"/nonexistent/cookie\"\n\
		").unwrap();

		let opts = CreateOpts { force: true, ..failing_create_opts() };

		let err = create_wallet(&dir, "test", opts).await.unwrap_err();
		assert!(format!("{:#}", err).contains("failed to read bitcoind cookie file"), "err: {err:#}");

		assert!(dir.join(MNEMONIC_FILE).exists(), "the old wallet must survive");

		let _ = fs::remove_dir_all(&dir);
	}

	/// An Ark server address that connect_to_server cannot use must fail
	/// --force before the old wallet is deleted.
	#[tokio::test]
	async fn force_create_with_invalid_server_address_keeps_old_wallet() {
		let dir = tmp_dir();
		fs::write(dir.join(MNEMONIC_FILE), "old seed phrase").unwrap();
		fs::write(dir.join(CONFIG_FILE), "\
			server_address = \"https://\"\n\
			esplora_address = \"http://127.0.0.1:3002\"\n\
		").unwrap();

		let opts = CreateOpts { force: true, ..failing_create_opts() };

		let err = create_wallet(&dir, "test", opts).await.unwrap_err();
		assert!(format!("{:#}", err).contains("invalid Ark server address"), "err: {err:#}");

		assert!(dir.join(MNEMONIC_FILE).exists(), "the old wallet must survive");

		let _ = fs::remove_dir_all(&dir);
	}

	/// A config.toml symlink whose target the cleanup deletes must fail
	/// the create, not leave a wallet that cannot be opened.
	#[cfg(unix)]
	#[tokio::test]
	async fn force_create_with_dangling_config_symlink_fails() {
		let dir = tmp_dir();
		fs::write(dir.join(MNEMONIC_FILE), "old seed phrase").unwrap();
		fs::write(dir.join("real-config.toml"), "\
			server_address = \"http://127.0.0.1:3535\"\n\
			esplora_address = \"http://127.0.0.1:3002\"\n\
		").unwrap();
		std::os::unix::fs::symlink(dir.join("real-config.toml"), dir.join(CONFIG_FILE)).unwrap();

		let opts = CreateOpts { force: true, ..failing_create_opts() };

		let err = create_wallet(&dir, "test", opts).await.unwrap_err();
		assert!(format!("{:#}", err).contains("no longer exists after cleaning the datadir"),
			"err: {err:#}");

		let _ = fs::remove_dir_all(&dir);
	}

	#[tokio::test]
	async fn failed_create_keeps_barkd_files() {
		let dir = tmp_dir();
		fs::write(dir.join(AUTH_TOKEN_FILE), "tok").unwrap();
		fs::write(dir.join(BARKD_LOCK_FILE), "42").unwrap();

		create_wallet(&dir, "test", late_failing_create_opts()).await.unwrap_err();

		assert!(dir.join(AUTH_TOKEN_FILE).exists());
		assert!(dir.join(BARKD_LOCK_FILE).exists());

		let _ = fs::remove_dir_all(&dir);
	}

	#[tokio::test]
	async fn failed_create_removes_empty_datadir() {
		let dir = tmp_dir();

		create_wallet(&dir, "test", late_failing_create_opts()).await.unwrap_err();

		assert!(!dir.exists());
	}

	#[test]
	fn expected_datadir_files_and_their_temps() {
		assert!(is_expected_datadir_file("auth_token"));
		assert!(is_expected_datadir_file("barkd.lock"));
		assert!(is_expected_datadir_file("barkd.url"));
		// Atomic-write temp siblings, mid-write or left by a crash.
		assert!(is_expected_datadir_file(".auth_token.temp.42.3.tmp"));
		assert!(is_expected_datadir_file(".config.toml.temp.42.0.tmp"));

		assert!(!is_expected_datadir_file("mnemonic"));
		assert!(!is_expected_datadir_file("db.sqlite"));
		assert!(!is_expected_datadir_file(".mnemonic.temp.42.0.tmp"));
		assert!(!is_expected_datadir_file("barkd.lock.bak"));
	}
}

